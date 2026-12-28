/*
 * spool.c - one guest output stream (a job's stdout or stderr), kept in a
 * file with a hard cap (hull-vm-jobs/1, docs/jobs.md "Output").
 *
 * The guest connects once to a listener the backend made for this VM (every
 * stream on it belongs to this VM). The bytes are raw and never parsed: the
 * runner only counts and stores them. They are read on the loop thread as
 * fast as they arrive, whether or not any client is reading, so a slow or
 * absent client never holds the job up and the runner's buffering is one
 * fixed read buffer. What a client has not read is the file, which never
 * holds more than `cap` bytes.
 *
 * The cap: the first `cap` bytes are kept, all of them. The first byte past
 * it is not kept, and neither is anything after it; `over` is called once,
 * then the stream is read to its end and only counted (`truncated`), so the
 * guest never blocks on a full buffer while it is being stopped.
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#include "hv.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

struct HvSpool {
    KlEventCtx *ev;
    int fd;                /* the spool file */
    int lfd;               /* the listener, until the stream arrives; -1 after */
    int in;                /* the stream; -1 before and after */
    int ended;             /* no more bytes will be kept or counted */
    int over;
    uint64_t size, cap, truncated;
    HvSpoolCb cb;
    void *ud;
    /* DIAGNOSTIC (Stage 1): the listener's identity when it was made, to tell
     * later whether descriptor lfd is still that socket. */
    char tag[64];          /* "<job>/stdout" */
    char lpath[200];       /* the listener's bound path */
    dev_t ldev;
    ino_t lino;
    int lfd0;              /* the descriptor number it was made with */
};

/* DIAGNOSTIC (Stage 1): one line with the spool's state. `same` is 1 when lfd
 * is still the socket it was made with (same dev/inode), 0 when the number
 * now names another object, -1 when it is closed (EBADF) or there is none.
 * The path's owner and mode are lstat'd (no link followed). */
static void spool_diag(const HvSpool *s, const char *event, int err)
{
    int same = -1, listening = -1, ferr = 0;
    if (s->lfd >= 0) {
        struct stat st;
        if (fstat(s->lfd, &st) == 0) {
            same = st.st_dev == s->ldev && st.st_ino == s->lino;
            int acc = 0;
            socklen_t al = sizeof acc;
            if (getsockopt(s->lfd, SOL_SOCKET, SO_ACCEPTCONN, &acc, &al) == 0) listening = acc != 0;
        } else {
            ferr = errno;
        }
    }
    int pexists = 0;
    long puid = -1, pmode = -1;
    if (s->lpath[0]) {
        struct stat ps;
        if (lstat(s->lpath, &ps) == 0) {
            pexists = 1;
            puid = (long)ps.st_uid;
            pmode = (long)(ps.st_mode & 07777);
        } else {
            pexists = -errno;
        }
    }
    hv_log("DIAG spool",
           "\"stream\":\"%s\",\"event\":\"%s\",\"err\":%d,\"lfd\":%d,\"lfd0\":%d,\"same\":%d,\"fstat_errno\":%d,"
           "\"listening\":%d,\"path\":\"%s\",\"path_exists\":%d,\"path_uid\":%ld,\"path_mode\":%ld,\"in\":%d,"
           "\"size\":%llu,\"truncated\":%llu,\"cap\":%llu,\"over\":%d,\"ended\":%d",
           s->tag, event, err, s->lfd, s->lfd0, same, ferr, listening, s->lpath, pexists, puid, pmode, s->in,
           (unsigned long long)s->size, (unsigned long long)s->truncated, (unsigned long long)s->cap, s->over,
           s->ended);
}

static void stop_reading(HvSpool *s)
{
    if (s->in >= 0 || s->lfd >= 0) spool_diag(s, s->lfd >= 0 ? "stop.listener_closed" : "stop.stream_closed", 0);
    if (s->in >= 0) {
        kl_watcher_del(s->ev, s->in);
        close(s->in);
        s->in = -1;
    }
    if (s->lfd >= 0) {
        kl_watcher_del(s->ev, s->lfd);
        close(s->lfd);
        s->lfd = -1;
    }
    s->ended = 1;
}

static void take(HvSpool *s, const char *d, size_t n)
{
    uint64_t room = s->size < s->cap ? s->cap - s->size : 0;
    size_t keep = (uint64_t)n < room ? n : (size_t)room;
    size_t done = 0;
    while (done < keep) {
        ssize_t w = write(s->fd, d + done, keep - done);
        if (w < 0 && errno == EINTR) continue;
        if (w <= 0) break;
        done += (size_t)w;
    }
    s->size += done;
    if (done < keep) {
        /* The host could not store what it must keep: stop, and let the job
         * end as limited rather than return output with a hole in it. */
        hv_log("cannot write a job's output", "\"errno\":%d", errno);
        s->truncated += n - done;
    } else {
        s->truncated += n - keep;
    }
    if (s->truncated && !s->over) {
        s->over = 1;
        spool_diag(s, "output_limit_reached", 0);
        if (s->cb) s->cb(s, s->ud);
    }
}

/* Reads what is there now. Returns 1 at the end of the stream. */
static int read_some(HvSpool *s, int rounds)
{
    char buf[16384];
    for (int i = 0; i < rounds; i++) {
        ssize_t r = read(s->in, buf, sizeof buf);
        if (r > 0) {
            take(s, buf, (size_t)r);
            continue;
        }
        if (r < 0 && errno == EINTR) continue;
        if (r < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) return 0;
        return 1;                          /* EOF, or the stream failed */
    }
    return 0;
}

static void on_stream(KlSocketHandle fd, KlEventMask ready, void *ud)
{
    (void)fd;
    (void)ready;
    HvSpool *s = ud;
    if (read_some(s, 64)) stop_reading(s);     /* bounded per tick */
}

/* One stream per port: the first connection is the stream, the listener
 * closes behind it. */
static int accept_one(HvSpool *s)
{
    int c = accept(s->lfd, NULL, NULL);
    if (c < 0) {
        int er = errno;
        spool_diag(s, er == EAGAIN || er == EWOULDBLOCK ? "accept.none_waiting" : "accept.failed", er);
        return -1;
    }
    spool_diag(s, "accept.stream_arrived", 0);
    kl_watcher_del(s->ev, s->lfd);
    close(s->lfd);
    s->lfd = -1;
    hv_set_nonblock(c);
    hv_set_cloexec(c);
    if (kl_watcher_add(s->ev, c, KL_EVENT_READ, on_stream, s) != 0) {
        close(c);
        s->ended = 1;
        return -1;
    }
    s->in = c;
    return 0;
}

static void on_listener(KlSocketHandle fd, KlEventMask ready, void *ud)
{
    (void)fd;
    (void)ready;
    accept_one(ud);
}

HvSpool *hv_spool_new(KlEventCtx *ev, const char *path, uint64_t cap, int lfd, HvSpoolCb over, void *ud)
{
    HvSpool *s = calloc(1, sizeof *s);
    if (!s) {
        if (lfd >= 0) close(lfd);
        return NULL;
    }
    s->ev = ev;
    s->cap = cap;
    s->cb = over;
    s->ud = ud;
    s->in = -1;
    s->lfd = -1;
    s->fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_APPEND | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (s->fd < 0) {
        if (lfd >= 0) close(lfd);
        free(s);
        return NULL;
    }
    if (lfd >= 0) {
        hv_set_nonblock(lfd);
        hv_set_cloexec(lfd);
        if (kl_watcher_add(ev, lfd, KL_EVENT_READ, on_listener, s) != 0) {
            close(lfd);
            close(s->fd);
            free(s);
            return NULL;
        }
        s->lfd = lfd;
        s->lfd0 = lfd;
        struct stat st;
        if (fstat(lfd, &st) == 0) {
            s->ldev = st.st_dev;
            s->lino = st.st_ino;
        }
        struct sockaddr_un a;
        socklen_t al = sizeof a;
        memset(&a, 0, sizeof a);
        if (getsockname(lfd, (struct sockaddr *)&a, &al) == 0 && a.sun_family == AF_UNIX)
            snprintf(s->lpath, sizeof s->lpath, "%.*s", (int)sizeof a.sun_path, a.sun_path);
    } else {
        s->lfd0 = -1;
        s->ended = 1;
    }
    return s;
}

/* DIAGNOSTIC (Stage 1): name the stream in its lines, and log its listener. */
void hv_spool_diag_tag(HvSpool *s, const char *job, const char *stream)
{
    if (!s) return;
    snprintf(s->tag, sizeof s->tag, "%s/%s", job, stream);
    spool_diag(s, "listener_created", 0);
}

void hv_spool_debug(const HvSpool *s, const char *job, const char *tag)
{
    if (!s) {
        hv_log("DIAG spool", "\"job\":\"%s\",\"event\":\"%s\",\"spool\":null", job, tag);
        return;
    }
    spool_diag(s, tag, 0);
}

/* The VM is gone: take the stream if it is waiting, read what it left in
 * the socket, then stop. Everything the guest wrote before it exited is
 * counted before the job's outcome is decided. */
void hv_spool_drain(HvSpool *s)
{
    if (!s || s->ended) return;
    if (s->lfd >= 0) accept_one(s);
    if (s->in >= 0) read_some(s, 1 << 20);
    stop_reading(s);
}

uint64_t hv_spool_size(const HvSpool *s) { return s ? s->size : 0; }
uint64_t hv_spool_truncated(const HvSpool *s) { return s ? s->truncated : 0; }
int hv_spool_over(const HvSpool *s) { return s && s->over; }
int hv_spool_ended(const HvSpool *s) { return !s || s->ended; }

void hv_spool_free(HvSpool *s)
{
    if (!s) return;
    stop_reading(s);
    if (s->fd >= 0) {
        (void)fsync(s->fd);
        close(s->fd);
    }
    free(s);
}
