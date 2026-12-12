/*
 * logsink.c - a run's (or build's) log with a size cap.
 *
 * The VMM's stdout/stderr (its own messages and the guest's serial console)
 * reach the runner through a pipe, never a file the VMM writes itself, so a
 * guest that prints without end cannot fill the host's disk. The pipe is read
 * on the loop thread as fast as it fills (the guest never blocks on a full
 * console); the runner's own event lines go through the same sink.
 *
 * When the file would pass `cap` bytes it is rotated once: <log> becomes
 * <log>.1 (replacing an older one) and a new <log> starts with a marker line.
 * A run's logs therefore never take more than 2 x cap.
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#include "hv.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

struct HvLogSink {
    KlEventCtx *ev;
    char path[700];
    int fd;           /* the log file */
    int in;           /* the console pipe, -1 when none */
    uint64_t size, cap;
    int rotations;
};

static int open_log(HvLogSink *s)
{
    s->fd = open(s->path, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC | O_NOFOLLOW, 0640);
    if (s->fd < 0) return -1;
    struct stat st;
    s->size = fstat(s->fd, &st) == 0 ? (uint64_t)st.st_size : 0;
    return 0;
}

static void raw_write(HvLogSink *s, const char *d, size_t n)
{
    while (n) {
        ssize_t w = write(s->fd, d, n);
        if (w < 0 && errno == EINTR) continue;
        if (w <= 0) return;
        d += w;
        n -= (size_t)w;
        s->size += (uint64_t)w;
    }
}

static void rotate(HvLogSink *s)
{
    char old[720];
    snprintf(old, sizeof old, "%s.1", s->path);
    if (s->fd >= 0) close(s->fd);
    s->fd = -1;
    if (rename(s->path, old) != 0) unlink(s->path);
    if (open_log(s) != 0) return;
    s->rotations++;
    char line[160];
    int n = snprintf(line, sizeof line,
                     "hull-vm: {\"event\":\"log_rotated\",\"previous\":\"run.log.1\",\"rotation\":%d}\n",
                     s->rotations);
    raw_write(s, line, (size_t)n);
}

void hv_logsink_write(HvLogSink *s, const char *d, size_t n)
{
    if (!s || s->fd < 0 || !n) return;
    if (n > s->cap) {          /* one oversized chunk: keep its tail */
        d += n - s->cap / 2;
        n = s->cap / 2;
    }
    if (s->size + n > s->cap) rotate(s);
    if (s->fd >= 0) raw_write(s, d, n);
}

static void on_console(KlSocketHandle fd, KlEventMask ready, void *ud)
{
    (void)ready;
    HvLogSink *s = ud;
    char buf[16384];
    for (int i = 0; i < 64; i++) {     /* bounded per tick */
        ssize_t r = read(fd, buf, sizeof buf);
        if (r > 0) {
            hv_logsink_write(s, buf, (size_t)r);
            continue;
        }
        if (r < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) return;
        /* EOF (the VMM and everything holding the pipe are gone) or error */
        kl_watcher_del(s->ev, s->in);
        close(s->in);
        s->in = -1;
        return;
    }
}

HvLogSink *hv_logsink_new(KlEventCtx *ev, const char *path, uint64_t cap)
{
    HvLogSink *s = calloc(1, sizeof *s);
    if (!s) return NULL;
    s->ev = ev;
    s->in = -1;
    s->cap = cap < 65536 ? 65536 : cap;
    snprintf(s->path, sizeof s->path, "%s", path);
    if (open_log(s) != 0) {
        free(s);
        return NULL;
    }
    return s;
}

int hv_logsink_attach(HvLogSink *s, int fd)
{
    if (!s || fd < 0) return -1;
    hv_set_nonblock(fd);
    hv_set_cloexec(fd);
    if (kl_watcher_add(s->ev, fd, KL_EVENT_READ, on_console, s) != 0) {
        close(fd);
        return -1;
    }
    s->in = fd;
    return 0;
}

/* Drain what is left in the pipe, then stop reading. */
void hv_logsink_close(HvLogSink *s)
{
    if (!s || s->in < 0) return;
    char buf[16384];
    ssize_t r;
    while ((r = read(s->in, buf, sizeof buf)) > 0) hv_logsink_write(s, buf, (size_t)r);
    kl_watcher_del(s->ev, s->in);
    close(s->in);
    s->in = -1;
}

void hv_logsink_free(HvLogSink *s)
{
    if (!s) return;
    hv_logsink_close(s);
    if (s->fd >= 0) close(s->fd);
    free(s);
}
