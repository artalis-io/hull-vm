/*
 * dial.c - host plumbing: finish a nonblocking connect under a deadline, and
 * optionally a one-line handshake (send a preamble, expect a reply line with
 * a given prefix). Transports use it for host-initiated guest streams; the
 * protocol strings belong to each backend (e.g. Firecracker's hybrid vsock:
 * "CONNECT <port>\n" -> "OK <n>\n").
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#include "hv.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>


typedef struct {
    KlEventCtx *ev;
    int fd;
    int stage;               /* 0 connecting, 1 reading the OK line */
    char pre[64], expect[16];
    size_t prelen;
    char line[64];
    size_t linelen;
    int64_t timer;
    HvDialCb cb;
    void *ud;
} Dial;

static void dial_end(Dial *d, int ok)
{
    if (d->timer >= 0) kl_timer_cancel(d->ev, d->timer);
    kl_watcher_del(d->ev, d->fd);
    int fd = d->fd;
    if (!ok) {
        close(fd);
        fd = -1;
    }
    HvDialCb cb = d->cb;
    void *ud = d->ud;
    free(d);
    cb(fd, ud);
}

static void dial_timeout(void *ud)
{
    Dial *d = ud;
    d->timer = -1;
    dial_end(d, 0);
}

static void dial_ready(KlSocketHandle fd, KlEventMask ready, void *ud)
{
    Dial *d = ud;
    if (d->stage == 0) {
        int soerr = 0;
        socklen_t sl = sizeof soerr;
        if (!(ready & KL_EVENT_WRITE) || getsockopt(fd, SOL_SOCKET, SO_ERROR, &soerr, &sl) != 0 ||
            soerr) {
            dial_end(d, 0);
            return;
        }
        if (d->prelen == 0) {
            dial_end(d, 1);
            return;
        }
        if (send(fd, d->pre, d->prelen, 0) != (ssize_t)d->prelen) {
            dial_end(d, 0);
            return;
        }
        d->stage = 1;
        kl_watcher_mod(d->ev, fd, KL_EVENT_READ);
        return;
    }
    for (;;) {
        char ch;
        ssize_t n = recv(fd, &ch, 1, 0);
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) return;
        if (n <= 0 || d->linelen >= sizeof d->line - 1) {
            dial_end(d, 0);
            return;
        }
        d->line[d->linelen++] = ch;
        if (ch == '\n') {
            d->line[d->linelen] = 0;
            dial_end(d, !strncmp(d->line, d->expect, strlen(d->expect)));
            return;
        }
    }
}

int hv_dial_fd(KlEventCtx *ev, int fd, const char *pre, const char *expect, int timeout_ms,
               HvDialCb cb, void *ud)
{
    Dial *d = calloc(1, sizeof *d);
    if (!d || (pre && strlen(pre) >= sizeof d->pre) || (expect && strlen(expect) >= sizeof d->expect)) {
        free(d);
        close(fd);
        return -1;
    }
    d->ev = ev;
    d->fd = fd;
    d->cb = cb;
    d->ud = ud;
    if (pre) {
        snprintf(d->pre, sizeof d->pre, "%s", pre);
        d->prelen = strlen(pre);
        snprintf(d->expect, sizeof d->expect, "%s", expect ? expect : "");
    }
    d->timer = kl_timer_add(ev, (uint64_t)timeout_ms, dial_timeout, d);
    if (kl_watcher_add(ev, fd, KL_EVENT_WRITE, dial_ready, d) != 0) {
        if (d->timer >= 0) kl_timer_cancel(ev, d->timer);
        close(fd);
        free(d);
        return -1;
    }
    return 0;
}

int hv_listen_unix(const char *path, int chown_it, uid_t uid, gid_t gid, HvErr *e)
{
    struct sockaddr_un sa;
    memset(&sa, 0, sizeof sa);
    sa.sun_family = AF_UNIX;
    if (strlen(path) >= sizeof sa.sun_path) {
        hv_err_set(e, HV_FAILED, "transport", "socket path too long: %s", path);
        return -1;
    }
    snprintf(sa.sun_path, sizeof sa.sun_path, "%s", path);
    unlink(path);
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0 || bind(fd, (struct sockaddr *)&sa, sizeof sa) != 0 || listen(fd, 64) != 0 ||
        chmod(path, 0600) != 0 || (chown_it && chown(path, uid, gid) != 0)) {
        int err = errno;
        if (fd >= 0) close(fd);
        hv_err_set(e, HV_FAILED, "transport", "cannot listen on %s: %s", path, strerror(err));
        return -1;
    }
    hv_set_nonblock(fd);
    hv_set_cloexec(fd);
    return fd;
}
