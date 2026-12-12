/*
 * relay.c - splice two non-blocking stream sockets on the Keel loop.
 *
 * One 64 KiB buffer per direction. A side is read only while its outgoing
 * buffer is empty (backpressure); end of input is passed on as a half-close
 * (shutdown SHUT_WR) once the buffer has drained. Side b may still be
 * connecting (a non-blocking connect in progress); the relay waits for it to
 * become writable, checks SO_ERROR, writes `pending` first, then splices.
 *
 * hv_relay_abort() closes both sockets with SO_LINGER {1, 0}, so a TCP peer
 * sees a reset rather than an orderly close; for the guest side this is how
 * an ended grant cuts a brokered stream (docs/design.md §8).
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#include "hv.h"

#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#define RBUF 65536

#ifdef MSG_NOSIGNAL
#define MSG_NOSIGNAL_COMPAT MSG_NOSIGNAL
#else
#define MSG_NOSIGNAL_COMPAT 0   /* SO_NOSIGPIPE is set instead */
#endif

typedef struct {
    char buf[RBUF];
    size_t off, len;
    int eof;          /* source ended */
    int shut;         /* half-close passed on */
} Dir;

struct HvRelay {
    KlEventCtx *ev;
    int fd[2];        /* a, b */
    int connecting;   /* b's connect in progress */
    Dir d[2];         /* d[0]: a -> b, d[1]: b -> a */
    HvRelayDone done;
    void *ud;
    int finished;
    int in_cb;
    int free_pending;
};

static void finish(HvRelay *r, int abortive);

static KlEventMask want(HvRelay *r, int side)
{
    KlEventMask m = 0;
    int other = 1 - side;
    if (side == 1 && r->connecting) return KL_EVENT_WRITE;
    /* read from `side` when its outgoing buffer (d[side]) is empty */
    if (!r->d[side].eof && r->d[side].len == 0 && !(side == 0 && r->connecting)) m |= KL_EVENT_READ;
    /* write to `side` what came from the other one */
    if (r->d[other].len > 0) m |= KL_EVENT_WRITE;
    return m;
}

static void update(HvRelay *r)
{
    for (int s = 0; s < 2; s++)
        if (r->fd[s] >= 0) kl_watcher_mod(r->ev, r->fd[s], want(r, s));
}

static int flush_to(HvRelay *r, int side)
{
    Dir *d = &r->d[1 - side];      /* data destined for `side` */
    while (d->len > 0) {
        ssize_t w = send(r->fd[side], d->buf + d->off, d->len, MSG_NOSIGNAL_COMPAT);
        if (w < 0) {
            if (errno == EINTR) continue;
            if (errno == EAGAIN || errno == EWOULDBLOCK) return 0;
            return -1;
        }
        d->off += (size_t)w;
        d->len -= (size_t)w;
    }
    d->off = 0;
    if (d->eof && !d->shut) {
        shutdown(r->fd[side], SHUT_WR);
        d->shut = 1;
    }
    return 0;
}

static int read_from(HvRelay *r, int side)
{
    Dir *d = &r->d[side];
    if (d->eof || d->len) return 0;
    ssize_t n = recv(r->fd[side], d->buf, RBUF, 0);
    if (n < 0) {
        if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) return 0;
        return -1;
    }
    if (n == 0) {
        d->eof = 1;
        return flush_to(r, 1 - side);
    }
    d->off = 0;
    d->len = (size_t)n;
    return flush_to(r, 1 - side);
}

static void on_ready(KlSocketHandle fd, KlEventMask ready, void *ud)
{
    HvRelay *r = ud;
    if (r->finished) return;
    int side = (fd == r->fd[0]) ? 0 : 1;
    r->in_cb++;
    int err = 0;
    if (side == 1 && r->connecting) {
        if (ready & (KL_EVENT_WRITE | KL_EVENT_ERROR)) {
            int soerr = 0;
            socklen_t sl = sizeof soerr;
            if (getsockopt(r->fd[1], SOL_SOCKET, SO_ERROR, &soerr, &sl) != 0 || soerr != 0) {
                err = 1;
            } else {
                r->connecting = 0;
                if (flush_to(r, 1) != 0) err = 1;
            }
        }
    } else {
        if (ready & KL_EVENT_WRITE) err |= flush_to(r, side) != 0;
        if (!err && (ready & (KL_EVENT_READ | KL_EVENT_ERROR))) err |= read_from(r, side) != 0;
        if (!err && (ready & KL_EVENT_ERROR) && !(ready & KL_EVENT_READ)) err = 1;
    }
    r->in_cb--;
    if (err) {
        finish(r, 1);
        return;
    }
    int done = r->d[0].eof && r->d[0].shut && r->d[1].eof && r->d[1].shut;
    if (done) {
        finish(r, 0);
        return;
    }
    update(r);
}

static void close_fd(HvRelay *r, int s, int abortive)
{
    if (r->fd[s] < 0) return;
    kl_watcher_del(r->ev, r->fd[s]);
    if (abortive) {
        struct linger l = {1, 0};
        setsockopt(r->fd[s], SOL_SOCKET, SO_LINGER, &l, sizeof l);
    }
    close(r->fd[s]);
    r->fd[s] = -1;
}

static void finish(HvRelay *r, int abortive)
{
    if (r->finished) return;
    r->finished = 1;
    close_fd(r, 0, abortive);
    close_fd(r, 1, abortive);
    if (r->done) r->done(r, r->ud);
    free(r);
}

HvRelay *hv_relay_start(KlEventCtx *ev, int a, int b, const char *pending, size_t pending_len,
                        HvRelayDone done, void *ud)
{
    HvRelay *r = calloc(1, sizeof *r);
    if (!r || pending_len > RBUF) {
        free(r);
        close(a);
        close(b);
        return NULL;
    }
    r->ev = ev;
    r->fd[0] = a;
    r->fd[1] = b;
    r->done = done;
    r->ud = ud;
    hv_set_nonblock(a);
    hv_set_nonblock(b);
    hv_set_cloexec(a);
    hv_set_cloexec(b);
#ifdef SO_NOSIGPIPE
    int one = 1;
    setsockopt(a, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof one);
    setsockopt(b, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof one);
#endif
    /* b is treated as possibly connecting until it reports writable. */
    r->connecting = 1;
    if (pending_len) {
        memcpy(r->d[0].buf, pending, pending_len);
        r->d[0].len = pending_len;
    }
    if (kl_watcher_add(ev, a, want(r, 0), on_ready, r) != 0 ||
        kl_watcher_add(ev, b, want(r, 1), on_ready, r) != 0) {
        kl_watcher_del(ev, a);
        close(a);
        close(b);
        free(r);
        return NULL;
    }
    return r;
}

void hv_relay_abort(HvRelay *r)
{
    if (r) finish(r, 1);
}
