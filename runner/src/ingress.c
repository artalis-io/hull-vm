/*
 * ingress.c - loopback publication of the guest's HTTP service, and readiness.
 *
 * A host-initiated stream to a guest port is dialled through the backend
 * (Firecracker: the run's v.sock, `CONNECT <port>\n` -> `OK <n>\n`). The
 * runner binds 127.0.0.1:<kernel-chosen port> only AFTER the guest answered
 * HTTP once (readiness), and splices each accepted connection to a fresh
 * guest stream. Nothing listens on a non-loopback address.
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#include "hv.h"

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#define GUEST_INGRESS_PORT 80

/* ── guest dial: connect + backend preamble, under a deadline ───────────── */

typedef void (*DialCb)(int fd, void *ud);

typedef struct {
    KlEventCtx *ev;
    int fd;
    int stage;               /* 0 connecting, 1 reading the OK line */
    char pre[64];
    size_t prelen;
    char line[64];
    size_t linelen;
    int64_t timer;
    DialCb cb;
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
    DialCb cb = d->cb;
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
            dial_end(d, !strncmp(d->line, "OK ", 3));
            return;
        }
    }
}

static int guest_dial(KlEventCtx *ev, const HvBackend *be, HvVm *vm, uint32_t port, int timeout_ms,
                      DialCb cb, void *ud)
{
    int fd = be->connect(vm, port);
    if (fd < 0) return -1;
    Dial *d = calloc(1, sizeof *d);
    if (!d) {
        close(fd);
        return -1;
    }
    d->ev = ev;
    d->fd = fd;
    d->cb = cb;
    d->ud = ud;
    d->prelen = (size_t)be->connect_preamble(vm, port, d->pre, sizeof d->pre);
    d->timer = kl_timer_add(ev, (uint64_t)timeout_ms, dial_timeout, d);
    if (kl_watcher_add(ev, fd, KL_EVENT_WRITE, dial_ready, d) != 0) {
        if (d->timer >= 0) kl_timer_cancel(ev, d->timer);
        close(fd);
        free(d);
        return -1;
    }
    return 0;
}

/* ── readiness probe ────────────────────────────────────────────────────── */

typedef struct {
    KlEventCtx *ev;
    int fd;
    int64_t timer;
    int timeout_ms;
    char buf[16];
    size_t len;
    HvProbeCb cb;
    void *ud;
    int done;
} Probe;

static void probe_end(Probe *p, int ok)
{
    if (p->done) return;
    p->done = 1;
    if (p->timer >= 0) kl_timer_cancel(p->ev, p->timer);
    if (p->fd >= 0) {
        kl_watcher_del(p->ev, p->fd);
        close(p->fd);
    }
    HvProbeCb cb = p->cb;
    void *ud = p->ud;
    free(p);
    cb(ok, ud);
}

static void probe_timeout(void *ud)
{
    Probe *p = ud;
    p->timer = -1;
    probe_end(p, 0);
}

static void probe_read(KlSocketHandle fd, KlEventMask ready, void *ud)
{
    (void)ready;
    Probe *p = ud;
    ssize_t n = recv(fd, p->buf + p->len, sizeof p->buf - p->len, 0);
    if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) return;
    if (n <= 0) {
        probe_end(p, 0);
        return;
    }
    p->len += (size_t)n;
    if (p->len >= 5) probe_end(p, !memcmp(p->buf, "HTTP/", 5));
}

static void probe_dialled(int fd, void *ud)
{
    Probe *p = ud;
    if (fd < 0) {
        probe_end(p, 0);
        return;
    }
    p->fd = fd;
    p->timer = kl_timer_add(p->ev, (uint64_t)p->timeout_ms, probe_timeout, p);
    static const char req[] = "GET / HTTP/1.0\r\nHost: localhost\r\nUser-Agent: hull-vm-readiness\r\n\r\n";
    if (send(fd, req, sizeof req - 1, 0) != (ssize_t)(sizeof req - 1) ||
        kl_watcher_add(p->ev, fd, KL_EVENT_READ, probe_read, p) != 0) {
        probe_end(p, 0);
    }
}

int hv_probe_start(KlEventCtx *ev, const HvBackend *be, HvVm *vm, int timeout_ms, HvProbeCb cb,
                   void *ud)
{
    Probe *p = calloc(1, sizeof *p);
    if (!p) return -1;
    p->ev = ev;
    p->fd = -1;
    p->timer = -1;
    p->timeout_ms = timeout_ms;
    p->cb = cb;
    p->ud = ud;
    /* The dial has its own deadline and always calls back; the read timer is
     * armed only once it has, so nothing can free the probe under the dial. */
    if (guest_dial(ev, be, vm, GUEST_INGRESS_PORT, timeout_ms, probe_dialled, p) != 0)
        p->timer = kl_timer_add(ev, 0, probe_timeout, p);   /* report on the loop */
    return 0;
}

/* ── loopback publication ───────────────────────────────────────────────── */

typedef struct Pair {
    HvIngress *in;
    int orphan;              /* the ingress closed while this pair was dialling */
    int client;
    HvRelay *relay;
    struct Pair *next;
} Pair;

struct HvIngress {
    KlEventCtx *ev;
    const HvBackend *be;
    HvVm *vm;
    int lfd;
    Pair *pairs;
    int npairs;
    int closed;
};

/* Anyone on the host can connect to the loopback port; each connection costs
 * the root runner two sockets and a relay, so the count is capped. */
#define INGRESS_MAX_PAIRS 256

static void pair_unlink(Pair *p)
{
    for (Pair **pp = &p->in->pairs; *pp; pp = &(*pp)->next) {
        if (*pp == p) {
            *pp = p->next;
            p->in->npairs--;
            return;
        }
    }
}

static void pair_done(HvRelay *r, void *ud)
{
    (void)r;
    Pair *p = ud;
    pair_unlink(p);
    free(p);
}

static void pair_dialled(int fd, void *ud)
{
    Pair *p = ud;
    if (fd < 0 || p->orphan) {
        if (fd >= 0) close(fd);
        close(p->client);
        if (!p->orphan) pair_unlink(p);
        free(p);
        return;
    }
    int c = p->client;
    p->client = -1;
    p->relay = hv_relay_start(p->in->ev, c, fd, NULL, 0, pair_done, p);
    if (!p->relay) {
        pair_unlink(p);
        free(p);
    }
}

static void on_accept(KlSocketHandle lfd, KlEventMask ready, void *ud)
{
    (void)ready;
    HvIngress *in = ud;
    for (;;) {
        int fd = accept(lfd, NULL, NULL);
        if (fd < 0) return;
        hv_set_cloexec(fd);
        Pair *p = calloc(1, sizeof *p);
        if (!p || in->closed || in->npairs >= INGRESS_MAX_PAIRS) {
            free(p);
            close(fd);
            continue;
        }
        p->in = in;
        p->client = fd;
        p->next = in->pairs;
        in->pairs = p;
        in->npairs++;
        if (guest_dial(in->ev, in->be, in->vm, GUEST_INGRESS_PORT, 5000, pair_dialled, p) != 0) {
            pair_unlink(p);
            close(fd);
            free(p);
        }
    }
}

HvIngress *hv_ingress_new(KlEventCtx *ev, const HvBackend *be, HvVm *vm)
{
    HvIngress *in = calloc(1, sizeof *in);
    if (!in) return NULL;
    in->ev = ev;
    in->be = be;
    in->vm = vm;
    in->lfd = -1;
    return in;
}

int hv_ingress_listen(HvIngress *in, int *port_out, HvErr *e)
{
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in a;
    memset(&a, 0, sizeof a);
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    socklen_t al = sizeof a;
    if (fd < 0 || bind(fd, (struct sockaddr *)&a, sizeof a) != 0 || listen(fd, 128) != 0 ||
        getsockname(fd, (struct sockaddr *)&a, &al) != 0) {
        if (fd >= 0) close(fd);
        hv_err_set(e, HV_FAILED, "ingress_listen", "cannot listen on 127.0.0.1: %s", strerror(errno));
        return -1;
    }
    hv_set_nonblock(fd);
    hv_set_cloexec(fd);
    if (kl_watcher_add(in->ev, fd, KL_EVENT_READ, on_accept, in) != 0) {
        close(fd);
        hv_err_set(e, HV_FAILED, "ingress_listen", "cannot watch the ingress socket");
        return -1;
    }
    in->lfd = fd;
    *port_out = ntohs(a.sin_port);
    return 0;
}

void hv_ingress_close(HvIngress *in)
{
    if (!in || in->closed) return;
    in->closed = 1;
    if (in->lfd >= 0) {
        kl_watcher_del(in->ev, in->lfd);
        close(in->lfd);
        in->lfd = -1;
    }
    while (in->pairs) {
        Pair *p = in->pairs;
        if (p->relay) {
            hv_relay_abort(p->relay);      /* pair_done unlinks + frees */
        } else {
            /* still dialling: pair_dialled sees `orphan` and cleans up */
            in->pairs = p->next;
            p->next = NULL;
            p->orphan = 1;
            p->in = NULL;
        }
    }
}

void hv_ingress_free(HvIngress *in)
{
    if (!in) return;
    hv_ingress_close(in);
    free(in);
}
