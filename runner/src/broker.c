/*
 * broker.c - the host-side HTTPS broker: the guest's only way off the VM.
 *
 * The guest has no network device. Inside it every DNS name resolves to a
 * guest-local forwarder (127.0.0.2:443) that carries the raw TCP stream over
 * vsock to this broker, which listens on the run's own host endpoint
 * (Firecracker's v.sock_1080 inside that run's jail). The RUN IDENTITY is the
 * endpoint a stream arrived on; nothing the guest sends can name another run.
 *
 * Per stream:
 *   1. read the TLS ClientHello (one record, bounded size and time) and take
 *      its SNI; no SNI, or not TLS, is refused;
 *   2. require an active grant for https://<sni>:443 on THIS run (bound to run
 *      + host, expiring on the host monotonic clock);
 *   3. resolve the name on the host (a worker thread), or use a
 *      host-configured override, and drop non-global addresses unless the
 *      host configuration allows them;
 *   4. re-check the grant, connect (bounded), re-check, replay the ClientHello
 *      and splice.
 *
 * TLS stays end to end: the broker holds no keys, the guest's Hull client
 * verifies the origin's certificate, and every redirect is a new stream that
 * goes through 1-4 again. At expiry or revocation the grant refuses new
 * streams and aborts every stream opened under it (RST); all grants end when
 * the run ends; grants live in memory only, so a runner restart never revives
 * one.
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#include "hv.h"

#include <arpa/inet.h>
#include <errno.h>
#include <netdb.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

#define HELLO_MAX (5 + 16384)
#define MAX_ADDRS 8

#define MAX_RESOLVES_PER_RUN 2
#define MAX_ENDED_GRANTS 64

typedef struct Grant Grant;
typedef struct Conn Conn;

typedef struct Stream {
    HvRelay *relay;
    Grant *grant;
    struct Stream *next;
} Stream;

struct Grant {
    char host[254];
    int ttl_s;
    uint64_t created_ms, expires_ms;
    double created_wall;
    const char *ended;       /* NULL while active */
    int64_t timer;
    Stream *streams;
    int nstreams, used, cancelled;
    uid_t by;
    HvBroker *owner;
    Grant *next;
};

typedef enum { C_HELLO, C_RESOLVING, C_CONNECTING } CState;

struct Conn {
    HvBroker *b;
    int fd, up;
    CState state;
    uint8_t hello[HELLO_MAX];
    size_t hlen;
    char host[254];
    int64_t timer;
    struct sockaddr_storage addrs[MAX_ADDRS];
    socklen_t addrlens[MAX_ADDRS];
    int naddrs, next_addr, resolved_ok, overridden;
    int dead;
    Conn *next;
};

struct HvBroker {
    KlEventCtx *ev;
    KlThreadPool *pool;
    const HvConfig *c;
    char run_id[32];
    HvEventFn ev_fn;
    void *ud;
    int lfd;
    char path[512];
    Grant *grants;
    Conn *conns;
    int nconns, pending, closed, want_free;
    int nstreams;            /* spliced streams, all grants: counted with nconns */
};

/* ── events ─────────────────────────────────────────────────────────────── */

static void event(HvBroker *b, const char *kind, const char *decision, const char *host,
                  const char *reason, const char *extra_kv)
{
    if (!b->ev_fn) return;
    HvJson j;
    hv_json_init(&j);
    sh_json_write_object_start(&j.w);
    sh_json_write_kv_string(&j.w, "event", kind);
    if (decision) sh_json_write_kv_string(&j.w, "decision", decision);
    if (host) {
        char o[300];
        snprintf(o, sizeof o, "https://%s", host);
        sh_json_write_kv_string(&j.w, "origin", o);
    }
    if (reason) sh_json_write_kv_string(&j.w, "reason", reason);
    if (extra_kv && *extra_kv) {
        hv_json_splice(&j.w, extra_kv, strlen(extra_kv));
    }
    sh_json_write_object_end(&j.w);
    char *s = hv_json_take(&j);
    b->ev_fn(b->ud, s);
    free(s);
}

/* ── grants ─────────────────────────────────────────────────────────────── */

static Grant *find_grant(HvBroker *b, const char *host)
{
    for (Grant *g = b->grants; g; g = g->next)
        if (!strcmp(g->host, host)) return g;
    return NULL;
}

static int grant_active(const Grant *g)
{
    return g && !g->ended && hv_now_ms() < g->expires_ms;
}

static void end_grant(HvBroker *b, Grant *g, const char *why, int have_uid, uid_t uid)
{
    if (g->ended) return;
    g->ended = why;
    if (g->timer >= 0) kl_timer_cancel(b->ev, g->timer);
    g->timer = -1;
    int n = 0;
    while (g->streams) {          /* the relay's done callback unlinks it */
        Stream *s = g->streams;
        n++;
        hv_relay_abort(s->relay);
    }
    g->cancelled += n;
    char kv[96];
    if (have_uid) snprintf(kv, sizeof kv, "\"cancelled_streams\":%d,\"uid\":%d", n, (int)uid);
    else snprintf(kv, sizeof kv, "\"cancelled_streams\":%d", n);
    event(b, "grant_end", NULL, g->host, why, kv);
}

static void on_expire(void *ud)
{
    Grant *g = ud;
    g->timer = -1;
    end_grant(g->owner, g, "expired", 0, 0);
}

static void grant_json(const Grant *g, ShJsonWriter *w)
{
    uint64_t now = hv_now_ms();
    char o[300];
    snprintf(o, sizeof o, "https://%s", g->host);
    sh_json_write_object_start(w);
    sh_json_write_kv_string(w, "origin", o);
    sh_json_write_kv_int(w, "ttl_s", g->ttl_s);
    double rem = (!g->ended && now < g->expires_ms) ? (double)(g->expires_ms - now) / 1000.0 : 0;
    hv_json_kv_fixed(w, "remaining_s", rem, 1);
    sh_json_write_kv_string(w, "state", grant_active(g) ? "active" : (g->ended ? g->ended : "expired"));
    hv_json_kv_fixed(w, "granted_at", g->created_wall, 3);
    sh_json_write_kv_int(w, "streams", g->nstreams);
    sh_json_write_kv_int(w, "used", g->used);
    sh_json_write_kv_int(w, "cancelled_streams", g->cancelled);
    sh_json_write_object_end(w);
}

static char *grant_str(const Grant *g)
{
    HvJson j;
    hv_json_init(&j);
    grant_json(g, &j.w);
    return hv_json_take(&j);
}

int hv_broker_allow(HvBroker *b, const char *host, int ttl_s, uid_t by, char **out)
{
    if (b->closed) return -1;
    Grant *old = find_grant(b, host);
    if (old && !old->ended) end_grant(b, old, "replaced", 1, by);
    Grant *g = calloc(1, sizeof *g);
    if (!g) return -1;
    snprintf(g->host, sizeof g->host, "%s", host);
    g->ttl_s = ttl_s;
    g->created_ms = hv_now_ms();
    g->expires_ms = g->created_ms + (uint64_t)ttl_s * 1000u;
    g->created_wall = hv_wall();
    g->by = by;
    g->owner = b;
    g->timer = kl_timer_add(b->ev, (uint64_t)ttl_s * 1000u, on_expire, g);
    /* Newest first; older entries for the same host stay as history, the
     * newest MAX_ENDED_GRANTS of them: repeated allow calls must not grow root
     * memory and state.json without bound. An ended grant has no streams
     * (end_grant aborts them, and the relay's done callback unlinks each). */
    g->next = b->grants;
    b->grants = g;
    int ended = 0;
    for (Grant **pp = &b->grants; *pp;) {
        Grant *o = *pp;
        if (o->ended && !o->streams && o->timer < 0 && ++ended > MAX_ENDED_GRANTS) {
            *pp = o->next;
            free(o);
            continue;
        }
        pp = &o->next;
    }
    char kv[64];
    snprintf(kv, sizeof kv, "\"ttl_s\":%d,\"uid\":%d", ttl_s, (int)by);
    event(b, "grant", NULL, host, NULL, kv);
    if (out) *out = grant_str(g);
    return 0;
}

int hv_broker_revoke(HvBroker *b, const char *host, uid_t by, char **out)
{
    Grant *g = find_grant(b, host);
    if (!g || g->ended) return -1;
    end_grant(b, g, "revoked", 1, by);
    if (out) *out = grant_str(g);
    return 0;
}

int hv_broker_write_grants(HvBroker *b, ShJsonWriter *w)
{
    sh_json_write_array_start(w);
    for (Grant *g = b ? b->grants : NULL; g; g = g->next) grant_json(g, w);
    return sh_json_write_array_end(w);
}

/* ── streams ────────────────────────────────────────────────────────────── */

static void stream_done(HvRelay *r, void *ud)
{
    (void)r;
    Stream *s = ud;
    Grant *g = s->grant;
    for (Stream **pp = &g->streams; *pp; pp = &(*pp)->next) {
        if (*pp == s) {
            *pp = s->next;
            break;
        }
    }
    g->nstreams--;
    g->owner->nstreams--;
    free(s);
}

static void conn_free(Conn *c)
{
    HvBroker *b = c->b;
    for (Conn **pp = &b->conns; *pp; pp = &(*pp)->next) {
        if (*pp == c) {
            *pp = c->next;
            break;
        }
    }
    b->nconns--;
    free(c);
}

static void conn_close(Conn *c)
{
    HvBroker *b = c->b;
    if (c->timer >= 0) kl_timer_cancel(b->ev, c->timer);
    c->timer = -1;
    if (c->fd >= 0) {
        kl_watcher_del(b->ev, c->fd);
        struct linger l = {1, 0};
        setsockopt(c->fd, SOL_SOCKET, SO_LINGER, &l, sizeof l);
        close(c->fd);
        c->fd = -1;
    }
    if (c->up >= 0) {
        kl_watcher_del(b->ev, c->up);
        close(c->up);
        c->up = -1;
    }
    if (c->state == C_RESOLVING) {
        c->dead = 1;               /* the worker's done callback frees it */
        return;
    }
    conn_free(c);
}

static void deny(Conn *c, const char *reason)
{
    event(c->b, "egress", "denied", c->host[0] ? c->host : NULL, reason, NULL);
    conn_close(c);
}

static int allowed_addr(const HvBroker *b, const struct sockaddr *sa)
{
    if (b->c->broker.allow_private) return 1;
    if (sa->sa_family == AF_INET) {
        uint32_t a = ntohl(((const struct sockaddr_in *)sa)->sin_addr.s_addr);
        uint8_t o1 = (uint8_t)(a >> 24), o2 = (uint8_t)(a >> 16);
        if (o1 == 0 || o1 == 10 || o1 == 127 || o1 >= 224) return 0;
        if (o1 == 100 && (o2 & 0xC0) == 64) return 0;            /* 100.64/10 CGNAT */
        if (o1 == 169 && o2 == 254) return 0;                       /* link-local */
        if (o1 == 172 && (o2 & 0xF0) == 16) return 0;
        if (o1 == 192 && o2 == 168) return 0;
        if (o1 == 192 && o2 == 0 && (uint8_t)(a >> 8) == 0) return 0;   /* 192.0.0/24 */
        if (o1 == 198 && (o2 & 0xFE) == 18) return 0;               /* 198.18/15 */
        return 1;
    }
    if (sa->sa_family == AF_INET6) {
        const uint8_t *x = ((const struct sockaddr_in6 *)sa)->sin6_addr.s6_addr;
        static const uint8_t v4m[12] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff};
        if (!memcmp(x, v4m, 12)) {
            struct sockaddr_in s4;
            memset(&s4, 0, sizeof s4);
            s4.sin_family = AF_INET;
            memcpy(&s4.sin_addr, x + 12, 4);
            return allowed_addr(b, (struct sockaddr *)&s4);
        }
        if ((x[0] & 0xE0) != 0x20) return 0;      /* only 2000::/3 global unicast */
        /* Transition prefixes carry an IPv4 address the checks above never see. */
        if (x[0] == 0x20 && x[1] == 0x02) return 0;                          /* 6to4 */
        if (x[0] == 0x20 && x[1] == 0x01 && x[2] == 0 && x[3] == 0) return 0; /* Teredo */
        if (x[0] == 0x20 && x[1] == 0x01 && x[2] == 0x0d && x[3] == 0xb8) return 0; /* doc */
        return 1;
    }
    return 0;
}

static void try_connect(Conn *c);

static void on_connect_timeout(void *ud)
{
    Conn *c = ud;
    c->timer = -1;
    if (c->up >= 0) {
        kl_watcher_del(c->b->ev, c->up);
        close(c->up);
        c->up = -1;
    }
    try_connect(c);
}

static void on_up_ready(KlSocketHandle fd, KlEventMask ready, void *ud)
{
    (void)fd;
    Conn *c = ud;
    HvBroker *b = c->b;
    int soerr = 0;
    socklen_t sl = sizeof soerr;
    if (getsockopt(c->up, SOL_SOCKET, SO_ERROR, &soerr, &sl) != 0 || soerr != 0 ||
        !(ready & KL_EVENT_WRITE)) {
        kl_watcher_del(b->ev, c->up);
        close(c->up);
        c->up = -1;
        if (c->timer >= 0) kl_timer_cancel(b->ev, c->timer);
        c->timer = -1;
        try_connect(c);
        return;
    }
    if (c->timer >= 0) kl_timer_cancel(b->ev, c->timer);
    c->timer = -1;
    kl_watcher_del(b->ev, c->up);
    Grant *g = find_grant(b, c->host);
    if (!grant_active(g)) {
        deny(c, g && g->ended ? g->ended : "expired");
        return;
    }
    /* Hand both sockets to a relay registered under the grant. */
    Stream *s = calloc(1, sizeof *s);
    if (!s) {
        deny(c, "internal");
        return;
    }
    char peer[INET6_ADDRSTRLEN] = "?";
    struct sockaddr_storage ss;
    socklen_t ssl = sizeof ss;
    if (getpeername(c->up, (struct sockaddr *)&ss, &ssl) == 0) {
        void *ap = ss.ss_family == AF_INET ? (void *)&((struct sockaddr_in *)&ss)->sin_addr
                                           : (void *)&((struct sockaddr_in6 *)&ss)->sin6_addr;
        inet_ntop(ss.ss_family, ap, peer, sizeof peer);
    }
    int gfd = c->fd, ufd = c->up;
    kl_watcher_del(b->ev, gfd);
    c->fd = c->up = -1;
    s->grant = g;
    s->next = g->streams;
    g->streams = s;
    g->nstreams++;
    b->nstreams++;
    g->used++;
    char kv[128];
    snprintf(kv, sizeof kv, "\"peer\":\"%s\"", peer);
    event(b, "egress", "allowed", c->host, NULL, kv);
    s->relay = hv_relay_start(b->ev, gfd, ufd, (const char *)c->hello, c->hlen, stream_done, s);
    if (!s->relay) {
        g->streams = s->next;
        g->nstreams--;
        b->nstreams--;
        free(s);
    }
    conn_free(c);
}

static void try_connect(Conn *c)
{
    HvBroker *b = c->b;
    while (c->next_addr < c->naddrs) {
        int i = c->next_addr++;
        struct sockaddr *sa = (struct sockaddr *)&c->addrs[i];
        int fd = socket(sa->sa_family, SOCK_STREAM, 0);
        if (fd < 0) continue;
        hv_set_nonblock(fd);
        hv_set_cloexec(fd);
        if (connect(fd, sa, c->addrlens[i]) != 0 && errno != EINPROGRESS) {
            close(fd);
            continue;
        }
        c->up = fd;
        c->state = C_CONNECTING;
        if (kl_watcher_add(b->ev, fd, KL_EVENT_WRITE, on_up_ready, c) != 0) {
            close(fd);
            c->up = -1;
            continue;
        }
        c->timer = kl_timer_add(b->ev, (uint64_t)b->c->broker.connect_timeout_s * 1000u,
                                on_connect_timeout, c);
        return;
    }
    deny(c, "connect_failed");
}

/* Resolution runs on a worker thread (getaddrinfo blocks). */
static void resolve_work(void *ud)
{
    Conn *c = ud;
    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof hints);
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    c->resolved_ok = getaddrinfo(c->host, "443", &hints, &res) == 0;
    c->naddrs = 0;
    for (struct addrinfo *ai = res; ai && c->naddrs < MAX_ADDRS; ai = ai->ai_next) {
        if (ai->ai_family != AF_INET && ai->ai_family != AF_INET6) continue;
        memcpy(&c->addrs[c->naddrs], ai->ai_addr, ai->ai_addrlen);
        c->addrlens[c->naddrs++] = ai->ai_addrlen;
    }
    if (res) freeaddrinfo(res);
}

static void on_resolve_timeout(void *ud)
{
    Conn *c = ud;
    c->timer = -1;
    deny(c, "resolve_timeout");       /* marks it dead; resolve_done frees it */
}

static void resolve_done(void *ud)
{
    Conn *c = ud;
    HvBroker *b = c->b;
    b->pending--;
    if (c->timer >= 0) kl_timer_cancel(b->ev, c->timer);
    c->timer = -1;
    c->state = C_CONNECTING;
    if (c->dead || b->closed) {
        conn_free(c);
        if (b->want_free && b->pending == 0) hv_broker_free(b);
        return;
    }
    if (!c->resolved_ok || c->naddrs == 0) {
        deny(c, "resolve_failed");
        return;
    }
    int keep = 0;
    for (int i = 0; i < c->naddrs; i++) {
        if (allowed_addr(b, (struct sockaddr *)&c->addrs[i])) {
            if (keep != i) {
                c->addrs[keep] = c->addrs[i];
                c->addrlens[keep] = c->addrlens[i];
            }
            keep++;
        }
    }
    c->naddrs = keep;
    if (!keep) {
        deny(c, "destination_refused");
        return;
    }
    Grant *g = find_grant(b, c->host);
    if (!grant_active(g)) {
        deny(c, g && g->ended ? g->ended : "expired");
        return;
    }
    try_connect(c);
}

/* The pool dropped the job (shutdown): as resolve_done for a dead conn, so the
 * conn leaves the broker's list and a broker waiting to be freed is freed. */
static void resolve_cancel(void *ud)
{
    Conn *c = ud;
    HvBroker *b = c->b;
    b->pending--;
    conn_free(c);
    if (b->want_free && b->pending == 0) hv_broker_free(b);
}

static void after_hello(Conn *c)
{
    HvBroker *b = c->b;
    if (c->timer >= 0) kl_timer_cancel(b->ev, c->timer);
    c->timer = -1;
    int r = hv_parse_sni(c->hello, c->hlen, c->host);
    if (r != 1) {
        c->host[0] = 0;
        deny(c, r == 0 ? "no_sni" : "not_tls");
        return;
    }
    Grant *g = find_grant(b, c->host);
    if (!grant_active(g)) {
        deny(c, !g ? "no_grant" : (g->ended ? g->ended : "expired"));
        return;
    }
    kl_watcher_mod(b->ev, c->fd, 0);      /* nothing to read until spliced */
    for (int i = 0; i < b->c->broker.overrides; i++) {
        if (!strcmp(b->c->broker.override_host[i], c->host)) {
            struct sockaddr_in *s4 = (struct sockaddr_in *)&c->addrs[0];
            struct sockaddr_in6 *s6 = (struct sockaddr_in6 *)&c->addrs[0];
            memset(&c->addrs[0], 0, sizeof c->addrs[0]);
            if (inet_pton(AF_INET, b->c->broker.override_addr[i], &s4->sin_addr) == 1) {
                s4->sin_family = AF_INET;
                s4->sin_port = htons((uint16_t)b->c->broker.override_port[i]);
                c->addrlens[0] = sizeof *s4;
            } else if (inet_pton(AF_INET6, b->c->broker.override_addr[i], &s6->sin6_addr) == 1) {
                s6->sin6_family = AF_INET6;
                s6->sin6_port = htons((uint16_t)b->c->broker.override_port[i]);
                c->addrlens[0] = sizeof *s6;
            } else {
                deny(c, "bad_override");
                return;
            }
            c->naddrs = 1;
            c->overridden = 1;
            try_connect(c);
            return;
        }
    }
    /* The resolver pool is shared by every run: one run holds at most
     * MAX_RESOLVES_PER_RUN workers (a conn whose guest already left still
     * holds its worker until getaddrinfo returns, bounded by RES_OPTIONS), and
     * its guest waits at most connect_timeout_s. */
    if (b->pending >= MAX_RESOLVES_PER_RUN) {
        deny(c, "busy");
        return;
    }
    c->state = C_RESOLVING;
    c->timer = kl_timer_add(b->ev, (uint64_t)b->c->broker.connect_timeout_s * 1000u,
                            on_resolve_timeout, c);
    KlWorkItem item = {resolve_work, resolve_done, resolve_cancel, c};
    if (kl_thread_pool_submit(b->pool, &item) != 0) {
        c->state = C_HELLO;
        deny(c, "busy");
        return;
    }
    b->pending++;
}

static void on_hello_timeout(void *ud)
{
    Conn *c = ud;
    c->timer = -1;
    deny(c, "not_tls");
}

static void on_guest_ready(KlSocketHandle fd, KlEventMask ready, void *ud)
{
    Conn *c = ud;
    if (c->state != C_HELLO) {
        if (ready & KL_EVENT_ERROR) deny(c, "guest_closed");
        return;
    }
    for (;;) {
        size_t want;
        if (c->hlen < 5) want = 5 - c->hlen;
        else {
            if (c->hello[0] != 0x16) {
                deny(c, "not_tls");
                return;
            }
            size_t rl = ((size_t)c->hello[3] << 8) | c->hello[4];
            if (rl > 16384) {
                deny(c, "not_tls");
                return;
            }
            if (c->hlen >= 5 + rl) {
                after_hello(c);
                return;
            }
            want = 5 + rl - c->hlen;
        }
        ssize_t n = recv(fd, c->hello + c->hlen, want, 0);
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) return;
        if (n <= 0) {
            deny(c, "not_tls");
            return;
        }
        c->hlen += (size_t)n;
    }
}

static void on_accept(KlSocketHandle lfd, KlEventMask ready, void *ud)
{
    (void)ready;
    HvBroker *b = ud;
    for (;;) {
        int fd = accept(lfd, NULL, NULL);
        if (fd < 0) return;
        hv_set_nonblock(fd);
        hv_set_cloexec(fd);
        /* Handshakes and spliced streams together: a guest cannot hold more
         * than max_conns host sockets pairs, whatever it has been granted. */
        if (b->closed || b->nconns + b->nstreams >= b->c->broker.max_conns) {
            event(b, "egress", "denied", NULL, b->closed ? "run_ended" : "busy", NULL);
            close(fd);
            continue;
        }
        Conn *c = calloc(1, sizeof *c);
        if (!c) {
            close(fd);
            continue;
        }
        c->b = b;
        c->fd = fd;
        c->up = -1;
        c->state = C_HELLO;
        c->next = b->conns;
        b->conns = c;
        b->nconns++;
        c->timer = kl_timer_add(b->ev, (uint64_t)b->c->broker.hello_timeout_s * 1000u,
                                on_hello_timeout, c);
        if (kl_watcher_add(b->ev, fd, KL_EVENT_READ, on_guest_ready, c) != 0) conn_close(c);
    }
}

/* ── lifecycle ──────────────────────────────────────────────────────────── */

HvBroker *hv_broker_new(KlEventCtx *ev, KlThreadPool *pool, const HvConfig *c,
                        const char *run_id, HvEventFn ev_fn, void *ud)
{
    HvBroker *b = calloc(1, sizeof *b);
    if (!b) return NULL;
    b->ev = ev;
    b->pool = pool;
    b->c = c;
    snprintf(b->run_id, sizeof b->run_id, "%s", run_id);
    b->ev_fn = ev_fn;
    b->ud = ud;
    b->lfd = -1;
    return b;
}

int hv_broker_listen(HvBroker *b, const char *path, HvErr *e)
{
    struct sockaddr_un sa;
    memset(&sa, 0, sizeof sa);
    sa.sun_family = AF_UNIX;
    if (strlen(path) >= sizeof sa.sun_path) {
        hv_err_set(e, HV_FAILED, "path_too_long", "broker socket path too long: %s", path);
        return -1;
    }
    snprintf(sa.sun_path, sizeof sa.sun_path, "%s", path);
    unlink(path);
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0 || bind(fd, (struct sockaddr *)&sa, sizeof sa) != 0 || listen(fd, 64) != 0) {
        if (fd >= 0) close(fd);
        hv_err_set(e, HV_FAILED, "broker_listen", "cannot listen on %s: %s", path, strerror(errno));
        return -1;
    }
    chmod(path, 0600);
    hv_set_nonblock(fd);
    hv_set_cloexec(fd);
    if (kl_watcher_add(b->ev, fd, KL_EVENT_READ, on_accept, b) != 0) {
        close(fd);
        hv_err_set(e, HV_FAILED, "broker_listen", "cannot watch the broker socket");
        return -1;
    }
    b->lfd = fd;
    snprintf(b->path, sizeof b->path, "%s", path);
    return 0;
}

void hv_broker_close(HvBroker *b)
{
    if (!b || b->closed) return;
    b->closed = 1;
    for (Grant *g = b->grants; g; g = g->next) end_grant(b, g, "run_ended", 0, 0);
    Conn *c = b->conns, *next;
    for (; c; c = next) {
        next = c->next;
        conn_close(c);      /* frees it, or (resolving) marks it dead for the worker */
    }
    if (b->lfd >= 0) {
        kl_watcher_del(b->ev, b->lfd);
        close(b->lfd);
        b->lfd = -1;
        unlink(b->path);
    }
}

void hv_broker_free(HvBroker *b)
{
    if (!b) return;
    hv_broker_close(b);
    if (b->pending > 0) {
        b->want_free = 1;
        return;
    }
    Grant *g = b->grants;
    while (g) {
        Grant *n = g->next;
        free(g);
        g = n;
    }
    free(b);
}
