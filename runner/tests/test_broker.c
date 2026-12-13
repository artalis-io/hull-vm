/*
 * test_broker.c - the HTTPS broker on a real Keel loop.
 *
 * The "guest" is a client thread that connects to the run's broker socket and
 * sends a TLS ClientHello record; the "origin" is a fixture thread on
 * 127.0.0.1 reached through a host-configured resolve override. The broker
 * never terminates TLS, so a ClientHello is all it needs to see; the fixture
 * answers "ORIGIN" and then streams one byte every 50 ms, so a cut stream is
 * observable. (The end-to-end TLS path through the runner, with a real TLS
 * origin and certificate check, is tests/e2e_broker.sh.)
 *
 * Covered: denial without a grant; success during a grant; revocation cuts
 * live streams and refuses new ones; the expiry boundary (allowed before,
 * live stream cut at expiry, refused after); one run cannot use another
 * run's grant; non-TLS and no-SNI streams; a loopback destination refused
 * without an override.
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#include "hv.h"

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#ifdef MSG_NOSIGNAL
#define MSG_NOSIGNAL_TEST MSG_NOSIGNAL
#else
#define MSG_NOSIGNAL_TEST 0
#endif
#include <signal.h>

#include "utest.h"

/* ── fixture origin ─────────────────────────────────────────────────────── */

static int g_origin_port;
static atomic_int g_origin_conns;

static void *origin_conn(void *arg)
{
    int fd = (int)(intptr_t)arg;
    char buf[2048];
    ssize_t n = recv(fd, buf, sizeof buf, 0);
    if (n > 0 && (unsigned char)buf[0] == 0x16) {
        send(fd, "ORIGIN", 6, MSG_NOSIGNAL_TEST);
        for (int i = 0; i < 200; i++) {
            if (send(fd, "x", 1, MSG_NOSIGNAL_TEST) != 1) break;
            usleep(50000);
        }
    }
    close(fd);
    return NULL;
}

static void *origin_main(void *arg)
{
    int ls = (int)(intptr_t)arg;
    for (;;) {
        int c = accept(ls, NULL, NULL);
        if (c < 0) continue;
        atomic_fetch_add(&g_origin_conns, 1);
        pthread_t t;
        pthread_create(&t, NULL, origin_conn, (void *)(intptr_t)c);
        pthread_detach(t);
    }
    return NULL;
}

static void start_origin(void)
{
    int ls = socket(AF_INET, SOCK_STREAM, 0);
    int one = 1;
    setsockopt(ls, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    struct sockaddr_in a = {.sin_family = AF_INET};
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    socklen_t al = sizeof a;
    bind(ls, (struct sockaddr *)&a, sizeof a);
    listen(ls, 16);
    getsockname(ls, (struct sockaddr *)&a, &al);
    g_origin_port = ntohs(a.sin_port);
    pthread_t t;
    pthread_create(&t, NULL, origin_main, (void *)(intptr_t)ls);
    pthread_detach(t);
}

/* ── guest client ───────────────────────────────────────────────────────── */

static size_t put16(uint8_t *p, size_t v) { p[0] = (uint8_t)(v >> 8); p[1] = (uint8_t)v; return 2; }

static size_t hello(uint8_t *out, const char *sni)
{
    uint8_t h[512];
    size_t n = 0;
    n += put16(h + n, 0x0303);
    memset(h + n, 1, 32);
    n += 32;
    h[n++] = 0;
    n += put16(h + n, 2);
    n += put16(h + n, 0x1301);
    h[n++] = 1;
    h[n++] = 0;
    uint8_t e[300];
    size_t el = 0;
    if (sni) {
        size_t l = strlen(sni);
        el += put16(e + el, 0);
        el += put16(e + el, l + 5);
        el += put16(e + el, l + 3);
        e[el++] = 0;
        el += put16(e + el, l);
        memcpy(e + el, sni, l);
        el += l;
    }
    n += put16(h + n, el);
    memcpy(h + n, e, el);
    n += el;
    size_t o = 0;
    out[o++] = 0x16;
    o += put16(out + o, 0x0301);
    o += put16(out + o, n + 4);
    out[o++] = 1;
    out[o++] = 0;
    out[o++] = (uint8_t)(n >> 8);
    out[o++] = (uint8_t)n;
    memcpy(out + o, h, n);
    return o + n;
}

typedef struct {
    char path[200];
    char sni[64];
    int raw;                 /* send garbage instead of a ClientHello */
    int keep_ms;             /* keep reading this long after ORIGIN */
    /* results */
    atomic_int done;
    int got_origin;
    long stream_bytes;
    long cut_after_ms;       /* ms after ORIGIN when the stream ended (-1: never) */
} Guest;

static long ms_since(uint64_t t0) { return (long)(hv_now_ms() - t0); }

static void *guest_main(void *arg)
{
    Guest *g = arg;
    g->cut_after_ms = -1;
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    struct sockaddr_un sa = {.sun_family = AF_UNIX};
    snprintf(sa.sun_path, sizeof sa.sun_path, "%s", g->path);
    struct timeval tv = {0, 200000};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    if (connect(fd, (struct sockaddr *)&sa, sizeof sa) != 0) goto out;
    uint8_t rec[600];
    size_t n = g->raw ? 16 : hello(rec, g->sni[0] ? g->sni : NULL);
    if (g->raw) memcpy(rec, "GET / HTTP/1.1\r\n", 16);
    send(fd, rec, n, MSG_NOSIGNAL_TEST);
    char buf[64];
    uint64_t t0 = hv_now_ms(), start = 0;
    while (ms_since(t0) < 3000 + g->keep_ms) {
        ssize_t r = recv(fd, buf, sizeof buf, 0);
        if (r < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) {
            if (!g->got_origin && ms_since(t0) > 3000) break;
            if (g->got_origin && ms_since(start) > g->keep_ms) break;
            continue;
        }
        if (r <= 0) {
            if (g->got_origin) g->cut_after_ms = ms_since(start);
            break;
        }
        if (!g->got_origin && r >= 6 && !memcmp(buf, "ORIGIN", 6)) {
            g->got_origin = 1;
            start = hv_now_ms();
            g->stream_bytes += r - 6;
        } else {
            g->stream_bytes += r;
        }
        if (g->got_origin && ms_since(start) > g->keep_ms) break;
    }
out:
    close(fd);
    atomic_store(&g->done, 1);
    return NULL;
}

/* ── harness ────────────────────────────────────────────────────────────── */

static KlEventCtx g_ev;
static KlThreadPool *g_pool;
static HvConfig g_cfg;
static char g_events[16384];

static void on_event(void *ud, const char *json)
{
    (void)ud;
    strncat(g_events, json, sizeof g_events - strlen(g_events) - 2);
    strncat(g_events, "\n", sizeof g_events - strlen(g_events) - 1);
}

static void pump(int ms)
{
    uint64_t end = hv_now_ms() + (uint64_t)ms;
    while (hv_now_ms() < end) kl_event_ctx_run(&g_ev, 64, 10);
}

static void run_guest(Guest *g, int pump_ms)
{
    pthread_t t;
    pthread_create(&t, NULL, guest_main, g);
    uint64_t end = hv_now_ms() + (uint64_t)pump_ms;
    while (!atomic_load(&g->done) && hv_now_ms() < end) kl_event_ctx_run(&g_ev, 64, 10);
    pthread_join(t, NULL);
}

static char g_socks[16][200];
static int g_nsocks;

static void unlink_socks(void)
{
    for (int i = 0; i < g_nsocks; i++) unlink(g_socks[i]);
}

static HvBroker *broker(const char *name, char *path_out)
{
    snprintf(path_out, 200, "/tmp/hvb-%d-%s.sock", (int)getpid(), name);
    HvBroker *b = hv_broker_new(&g_ev, g_pool, &g_cfg, name, on_event, NULL);
    HvErr e = {0};
    int lfd = hv_listen_unix(path_out, 0, 0, 0, &e);
    if (lfd >= 0 && g_nsocks < 16) {
        if (!g_nsocks) atexit(unlink_socks);
        snprintf(g_socks[g_nsocks++], sizeof g_socks[0], "%s", path_out);
    }
    if (lfd < 0 || hv_broker_listen(b, lfd, &e) != 0) {
        fprintf(stderr, "listen: %s\n", e.detail);
        return NULL;
    }
    return b;
}

static void setup(void)
{
    static int done;
    if (done) return;
    done = 1;
    signal(SIGPIPE, SIG_IGN);
    KlAllocator *al = malloc(sizeof *al);
    *al = kl_allocator_default();
    kl_event_ctx_init(&g_ev, al);
    g_pool = kl_thread_pool_create(&g_ev, NULL);
    start_origin();
    g_cfg.broker.max_conns = 16;
    g_cfg.broker.hello_timeout_s = 2;
    g_cfg.broker.connect_timeout_s = 2;
    g_cfg.broker.override_host[0] = hv_strdup("api.test");
    g_cfg.broker.override_addr[0] = hv_strdup("127.0.0.1");
    g_cfg.broker.override_port[0] = g_origin_port;
    g_cfg.broker.overrides = 1;
}

UTEST(broker, denied_without_grant_then_allowed)
{
    setup();
    char path[200];
    HvBroker *b = broker("r-a", path);
    ASSERT_TRUE(b != NULL);
    Guest g = {0};
    snprintf(g.path, sizeof g.path, "%s", path);
    snprintf(g.sni, sizeof g.sni, "api.test");
    run_guest(&g, 4000);
    ASSERT_FALSE(g.got_origin);
    ASSERT_TRUE(strstr(g_events, "\"reason\":\"no_grant\"") != NULL);

    ASSERT_EQ(0, hv_broker_allow(b, "api.test", 30, 1000, NULL));
    Guest h = {0};
    snprintf(h.path, sizeof h.path, "%s", path);
    snprintf(h.sni, sizeof h.sni, "api.test");
    h.keep_ms = 200;
    run_guest(&h, 5000);
    ASSERT_TRUE(h.got_origin);
    ASSERT_TRUE(strstr(g_events, "\"decision\":\"allowed\"") != NULL);
    hv_broker_free(b);
    pump(50);
}

typedef struct { HvBroker *b; int after_ms; int done; } Revoker;

UTEST(broker, revoke_cuts_live_stream_and_refuses_new)
{
    setup();
    char path[200];
    HvBroker *b = broker("r-b", path);
    ASSERT_EQ(0, hv_broker_allow(b, "api.test", 60, 1000, NULL));
    Guest g = {0};
    snprintf(g.path, sizeof g.path, "%s", path);
    snprintf(g.sni, sizeof g.sni, "api.test");
    g.keep_ms = 5000;
    pthread_t t;
    pthread_create(&t, NULL, guest_main, &g);
    uint64_t t0 = hv_now_ms();
    int revoked = 0;
    uint64_t revoke_at = 0;
    while (!atomic_load(&g.done) && hv_now_ms() - t0 < 8000) {
        kl_event_ctx_run(&g_ev, 64, 10);
        if (!revoked && g.got_origin && g.stream_bytes >= 3) {
            char *gj = NULL;
            ASSERT_EQ(0, hv_broker_revoke(b, "api.test", 1000, &gj));
            ASSERT_TRUE(strstr(gj, "\"state\":\"revoked\"") != NULL);
            free(gj);
            revoked = 1;
            revoke_at = hv_now_ms();
        }
    }
    pthread_join(t, NULL);
    ASSERT_TRUE(revoked);
    ASSERT_TRUE(g.got_origin);
    ASSERT_GE(g.cut_after_ms, 0);                              /* the stream ended... */
    ASSERT_LT((long)(hv_now_ms() - revoke_at), 1500L);          /* ...promptly */
    ASSERT_TRUE(strstr(g_events, "\"reason\":\"revoked\",\"cancelled_streams\":1") != NULL);
    Guest h = {0};
    snprintf(h.path, sizeof h.path, "%s", path);
    snprintf(h.sni, sizeof h.sni, "api.test");
    run_guest(&h, 4000);
    ASSERT_FALSE(h.got_origin);
    hv_broker_free(b);
    pump(50);
}

UTEST(broker, expiry_boundary)
{
    setup();
    char path[200];
    HvBroker *b = broker("r-c", path);
    uint64_t granted = hv_now_ms();
    ASSERT_EQ(0, hv_broker_allow(b, "api.test", 1, 1000, NULL));   /* 1 s */
    /* Before expiry: allowed, and the live stream is cut AT expiry. */
    Guest g = {0};
    snprintf(g.path, sizeof g.path, "%s", path);
    snprintf(g.sni, sizeof g.sni, "api.test");
    g.keep_ms = 4000;
    run_guest(&g, 6000);
    long cut_at = (long)(hv_now_ms() - granted);
    ASSERT_TRUE(g.got_origin);
    ASSERT_GE(g.cut_after_ms, 0);
    ASSERT_GE(cut_at, 900L);
    ASSERT_LT(cut_at, 2500L);
    ASSERT_TRUE(strstr(g_events, "\"reason\":\"expired\",\"cancelled_streams\":1") != NULL);
    /* After expiry: refused. */
    Guest h = {0};
    snprintf(h.path, sizeof h.path, "%s", path);
    snprintf(h.sni, sizeof h.sni, "api.test");
    run_guest(&h, 4000);
    ASSERT_FALSE(h.got_origin);
    hv_broker_free(b);
    pump(50);
}

UTEST(broker, one_run_cannot_use_another_runs_grant)
{
    setup();
    char pa[200], pb[200];
    HvBroker *a = broker("r-d", pa);
    HvBroker *bb = broker("r-e", pb);
    ASSERT_EQ(0, hv_broker_allow(a, "api.test", 30, 1000, NULL));
    Guest g = {0};
    snprintf(g.path, sizeof g.path, "%s", pb);      /* run e's endpoint */
    snprintf(g.sni, sizeof g.sni, "api.test");
    run_guest(&g, 4000);
    ASSERT_FALSE(g.got_origin);
    Guest h = {0};
    snprintf(h.path, sizeof h.path, "%s", pa);      /* run d's endpoint */
    snprintf(h.sni, sizeof h.sni, "api.test");
    h.keep_ms = 100;
    run_guest(&h, 4000);
    ASSERT_TRUE(h.got_origin);
    hv_broker_free(a);
    hv_broker_free(bb);
    pump(50);
}

UTEST(broker, not_tls_no_sni_and_private_destination)
{
    setup();
    char path[200];
    HvBroker *b = broker("r-f", path);
    ASSERT_EQ(0, hv_broker_allow(b, "localhost", 30, 1000, NULL));
    g_events[0] = 0;
    Guest g = {0};
    snprintf(g.path, sizeof g.path, "%s", path);
    g.raw = 1;
    run_guest(&g, 4000);
    ASSERT_FALSE(g.got_origin);
    ASSERT_TRUE(strstr(g_events, "\"reason\":\"not_tls\"") != NULL);
    Guest h = {0};
    snprintf(h.path, sizeof h.path, "%s", path);     /* no SNI */
    run_guest(&h, 4000);
    ASSERT_FALSE(h.got_origin);
    ASSERT_TRUE(strstr(g_events, "\"reason\":\"no_sni\"") != NULL);
    Guest k = {0};                                   /* granted, but resolves to loopback */
    snprintf(k.path, sizeof k.path, "%s", path);
    snprintf(k.sni, sizeof k.sni, "localhost");
    run_guest(&k, 4000);
    ASSERT_FALSE(k.got_origin);
    ASSERT_TRUE(strstr(g_events, "\"reason\":\"destination_refused\"") != NULL);
    hv_broker_free(b);
    pump(50);
}

UTEST(broker, run_end_ends_grants)
{
    setup();
    char path[200];
    HvBroker *b = broker("r-g", path);
    ASSERT_EQ(0, hv_broker_allow(b, "api.test", 60, 1000, NULL));
    g_events[0] = 0;
    hv_broker_close(b);
    ASSERT_TRUE(strstr(g_events, "\"reason\":\"run_ended\"") != NULL);
    ASSERT_EQ(-1, hv_broker_allow(b, "api.test", 60, 1000, NULL));
    Guest g = {0};
    snprintf(g.path, sizeof g.path, "%s", path);
    snprintf(g.sni, sizeof g.sni, "api.test");
    run_guest(&g, 3000);
    ASSERT_FALSE(g.got_origin);                      /* the endpoint is gone */
    hv_broker_free(b);
    pump(50);
}

UTEST_MAIN();
