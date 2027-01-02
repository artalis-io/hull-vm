/*
 * test_units.c - SNI parsing, host matching, grant checks, the manifest ->
 * permission mapping, review/policy digests and staged-tree tamper detection.
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#include "hv.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

#include "utest.h"

/* ── a synthetic ClientHello ────────────────────────────────────────────── */

static size_t put16(uint8_t *p, size_t v) { p[0] = (uint8_t)(v >> 8); p[1] = (uint8_t)v; return 2; }

/* Build one TLS record holding a ClientHello; sni may be NULL. */
static size_t client_hello(uint8_t *out, const char *sni)
{
    uint8_t h[1024];
    size_t n = 0;
    n += put16(h + n, 0x0303);            /* legacy_version */
    memset(h + n, 0xAB, 32);              /* random */
    n += 32;
    h[n++] = 0;                           /* session id */
    n += put16(h + n, 2);
    n += put16(h + n, 0x1301);            /* one cipher suite */
    h[n++] = 1;
    h[n++] = 0;                           /* compression: null */
    uint8_t ext[512];
    size_t e = 0;
    /* an unrelated extension first (supported_versions) */
    e += put16(ext + e, 43);
    e += put16(ext + e, 3);
    ext[e++] = 2;
    e += put16(ext + e, 0x0304);
    if (sni) {
        size_t l = strlen(sni);
        e += put16(ext + e, 0);
        e += put16(ext + e, l + 5);
        e += put16(ext + e, l + 3);
        ext[e++] = 0;
        e += put16(ext + e, l);
        memcpy(ext + e, sni, l);
        e += l;
    }
    n += put16(h + n, e);
    memcpy(h + n, ext, e);
    n += e;
    size_t o = 0;
    out[o++] = 0x16;
    o += put16(out + o, 0x0301);
    o += put16(out + o, n + 4);
    out[o++] = 0x01;
    out[o++] = (uint8_t)(n >> 16);
    out[o++] = (uint8_t)(n >> 8);
    out[o++] = (uint8_t)n;
    memcpy(out + o, h, n);
    return o + n;
}

UTEST(sni, finds_host_lowercased)
{
    uint8_t rec[2048];
    char host[254];
    size_t n = client_hello(rec, "API.Example.COM");
    ASSERT_EQ(1, hv_parse_sni(rec, n, host));
    ASSERT_STREQ("api.example.com", host);
}

UTEST(sni, no_sni_is_zero)
{
    uint8_t rec[2048];
    char host[254];
    size_t n = client_hello(rec, NULL);
    ASSERT_EQ(0, hv_parse_sni(rec, n, host));
}

UTEST(sni, truncated_and_garbage_refused)
{
    uint8_t rec[2048];
    char host[254];
    size_t n = client_hello(rec, "example.com");
    for (size_t cut = 0; cut < n; cut++) ASSERT_NE(1, hv_parse_sni(rec, cut, host));
    rec[0] = 0x17;                                       /* application data, not handshake */
    ASSERT_EQ(-1, hv_parse_sni(rec, n, host));
    const uint8_t http[] = "GET / HTTP/1.1\r\n";
    ASSERT_EQ(-1, hv_parse_sni(http, sizeof http - 1, host));
}

UTEST(sni, bad_characters_refused)
{
    uint8_t rec[2048];
    char host[254];
    size_t n = client_hello(rec, "evil.com/x");
    ASSERT_EQ(-1, hv_parse_sni(rec, n, host));
    n = client_hello(rec, "a b.com");
    ASSERT_EQ(-1, hv_parse_sni(rec, n, host));
}

UTEST(sni, lying_lengths_refused)
{
    uint8_t rec[2048];
    char host[254];
    size_t n = client_hello(rec, "example.com");
    /* Inflate every 16-bit length in turn: none may read past the record. */
    for (size_t i = 3; i + 1 < n; i++) {
        uint8_t save0 = rec[i], save1 = rec[i + 1];
        rec[i] = 0xFF;
        rec[i + 1] = 0xFF;
        int r = hv_parse_sni(rec, n, host);
        ASSERT_TRUE(r == -1 || r == 0 || r == 1);
        rec[i] = save0;
        rec[i + 1] = save1;
    }
}

/* ── hosts and grants ───────────────────────────────────────────────────── */

UTEST(hosts, matching)
{
    ASSERT_TRUE(hv_host_matches("example.com", "example.com"));
    ASSERT_TRUE(hv_host_matches("example.com", "EXAMPLE.com."));
    ASSERT_FALSE(hv_host_matches("example.com", "www.example.com"));
    ASSERT_TRUE(hv_host_matches("*.example.com", "a.example.com"));
    ASSERT_TRUE(hv_host_matches("*.example.com", "a.b.example.com"));
    ASSERT_FALSE(hv_host_matches("*.example.com", "example.com"));
    ASSERT_FALSE(hv_host_matches("*.example.com", "badexample.com"));
    ASSERT_TRUE(hv_valid_hostname("api.example.com"));
    ASSERT_FALSE(hv_valid_hostname("-a.com"));
    ASSERT_FALSE(hv_valid_hostname("a..com"));
    ASSERT_FALSE(hv_valid_hostname("Upper.com"));
    {   /* fuzz_manifest crash: a pattern longer than the match buffer */
        char longp[600];
        memset(longp, 'c', sizeof longp - 1);
        longp[0] = '*'; longp[1] = '.';
        longp[sizeof longp - 1] = 0;
        ASSERT_FALSE(hv_host_matches(longp, "a.example.com"));
        ASSERT_FALSE(hv_host_matches("example.com", longp + 2));
    }
    ASSERT_FALSE(hv_valid_hostname("16843009"));
    ASSERT_FALSE(hv_valid_hostname("1.2.3.4"));
    ASSERT_FALSE(hv_valid_hostname("0x7f000001"));
    ASSERT_FALSE(hv_valid_hostname("example.123"));
    ASSERT_TRUE(hv_valid_hostname("123.example.com"));
}

static ShJsonValue *parse(const char *s, SHArena **a) { return hv_json_parse(s, strlen(s), a); }

/* A record re-encoded from its parsed form keeps every number: the recovery
 * rewrite and the run index carry the times that way. */
UTEST(json, write_value_keeps_doubles)
{
    SHArena *a;
    const char *in = "{\"created\":1797401235.723,\"tenth\":0.1,\"n\":42,\"neg\":-2.5}";
    ShJsonValue *v = parse(in, &a);
    ASSERT_TRUE(v != NULL);
    HvJson j;
    hv_json_init(&j);
    hv_json_write_value(&j.w, v);
    char *out = hv_json_take(&j);
    ASSERT_STREQ(in, out);
    free(out);
    sh_arena_free(a);
}

UTEST(grants, only_requested_https_443)
{
    SHArena *a;
    ShJsonValue *m = parse("{\"hosts\":[\"example.com\",\"*.api.test\"],"
                           "\"modules\":[\"hull/http-server@1\"]}", &a);
    HvLocalPolicy lp = {.default_ttl_s = 300, .max_ttl_s = 600, .allow_input = 1};
    char host[254];
    int ttl;
    HvErr e = {0};
    ASSERT_EQ(0, hv_check_grant("https://example.com", m, &lp, 0, host, &ttl, &e));
    ASSERT_STREQ("example.com", host);
    ASSERT_EQ(300, ttl);
    ASSERT_EQ(0, hv_check_grant("https://x.api.test:443/", m, &lp, 120, host, &ttl, &e));
    ASSERT_EQ(120, ttl);
    ASSERT_EQ(-1, hv_check_grant("https://other.com", m, &lp, 0, host, &ttl, &e));
    ASSERT_STREQ("not_requested", e.reason);
    hv_err_clear(&e);
    ASSERT_EQ(-1, hv_check_grant("http://example.com", m, &lp, 0, host, &ttl, &e));
    ASSERT_STREQ("bad_origin", e.reason);
    hv_err_clear(&e);
    ASSERT_EQ(-1, hv_check_grant("https://example.com:8443", m, &lp, 0, host, &ttl, &e));
    ASSERT_STREQ("port_unsupported", e.reason);
    hv_err_clear(&e);
    ASSERT_EQ(-1, hv_check_grant("https://example.com/path", m, &lp, 0, host, &ttl, &e));
    hv_err_clear(&e);
    ASSERT_EQ(-1, hv_check_grant("https://93.184.216.34", m, &lp, 0, host, &ttl, &e));
    hv_err_clear(&e);
    ASSERT_EQ(-1, hv_check_grant("https://example.com", m, &lp, 601, host, &ttl, &e));
    ASSERT_STREQ("ttl_too_long", e.reason);
    hv_err_clear(&e);
    char *deny = "example.com";
    lp.deny_hosts[0] = deny;
    lp.deny_n = 1;
    ASSERT_EQ(-1, hv_check_grant("https://example.com", m, &lp, 0, host, &ttl, &e));
    ASSERT_STREQ("denied_by_policy", e.reason);
    hv_err_clear(&e);
    sh_arena_free(a);
}

/* ── review mapping ─────────────────────────────────────────────────────── */

static HvConfig *cfg(void)
{
    static HvConfig c;
    c.vm.vcpus = 1;
    c.vm.mem_mib = 512;
    c.vm.data_mib = 256;
    return &c;
}

UTEST(review, maps_manifest_and_flags_problems)
{
    SHArena *a;
    ShJsonValue *m = parse(
        "{\"modules\":[\"hull/http-server@1\"],\"hosts\":[\"example.com\",\"$API\",\"10.0.0.1\"],"
        "\"fs\":{\"read\":[\"input/\",\"/etc/hosts\"],\"write\":[\"data/\"]},\"env\":[\"TOKEN\"],"
        "\"ssh\":{\"connect\":{\"hosts\":[\"x\"]}},\"gpu\":true}", &a);
    HvLocalPolicy lp = {.default_ttl_s = 300, .max_ttl_s = 3600, .allow_input = 1,
                        .max_input_bytes = 1000};
    HvReview r;
    HvInputInfo in = {"data.csv", 10, "00"};
    ASSERT_EQ(0, hv_review_build(m, &lp, cfg(), &in, &r));
    ASSERT_TRUE(r.workload_http);
    ASSERT_EQ(0, r.problems);
    ASSERT_TRUE(strstr(r.permissions_json, "\"kind\":\"https_origin\",\"value\":\"example.com\",\"decision\":\"on_grant\"") != NULL);
    ASSERT_TRUE(strstr(r.permissions_json, "\"value\":\"$API\",\"decision\":\"denied\"") != NULL);
    ASSERT_TRUE(strstr(r.permissions_json, "\"value\":\"10.0.0.1\",\"decision\":\"denied\"") != NULL);
    ASSERT_TRUE(strstr(r.permissions_json, "\"kind\":\"input_file\"") != NULL);
    ASSERT_TRUE(strstr(r.permissions_json, "\"kind\":\"env\",\"value\":\"TOKEN\",\"decision\":\"denied\"") != NULL);
    ASSERT_TRUE(strstr(r.permissions_json, "\"kind\":\"ssh\"") != NULL);
    ASSERT_TRUE(strstr(r.permissions_json, "\"kind\":\"gpu\"") != NULL);
    ASSERT_TRUE(strstr(r.effective_json, "\"requestable_origins\":[\"example.com\"]") != NULL);
    ASSERT_TRUE(strstr(r.effective_json, "\"direct_network\":false") != NULL);
    ASSERT_TRUE(strstr(r.effective_json, "\"name\":\"data.csv\"") != NULL);
    char d1[72];
    snprintf(d1, sizeof d1, "%s", r.policy_digest);
    hv_review_free(&r);
    /* Deterministic, and sensitive to the local policy. */
    ASSERT_EQ(0, hv_review_build(m, &lp, cfg(), &in, &r));
    ASSERT_STREQ(d1, r.policy_digest);
    hv_review_free(&r);
    lp.max_ttl_s = 60;
    ASSERT_EQ(0, hv_review_build(m, &lp, cfg(), &in, &r));
    ASSERT_STRNE(d1, r.policy_digest);
    hv_review_free(&r);
    /* An oversized input is a problem. */
    in.size = 5000;
    ASSERT_EQ(0, hv_review_build(m, &lp, cfg(), &in, &r));
    ASSERT_EQ(1, r.problems);
    ASSERT_TRUE(strstr(r.problems_json, "input_too_large") != NULL);
    hv_review_free(&r);
    sh_arena_free(a);
}

UTEST(review, input_not_requested_and_cli_workload)
{
    SHArena *a;
    ShJsonValue *m = parse("{\"modules\":[\"hull/fs@1\"]}", &a);
    HvLocalPolicy lp = {.default_ttl_s = 300, .max_ttl_s = 3600, .allow_input = 1,
                        .max_input_bytes = 1000};
    HvReview r;
    HvInputInfo in = {"x", 1, "00"};
    ASSERT_EQ(0, hv_review_build(m, &lp, cfg(), &in, &r));
    ASSERT_FALSE(r.workload_http);
    ASSERT_EQ(2, r.problems);
    ASSERT_TRUE(strstr(r.problems_json, "workload_unsupported") != NULL);
    ASSERT_TRUE(strstr(r.problems_json, "input_not_requested") != NULL);
    hv_review_free(&r);
    sh_arena_free(a);
}

/* ── staged trees ───────────────────────────────────────────────────────── */

static void wfile(const char *dir, const char *name, const char *body)
{
    char p[1024];
    snprintf(p, sizeof p, "%s/%s", dir, name);
    FILE *f = fopen(p, "w");
    fputs(body, f);
    fclose(f);
}

UTEST(files, rehash_detects_change_extra_missing)
{
    char tmpl[] = "/tmp/hvtest.XXXXXX";
    char *d = mkdtemp(tmpl);
    ASSERT_TRUE(d != NULL);
    wfile(d, "app", "binary");
    wfile(d, "package.sig", "{}");
    HvFileSet s = {0};
    HvFile f[2] = {{.name = "app", .size = 6, .exec = 0}, {.name = "package.sig", .size = 2, .exec = 0}};
    hv_sha256_buf("binary", 6, f[0].sha256);
    hv_sha256_buf("{}", 2, f[1].sha256);
    s.f = f;
    s.n = 2;
    char dg[72], want[72];
    HvErr e = {0};
    ASSERT_EQ(0, hv_files_digest(&s, want));
    ASSERT_EQ(0, hv_rehash(d, &s, dg, &e));
    ASSERT_STREQ(want, dg);
    wfile(d, "app", "BINARY");                         /* changed */
    ASSERT_EQ(-1, hv_rehash(d, &s, dg, &e));
    ASSERT_STREQ("artifact_changed", e.reason);
    hv_err_clear(&e);
    wfile(d, "app", "binary");
    wfile(d, "extra", "x");                            /* extra */
    ASSERT_EQ(-1, hv_rehash(d, &s, dg, &e));
    hv_err_clear(&e);
    char p[1024];
    snprintf(p, sizeof p, "%s/extra", d);
    unlink(p);
    snprintf(p, sizeof p, "%s/package.sig", d);
    unlink(p);                                         /* missing */
    ASSERT_EQ(-1, hv_rehash(d, &s, dg, &e));
    hv_err_clear(&e);
    symlink("/etc/passwd", p);                         /* a link where a file was */
    ASSERT_EQ(-1, hv_rehash(d, &s, dg, &e));
    hv_err_clear(&e);
    hv_rmtree(d);
}

UTEST(files, digest_independent_of_order)
{
    HvFile a[2] = {{.name = "b", .size = 1}, {.name = "a", .size = 2}};
    HvFile b[2] = {{.name = "a", .size = 2}, {.name = "b", .size = 1}};
    strcpy(a[0].sha256, "11"); strcpy(a[1].sha256, "22");
    strcpy(b[0].sha256, "22"); strcpy(b[1].sha256, "11");
    HvFileSet x = {.f = a, .n = 2}, y = {.f = b, .n = 2};
    char d1[72], d2[72];
    hv_files_digest(&x, d1);
    hv_files_digest(&y, d2);
    ASSERT_STREQ(d1, d2);
    b[0].exec = 1;
    hv_files_digest(&y, d2);
    ASSERT_STRNE(d1, d2);
}

/* ── runner.json layout ─────────────────────────────────────────────────── */

static void cfg_free(HvConfig *c)
{
    for (int i = 0; i < c->vm.jailer_argc; i++) free(c->vm.jailer_args[i]);
    c->vm.jailer_argc = 0;
}

static int load_cfg(const char *json, HvConfig *c, HvErr *e)
{
    char path[] = "/tmp/hv-cfg-XXXXXX";
    int fd = mkstemp(path);
    if (fd < 0) return -2;
    ssize_t w = write(fd, json, strlen(json));
    close(fd);
    if (w != (ssize_t)strlen(json)) return -2;
    cfg_free(c);
    memset(c, 0, sizeof *c);
    int rc = hv_config_load(c, path, e);
    unlink(path);
    return rc;
}

UTEST(config, nested_backend_confinement_and_disk_keys)
{
    static HvConfig c;
    HvErr e = {0};
    ASSERT_EQ(0, load_cfg("{\"mode\":\"dev\",\"vm\":{\"backend\":\"firecracker\",\"isolation\":\"none\","
                          "\"firecracker\":{\"binary\":\"/opt/fc\"},"
                          "\"jailer\":{\"binary\":\"/opt/j\",\"base\":\"/srv/j\",\"uid_base\":70000,"
                          "\"uid_count\":8,\"args\":[\"--cgroup-version\",\"2\"],\"pids_max\":128},"
                          "\"ext4\":{\"mkfs\":\"/opt/mkfs\",\"debugfs\":\"/opt/debugfs\"}}}", &c, &e));
    ASSERT_STREQ("/opt/fc", c.vm.firecracker);
    ASSERT_STREQ("/opt/j", c.vm.jailer);
    ASSERT_STREQ("/srv/j", c.vm.jail_base);
    ASSERT_EQ(70000, c.vm.jail_uid_base);
    ASSERT_EQ(8, c.vm.jail_uid_count);
    ASSERT_EQ(128, c.vm.pids_max);
    ASSERT_EQ(2, c.vm.jailer_argc);
    ASSERT_STREQ("/opt/debugfs", c.vm.debugfs);
    ASSERT_STREQ("", c.deprecated);
    cfg_free(&c);
}

UTEST(config, build_image_pin)
{
    static HvConfig c;
    HvErr e = {0};
    const char *h = "8b1f1c3866e0f8e5918dbcaddc8f328914a71a1b2c189623d8b8279949896af7";
    char j[400];
    snprintf(j, sizeof j, "{\"mode\":\"dev\",\"vm\":{\"isolation\":\"none\",\"build_rootfs_sha256\":\"%s\"}}", h);
    ASSERT_EQ(0, load_cfg(j, &c, &e));
    ASSERT_STREQ(h, c.vm.build_rootfs_sha256);
    cfg_free(&c);
    /* Not 64 lowercase hex digits: refused, never compared loosely. */
    static const char *const bad[] = {"8B1F1C3866E0F8E5918DBCADDC8F328914A71A1B2C189623D8B8279949896AF7",
                                      "8b1f1c38", "zz1f1c3866e0f8e5918dbcaddc8f328914a71a1b2c189623d8b8279949896af7"};
    for (int i = 0; i < 3; i++) {
        snprintf(j, sizeof j, "{\"mode\":\"dev\",\"vm\":{\"isolation\":\"none\",\"build_rootfs_sha256\":\"%s\"}}",
                 bad[i]);
        ASSERT_EQ(-1, load_cfg(j, &c, &e));
        ASSERT_STREQ("bad_value", e.reason);
        hv_err_clear(&e);
        cfg_free(&c);
    }
}

UTEST(config, flat_keys_still_read_and_named)
{
    static HvConfig c;
    HvErr e = {0};
    ASSERT_EQ(0, load_cfg("{\"mode\":\"dev\",\"vm\":{\"isolation\":\"none\",\"firecracker\":\"/opt/fc\","
                          "\"jail_base\":\"/srv/old\",\"debugfs\":\"/opt/d\"}}", &c, &e));
    ASSERT_STREQ("/opt/fc", c.vm.firecracker);
    ASSERT_STREQ("/srv/old", c.vm.jail_base);
    ASSERT_STREQ("/opt/d", c.vm.debugfs);
    ASSERT_TRUE(strstr(c.deprecated, "vm.firecracker.binary") != NULL);
    ASSERT_TRUE(strstr(c.deprecated, "vm.jailer.base") != NULL);
    ASSERT_TRUE(strstr(c.deprecated, "vm.ext4.debugfs") != NULL);
    cfg_free(&c);
}

UTEST(config, sandbox_keys_isolation_and_slots)
{
    static HvConfig c;
    HvErr e = {0};
#if defined(__APPLE__)
    ASSERT_EQ(0, load_cfg("{\"mode\":\"dev\",\"vm\":{\"backend\":\"vz\",\"isolation\":\"sandbox\","
                          "\"sandbox\":{\"binary\":\"/opt/sbx\",\"base\":\"/var/sbx\",\"uid_base\":7200,"
                          "\"uid_count\":4}}}", &c, &e));
    ASSERT_STREQ("/opt/sbx", c.vm.sandbox_wrapper);
    ASSERT_STREQ("/var/sbx", c.vm.sandbox_base);
    ASSERT_EQ(7200, c.vm.sandbox_uid_base);
    ASSERT_EQ(4, c.vm.slots);                    /* the pool size, not vm.jailer.uid_count */
    ASSERT_NE(0, load_cfg("{\"mode\":\"dev\",\"vm\":{\"sandbox\":{\"uid_bse\":1}}}", &c, &e));
    hv_err_clear(&e);
    ASSERT_NE(0, load_cfg("{\"mode\":\"dev\",\"vm\":{\"isolation\":\"sandbox\",\"sandbox\":"
                          "{\"base\":\"/var/a-base-path-long-enough-to-push-unix-socket-paths-past-the-limit\"}}}",
                          &c, &e));
    ASSERT_STREQ("path_too_long", e.reason);
    hv_err_clear(&e);
#else
    ASSERT_NE(0, load_cfg("{\"mode\":\"dev\",\"vm\":{\"isolation\":\"sandbox\"}}", &c, &e));
    ASSERT_TRUE(strstr(e.detail, "macOS only") != NULL);
    hv_err_clear(&e);
#endif
    ASSERT_EQ(0, load_cfg("{\"mode\":\"dev\",\"vm\":{\"isolation\":\"none\",\"jailer\":{\"uid_count\":9}}}", &c, &e));
    ASSERT_EQ(9, c.vm.slots);                    /* jailer and none: vm.jailer.uid_count, as before */
    ASSERT_NE(0, load_cfg("{\"mode\":\"dev\",\"vm\":{\"isolation\":\"chroot\"}}", &c, &e));
    hv_err_clear(&e);
    cfg_free(&c);
}

UTEST(host, confinement_must_support_the_backend)
{
    static HvConfig c;
    HvErr e = {0};
    memset(&c, 0, sizeof c);
    snprintf(c.vm.backend, sizeof c.vm.backend, "firecracker");
    snprintf(c.vm.isolation, sizeof c.vm.isolation, "sandbox");
    ASSERT_TRUE(hv_backend_select(&c, &e) == NULL);
    ASSERT_STREQ("bad_isolation", e.reason);
    hv_err_clear(&e);
#if defined(__APPLE__)                           /* vz is built on macOS only */
    snprintf(c.vm.backend, sizeof c.vm.backend, "vz");
    snprintf(c.vm.isolation, sizeof c.vm.isolation, "jailer");
    ASSERT_TRUE(hv_backend_select(&c, &e) == NULL);
    ASSERT_STREQ("bad_isolation", e.reason);
    hv_err_clear(&e);
    if (geteuid() != 0) {                        /* sandbox drops to pool accounts: root only */
        snprintf(c.vm.isolation, sizeof c.vm.isolation, "sandbox");
        ASSERT_TRUE(hv_backend_select(&c, &e) == NULL);
        ASSERT_STREQ("bad_isolation", e.reason);
        ASSERT_EQ(HV_PRIV, e.code);
        hv_err_clear(&e);
    }
#endif
}

UTEST(config, unknown_nested_key_and_bad_jailer_flag_refused)
{
    static HvConfig c;
    HvErr e = {0};
    ASSERT_NE(0, load_cfg("{\"mode\":\"dev\",\"vm\":{\"jailer\":{\"bse\":\"/x\"}}}", &c, &e));
    hv_err_clear(&e);
    ASSERT_NE(0, load_cfg("{\"mode\":\"dev\",\"vm\":{\"jailer\":{\"args\":[\"--daemonize\"]}}}", &c, &e));
    ASSERT_TRUE(strstr(e.detail, "--daemonize") != NULL);
    hv_err_clear(&e);
    cfg_free(&c);
}

/* ── admission.c ── */

UTEST(admission, inflight_counts_per_owner)
{
    static HvInFlight a[HV_INFLIGHT_SLOTS];
    memset(a, 0, sizeof a);
    ASSERT_EQ(0, hv_inflight_count(a, 1000));
    ASSERT_EQ(0, hv_inflight_add(a, 1000, 1));
    ASSERT_EQ(0, hv_inflight_add(a, 1000, 1));
    ASSERT_EQ(0, hv_inflight_add(a, 1001, 1));
    ASSERT_EQ(2, hv_inflight_count(a, 1000));
    ASSERT_EQ(1, hv_inflight_count(a, 1001));
    ASSERT_EQ(3, hv_inflight_total(a));
    ASSERT_EQ(0, hv_inflight_add(a, 1000, -2));       /* back to 0: the entry is free again */
    ASSERT_EQ(0, hv_inflight_count(a, 1000));
    ASSERT_EQ(1, hv_inflight_total(a));
}

UTEST(admission, inflight_absent_owner_and_full_table)
{
    static HvInFlight a[HV_INFLIGHT_SLOTS];
    memset(a, 0, sizeof a);
    ASSERT_EQ(0, hv_inflight_add(a, 7, -1));          /* absent owner, d <= 0: nothing */
    ASSERT_EQ(0, hv_inflight_add(a, 7, 0));
    ASSERT_EQ(0, hv_inflight_total(a));
    for (int i = 0; i < HV_INFLIGHT_SLOTS; i++) ASSERT_EQ(0, hv_inflight_add(a, (uid_t)(2000 + i), 1));
    ASSERT_EQ(-1, hv_inflight_add(a, 9999, 1));       /* 64 owners present: refused */
    ASSERT_EQ(0, hv_inflight_count(a, 9999));         /* and nothing changed */
    ASSERT_EQ(HV_INFLIGHT_SLOTS, hv_inflight_total(a));
    ASSERT_EQ(0, hv_inflight_add(a, 2000, 1));        /* a present owner still counts */
    ASSERT_EQ(2, hv_inflight_count(a, 2000));
    ASSERT_EQ(0, hv_inflight_add(a, 2001, -1));       /* one leaves: a new owner fits */
    ASSERT_EQ(0, hv_inflight_add(a, 9999, 1));
    ASSERT_EQ(1, hv_inflight_count(a, 9999));
}

UTEST(admission, run_limits_owner_first)
{
    ASSERT_EQ(HV_ADMIT_OK, hv_admit_run(0, 0, 4, 32));
    ASSERT_EQ(HV_ADMIT_OK, hv_admit_run(3, 31, 4, 32));
    ASSERT_EQ(HV_ADMIT_USER_LIMIT, hv_admit_run(4, 0, 4, 32));
    ASSERT_EQ(HV_ADMIT_HOST_LIMIT, hv_admit_run(0, 32, 4, 32));
    ASSERT_EQ(HV_ADMIT_USER_LIMIT, hv_admit_run(4, 32, 4, 32));   /* both: the owner's limit is reported */
    ASSERT_EQ(HV_ADMIT_USER_LIMIT, hv_admit_run(0, 0, 0, 32));    /* a limit of 0 admits nothing */
}

/* ── slots.c ── */

UTEST(slots, lowest_free_slot_and_exhaustion)
{
    unsigned char t[4] = {0};
    ASSERT_EQ(0, hv_slot_alloc(t, 4));
    ASSERT_EQ(1, hv_slot_alloc(t, 4));
    ASSERT_EQ(2, hv_slot_alloc(t, 4));
    ASSERT_EQ(3, hv_slot_alloc(t, 4));
    ASSERT_EQ(-1, hv_slot_alloc(t, 4));               /* none free: refused */
    for (int i = 0; i < 4; i++) ASSERT_EQ(1, t[i]);   /* and nothing changed */
    hv_slot_free(t, 4, 1);
    ASSERT_EQ(1, hv_slot_alloc(t, 4));                /* the lowest free one again */
    ASSERT_EQ(-1, hv_slot_alloc(t, 0));               /* an empty table admits nothing */
}

UTEST(slots, free_is_bounded_and_idempotent)
{
    unsigned char t[4] = {1, 1, 0, 1};
    hv_slot_free(t, 4, -1);                           /* out of range: nothing */
    hv_slot_free(t, 4, 4);
    hv_slot_free(t, 4, 2);                            /* already free: nothing */
    ASSERT_EQ(1, t[0]); ASSERT_EQ(1, t[1]); ASSERT_EQ(0, t[2]); ASSERT_EQ(1, t[3]);
    hv_slot_free(t, 4, 3);
    hv_slot_free(t, 4, 3);                            /* twice: same as once */
    ASSERT_EQ(0, t[3]);
    ASSERT_EQ(2, hv_slot_alloc(t, 4));
}

UTEST(admission, build_limits_host_first)
{
    ASSERT_EQ(HV_ADMIT_OK, hv_admit_build(0, 0, 32, 2));
    ASSERT_EQ(HV_ADMIT_OK, hv_admit_build(31, 1, 32, 2));
    ASSERT_EQ(HV_ADMIT_HOST_LIMIT, hv_admit_build(32, 0, 32, 2));
    ASSERT_EQ(HV_ADMIT_USER_LIMIT, hv_admit_build(0, 2, 32, 2));
    ASSERT_EQ(HV_ADMIT_HOST_LIMIT, hv_admit_build(32, 2, 32, 2));   /* both: the host's limit is reported */
}

UTEST(slots, release_waits_for_the_vmm)
{
    unsigned char t[4] = {1, 1, 0, 0};
    int s = 1;
    ASSERT_EQ(0, hv_slot_release_at_finalize(t, 4, &s, 1, 0));   /* VMM alive: kept */
    ASSERT_EQ(1, s); ASSERT_EQ(1, t[1]);
    hv_slot_release_at_exit(t, 4, &s, 1);                       /* exit seen after finalize */
    ASSERT_EQ(-1, s); ASSERT_EQ(0, t[1]);
    hv_slot_release_at_exit(t, 4, &s, 1);                       /* nothing left to release */
    ASSERT_EQ(0, t[1]);
    s = 0;
    ASSERT_EQ(1, hv_slot_release_at_finalize(t, 4, &s, 1, 1));   /* VMM gone: released */
    ASSERT_EQ(-1, s); ASSERT_EQ(0, t[0]);
    s = 2; t[2] = 1;
    ASSERT_EQ(1, hv_slot_release_at_finalize(t, 4, &s, 0, 0));   /* never started: released */
    ASSERT_EQ(0, t[2]);
    s = -1;
    ASSERT_EQ(1, hv_slot_release_at_finalize(t, 4, &s, 0, 0));   /* no slot: nothing to free */
    s = 3; t[3] = 1;
    hv_slot_release_at_exit(t, 4, &s, 0);                       /* not finalized yet: kept */
    ASSERT_EQ(3, s); ASSERT_EQ(1, t[3]);
}

/* hv_check_trusted_path, with the test's own uid as the allowed owner. The
 * positive cases need a checkout whose directories are safe for this uid;
 * when they are not (a group-writable home, say), only the refusals run. */
static void mkfile(const char *p, mode_t m)
{
    FILE *f = fopen(p, "w");
    if (f) {
        fputs("x", f);
        fclose(f);
    }
    chmod(p, m);
}

UTEST(trusted, paths_and_parents)
{
    char cwd[1024], base[1200], p[1400], q[1400];
    ASSERT_TRUE(getcwd(cwd, sizeof cwd) != NULL);
    snprintf(base, sizeof base, "%s/build/trusted.XXXXXX", cwd);
    ASSERT_TRUE(mkdtemp(base) != NULL);
    ASSERT_EQ(0, chmod(base, 0755));
    uid_t me = getuid();
    HvErr e = {0};
    snprintf(p, sizeof p, "%s/Makefile", cwd);         /* a file in the checkout */
    int safe = hv_check_trusted_path(p, me, &e) == 0;
    memset(&e, 0, sizeof e);

    snprintf(p, sizeof p, "%s/ok", base);
    mkdir(p, 0755);
    chmod(p, 0755);
    snprintf(p, sizeof p, "%s/ok/bin", base);
    mkfile(p, 0755);
    snprintf(q, sizeof q, "%s/okdir", base);           /* a link to a safe directory */
    ASSERT_EQ(0, symlink("ok", q));
    if (safe) {
        snprintf(p, sizeof p, "%s/ok/bin", base);
        EXPECT_EQ(0, hv_check_trusted_path(p, me, &e));
        snprintf(p, sizeof p, "%s/okdir/bin", base);
        EXPECT_EQ(0, hv_check_trusted_path(p, me, &e));
    } else {
        printf("# trusted: %s is not safe for this uid: refusals only\n", cwd);
    }

    /* The file itself group-writable. */
    snprintf(p, sizeof p, "%s/ok/gw", base);
    mkfile(p, 0775);
    memset(&e, 0, sizeof e);
    EXPECT_EQ(-1, hv_check_trusted_path(p, me, &e));
    EXPECT_STREQ("insecure_path", e.reason);

    /* A group-writable parent directory. */
    snprintf(p, sizeof p, "%s/gwdir", base);
    mkdir(p, 0775);
    chmod(p, 0775);
    snprintf(p, sizeof p, "%s/gwdir/bin", base);
    mkfile(p, 0755);
    memset(&e, 0, sizeof e);
    EXPECT_EQ(-1, hv_check_trusted_path(p, me, &e));
    EXPECT_STREQ("insecure_path", e.reason);
    if (safe) EXPECT_TRUE(strstr(e.detail, "gwdir is writable by group or others") != NULL);

    /* A safe path that is a link into that directory: refused after resolving. */
    snprintf(q, sizeof q, "%s/ok/via-link", base);
    snprintf(p, sizeof p, "%s/gwdir/bin", base);
    ASSERT_EQ(0, symlink(p, q));
    memset(&e, 0, sizeof e);
    EXPECT_EQ(-1, hv_check_trusted_path(q, me, &e));
    EXPECT_STREQ("insecure_path", e.reason);

    /* A world-writable sticky parent (/tmp) is no better. */
    char t[] = "/tmp/hvtrust.XXXXXX";
    ASSERT_TRUE(mkdtemp(t) != NULL);
    chmod(t, 0755);
    snprintf(p, sizeof p, "%s/bin", t);
    mkfile(p, 0755);
    memset(&e, 0, sizeof e);
    EXPECT_EQ(-1, hv_check_trusted_path(p, me, &e));
    EXPECT_STREQ("insecure_path", e.reason);
    unlink(p);
    rmdir(t);

    /* Not absolute; missing. */
    memset(&e, 0, sizeof e);
    EXPECT_EQ(-1, hv_check_trusted_path("relative/bin", me, &e));
    snprintf(p, sizeof p, "%s/ok/absent", base);
    memset(&e, 0, sizeof e);
    EXPECT_EQ(-1, hv_check_trusted_path(p, me, &e));
    if (safe) EXPECT_STREQ("missing_file", e.reason);   /* else an unsafe directory comes first */

    hv_rmtree(base);
}

/* ── hull-vm-jobs/1: canonical request form, limits ─────────────────────── */

static char *canon(const char *json, int *rc)
{
    SHArena *a = NULL;
    ShJsonValue *v = hv_json_parse(json, strlen(json), &a);
    HvJson j;
    hv_json_init(&j);
    *rc = v ? hv_json_write_canonical(&j.w, v) : -2;
    char *t = hv_json_take(&j);
    if (a) sh_arena_free(a);
    return t;
}

UTEST(jobs, canonical_form_sorts_keys_and_drops_whitespace)
{
    int rc;
    char *x = canon("{ \"op\" : \"o\", \"limits\": {\"wall_ms\": 1000, \"disk_mib\": 2},\n \"a\":[3, {\"z\":1,\"b\":true}] }", &rc);
    char *y = canon("{\"a\":[3,{\"b\":true,\"z\":1}],\"limits\":{\"disk_mib\":2,\"wall_ms\":1000},\"op\":\"o\"}", &rc);
    EXPECT_EQ(0, rc);
    EXPECT_STREQ("{\"a\":[3,{\"b\":true,\"z\":1}],\"limits\":{\"disk_mib\":2,\"wall_ms\":1000},\"op\":\"o\"}", x);
    EXPECT_STREQ(x, y);
    free(x);
    free(y);
    /* Array order is significant; a repeated key has no canonical form. */
    char *p = canon("[1,2]", &rc), *q = canon("[2,1]", &rc);
    EXPECT_STRNE(p, q);
    free(p);
    free(q);
    free(canon("{\"a\":1,\"a\":2}", &rc));
    EXPECT_EQ(-1, rc);
    free(canon("{\"x\":{\"k\":1,\"k\":1}}", &rc));
    EXPECT_EQ(-1, rc);
}

UTEST(jobs, limit_names_round_trip)
{
    for (int i = 0; i < HV_LIM_COUNT; i++) EXPECT_EQ(i, hv_limit_index(hv_limit_name(i)));
    EXPECT_EQ(-1, hv_limit_index("pids"));
    EXPECT_EQ(-1, hv_limit_index(NULL));
}

UTEST(jobs, enforcement_follows_the_host_facts)
{
    HvHostFacts none = {0}, kvm = {.guest_vm = 1, .vmm_caps = 1}, vz = {.guest_vm = 1, .vmm_caps = 0};
    /* The runner's own caps hold everywhere. */
    EXPECT_EQ(HV_ENF_HOST, hv_limit_enforcement(&none, HV_LIM_WALL_MS));
    EXPECT_EQ(HV_ENF_HOST, hv_limit_enforcement(&none, HV_LIM_STDOUT_BYTES));
    EXPECT_EQ(HV_ENF_HOST, hv_limit_enforcement(&none, HV_LIM_EXPORT_BYTES));
    /* No VM (the process backend): no guest size, no fixed drive, no guest. */
    EXPECT_EQ(HV_ENF_UNSUPPORTED, hv_limit_enforcement(&none, HV_LIM_MEM_MIB));
    EXPECT_EQ(HV_ENF_UNSUPPORTED, hv_limit_enforcement(&none, HV_LIM_DISK_MIB));
    EXPECT_EQ(HV_ENF_UNSUPPORTED, hv_limit_enforcement(&none, HV_LIM_GUEST_PIDS));
    EXPECT_EQ(HV_ENF_HOST, hv_limit_enforcement(&kvm, HV_LIM_VCPUS));
    EXPECT_EQ(HV_ENF_HOST, hv_limit_enforcement(&kvm, HV_LIM_VMM_MEMORY));
    /* Pids inside the guest are the guest's to enforce: never reported as host. */
    EXPECT_EQ(HV_ENF_GUEST, hv_limit_enforcement(&kvm, HV_LIM_GUEST_PIDS));
    /* macOS: the VMM helper is uncapped (D8). */
    EXPECT_EQ(HV_ENF_UNSUPPORTED, hv_limit_enforcement(&vz, HV_LIM_VMM_CPU));
    EXPECT_EQ(HV_ENF_HOST, hv_limit_enforcement(&vz, HV_LIM_MEM_MIB));
}

UTEST(jobs, admission_refuses_unenforceable_and_over_ceiling)
{
    HvHostFacts vz = {.guest_vm = 1, .vmm_caps = 0};
    HvLimitTable t;
    for (int i = 0; i < HV_LIM_VALUED; i++) {
        t.def[i] = 10;
        t.max[i] = 100;
    }
    int64_t req[HV_LIM_VALUED] = {0}, eff[HV_LIM_VALUED];
    int set[HV_LIM_VALUED] = {0}, man[HV_LIM_COUNT] = {0};
    HvErr e = {0};
    /* Defaults fill what is not asked for. */
    req[HV_LIM_WALL_MS] = 50;
    set[HV_LIM_WALL_MS] = 1;
    man[HV_LIM_WALL_MS] = man[HV_LIM_MEM_MIB] = 1;
    EXPECT_EQ(0, hv_admit_limits(&vz, &t, req, set, man, eff, &e));
    EXPECT_EQ(50, eff[HV_LIM_WALL_MS]);
    EXPECT_EQ(10, eff[HV_LIM_DISK_MIB]);
    /* A mandatory cap on the VMM helper, on a host that has none. */
    man[HV_LIM_VMM_CPU] = 1;
    EXPECT_EQ(-1, hv_admit_limits(&vz, &t, req, set, man, eff, &e));
    EXPECT_STREQ("limit_not_enforceable", e.reason);
    man[HV_LIM_VMM_CPU] = 0;
    /* Over the ceiling; and the ceiling itself is allowed. */
    memset(&e, 0, sizeof e);
    req[HV_LIM_DISK_MIB] = 101;
    set[HV_LIM_DISK_MIB] = 1;
    EXPECT_EQ(-1, hv_admit_limits(&vz, &t, req, set, man, eff, &e));
    EXPECT_STREQ("limit_over_ceiling", e.reason);
    req[HV_LIM_DISK_MIB] = 100;
    memset(&e, 0, sizeof e);
    EXPECT_EQ(0, hv_admit_limits(&vz, &t, req, set, man, eff, &e));
    EXPECT_EQ(100, eff[HV_LIM_DISK_MIB]);
}

/* The job guest's reading of its command line (guest/build/hull-vm-job.c):
 * the same code runs in the guest init and in the process backend. */
#include "../../guest/build/hull-vm-job.c"

UTEST(jobs, guest_spec_parses_only_the_profile_table)
{
    (void)hv_job_steps;            /* compiled in, exercised by the e2e suite */
    (void)hv_build_steps;
    HvJobSpec s;
    EXPECT_EQ(0, hvj_parse("init=/sbin/hull-vm-init hullvm.mode=job hullvm.job=test", &s));
    EXPECT_STREQ("test", s.sub);
    EXPECT_STREQ("", s.env[0]);
    EXPECT_EQ(0, hvj_parse("hullvm.job=build hullvm.env.LANG=C.UTF-8 hullvm.env.TZ=Europe/Budapest", &s));
    EXPECT_STREQ("build", s.sub);
    EXPECT_STREQ("C.UTF-8", s.env[0]);
    EXPECT_STREQ("Europe/Budapest", s.env[2]);
    EXPECT_EQ(-1, hvj_parse("hullvm.mode=job", &s));                         /* no program */
    EXPECT_EQ(-1, hvj_parse("hullvm.job=sh", &s));                           /* not in the table */
    EXPECT_EQ(-1, hvj_parse("hullvm.job=test hullvm.env.PATH=/tmp", &s));    /* key not allowed */
    EXPECT_EQ(-1, hvj_parse("hullvm.job=test hullvm.env.LANG=a;b", &s));     /* value charset */
    EXPECT_EQ(-1, hvj_parse("hullvm.job=test hullvm.env.LANG=C hullvm.env.LANG=D", &s));
    EXPECT_EQ(-1, hvj_parse("hullvm.job=test hullvm.env.TZ=0123456789012345678901234567890123", &s));
    EXPECT_EQ(-1, hvj_parse(NULL, &s));
}

/* A refusal leaves nothing a caller could take for a spec. */
static int spec_cleared(const HvJobSpec *s)
{
    return s->sub == NULL && !s->env[0][0] && !s->env[1][0] && !s->env[2][0];
}

/* One program: a second hullvm.job is refused, never resolved (the last one
 * used to win), and so is a repeated hullvm.env key. */
UTEST(jobs, guest_spec_refuses_duplicates)
{
    HvJobSpec s;
    EXPECT_EQ(-1, hvj_parse("hullvm.job=test hullvm.job=build", &s));
    EXPECT_TRUE(spec_cleared(&s));
    EXPECT_EQ(-1, hvj_parse("hullvm.job=build hullvm.job=build", &s));
    EXPECT_TRUE(spec_cleared(&s));
    EXPECT_EQ(-1, hvj_parse("hullvm.job=test hullvm.env.LANG=C hullvm.job=test", &s));
    EXPECT_TRUE(spec_cleared(&s));
    EXPECT_EQ(-1, hvj_parse("hullvm.job=test hullvm.job=sh", &s));
    EXPECT_TRUE(spec_cleared(&s));
    EXPECT_EQ(-1, hvj_parse("hullvm.job=test hullvm.env.LANG=C hullvm.env.LANG=D", &s));
    EXPECT_TRUE(spec_cleared(&s));
    EXPECT_EQ(-1, hvj_parse("hullvm.env.TZ=UTC hullvm.job=test hullvm.env.TZ=UTC", &s));
    EXPECT_TRUE(spec_cleared(&s));
    /* Every other refusal clears what was taken before it, too. */
    EXPECT_EQ(-1, hvj_parse("hullvm.job=test hullvm.env.LANG=C hullvm.env.TZ=a;b", &s));
    EXPECT_TRUE(spec_cleared(&s));
    EXPECT_EQ(-1, hvj_parse("hullvm.job=build hullvm.env.LANG=C hullvm.env.HOME=/", &s));
    EXPECT_TRUE(spec_cleared(&s));
    EXPECT_EQ(-1, hvj_parse("hullvm.job=build hullvm.env.LANG", &s));
    EXPECT_TRUE(spec_cleared(&s));
    EXPECT_EQ(-1, hvj_parse("hullvm.env.LANG=C", &s));                       /* no program */
    EXPECT_TRUE(spec_cleared(&s));
}

/* The acceptance decision on an snprintf result: an encoding or overflow
 * error (negative) and a truncation are both refused. A negative result is
 * not reachable natively here (it needs an output over INT_MAX bytes), so
 * the decision is tested on its own. */
UTEST(jobs, guest_snprintf_result_must_fit)
{
    EXPECT_EQ(0, hvj_fits(-1, 4096));
    EXPECT_EQ(0, hvj_fits(INT_MIN, 4096));
    EXPECT_EQ(0, hvj_fits(-1, (size_t)-1));       /* never compared as a huge size_t */
    EXPECT_EQ(1, hvj_fits(0, 1));
    EXPECT_EQ(1, hvj_fits(4095, 4096));
    EXPECT_EQ(0, hvj_fits(4096, 4096));
    EXPECT_EQ(0, hvj_fits(INT_MAX, 4096));
    EXPECT_EQ(0, hvj_fits(0, 0));
}

/* The copy of the line: exactly 4095 bytes are parsed, one more is refused. */
UTEST(jobs, guest_spec_line_exact_fit_and_overlong)
{
    static char line[4097];
    const char *job = "hullvm.job=test hullvm.env.TZ=UTC";
    size_t n = strlen(job);
    memset(line, ' ', sizeof line);
    memcpy(line, job, n);
    line[4095] = 0;                               /* 4095 bytes: fits */
    HvJobSpec s;
    EXPECT_EQ(0, hvj_parse(line, &s));
    EXPECT_STREQ("test", s.sub);
    EXPECT_STREQ("UTC", s.env[2]);
    line[4095] = ' ';
    line[4096] = 0;                               /* 4096 bytes: refused */
    EXPECT_EQ(-1, hvj_parse(line, &s));
    EXPECT_TRUE(spec_cleared(&s));
}

/* Every line the runner writes for a job (jobs.c, job_prep_done: the same
 * format, every program in the profile and every subset of its env keys,
 * with values up to the longest the runner allows), as each backend
 * delivers it, parses to exactly the job the runner asked for. The
 * preambles are copied from backend_fc.c (BOOT_ARGS, both architectures)
 * and backend_vz.c (VZ_BOOT_ARGS); the kernel ends /proc/cmdline with a
 * newline. The process backend passes guest_args unchanged (HV_JOB_ARGS). */
UTEST(jobs, guest_spec_parses_every_runner_line)
{
    static const char *const progs[2] = {"test", "build"};
    static const char *const keys[3] = {"LANG", "LC_ALL", "TZ"};
    static const char *const vals[3] = {"C.UTF-8", "abcdefghijklmnopqrstuvwxyz012345",
                                        "America/Argentina/Buenos_Aires"};
    static const char fc_x86[] = "console=ttyS0 reboot=k panic=1 pci=off quiet loglevel=3 root=/dev/vda ro "
                                 "rootfstype=ext4 random.trust_cpu=on hullvm.exit=reboot ";
    static const char *const pre[4] = {
        "",
        fc_x86,
        "console=ttyS0 panic=1 quiet loglevel=3 root=/dev/vda ro rootfstype=ext4 hullvm.exit=poweroff ",
        "console=hvc0 panic=1 quiet loglevel=3 root=/dev/vda ro rootfstype=ext4 hullvm.exit=poweroff ",
    };
    static const char *const post[2] = {"", "\n"};
    int lines = 0;
    for (int p = 0; p < 2; p++)
        for (int mask = 0; mask < 8; mask++) {
            HvJobSpec spec;
            char args[256];                       /* HvVmSpec.guest_args */
            int k = snprintf(args, sizeof args, "init=/sbin/hull-vm-init hullvm.mode=job hullvm.job=%s", progs[p]);
            for (int i = 0; i < 3; i++)
                if (mask & (1 << i))
                    k += snprintf(args + k, sizeof args - (size_t)k, " hullvm.env.%s=%s", keys[i], vals[i]);
            ASSERT_TRUE(k > 0 && (size_t)k < sizeof args);   /* the runner's fits check */
            for (int b = 0; b < 4; b++)
                for (int e = 0; e < 2; e++) {
                    char cmd[1024];
                    ASSERT_TRUE(hvj_fits(snprintf(cmd, sizeof cmd, "%s%s%s", pre[b], args, post[e]), sizeof cmd));
                    ASSERT_EQ(0, hvj_parse(cmd, &spec));
                    EXPECT_STREQ(progs[p], spec.sub);
                    for (int i = 0; i < 3; i++) EXPECT_STREQ(mask & (1 << i) ? vals[i] : "", spec.env[i]);
                    lines++;
                }
        }
    EXPECT_EQ(2 * 8 * 4 * 2, lines);
}

/* A pipe whose writer (a child) sends `data` in pieces of `piece` bytes,
 * pausing between them, so that reads come back short; then, after a pause,
 * `extra` more bytes; the writer closes last. */
static int slow_pipe(const char *data, size_t len, size_t piece, size_t extra, pid_t *pid)
{
    int p[2];
    if (pipe(p) != 0) return -1;
    *pid = fork();
    if (*pid < 0) return -1;
    if (*pid == 0) {
        close(p[0]);
        for (size_t off = 0; off < len;) {
            size_t m = len - off < piece ? len - off : piece;
            if (write(p[1], data + off, m) != (ssize_t)m) _exit(1);
            off += m;
            usleep(2000);
        }
        usleep(20000);                            /* the reader is full or waiting */
        for (size_t i = 0; i < extra; i++)
            if (write(p[1], "x", 1) != 1) _exit(1);
        usleep(20000);
        _exit(0);
    }
    close(p[1]);
    return p[0];
}

static int reap(pid_t pid)
{
    int st = 0;
    while (waitpid(pid, &st, 0) < 0)
        if (errno != EINTR) return -1;
    return WIFEXITED(st) ? WEXITSTATUS(st) : -1;
}

/* read_cmdline's read: to the end, never a short read taken as the end. */
UTEST(jobs, guest_read_all_exact_fit_overlong_short_reads)
{
    static char data[4097], buf[4096];
    for (size_t i = 0; i < sizeof data; i++) data[i] = (char)('a' + i % 26);
    pid_t pid;

    /* Exactly 4095 bytes in pieces of 100: all of them, complete. */
    int fd = slow_pipe(data, 4095, 100, 0, &pid);
    ASSERT_TRUE(fd >= 0);
    EXPECT_EQ(4095, (int)hvj_read_all(fd, buf, sizeof buf));
    EXPECT_EQ(0, memcmp(buf, data, 4095));
    EXPECT_EQ(0, buf[4095]);
    close(fd);
    EXPECT_EQ(0, reap(pid));

    /* 4095 bytes, then one more in a later write: refused, nothing kept. */
    fd = slow_pipe(data, 4095, 1000, 1, &pid);
    ASSERT_TRUE(fd >= 0);
    errno = 0;
    EXPECT_EQ(-1, (int)hvj_read_all(fd, buf, sizeof buf));
    EXPECT_EQ(E2BIG, errno);
    EXPECT_STREQ("", buf);
    close(fd);
    EXPECT_EQ(0, reap(pid));

    /* 4096 bytes in one write: refused. */
    fd = slow_pipe(data, 4096, 4096, 0, &pid);
    ASSERT_TRUE(fd >= 0);
    errno = 0;
    EXPECT_EQ(-1, (int)hvj_read_all(fd, buf, sizeof buf));
    EXPECT_EQ(E2BIG, errno);
    EXPECT_STREQ("", buf);
    close(fd);
    EXPECT_EQ(0, reap(pid));

    /* Short reads of one byte at a time: the whole line. */
    fd = slow_pipe("hullvm.job=test hullvm.env.TZ=UTC\n", 34, 1, 0, &pid);
    ASSERT_TRUE(fd >= 0);
    EXPECT_EQ(34, (int)hvj_read_all(fd, buf, sizeof buf));
    EXPECT_STREQ("hullvm.job=test hullvm.env.TZ=UTC\n", buf);
    close(fd);
    EXPECT_EQ(0, reap(pid));
    HvJobSpec s;
    EXPECT_EQ(0, hvj_parse(buf, &s));
    EXPECT_STREQ("UTC", s.env[2]);

    /* A small buffer: exact fit and one over, the same way. */
    char small[8];
    fd = slow_pipe("1234567", 7, 3, 0, &pid);
    ASSERT_TRUE(fd >= 0);
    EXPECT_EQ(7, (int)hvj_read_all(fd, small, sizeof small));
    EXPECT_STREQ("1234567", small);
    close(fd);
    EXPECT_EQ(0, reap(pid));
    fd = slow_pipe("12345678", 8, 3, 0, &pid);
    ASSERT_TRUE(fd >= 0);
    errno = 0;
    EXPECT_EQ(-1, (int)hvj_read_all(fd, small, sizeof small));
    EXPECT_EQ(E2BIG, errno);
    EXPECT_STREQ("", small);
    close(fd);
    EXPECT_EQ(0, reap(pid));

    /* Empty: a line of 0 bytes. */
    fd = slow_pipe("", 0, 1, 0, &pid);
    ASSERT_TRUE(fd >= 0);
    EXPECT_EQ(0, (int)hvj_read_all(fd, buf, sizeof buf));
    EXPECT_STREQ("", buf);
    close(fd);
    EXPECT_EQ(0, reap(pid));
}

/* A read that fails is a failure, with nothing kept and the read's errno. */
UTEST(jobs, guest_read_all_read_errors)
{
    char buf[64];
    memcpy(buf, "stale", 6);
    int fd = open("/dev/null", O_WRONLY | O_CLOEXEC);  /* not open for reading */
    ASSERT_TRUE(fd >= 0);
    errno = 0;
    EXPECT_EQ(-1, (int)hvj_read_all(fd, buf, sizeof buf));
    EXPECT_EQ(EBADF, errno);
    EXPECT_STREQ("", buf);
    close(fd);
    fd = open("/", O_RDONLY | O_CLOEXEC);               /* a directory */
    ASSERT_TRUE(fd >= 0);
    memcpy(buf, "stale", 6);
    errno = 0;
    EXPECT_EQ(-1, (int)hvj_read_all(fd, buf, sizeof buf));
    EXPECT_EQ(EISDIR, errno);
    EXPECT_STREQ("", buf);
    close(fd);
    errno = 0;
    EXPECT_EQ(-1, (int)hvj_read_all(-1, buf, sizeof buf));
    EXPECT_EQ(EBADF, errno);
    errno = 0;
    EXPECT_EQ(-1, (int)hvj_read_all(0, buf, 0));
    EXPECT_EQ(EINVAL, errno);
}

static volatile sig_atomic_t g_usr1;
static void on_usr1(int sig)
{
    (void)sig;
    g_usr1++;
}

/* A signal during the read (no SA_RESTART, as in PID 1) is retried, not
 * taken as a failure or the end. The writer signals the reader while it
 * waits on an empty pipe, and again mid-line; the handler must have run
 * twice and the whole line must come back. */
UTEST(jobs, guest_read_all_retries_eintr)
{
    struct sigaction sa, old;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = on_usr1;                      /* sa_flags 0: no SA_RESTART */
    ASSERT_EQ(0, sigaction(SIGUSR1, &sa, &old));
    g_usr1 = 0;
    int p[2];
    ASSERT_EQ(0, pipe(p));
    pid_t parent = getpid(), pid = fork();
    ASSERT_TRUE(pid >= 0);
    if (pid == 0) {
        close(p[0]);
        usleep(100000);                           /* the reader is blocked in read */
        kill(parent, SIGUSR1);
        usleep(50000);
        if (write(p[1], "hullvm.job=build", 16) != 16) _exit(1);
        usleep(50000);
        kill(parent, SIGUSR1);                    /* again, mid-line */
        usleep(50000);
        if (write(p[1], " hullvm.env.LANG=C\n", 19) != 19) _exit(1);
        _exit(0);
    }
    close(p[1]);
    char buf[128];
    EXPECT_EQ(35, (int)hvj_read_all(p[0], buf, sizeof buf));
    EXPECT_STREQ("hullvm.job=build hullvm.env.LANG=C\n", buf);
    EXPECT_EQ(2, (int)g_usr1);
    close(p[0]);
    EXPECT_EQ(0, reap(pid));
    sigaction(SIGUSR1, &old, NULL);
}

static int dial_refused(int port) { (void)port; errno = ECONNREFUSED; return -1; }
static int dial_ok(int port) { (void)port; return 7; }

/* Step "streams" says which stream did not connect, its errno and connect time. */
UTEST(jobs, guest_streams_failure_names_the_stream)
{
    HvjStream o = hvj_open(dial_refused, HVJ_STDOUT_PORT), e = hvj_open(dial_ok, HVJ_STDERR_PORT);
    EXPECT_EQ(-1, o.fd);
    EXPECT_EQ(ECONNREFUSED, o.err);
    EXPECT_TRUE(o.ms >= 0);
    EXPECT_EQ(7, e.fd);
    EXPECT_EQ(0, e.err);
    char dir[] = "/tmp/hv-jobstreams-XXXXXX";
    ASSERT_TRUE(mkdtemp(dir) != NULL);
    o.ms = 2001;
    e.ms = 3;
    EXPECT_EQ(1, hvj_failed_streams(dir, &o, &e));
    char path[200], buf[400] = {0};
    snprintf(path, sizeof path, "%s/result.json", dir);
    FILE *f = fopen(path, "r");
    ASSERT_TRUE(f != NULL);
    size_t n = fread(buf, 1, sizeof buf - 1, f);
    fclose(f);
    buf[n] = 0;
    char want[300];
    snprintf(want, sizeof want,
             "{\"status\":\"failed\",\"step\":\"streams\",\"stream\":\"stdout\",\"errno_stdout\":%d,"
             "\"errno_stderr\":0,\"connect_ms_stdout\":2001,\"connect_ms_stderr\":3}\n", ECONNREFUSED);
    EXPECT_STREQ(want, buf);
    unlink(path);
    rmdir(dir);
}

/* ── job output spools (spool.c) ── */

static int spool_client(const char *path)
{
    struct sockaddr_un a;
    memset(&a, 0, sizeof a);
    a.sun_family = AF_UNIX;
    snprintf(a.sun_path, sizeof a.sun_path, "%s", path);
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd >= 0 && connect(fd, (struct sockaddr *)&a, sizeof a) != 0) {
        close(fd);
        fd = -1;
    }
    return fd;
}

static int spool_overs;
static void spool_over(HvSpool *s, void *ud) { (void)s; (void)ud; spool_overs++; }

/* Writes n bytes into a fresh spool of cap bytes, ends the stream (closing it
 * if close_it), drains; returns the spool (the caller frees it). */
static HvSpool *spool_run(KlEventCtx *ev, const char *dir, uint64_t cap, size_t n, int chunks, int close_it,
                          int *client)
{
    char sock[200], file[200];
    snprintf(sock, sizeof sock, "%s/s.sock", dir);
    snprintf(file, sizeof file, "%s/out", dir);
    unlink(file);
    HvErr e = {0};
    int lfd = hv_listen_unix(sock, 0, 0, 0, &e);
    if (lfd < 0) return NULL;
    HvSpool *s = hv_spool_new(ev, file, cap, lfd, spool_over, NULL);
    int c = spool_client(sock);
    char buf[100];
    memset(buf, 'x', sizeof buf);
    size_t each = n / (size_t)chunks, sent = 0;
    for (int i = 0; i < chunks; i++) {
        size_t m = i == chunks - 1 ? n - sent : each;
        if (write(c, buf, m) != (ssize_t)m) break;
        sent += m;
    }
    if (close_it) close(c);
    else *client = c;
    hv_spool_drain(s);
    return s;
}

UTEST(evlog, dense_seqs_and_a_torn_tail)
{
    char dir[] = "/tmp/hv-evlog-XXXXXX";
    ASSERT_TRUE(mkdtemp(dir) != NULL);
    char path[200];
    snprintf(path, sizeof path, "%s/events", dir);
    HvEvLog l;
    ASSERT_EQ(0, hv_evlog_open(&l, path, 1));
    ASSERT_EQ(-1, hv_evlog_open(&(HvEvLog){0}, path, 1));          /* never an existing file */
    HvEvent st = {0, 5, 0, HV_EV_STATE, 2};
    HvEvent o1 = {0, 10, 100, HV_EV_OUTPUT, 0};
    HvEvent o2 = {100, 20, 50, HV_EV_OUTPUT, 0};
    HvEvent e1 = {0, 30, 7, HV_EV_OUTPUT, 1};
    ASSERT_EQ(0, hv_evlog_append(&l, &st));
    ASSERT_EQ(0, hv_evlog_append(&l, &o1));
    ASSERT_EQ(0, hv_evlog_append(&l, &o2));
    ASSERT_EQ(0, hv_evlog_append(&l, &e1));
    ASSERT_EQ(4u, l.n);
    ASSERT_EQ(150u, (unsigned)l.emitted[0]);
    ASSERT_EQ(7u, (unsigned)l.emitted[1]);
    HvEvent got;
    ASSERT_EQ(0, hv_evlog_get(&l, 3, &got));
    ASSERT_EQ(100u, (unsigned)got.offset);
    ASSERT_EQ(50u, got.len);
    ASSERT_EQ(20u, got.t_ms);
    ASSERT_EQ(HV_EV_OUTPUT, got.type);
    ASSERT_EQ(-1, hv_evlog_get(&l, 0, &got));
    ASSERT_EQ(-1, hv_evlog_get(&l, 5, &got));
    hv_evlog_close(&l);
    /* A crash mid-record: the tail goes, every seq before it stays. */
    int fd = open(path, O_WRONLY | O_APPEND);
    ASSERT_TRUE(fd >= 0);
    ASSERT_EQ(11, (int)write(fd, "torn-record", 11));
    close(fd);
    ASSERT_EQ(0, hv_evlog_open(&l, path, 0));
    ASSERT_EQ(4u, l.n);
    ASSERT_EQ(150u, (unsigned)l.emitted[0]);
    ASSERT_EQ(0, l.ended);
    HvEvent end = {0, 40, 0, HV_EV_END, 3};
    ASSERT_EQ(0, hv_evlog_append(&l, &end));
    ASSERT_EQ(5u, l.n);
    ASSERT_EQ(0, hv_evlog_get(&l, 5, &got));
    ASSERT_EQ(HV_EV_END, got.type);
    ASSERT_EQ(3, got.arg);
    ASSERT_EQ(-1, hv_evlog_append(&l, &o1));                       /* nothing after the end */
    hv_evlog_close(&l);
    struct stat sb;
    ASSERT_EQ(0, stat(path, &sb));
    ASSERT_EQ(5 * 32, (int)sb.st_size);
    ASSERT_EQ(0, hv_evlog_open(&l, path, 0));
    ASSERT_EQ(1, l.ended);
    hv_evlog_close(&l);
    unlink(path);
    rmdir(dir);
}

UTEST(spool, the_cap_is_exact)
{
    char dir[] = "/tmp/hv-spool-XXXXXX";
    ASSERT_TRUE(mkdtemp(dir) != NULL);
    KlEventCtx ev;
    KlAllocator al = kl_allocator_default();
    ASSERT_EQ(0, kl_event_ctx_init(&ev, &al));
    char file[200];
    snprintf(file, sizeof file, "%s/out", dir);
    struct stat sb;

    /* Exactly the cap, in pieces: all of it kept, not over. */
    spool_overs = 0;
    HvSpool *s = spool_run(&ev, dir, 64, 64, 3, 1, NULL);
    ASSERT_TRUE(s != NULL);
    EXPECT_EQ(64u, hv_spool_size(s));
    EXPECT_EQ(0u, hv_spool_truncated(s));
    EXPECT_EQ(0, hv_spool_over(s));
    EXPECT_EQ(1, hv_spool_ended(s));
    hv_spool_free(s);
    EXPECT_EQ(0, stat(file, &sb));
    EXPECT_EQ(64, (int)sb.st_size);
    EXPECT_EQ(0, spool_overs);

    /* One byte over: the cap kept, the byte not, over() once. */
    s = spool_run(&ev, dir, 64, 65, 2, 1, NULL);
    ASSERT_TRUE(s != NULL);
    EXPECT_EQ(64u, hv_spool_size(s));
    EXPECT_EQ(1u, hv_spool_truncated(s));
    EXPECT_EQ(1, hv_spool_over(s));
    hv_spool_free(s);
    EXPECT_EQ(0, stat(file, &sb));
    EXPECT_EQ(64, (int)sb.st_size);
    EXPECT_EQ(1, spool_overs);

    /* Far over, in many reads: still one over(), every dropped byte counted. */
    spool_overs = 0;
    s = spool_run(&ev, dir, 10, 1000, 10, 1, NULL);
    ASSERT_TRUE(s != NULL);
    EXPECT_EQ(10u, hv_spool_size(s));
    EXPECT_EQ(990u, hv_spool_truncated(s));
    EXPECT_EQ(1, spool_overs);
    hv_spool_free(s);

    /* A writer still connected: drain takes what is there and stops. */
    int c = -1;
    s = spool_run(&ev, dir, 64, 20, 1, 0, &c);
    ASSERT_TRUE(s != NULL);
    EXPECT_EQ(20u, hv_spool_size(s));
    EXPECT_EQ(1, hv_spool_ended(s));
    hv_spool_free(s);
    if (c >= 0) close(c);

    /* An existing file is never appended to or followed. */
    char sock[200];
    snprintf(sock, sizeof sock, "%s/s.sock", dir);
    HvErr e = {0};
    int lfd = hv_listen_unix(sock, 0, 0, 0, &e);
    EXPECT_TRUE(hv_spool_new(&ev, file, 64, lfd, NULL, NULL) == NULL);
    unlink(file);
    unlink(sock);
    kl_event_ctx_free(&ev);
    rmdir(dir);
}

UTEST(util, base64)
{
    char *b;
    b = hv_base64((const unsigned char *)"", 0);   EXPECT_STREQ("", b);         free(b);
    b = hv_base64((const unsigned char *)"f", 1);  EXPECT_STREQ("Zg==", b);     free(b);
    b = hv_base64((const unsigned char *)"fo", 2); EXPECT_STREQ("Zm8=", b);     free(b);
    b = hv_base64((const unsigned char *)"foo", 3); EXPECT_STREQ("Zm9v", b);    free(b);
    b = hv_base64((const unsigned char *)"foobar", 6); EXPECT_STREQ("Zm9vYmFy", b); free(b);
    b = hv_base64((const unsigned char *)"\xff\x00\xfe", 3); EXPECT_STREQ("/wD+", b); free(b);
}

/* The raw ext4 extractor (disk_ext4.c) on a real image, when e2fsprogs is
 * here (HV_TEST_E2FS, or /usr/sbin, or Homebrew's): plain files out by
 * inode, a quoted name, absent skipped, a link (last or on the way), a
 * directory, a device and a FIFO refused, a cap met before any byte, and the
 * drive back in the jail for the next extraction. */
static int e2fs_dir(char *out, size_t n)
{
    const char *env = getenv("HV_TEST_E2FS");
    const char *dirs[] = {env ? env : "", "/usr/sbin", "/sbin", "/opt/homebrew/opt/e2fsprogs/sbin",
                          "/usr/local/opt/e2fsprogs/sbin"};
    for (size_t i = 0; i < sizeof dirs / sizeof dirs[0]; i++) {
        char p[600];
        snprintf(p, sizeof p, "%s/debugfs", dirs[i]);
        if (dirs[i][0] && access(p, X_OK) == 0) {
            snprintf(p, sizeof p, "%s/mkfs.ext4", dirs[i]);
            if (access(p, X_OK) == 0) {
                snprintf(out, n, "%s", dirs[i]);
                return 0;
            }
        }
    }
    return -1;
}

static void put_file(const char *path, const char *text)
{
    FILE *f = fopen(path, "w");
    if (f) {
        fputs(text, f);
        fclose(f);
    }
}

static int x4(HvConfig *c, HvVm *vm, const char *scratch, const char *gp, uint64_t cap,
              const char *dest, HvErr *e)
{
    const char *gps[1] = {gp}, *names[1] = {"got"};
    uint64_t caps[1] = {cap};
    uid_t u;
    gid_t g;
    hv_rmtree(dest);
    hv_err_clear(e);
    return hv_ext4_disk_extract(c, vm, "out", scratch, gps, names, caps, 1, dest, &u, &g, e);
}

/* Every drive is made without a journal: the guest powers off without
 * unmounting, and debugfs does not replay a journal (s_feature_compat,
 * COMPAT_HAS_JOURNAL 0x4, in the superblock at 1024). */
UTEST(ext4, drives_have_no_journal)
{
    static HvConfig c;
    char e2[512];
    if (e2fs_dir(e2, sizeof e2) != 0) {
        printf("  (skipped: no e2fsprogs)\n");
        return;
    }
    memset(&c, 0, sizeof c);
    snprintf(c.vm.mkfs, sizeof c.vm.mkfs, "%s/mkfs.ext4", e2);
    char base[] = "/tmp/hv-nj-XXXXXX";
    ASSERT_TRUE(mkdtemp(base) != NULL);
    char ob[600], img[700];
    snprintf(ob, sizeof ob, "%s/out", base);
    HvErr e = {0};
    ASSERT_EQ(0, hv_ext4_drive_from_tree(&c, NULL, ob, "out", 0, 64, getuid(), img, sizeof img, &e));
    int fd = open(img, O_RDONLY);
    ASSERT_TRUE(fd >= 0);
    unsigned char sb[1024];
    ASSERT_EQ(1024, (int)pread(fd, sb, sizeof sb, 1024));
    close(fd);
    ASSERT_EQ(0x53, sb[56]);                       /* s_magic 0xEF53, little-endian */
    ASSERT_EQ(0xEF, sb[57]);
    uint32_t compat = (uint32_t)sb[92] | (uint32_t)sb[93] << 8 | (uint32_t)sb[94] << 16 | (uint32_t)sb[95] << 24;
    ASSERT_EQ(0u, compat & 0x4u);
    hv_rmtree(base);
}

UTEST(ext4, extract_refuses_links_dirs_and_devices)
{
    static HvConfig c;
    static HvVm vm;
    char e2[512];
    if (e2fs_dir(e2, sizeof e2) != 0) {
        printf("  (skipped: no e2fsprogs)\n");
        return;
    }
    memset(&c, 0, sizeof c);
    memset(&vm, 0, sizeof vm);
    snprintf(c.vm.isolation, sizeof c.vm.isolation, "none");
    snprintf(c.vm.mkfs, sizeof c.vm.mkfs, "%s/mkfs.ext4", e2);
    snprintf(c.vm.debugfs, sizeof c.vm.debugfs, "%s/debugfs", e2);
    char base[] = "/tmp/hv-x4-XXXXXX";
    ASSERT_TRUE(mkdtemp(base) != NULL);
    char tree[600], p[700], img[700], dest[700], cmds[700];
    snprintf(tree, sizeof tree, "%s/tree", base);
    snprintf(vm.be.root, sizeof vm.be.root, "%s/jail", base);
    snprintf(dest, sizeof dest, "%s/dest", base);
    snprintf(p, sizeof p, "%s/work/d", tree);
    ASSERT_EQ(0, hv_mkdirs(p, 0755));
    ASSERT_EQ(0, hv_mkdirs(vm.be.root, 0755));
    snprintf(p, sizeof p, "%s/work/f", tree);
    put_file(p, "hello");
    snprintf(p, sizeof p, "%s/work/sp \"q\" x", tree);
    put_file(p, "quoted");
    snprintf(p, sizeof p, "%s/work/d/g", tree);
    put_file(p, "inner");
    snprintf(p, sizeof p, "%s/work/l", tree);
    ASSERT_EQ(0, symlink("f", p));
    snprintf(p, sizeof p, "%s/work/ld", tree);
    ASSERT_EQ(0, symlink("d", p));
    HvErr e = {0};
    snprintf(p, sizeof p, "%s/jail/out", base);
    char ipath[700];
    ASSERT_EQ(0, hv_ext4_drive_from_tree(&c, tree, p, "out", 0, 8, getuid(), ipath, sizeof ipath, &e));
    /* Devices and a FIFO, which mkfs -d cannot make unprivileged. */
    snprintf(cmds, sizeof cmds, "%s/cmds", base);
    put_file(cmds, "cd /work\nmknod cdev c 1 3\nmknod bdev b 7 0\nmknod fifo p\n");
    {
        const char *argv[] = {c.vm.debugfs, "-w", "-f", cmds, ipath, NULL};
        HvSpawn s = {.argv = argv, .timeout_s = 60, .out_max = 4096, .stdout_fd = -1};
        int st = 0;
        char *o = NULL;
        size_t on = 0;
        ASSERT_EQ(0, hv_run(&s, &st, &o, &on));
        free(o);
        ASSERT_TRUE(WIFEXITED(st) && WEXITSTATUS(st) == 0);
    }
    char got[800], buf[64];
    snprintf(got, sizeof got, "%s/got", dest);
    snprintf(img, sizeof img, "%s/out.ext4", base);
    struct {
        const char *gp;
        uint64_t cap;
        const char *reason;     /* NULL: extracted (want) or absent (want NULL) */
        const char *want;
    } cases[] = {
        {"/work/f", 1024, NULL, "hello"},
        {"/work/sp \"q\" x", 1024, NULL, "quoted"},
        {"/work/d/g", 1024, NULL, "inner"},
        {"/work/nope", 1024, NULL, NULL},
        {"/work/nope/deeper", 1024, NULL, NULL},
        {"/work/f", 5, NULL, "hello"},
        {"/work/f", 4, "extract_over_cap", NULL},
        {"/work/f", 0, "extract_over_cap", NULL},
        {"/work/l", 1024, "extract_not_file", NULL},
        {"/work/ld/g", 1024, "extract_not_file", NULL},
        {"/work/d", 1024, "extract_not_file", NULL},
        {"/work/f/x", 1024, "extract_not_file", NULL},
        {"/work/cdev", 1024, "extract_not_file", NULL},
        {"/work/bdev", 1024, "extract_not_file", NULL},
        {"/work/fifo", 1024, "extract_not_file", NULL},
        {"/work/../work/f", 1024, "disk_extract", NULL},
        {"/work/./f", 1024, "disk_extract", NULL},
        {"work/f", 1024, "disk_extract", NULL},
        {"/work/f\nstat /", 1024, "disk_extract", NULL},
    };
    for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++) {
        int rc = x4(&c, &vm, base, cases[i].gp, cases[i].cap, dest, &e);
        if (cases[i].reason) {
            EXPECT_EQ(-1, rc);
            EXPECT_STREQ(cases[i].reason, e.reason);
            if (rc != -1 || strcmp(cases[i].reason, e.reason)) printf("  case %zu: %s\n", i, cases[i].gp);
        } else {
            EXPECT_EQ(0, rc);
            if (rc != 0) printf("  case %zu: %s: %s\n", i, cases[i].gp, e.detail);
            FILE *f = fopen(got, "r");
            if (!cases[i].want) {
                EXPECT_TRUE(f == NULL);
            } else {
                EXPECT_TRUE(f != NULL);
                size_t n = f ? fread(buf, 1, sizeof buf - 1, f) : 0;
                buf[n] = 0;
                EXPECT_STREQ(cases[i].want, buf);
            }
            if (f) fclose(f);
        }
        /* Back in the jail every time, never left in the scratch directory. */
        EXPECT_EQ(0, access(ipath, F_OK));
        EXPECT_NE(0, access(img, F_OK));
    }
    hv_err_clear(&e);
    hv_rmtree(base);
}

/* ── image_pin.c ────────────────────────────────────────────────────────── */

static void pin_write(const char *p, const char *d)
{
    FILE *f = fopen(p, "w");
    if (f) {
        fputs(d, f);
        fclose(f);
    }
}

UTEST(image_pin, match_mismatch_replace_and_rewrite)
{
    char dir[] = "/tmp/hv-pin-XXXXXX";
    ASSERT_TRUE(mkdtemp(dir) != NULL);
    char img[200], other[200], want[65], bad[65], got[65];
    snprintf(img, sizeof img, "%s/build-rootfs.ext4", dir);
    snprintf(other, sizeof other, "%s/other", dir);
    pin_write(img, "the pinned image");
    ASSERT_EQ(0, hv_sha256_buf("the pinned image", 16, want));
    ASSERT_EQ(0, hv_sha256_buf("the pinned imagE", 16, bad));
    HvErr e = {0};

    /* Matches; a second check with nothing changed does not hash again. */
    HvImagePin *p = hv_image_pin_new(img, want);
    ASSERT_EQ(0, hv_image_pin_check(p, got, &e));
    ASSERT_STREQ(want, got);
    ASSERT_EQ(0, hv_image_pin_check(p, got, &e));
    ASSERT_EQ(1u, hv_image_pin_hashes(p));

    /* Replaced by another file (a new inode): hashed again, refused. */
    pin_write(other, "the pinned imagE");
    ASSERT_EQ(0, rename(other, img));
    ASSERT_EQ(-1, hv_image_pin_check(p, got, &e));
    ASSERT_STREQ("image_mismatch", e.reason);
    ASSERT_STREQ(bad, got);
    hv_err_clear(&e);
    /* The mismatch stays one while the file is unchanged. */
    ASSERT_EQ(-1, hv_image_pin_check(p, got, &e));
    ASSERT_EQ(2u, hv_image_pin_hashes(p));
    hv_err_clear(&e);

    /* A hard link made and removed (each VM's prepare and removal does
     * this): the same file, not hashed again. */
    char lnk[200];
    snprintf(lnk, sizeof lnk, "%s/vm-root-link", dir);
    ASSERT_EQ(0, link(img, lnk));
    ASSERT_EQ(-1, hv_image_pin_check(p, got, &e));
    ASSERT_EQ(0, unlink(lnk));
    ASSERT_EQ(-1, hv_image_pin_check(p, got, &e));
    ASSERT_EQ(2u, hv_image_pin_hashes(p));
    hv_err_clear(&e);

    /* Rewritten in place (same size, so only the mtime tells): hashed
     * again, and matches again. File timestamps are coarse on Linux (a few
     * ms): wait past one tick first. */
    usleep(50000);
    int fd = open(img, O_WRONLY | O_TRUNC);
    ASSERT_TRUE(fd >= 0);
    ASSERT_EQ(16, (int)write(fd, "the pinned image", 16));
    close(fd);
    ASSERT_EQ(0, hv_image_pin_check(p, got, &e));
    ASSERT_EQ(3u, hv_image_pin_hashes(p));
    ASSERT_EQ(0, link(img, lnk));
    ASSERT_EQ(0, hv_image_pin_check(p, got, &e));
    ASSERT_EQ(0, unlink(lnk));
    ASSERT_EQ(0, hv_image_pin_check(p, got, &e));
    ASSERT_EQ(3u, hv_image_pin_hashes(p));

    /* A link or a missing file: unreadable, never followed. */
    ASSERT_EQ(0, rename(img, other));
    ASSERT_EQ(0, symlink(other, img));
    ASSERT_EQ(-1, hv_image_pin_check(p, got, &e));
    ASSERT_STREQ("image_unreadable", e.reason);
    hv_err_clear(&e);
    unlink(img);
    ASSERT_EQ(-1, hv_image_pin_check(p, got, &e));
    ASSERT_STREQ("image_unreadable", e.reason);
    hv_err_clear(&e);
    hv_image_pin_free(p);

    /* Unpinned: any plain file passes, with its digest. */
    p = hv_image_pin_new(other, "");
    ASSERT_EQ(0, hv_image_pin_check(p, got, &e));
    ASSERT_STREQ(want, got);
    hv_image_pin_free(p);
    hv_rmtree(dir);
}

/* ── op_lifecycle.c (#76) ───────────────────────────────────────────────── */

UTEST(op_lifecycle, verb_classification_and_quota_bounds)
{
    ASSERT_EQ((int)HV_OP_INPUT, (int)hv_op_kind("POST /v1/inputs"));
    ASSERT_EQ((int)HV_OP_JOB, (int)hv_op_kind("POST /v1/jobs"));
    ASSERT_EQ((int)HV_OP_CANCEL, (int)hv_op_kind("POST /v1/jobs/j-a1b2c3/cancel"));
    ASSERT_EQ((int)HV_OP_DELETE, (int)hv_op_kind("DELETE /v1/jobs/j-a1b2c3"));
    ASSERT_EQ((int)HV_OP_UNKNOWN, (int)hv_op_kind("DELETE /v1/jobs/"));
    ASSERT_EQ((int)HV_OP_UNKNOWN, (int)hv_op_kind("POST /v1/jobs//cancel"));
    ASSERT_EQ((int)HV_OP_UNKNOWN, (int)hv_op_kind("POST /v1/jobs/j-1/other"));
    ASSERT_EQ((int)HV_OP_UNKNOWN, (int)hv_op_kind(NULL));

    /* Per-job retirement obligations. */
    ASSERT_EQ(2, hv_op_job_obligation(0, 0, 0, 0)); /* active, uncancelled, uncleaned */
    ASSERT_EQ(1, hv_op_job_obligation(0, 1, 0, 0)); /* active, cancel already requested */
    ASSERT_EQ(1, hv_op_job_obligation(1, 0, 0, 0)); /* terminal, uncleaned */
    ASSERT_EQ(0, hv_op_job_obligation(1, 0, 1, 0)); /* cleaned */
    ASSERT_EQ(0, hv_op_job_obligation(0, 0, 0, 1)); /* delete already in flight */

    /* Below obligation-aware headroom: normal admission. */
    ASSERT_EQ((int)HV_OP_QUOTA_ALLOW, (int)hv_op_quota_decide(HV_OP_INPUT, 5, 2, 8, 0));
    ASSERT_EQ((int)HV_OP_QUOTA_ALLOW, (int)hv_op_quota_decide(HV_OP_JOB, 3, 2, 8, 0));
    ASSERT_EQ((int)HV_OP_QUOTA_DENY_ADMIT, (int)hv_op_quota_decide(HV_OP_JOB, 4, 2, 8, 0));

    /* Worst-case multi-job saturation under OPS_PER_USER = 1024:
     * 1 input + 511 uncleaned terminal jobs => ops=512, obligations=511, headroom=1.
     * Another job (cost 3) is refused, and all 511 distinct DELETEs succeed. */
    int ops = 512, obl = 511;
    ASSERT_EQ((int)HV_OP_QUOTA_DENY_ADMIT, (int)hv_op_quota_decide(HV_OP_JOB, ops, obl, 1024, 0));
    /* Fill the last 1 free headroom slot with an input: ops=513, obl=511, headroom=0. */
    ASSERT_EQ((int)HV_OP_QUOTA_ALLOW, (int)hv_op_quota_decide(HV_OP_INPUT, ops, obl, 1024, 0));
    ops++;
    ASSERT_EQ((int)HV_OP_QUOTA_DENY_ADMIT, (int)hv_op_quota_decide(HV_OP_INPUT, ops, obl, 1024, 0));
    ASSERT_EQ((int)HV_OP_QUOTA_DENY_RESERVE, (int)hv_op_quota_decide(HV_OP_DELETE, ops, obl, 1024, 0));
    for (int i = 0; i < 511; i++) {
        ASSERT_EQ((int)HV_OP_QUOTA_ALLOW_RESERVE, (int)hv_op_quota_decide(HV_OP_DELETE, ops, obl, 1024, 1));
        ops++;
        obl--;
        ASSERT_LE(ops + obl, 1024);
    }
    ASSERT_EQ(1024, ops);
    ASSERT_EQ(0, obl);
    /* Hard ceiling 1024: no unlimited exemption for any verb. */
    ASSERT_EQ((int)HV_OP_QUOTA_DENY_HARD, (int)hv_op_quota_decide(HV_OP_INPUT, 1024, 0, 1024, 1));
    ASSERT_EQ((int)HV_OP_QUOTA_DENY_HARD, (int)hv_op_quota_decide(HV_OP_DELETE, 1024, 0, 1024, 1));
    ASSERT_EQ((int)HV_OP_QUOTA_DENY_HARD, (int)hv_op_quota_decide(HV_OP_CANCEL, 1024, 0, 1024, 1));
}

UTEST(op_lifecycle, done_cleaned_and_gc_boundaries)
{
    const int64_t t0 = 1700000000000LL;
    const int64_t keep = HV_OP_RECORD_KEEP_MS;

    /* Never set cleaned prematurely for active resources. */
    ASSERT_EQ(0LL, hv_op_done_cleaned_at_ms(HV_OP_INPUT, t0, 1));
    ASSERT_EQ(0LL, hv_op_done_cleaned_at_ms(HV_OP_JOB, t0, 1));
    ASSERT_EQ(0LL, hv_op_done_cleaned_at_ms(HV_OP_CANCEL, t0, 0));
    ASSERT_EQ(0LL, hv_op_done_cleaned_at_ms(HV_OP_DELETE, t0, 0));
    ASSERT_EQ(0LL, hv_op_done_cleaned_at_ms(HV_OP_DELETE, 0, 1));

    /* Set at completion when job is already cleaned. */
    ASSERT_EQ(t0, hv_op_done_cleaned_at_ms(HV_OP_DELETE, t0, 1));
    ASSERT_EQ(t0, hv_op_done_cleaned_at_ms(HV_OP_CANCEL, t0, 1));

    /* Exact GC boundaries: retained through keep_ms, expired at keep_ms + 1. */
    ASSERT_EQ(0, hv_op_gc_expired(HV_OP_ST_PENDING, t0, t0, t0 + keep + 10000, keep));
    ASSERT_EQ(0, hv_op_gc_expired(HV_OP_ST_DONE, t0, 0, t0 + keep + 10000, keep));
    ASSERT_EQ(0, hv_op_gc_expired(HV_OP_ST_DONE, t0, t0, t0 + keep, keep));
    ASSERT_EQ(1, hv_op_gc_expired(HV_OP_ST_DONE, t0, t0, t0 + keep + 1, keep));
    ASSERT_EQ(0, hv_op_gc_expired(HV_OP_ST_DONE, t0, t0, t0 - 1000, keep));
    ASSERT_EQ(0, hv_op_gc_expired(HV_OP_ST_FAILED, t0, 0, t0 + keep, keep));
    ASSERT_EQ(1, hv_op_gc_expired(HV_OP_ST_FAILED, t0, 0, t0 + keep + 1, keep));
}

UTEST(op_lifecycle, historical_reconciliation_and_idempotence)
{
    const int64_t t_fin = 1700000000000LL;
    const int64_t t_cln = 1700000060000LL;
    const int64_t now   = 1700100000000LL;
    int64_t out = -1;

    /* Historical leaked DELETE with durable 200 receipt + finished_ms: uses finished_ms. */
    ASSERT_EQ((int)HV_OP_RECONCILE_SET_CLEANED,
              (int)hv_op_reconcile(HV_OP_DELETE, HV_OP_ST_DONE, 0, 1, t_fin, 0, 0, 0, 0, now, &out));
    ASSERT_EQ(t_fin, out);
    /* Re-running after applying is strictly idempotent. */
    ASSERT_EQ((int)HV_OP_RECONCILE_NONE,
              (int)hv_op_reconcile(HV_OP_DELETE, HV_OP_ST_DONE, 0, 1, t_fin, out, 0, 0, 0, now + 5000, &out));

    /* Historical leaked DELETE missing 200 receipt OR missing finished_ms: conservative now_ms. */
    ASSERT_EQ((int)HV_OP_RECONCILE_SET_CLEANED,
              (int)hv_op_reconcile(HV_OP_DELETE, HV_OP_ST_DONE, 0, 0, t_fin, 0, 0, 0, 0, now, &out));
    ASSERT_EQ(now, out);
    ASSERT_EQ((int)HV_OP_RECONCILE_SET_CLEANED,
              (int)hv_op_reconcile(HV_OP_DELETE, HV_OP_ST_DONE, 0, 1, 0, 0, 0, 0, 0, now, &out));
    ASSERT_EQ(now, out);

    /* Historical leaked DELETE with uncleaned job present: never premature. */
    ASSERT_EQ((int)HV_OP_RECONCILE_NONE,
              (int)hv_op_reconcile(HV_OP_DELETE, HV_OP_ST_DONE, 0, 1, t_fin, 0, 1, 0, 0, now, &out));

    /* Historical leaked CANCEL with uncleaned job: never premature. */
    ASSERT_EQ((int)HV_OP_RECONCILE_NONE,
              (int)hv_op_reconcile(HV_OP_CANCEL, HV_OP_ST_DONE, 0, 0, t_fin, 0, 1, 0, 0, now, &out));

    /* Historical leaked CANCEL with cleaned job: uses max(finished, job_cleaned_at). */
    ASSERT_EQ((int)HV_OP_RECONCILE_SET_CLEANED,
              (int)hv_op_reconcile(HV_OP_CANCEL, HV_OP_ST_DONE, 0, 0, t_fin, 0, 1, 1, t_cln, now, &out));
    ASSERT_EQ(t_cln, out);
    ASSERT_EQ((int)HV_OP_RECONCILE_NONE,
              (int)hv_op_reconcile(HV_OP_CANCEL, HV_OP_ST_DONE, 0, 0, t_fin, out, 1, 1, t_cln, now, &out));

    /* Historical leaked CANCEL with missing job: conservative now_ms (does not fabricate). */
    ASSERT_EQ((int)HV_OP_RECONCILE_SET_CLEANED,
              (int)hv_op_reconcile(HV_OP_CANCEL, HV_OP_ST_DONE, 0, 0, t_fin, 0, 0, 0, 0, now, &out));
    ASSERT_EQ(now, out);

    /* Historical POST /v1/jobs: crash between job_clean and op_write copies j->cleanup + j->cleaned_at. */
    ASSERT_EQ((int)HV_OP_RECONCILE_COPY_JOB_CLEANUP,
              (int)hv_op_reconcile(HV_OP_JOB, HV_OP_ST_DONE, 0, 0, t_fin, 0, 1, 1, t_cln, now, &out));
    ASSERT_EQ(t_cln, out);
    ASSERT_EQ((int)HV_OP_RECONCILE_NONE,
              (int)hv_op_reconcile(HV_OP_JOB, HV_OP_ST_DONE, 1, 0, t_fin, out, 1, 1, t_cln, now, &out));
    /* POST /v1/jobs with uncleaned job: untouched. */
    ASSERT_EQ((int)HV_OP_RECONCILE_NONE,
              (int)hv_op_reconcile(HV_OP_JOB, HV_OP_ST_DONE, 0, 0, t_fin, 0, 1, 0, 0, now, &out));
    /* POST /v1/jobs orphaned (missing job): conservative now_ms. */
    ASSERT_EQ((int)HV_OP_RECONCILE_ORPHAN_JOB,
              (int)hv_op_reconcile(HV_OP_JOB, HV_OP_ST_DONE, 0, 0, t_fin, 0, 0, 0, 0, now, &out));
    ASSERT_EQ(now, out);

    /* Historical POST /v1/inputs: runner_restarted if uncleaned, idempotent afterwards. */
    ASSERT_EQ((int)HV_OP_RECONCILE_RESTART_INPUT,
              (int)hv_op_reconcile(HV_OP_INPUT, HV_OP_ST_DONE, 0, 0, t_fin, 0, 0, 0, 0, now, &out));
    ASSERT_EQ(now, out);
    ASSERT_EQ((int)HV_OP_RECONCILE_NONE,
              (int)hv_op_reconcile(HV_OP_INPUT, HV_OP_ST_DONE, 1, 0, t_fin, out, 0, 0, 0, now, &out));

    /* OP_FAILED with missing finished_ms: conservative now_ms; valid finished_ms: no-op. */
    ASSERT_EQ((int)HV_OP_RECONCILE_SET_FINISHED,
              (int)hv_op_reconcile(HV_OP_INPUT, HV_OP_ST_FAILED, 0, 0, 0, 0, 0, 0, 0, now, &out));
    ASSERT_EQ(now, out);
    ASSERT_EQ((int)HV_OP_RECONCILE_NONE,
              (int)hv_op_reconcile(HV_OP_INPUT, HV_OP_ST_FAILED, 0, 0, out, 0, 0, 0, 0, now, &out));
}

UTEST(op_lifecycle, bounded_records_over_repeated_job_lifecycles)
{
    /* Simulate 500 complete input -> job -> cancel -> delete lifecycles under a
     * tight reduced quota (ops_limit = 16) with obligation-aware admission and
     * controllable clock: ops + obligations <= limit holds at every step and
     * drops to 0 at quiescence with zero leaked records. */
    struct {
        int active;
        HvOpKind kind;
        HvOpState state;
        int64_t finished_ms;
        int64_t cleaned_ms;
    } ops[16];
    memset(ops, 0, sizeof ops);
    const int limit = 16;
    const int64_t keep = HV_OP_RECORD_KEEP_MS;
    int64_t clock_ms = 1700000000000LL;
    int count = 0;

    for (int cycle = 0; cycle < 500; cycle++) {
        if (count + 4 > limit) {
            clock_ms += keep + 1000LL;
            for (int i = 0; i < limit; i++) {
                if (ops[i].active &&
                    hv_op_gc_expired(ops[i].state, ops[i].finished_ms, ops[i].cleaned_ms, clock_ms, keep)) {
                    ops[i].active = 0;
                    count--;
                }
            }
        }
        int idx[4] = {-1, -1, -1, -1};
        int obl = 0;
        HvOpKind kinds[4] = {HV_OP_INPUT, HV_OP_JOB, HV_OP_CANCEL, HV_OP_DELETE};
        for (int k = 0; k < 4; k++) {
            int retirable = (kinds[k] == HV_OP_CANCEL || kinds[k] == HV_OP_DELETE);
            HvOpQuotaDecision d = hv_op_quota_decide(kinds[k], count, obl, limit, retirable);
            ASSERT_TRUE(d == HV_OP_QUOTA_ALLOW || d == HV_OP_QUOTA_ALLOW_RESERVE);
            for (int i = 0; i < limit; i++) {
                if (!ops[i].active) { idx[k] = i; break; }
            }
            ASSERT_TRUE(idx[k] >= 0);
            clock_ms += 1000;
            ops[idx[k]].active = 1;
            ops[idx[k]].kind = kinds[k];
            ops[idx[k]].state = HV_OP_ST_DONE;
            ops[idx[k]].finished_ms = clock_ms;
            ops[idx[k]].cleaned_ms = hv_op_done_cleaned_at_ms(kinds[k], clock_ms, kinds[k] == HV_OP_DELETE);
            count++;
            if (kinds[k] == HV_OP_JOB) obl += 2;
            else if (kinds[k] == HV_OP_CANCEL) obl -= 1;
            else if (kinds[k] == HV_OP_DELETE) obl -= 1;
            ASSERT_LE(count + obl, limit);
        }
        ASSERT_EQ(0LL, ops[idx[2]].cleaned_ms);
        ASSERT_EQ(ops[idx[3]].finished_ms, ops[idx[3]].cleaned_ms);
        ops[idx[1]].cleaned_ms = clock_ms;
        ops[idx[2]].cleaned_ms = clock_ms;
        ops[idx[0]].cleaned_ms = clock_ms + 3600000LL;
    }

    clock_ms += 3600000LL + keep + 1000LL;
    for (int i = 0; i < limit; i++) {
        if (ops[i].active &&
            hv_op_gc_expired(ops[i].state, ops[i].finished_ms, ops[i].cleaned_ms, clock_ms, keep)) {
            ops[i].active = 0;
            count--;
        }
    }
    ASSERT_EQ(0, count);
}

UTEST_MAIN();
