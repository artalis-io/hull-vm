/*
 * policy.c - the signed Hull manifest x local policy -> permissions, effective
 * policy, problems, policy digest; and the run-time grant check.
 *
 * Mapping (docs/permissions.md; no manifest schema extension is needed):
 *   modules contain hull/http-server         HTTP workload (the only kind today)
 *   hosts                                    HTTPS origins https://<name>:443 the
 *                                            app may be GRANTED at run time
 *   fs.read admitting input/                 the user-selected input file
 *   other fs.read / fs.write, state          the guest's own data volume
 *   env, secrets                             denied: no host environment
 *   ssh, net.connect, databases.dynamic,
 *   kv.dynamic, network database DSNs        denied: no route but brokered HTTPS
 *   gpu                                      denied: no device
 *   exec, http.unix_sockets / unixSockets,
 *   net.unix_socket                          guest-only
 *
 * Every JSON fragment here is written in a fixed order by this code, so the
 * policy digest is deterministic without a generic canonicaliser.
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#include "hv.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int hv_valid_hostname(const char *h)
{
    size_t n = h ? strlen(h) : 0;
    if (n == 0 || n > 253) return 0;
    size_t label = 0;
    for (size_t i = 0; i < n; i++) {
        char ch = h[i];
        if (ch == '.') {
            if (label == 0 || h[i - 1] == '-') return 0;
            label = 0;
            continue;
        }
        if (!(islower((unsigned char)ch) || isdigit((unsigned char)ch) || ch == '-')) return 0;
        if (label == 0 && ch == '-') return 0;
        if (++label > 63) return 0;
    }
    if (label == 0 || h[n - 1] == '-') return 0;
    /* Names only: no top-level label is all digits, and nothing the resolver
     * would read as an IPv4 address in any notation ("16843009", "0x1.1"). */
    const char *last = strrchr(h, '.');
    last = last ? last + 1 : h;
    if (strspn(last, "0123456789") == strlen(last)) return 0;
    struct in_addr ia;
    if (inet_aton(h, &ia)) return 0;
    return 1;
}

static int is_ip_or_cidr(const char *s)
{
    char tmp[64];
    snprintf(tmp, sizeof tmp, "%s", s);
    char *slash = strchr(tmp, '/');
    if (slash) *slash = 0;
    unsigned char buf[16];
    return inet_pton(AF_INET, tmp, buf) == 1 || inet_pton(AF_INET6, tmp, buf) == 1;
}

/* Hull host_match for names: exact, or "*.suffix" = any name strictly below suffix. */
int hv_host_matches(const char *pattern, const char *host)
{
    char p[256], h[256];
    size_t pn = pattern ? strlen(pattern) : 0, hn = host ? strlen(host) : 0;
    /* Longer than any host name (253): never a match, and never copied. */
    if (pn == 0 || hn == 0 || pn >= sizeof p || hn >= sizeof h) return 0;
    memcpy(p, pattern, pn + 1);
    memcpy(h, host, hn + 1);
    for (size_t i = 0; i < pn; i++) p[i] = (char)tolower((unsigned char)p[i]);
    for (size_t i = 0; i < hn; i++) h[i] = (char)tolower((unsigned char)h[i]);
    while (pn && p[pn - 1] == '.') p[--pn] = 0;
    while (hn && h[hn - 1] == '.') h[--hn] = 0;
    if (pn > 2 && p[0] == '*' && p[1] == '.') {
        const char *suffix = p + 1;          /* ".example.com" */
        size_t sn = pn - 1;
        return hn > sn && !strcmp(h + hn - sn, suffix);
    }
    return !strcmp(p, h);
}

/* ── manifest traversal ─────────────────────────────────────────────────── */

static const ShJsonValue *obj(const ShJsonValue *v, const char *k)
{
    if (!v || sh_json_type(v) != SH_JSON_OBJECT) return NULL;
    const ShJsonValue *r = sh_json_get(v, k);
    return r && sh_json_type(r) == SH_JSON_OBJECT ? r : NULL;
}

static const ShJsonValue *arr(const ShJsonValue *v, const char *k)
{
    if (!v || sh_json_type(v) != SH_JSON_OBJECT) return NULL;
    const ShJsonValue *r = sh_json_get(v, k);
    return r && sh_json_type(r) == SH_JSON_ARRAY ? r : NULL;
}

static int truthy(const ShJsonValue *v, const char *k)
{
    if (!v || sh_json_type(v) != SH_JSON_OBJECT) return 0;
    const ShJsonValue *r = sh_json_get(v, k);
    if (!r) return 0;
    switch (sh_json_type(r)) {
    case SH_JSON_NULL: return 0;
    case SH_JSON_BOOL: return r->u.bool_val;
    case SH_JSON_ARRAY: return r->u.array_val.count > 0;
    case SH_JSON_OBJECT: return r->u.object_val.count > 0;
    default: return 1;
    }
}

static const char *rel(const char *e)
{
    while (e[0] == '.' && e[1] == '/') e += 2;
    return e;
}

static int covers_input(const char *entry)
{
    const char *e = rel(entry);
    return !strcmp(e, "") || !strcmp(e, ".") || !strcmp(e, "input") || !strncmp(e, "input/", 6);
}

static int is_input_entry(const char *entry)
{
    const char *e = rel(entry);
    return !strcmp(e, "input") || !strncmp(e, "input/", 6);
}

static int workload_http(const ShJsonValue *m)
{
    const ShJsonValue *mods = arr(m, "modules");
    for (size_t i = 0; mods && i < mods->u.array_val.count; i++) {
        const char *s = sh_json_as_string(mods->u.array_val.items[i], "");
        if (!strncmp(s, "hull/http-server@", 17) || !strncmp(s, "hull/server@", 12)) return 1;
    }
    return 0;
}

typedef struct {
    ShJsonWriter *perms;
    HvBuf denied;          /* JSON array members */
    HvBuf origins;         /* JSON array members */
    int ndenied, norigins;
    int wants_input, input_granted;
} Acc;

static void add(Acc *a, const char *kind, const char *value, const char *decision, const char *note)
{
    sh_json_write_object_start(a->perms);
    sh_json_write_kv_string(a->perms, "kind", kind);
    sh_json_write_kv_string(a->perms, "value", value);
    sh_json_write_kv_string(a->perms, "decision", decision);
    sh_json_write_kv_string(a->perms, "note", note);
    sh_json_write_object_end(a->perms);
    if (!strcmp(decision, "denied")) {
        HvJson j;
        hv_json_init(&j);
        char kv[600];
        snprintf(kv, sizeof kv, "%s:%s", kind, value);
        sh_json_write_string(&j.w, kv);
        char *s = hv_json_take(&j);
        if (a->ndenied++) hv_buf_str(&a->denied, ",");
        hv_buf_str(&a->denied, s);
        free(s);
    }
}

static void decide_origin(Acc *a, const char *v, const HvLocalPolicy *lp)
{
    char note[512];
    if (v[0] == '$') {
        add(a, "https_origin", v, "denied", "env-derived host: the VM receives no host environment");
        return;
    }
    if (is_ip_or_cidr(v)) {
        add(a, "https_origin", v, "denied", "IP literal: the broker grants names only (TLS SNI)");
        return;
    }
    char lower[256];
    snprintf(lower, sizeof lower, "%s", v);
    for (char *p = lower; *p; p++) *p = (char)tolower((unsigned char)*p);
    const char *name = !strncmp(lower, "*.", 2) ? lower + 2 : lower;
    if (!hv_valid_hostname(name)) {
        add(a, "https_origin", v, "denied", "not a host name the broker can grant");
        return;
    }
    for (int i = 0; i < lp->deny_n; i++) {
        char probe[300];
        snprintf(probe, sizeof probe, "x.%s", name);
        if (hv_host_matches(lp->deny_hosts[i], name) ||
            (lower[0] == '*' && hv_host_matches(lp->deny_hosts[i], probe))) {
            snprintf(note, sizeof note, "local policy deny_hosts %s", lp->deny_hosts[i]);
            add(a, "https_origin", v, "denied", note);
            return;
        }
    }
    snprintf(note, sizeof note, "https://%s (port 443) via the host broker, after `hull-vm allow`", v);
    add(a, "https_origin", v, "on_grant", note);
    HvJson j;
    hv_json_init(&j);
    sh_json_write_string(&j.w, v);
    char *s = hv_json_take(&j);
    if (a->norigins++) hv_buf_str(&a->origins, ",");
    hv_buf_str(&a->origins, s);
    free(s);
}

static void each_string(const ShJsonValue *list, void (*fn)(Acc *, const char *, const void *),
                        Acc *a, const void *ud)
{
    for (size_t i = 0; list && i < list->u.array_val.count; i++) {
        const ShJsonValue *s = list->u.array_val.items[i];
        if (sh_json_type(s) == SH_JSON_STRING) fn(a, s->u.string_val.str, ud);
    }
}

static void on_host(Acc *a, const char *s, const void *lp) { decide_origin(a, s, lp); }
static void on_read(Acc *a, const char *s, const void *ud)
{
    (void)ud;
    if (!is_input_entry(s))
        add(a, "fs_read", s, "guest_only", "the guest's own data volume; no host directory is shared");
}
static void on_write(Acc *a, const char *s, const void *ud)
{
    (void)ud;
    add(a, "fs_write", s, "guest_only", "the guest's own data volume; no host directory is shared");
}
static void on_env(Acc *a, const char *s, const void *ud)
{
    add(a, (const char *)ud, s, "denied", "the VM receives no host environment");
}
static void on_sock(Acc *a, const char *s, const void *ud)
{
    (void)ud;
    add(a, "guest_unix_socket", s, "guest_only", "the guest's own programs and sockets, never the host's");
}
static void scan_input(Acc *a, const char *s, const void *ud)
{
    (void)ud;
    if (covers_input(s)) a->wants_input = 1;
}

int hv_review_build(const ShJsonValue *m, const HvLocalPolicy *lp, const HvConfig *c,
                    const HvInputInfo *input, HvReview *r)
{
    memset(r, 0, sizeof *r);
    HvJson perms;
    hv_json_init(&perms);
    Acc a;
    memset(&a, 0, sizeof a);
    a.perms = &perms.w;
    sh_json_write_array_start(&perms.w);

    each_string(arr(m, "hosts"), on_host, &a, lp);
    const ShJsonValue *fs = obj(m, "fs");
    each_string(arr(fs, "read"), scan_input, &a, NULL);
    each_string(arr(m, "fs_read"), scan_input, &a, NULL);
    if (a.wants_input) {
        if (lp->allow_input) {
            add(&a, "input_file", "input/", "granted",
                "the file chosen with --input, read-only at input/<name>");
            a.input_granted = 1;
        } else {
            add(&a, "input_file", "input/", "denied", "local policy allow_input = false");
        }
    }
    each_string(arr(fs, "read"), on_read, &a, NULL);
    each_string(arr(m, "fs_read"), on_read, &a, NULL);
    each_string(arr(fs, "write"), on_write, &a, NULL);
    each_string(arr(m, "fs_write"), on_write, &a, NULL);
    const ShJsonValue *st = obj(m, "state");
    if (st) {
        const char *nm = hv_json_str(st, "name");
        add(&a, "state_dir", nm ? nm : "", "guest_only",
            "the guest's own data volume; no host directory is shared");
    }
    each_string(arr(m, "env"), on_env, &a, "env");
    each_string(arr(m, "secrets"), on_env, &a, "secret");
    if (truthy(m, "ssh")) add(&a, "ssh", "ssh", "denied", "no network route except brokered HTTPS");
    const ShJsonValue *net = obj(m, "net");
    if (truthy(net, "connect"))
        add(&a, "net_connect", "net.connect", "denied", "no network route except brokered HTTPS");
    if (truthy(net, "unixSocket") || truthy(net, "unix_socket"))
        add(&a, "guest_unix_socket", "net.unix_socket", "guest_only",
            "the guest's own programs and sockets, never the host's");
    const ShJsonValue *http = obj(m, "http");
    each_string(arr(http, "unixSockets"), on_sock, &a, NULL);
    each_string(arr(http, "unix_sockets"), on_sock, &a, NULL);
    const ShJsonValue *dbs = obj(m, "databases");
    if (obj(dbs, "dynamic"))
        add(&a, "db_network", "databases.dynamic", "denied", "no network route except brokered HTTPS");
    const ShJsonValue *named = obj(dbs, "named");
    for (size_t i = 0; named && i < named->u.object_val.count; i++) {
        const ShJsonValue *d = named->u.object_val.members[i].value;
        const char *dsn = sh_json_type(d) == SH_JSON_STRING ? d->u.string_val.str : hv_json_str(d, "dsn");
        if (dsn && strstr(dsn, "://") && strncmp(dsn, "sqlite://", 9) && strncmp(dsn, "file:", 5)) {
            char v[300];
            snprintf(v, sizeof v, "databases.named.%s", named->u.object_val.members[i].key);
            add(&a, "db_network", v, "denied", "no network route except brokered HTTPS");
        }
    }
    if (truthy(obj(m, "kv"), "dynamic"))
        add(&a, "kv_network", "kv.dynamic", "denied", "no network route except brokered HTTPS");
    if (truthy(m, "gpu")) add(&a, "gpu", "gpu", "denied", "no GPU device in the VM");
    const ShJsonValue *ex = obj(m, "exec");
    if (ex) {
        HvBuf names = {0};
        for (size_t i = 0; i < ex->u.object_val.count; i++) {
            if (i) hv_buf_str(&names, ",");
            hv_buf_str(&names, ex->u.object_val.members[i].key);
        }
        add(&a, "guest_exec", names.p ? names.p : "exec", "guest_only",
            "the guest's own programs and sockets, never the host's");
        hv_buf_free(&names);
    }
    sh_json_write_array_end(&perms.w);
    r->permissions_json = hv_json_take(&perms);
    r->workload_http = workload_http(m);

    /* Effective policy, fixed key order. */
    HvJson ef;
    hv_json_init(&ef);
    ShJsonWriter *w = &ef.w;
    sh_json_write_object_start(w);
    sh_json_write_kv_string(w, "workload", r->workload_http ? "http" : "cli");
    sh_json_write_kv_bool(w, "direct_network", false);
    sh_json_write_key(w, "host_directories");
    sh_json_write_raw(w, "[]", 2);
    sh_json_write_key(w, "requestable_origins");
    sh_json_write_array_start(w);
    if (a.origins.p) hv_json_splice(w, a.origins.p, a.origins.len);
    sh_json_write_array_end(w);
    sh_json_write_key(w, "grants_at_launch");
    sh_json_write_raw(w, "[]", 2);
    sh_json_write_key(w, "input");
    if (input && a.input_granted) {
        sh_json_write_object_start(w);
        sh_json_write_kv_string(w, "name", input->name);
        sh_json_write_kv_int(w, "size", input->size);
        sh_json_write_kv_string(w, "sha256", input->sha256);
        sh_json_write_object_end(w);
    } else {
        sh_json_write_null(w);
    }
    sh_json_write_key(w, "resources");
    sh_json_write_object_start(w);
    sh_json_write_kv_int(w, "vcpus", c->vm.vcpus);
    sh_json_write_kv_int(w, "mem_mib", c->vm.mem_mib);
    sh_json_write_kv_int(w, "data_mib", c->vm.data_mib);
    sh_json_write_object_end(w);
    sh_json_write_key(w, "grant_ttl");
    sh_json_write_object_start(w);
    sh_json_write_kv_int(w, "default_s", lp->default_ttl_s);
    sh_json_write_kv_int(w, "max_s", lp->max_ttl_s);
    sh_json_write_object_end(w);
    sh_json_write_key(w, "denied");
    sh_json_write_array_start(w);
    if (a.denied.p) hv_json_splice(w, a.denied.p, a.denied.len);
    sh_json_write_array_end(w);
    sh_json_write_object_end(w);
    r->effective_json = hv_json_take(&ef);

    /* Problems. */
    HvJson pr;
    hv_json_init(&pr);
    sh_json_write_array_start(&pr.w);
#define PROBLEM(reason_, detail_) do { \
        sh_json_write_object_start(&pr.w); \
        sh_json_write_kv_string(&pr.w, "reason", reason_); \
        sh_json_write_kv_string(&pr.w, "detail", detail_); \
        sh_json_write_object_end(&pr.w); r->problems++; } while (0)
    if (m && !r->workload_http)
        PROBLEM("workload_unsupported", "only HTTP workloads (hull/http-server) are supported; "
                "CLI workloads are planned (docs/design.md)");
    if (input && !a.wants_input)
        PROBLEM("input_not_requested", "--input was given but the manifest does not request it "
                "(declare fs.read \"input/\")");
    else if (input && !a.input_granted)
        PROBLEM("input_denied", "local policy denies input files");
    if (input && input->size > lp->max_input_bytes)
        PROBLEM("input_too_large", "the input exceeds local policy max_input_bytes");
#undef PROBLEM
    sh_json_write_array_end(&pr.w);
    r->problems_json = hv_json_take(&pr);

    /* policy digest = sha256({"effective":E,"local":L}) */
    HvJson d;
    hv_json_init(&d);
    sh_json_write_object_start(&d.w);
    sh_json_write_key(&d.w, "effective");
    sh_json_write_raw(&d.w, r->effective_json, strlen(r->effective_json));
    sh_json_write_key(&d.w, "local");
    sh_json_write_object_start(&d.w);
    sh_json_write_kv_bool(&d.w, "allow_input", lp->allow_input);
    sh_json_write_kv_int(&d.w, "default_grant_ttl_s", lp->default_ttl_s);
    sh_json_write_key(&d.w, "deny_hosts");
    sh_json_write_array_start(&d.w);
    for (int i = 0; i < lp->deny_n; i++) sh_json_write_string(&d.w, lp->deny_hosts[i]);
    sh_json_write_array_end(&d.w);
    sh_json_write_kv_int(&d.w, "max_grant_ttl_s", lp->max_ttl_s);
    sh_json_write_kv_int(&d.w, "max_input_bytes", lp->max_input_bytes);
    sh_json_write_object_end(&d.w);
    sh_json_write_object_end(&d.w);
    char *ds = hv_json_take(&d);
    char hex[65];
    hv_sha256_buf(ds, strlen(ds), hex);
    free(ds);
    snprintf(r->policy_digest, sizeof r->policy_digest, "sha256:%s", hex);
    hv_buf_free(&a.denied);
    hv_buf_free(&a.origins);
    return 0;
}

void hv_review_free(HvReview *r)
{
    free(r->permissions_json);
    free(r->effective_json);
    free(r->problems_json);
    memset(r, 0, sizeof *r);
}

int hv_check_grant(const char *origin, const ShJsonValue *m, const HvLocalPolicy *lp, int ttl_s,
                   char host[254], int *ttl_out, HvErr *e)
{
    char o[300];
    if (strlen(origin) >= sizeof o) goto bad;
    snprintf(o, sizeof o, "%s", origin);
    for (char *p = o; *p; p++) *p = (char)tolower((unsigned char)*p);
    if (strncmp(o, "https://", 8)) goto bad;
    char *h = o + 8;
    size_t hl = strcspn(h, ":/?#");
    char *rest = h + hl;
    if (*rest == ':') {
        if (strncmp(rest, ":443", 4) || (rest[4] && strcmp(rest + 4, "/"))) {
            hv_err_set(e, HV_REFUSED, "port_unsupported", "the broker serves port 443 only");
            return -1;
        }
    } else if (*rest && strcmp(rest, "/")) {
        goto bad;
    }
    h[hl] = 0;
    while (hl && h[hl - 1] == '.') h[--hl] = 0;
    if (!hl || hl > 253) goto bad;
    if (is_ip_or_cidr(h) || !hv_valid_hostname(h)) {
        hv_err_set(e, HV_REFUSED, "host_unsupported", "grant a host name, not %s", h);
        return -1;
    }
    for (int i = 0; i < lp->deny_n; i++) {
        if (hv_host_matches(lp->deny_hosts[i], h)) {
            hv_err_set(e, HV_REFUSED, "denied_by_policy", "local policy deny_hosts %s",
                       lp->deny_hosts[i]);
            return -1;
        }
    }
    int requested = 0;
    const ShJsonValue *hosts = arr(m, "hosts");
    for (size_t i = 0; hosts && i < hosts->u.array_val.count; i++) {
        const char *p = sh_json_as_string(hosts->u.array_val.items[i], NULL);
        if (p && hv_host_matches(p, h)) requested = 1;
    }
    if (!requested) {
        hv_err_set(e, HV_REFUSED, "not_requested",
                   "the app's signed manifest does not request %s (hosts)", h);
        return -1;
    }
    if (ttl_s == 0) ttl_s = lp->default_ttl_s;
    if (ttl_s < 0) {
        hv_err_set(e, HV_USAGE, "bad_ttl", "ttl must be a positive number of seconds");
        return -1;
    }
    if (ttl_s > lp->max_ttl_s) {
        hv_err_set(e, HV_REFUSED, "ttl_too_long", "local policy max_grant_ttl_s is %d", lp->max_ttl_s);
        return -1;
    }
    snprintf(host, 254, "%s", h);
    *ttl_out = ttl_s;
    return 0;
bad:
    hv_err_set(e, HV_USAGE, "bad_origin",
               "an origin is https://host[:443] with no path, e.g. https://api.example.com");
    return -1;
}
