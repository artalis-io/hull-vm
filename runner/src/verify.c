/*
 * verify.c - the signature and trust decision on a STAGED package.
 *
 * What a Hull package.sig authenticates (hull stdlib/cli/lua/hull/app_sig.lua,
 * include/hull/signature.h): an Ed25519 signature by `public_key` over the
 * canonical JSON of {binary_hash, build, files, generated, manifest,
 * modules_resolved, platform, trampoline_hash}. `binary_hash` is the SHA-256
 * of the built binary (the executed payload); `manifest` is what the runner
 * reviews. One signature covers both.
 *
 * Decision, on the staged copy:
 *   1. package.sig present, well-formed, with binary_hash (a legacy hull.sig
 *      signs only files + manifest and is refused);
 *   2. the staged `app` hashes to binary_hash (checked here, independently);
 *   3. the signer's key is looked up in the HOST trust file;
 *   4. Hull's own verifier runs as the unprivileged helper:
 *        hull verify --binary <staged app> [--developer-key <trusted key>] <dir>
 *      with --developer-key only for a trusted key, so an unknown signer is
 *      still checked for self-consistency (valid signature, unknown signer).
 *
 *   trusted | untrusted | missing | invalid. Only `trusted` may launch.
 *   A package built by a development Hull (no platform.gethull layer) is
 *   `invalid` with reason dev_hull_build (docs/design.md §4).
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#include "hv.h"

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <unistd.h>

#define MAX_SIG_BYTES (4u << 20)

int hv_elf_arch(const char *path, char *arch, size_t n, char *why, size_t wn)
{
    arch[0] = 0;
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        snprintf(why, wn, "cannot read the app binary");
        return -1;
    }
    uint8_t h[64];
    ssize_t r = read(fd, h, sizeof h);
    close(fd);
    if (r < 20 || memcmp(h, "\x7f" "ELF", 4)) {
        if (r >= 4 && (!memcmp(h, "\xcf\xfa\xed\xfe", 4) || !memcmp(h, "\xca\xfe\xba\xbe", 4)))
            snprintf(why, wn, "the app binary is a macOS (Mach-O) executable");
        else if (r >= 2 && h[0] == 'M' && h[1] == 'Z')
            snprintf(why, wn, "the app binary is a Windows / APE executable");
        else
            snprintf(why, wn, "the app binary is not an ELF executable");
        return -1;
    }
    if (h[4] != 2 || h[5] != 1) {
        snprintf(why, wn, "the app binary is not ELF64 little-endian");
        return -1;
    }
    int machine = h[18] | (h[19] << 8);
    if (machine == 0x3E) snprintf(arch, n, "x86_64");
    else if (machine == 0xB7) snprintf(arch, n, "aarch64");
    else {
        snprintf(why, wn, "unsupported ELF machine 0x%x", machine);
        return -1;
    }
    return 0;
}

static void detail(HvSigReport *r, const char *s)
{
    HvJson j;
    hv_json_init(&j);
    sh_json_write_string(&j.w, s);
    char *t = hv_json_take(&j);
    if (r->detail.len) hv_buf_str(&r->detail, ",");
    hv_buf_str(&r->detail, t);
    free(t);
}

static void set(HvSigReport *r, const char *status, const char *reason, const char *d)
{
    snprintf(r->status, sizeof r->status, "%s", status);
    snprintf(r->reason, sizeof r->reason, "%s", reason);
    if (d) detail(r, d);
}

static int is_hex(const char *s, size_t n)
{
    if (!s || strlen(s) != n) return 0;
    for (size_t i = 0; i < n; i++)
        if (!isxdigit((unsigned char)s[i])) return 0;
    return 1;
}

int hv_parse_untrusted(const HvConfig *c, const char *kind, const char *path, uid_t uid,
                       gid_t gid, int drop, SHArena **arena, ShJsonValue **out, HvErr *e)
{
    *arena = NULL;
    *out = NULL;
    /* Root opens (never parses): a regular file, not followed, bounded. */
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    struct stat st;
    if (fd < 0 || fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size > (off_t)(4u << 20)) {
        if (fd >= 0) close(fd);
        hv_err_set(e, HV_FAILED, "parse_input", "not a readable file of at most 4 MiB");
        return -1;
    }
    char empty[700];
    hv_state(c, empty, sizeof empty, "empty", NULL);
    /* 0755 explicitly: the unit's UMask (0077) would leave it 0700, and the
     * worker (another uid) must enter it to seal. */
    if (hv_mkdirs(empty, 0755) != 0 || chmod(empty, 0755) != 0) {
        close(fd);
        hv_err_set(e, HV_FAILED, "parse_worker", "cannot create %s", empty);
        return -1;
    }
    /* The summary goes to its own unlinked file (stderr carries libhull's log
     * lines): read back bounded once the worker has exited. */
    char tp[760];
    snprintf(tp, sizeof tp, "%s/.summary-XXXXXX", empty);
    int sfd = mkstemp(tp);
    if (sfd < 0) {
        close(fd);
        hv_err_set(e, HV_FAILED, "parse_worker", "cannot create a summary file");
        return -1;
    }
    unlink(tp);
    hv_set_cloexec(sfd);
    const char *argv[] = {c->exe, "parse-worker", kind, empty, NULL};
    /* HOME set: nothing in the worker needs to look its user up. */
    const char *envp[] = {"PATH=/usr/bin:/bin", "LC_ALL=C", "HOME=/nonexistent", NULL};
    HvSpawn s = {.argv = argv, .envp = envp, .cwd = "/", .uid = uid, .gid = gid, .drop = drop, .timeout_s = 60,
                 .out_max = 4096, .stdout_fd = sfd, .stdin_fd = fd};
    int status = 0;
    char *log = NULL;
    size_t ln = 0;
    int rc = hv_run(&s, &status, &log, &ln);
    close(fd);
    if (rc != 0 || !WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        close(sfd);
        /* The tail of its stderr (libhull's and libc's messages), escaped. */
        HvJson j;
        hv_json_init(&j);
        sh_json_write_object_start(&j.w);
        sh_json_write_kv_string(&j.w, "msg", "parse worker failed");
        sh_json_write_kv_string(&j.w, "kind", kind);
        sh_json_write_kv_int(&j.w, "status", status);
        sh_json_write_kv_string(&j.w, "stderr_tail", log ? (ln > 300 ? log + ln - 300 : log) : "");
        sh_json_write_object_end(&j.w);
        char *t = hv_json_take(&j);
        if (t) fprintf(stderr, "hull-vm-runner: %s\n", t);
        free(t);
        free(log);
        hv_err_set(e, HV_FAILED, "parse_worker", "the parse worker failed (status %d)", status);
        return -1;
    }
    free(log);
    HvBuf b = {0};
    char tmp[65536];
    ssize_t r;
    int over = 0;
    if (lseek(sfd, 0, SEEK_SET) != 0) over = 1;
    while (!over && (r = read(sfd, tmp, sizeof tmp)) > 0)
        if (b.len + (size_t)r > (16u << 20) || hv_buf_add(&b, tmp, (size_t)r) != 0) over = 1;
    close(sfd);
    if (over) {
        hv_buf_free(&b);
        hv_err_set(e, HV_FAILED, "parse_worker", "the parse worker's summary is too large");
        return -1;
    }
    *out = b.len ? hv_json_parse(b.p, b.len, arena) : NULL;   /* our worker's bounded summary */
    hv_buf_free(&b);
    if (!*out || sh_json_type(*out) != SH_JSON_OBJECT) {
        hv_err_set(e, HV_FAILED, "parse_worker", "the parse worker returned no summary");
        return -1;
    }
    return 0;
}

void hv_sigreport_free(HvSigReport *r)
{
    hv_buf_free(&r->detail);
    if (r->arena) sh_arena_free(r->arena);
    memset(r, 0, sizeof *r);
}

/* Keep the lines of `hull verify` output that explain a failure. */
static void keep_failures(HvSigReport *r, const char *out)
{
    int kept = 0;
    const char *p = out;
    while (*p && kept < 30) {
        const char *nl = strchr(p, '\n');
        size_t len = nl ? (size_t)(nl - p) : strlen(p);
        char line[512];
        size_t l = len < sizeof line - 1 ? len : sizeof line - 1;
        memcpy(line, p, l);
        line[l] = 0;
        if (strstr(line, "FAILED") || strstr(line, "MODIFIED") || strstr(line, "MISSING") ||
            strstr(line, "Missing") || strstr(line, "Modified") || strstr(line, "Unsigned") ||
            strstr(line, "expected:") || strstr(line, "actual:") || strstr(line, "invalid") ||
            strstr(line, "cannot") || strstr(line, "[sig]") || (line[0] == ' ' && line[1] == ' ')) {
            char *s = line;
            while (*s == ' ') s++;
            if (*s) {
                detail(r, s);
                kept++;
            }
        }
        if (!nl) break;
        p = nl + 1;
    }
}

/* A release Hull (gethull.dev) writes package.sig.platform.gethull: the signed
 * manifest of the platform archives the app links. A Hull built from source
 * has none to embed (and builds only with --no-verify-platform). The parse
 * worker reports whether the layer is there (r->sig is its summary). */
static int has_release_layer(const ShJsonValue *summary)
{
    const ShJsonValue *v = sh_json_get(summary, "release_layer");
    return v && sh_json_type(v) == SH_JSON_BOOL && v->u.bool_val;
}

static void dev_hull(HvSigReport *r)
{
    set(r, "invalid", "dev_hull_build",
        "the app was built with a development (non-release) Hull: package.sig has no gethull.dev "
        "platform layer, so nothing attests the Hull runtime linked into it");
    detail(r, "rebuild it with a release Hull from gethull.dev, or run the source tree "
              "(hull-vm run <dir>) to build it in a build guest");
}

int hv_verify_decide(const HvConfig *c, const HvTrust *t, const char *pkg, HvSigReport *r,
                     HvErr *e)
{
    memset(r, 0, sizeof *r);
    char p[4096];
    hv_path_join(p, sizeof p, pkg, "package.sig");
    struct stat st;
    if (lstat(p, &st) != 0) {
        char legacy[4096];
        hv_path_join(legacy, sizeof legacy, pkg, "hull.sig");
        if (lstat(legacy, &st) == 0)
            set(r, "invalid", "legacy_signature",
                "hull.sig (legacy) signs only files and manifest, not the app binary; "
                "rebuild with `hull build --sign`");
        else
            set(r, "missing", "no_signature", "the package has no package.sig");
        return 0;
    }
    if (!S_ISREG(st.st_mode) || st.st_size > MAX_SIG_BYTES) {
        set(r, "invalid", "malformed_signature", "package.sig is not a readable file");
        return 0;
    }
    /* package.sig is parsed by the sealed parse worker as the helper uid;
     * r->sig is its summary (docs/security.md). */
    {
        HvErr pe = {0};
        if (hv_parse_untrusted(c, "sig", p, c->helper_uid, c->helper_gid,
                               c->system && geteuid() == 0, &r->arena, &r->sig, &pe) != 0) {
            set(r, "invalid", "malformed_signature", "package.sig could not be parsed");
            hv_err_clear(&pe);
            return 0;
        }
    }
    const ShJsonValue *valid = sh_json_get(r->sig, "valid");
    if (!valid || sh_json_type(valid) != SH_JSON_BOOL || !valid->u.bool_val) {
        const char *why = hv_json_str(r->sig, "why");
        char l[160];
        snprintf(l, sizeof l, "package.sig is not a well-formed JSON object (%s)", why ? why : "?");
        set(r, "invalid", "malformed_signature", l);
        return 0;
    }
    const ShJsonValue *m = sh_json_get(r->sig, "manifest");
    r->manifest = (m && sh_json_type(m) == SH_JSON_OBJECT) ? m : NULL;
    const char *pk = hv_json_str(r->sig, "public_key"), *sig = hv_json_str(r->sig, "signature"),
               *bh = hv_json_str(r->sig, "binary_hash");
    if (pk && is_hex(pk, 64)) {
        for (int i = 0; i < 64; i++) r->public_key[i] = (char)tolower((unsigned char)pk[i]);
        r->public_key[64] = 0;
    }
    if (!bh || !is_hex(bh, 64)) {
        set(r, "invalid", "no_binary_hash",
            "package.sig does not sign the app binary (no binary_hash)");
        return 0;
    }
    if (!r->public_key[0] || !sig || !is_hex(sig, 128)) {
        set(r, "invalid", "malformed_signature", "package.sig has no well-formed public_key / signature");
        return 0;
    }
    char app[4096];
    hv_path_join(app, sizeof app, pkg, "app");
    if (lstat(app, &st) != 0 || !S_ISREG(st.st_mode)) {
        set(r, "invalid", "no_binary", "the package has no app binary at app");
        return 0;
    }
    if (hv_sha256_file(app, r->binary_sha256, NULL) != 0) {
        set(r, "invalid", "no_binary", "cannot hash the app binary");
        return 0;
    }
    char arch[16], why[128];
    if (hv_elf_arch(app, arch, sizeof arch, why, sizeof why) == 0)
        snprintf(r->platform, sizeof r->platform, "linux-%s", arch);
    if (strcasecmp(r->binary_sha256, bh)) {
        set(r, "invalid", "binary_modified", "the app binary does not match the signed binary_hash");
        char l[100];
        snprintf(l, sizeof l, "expected: %s", bh);
        detail(r, l);
        snprintf(l, sizeof l, "actual:   %s", r->binary_sha256);
        detail(r, l);
        return 0;
    }
    const HvSigner *signer = hv_trust_lookup(t, r->public_key);

    /* hull verify, as the helper user, in a private temp dir. */
    char tmp[600];
    snprintf(tmp, sizeof tmp, "%s/work/verify-XXXXXX", c->state_dir);
    if (!mkdtemp(tmp)) {
        hv_err_set(e, HV_FAILED, "tmp", "cannot create %s: %s", tmp, strerror(errno));
        return -1;
    }
    char home[700], keyf[700], cache[700];
    snprintf(home, sizeof home, "%s/home", tmp);
    snprintf(keyf, sizeof keyf, "%s/developer.pub", tmp);
    snprintf(cache, sizeof cache, "%s/home/cache", tmp);
    mkdir(home, 0700);
    if (signer) {
        char line[70];
        snprintf(line, sizeof line, "%s\n", signer->public_key);
        if (hv_write_file(keyf, line, strlen(line), 0400) != 0) {
            hv_rmtree(tmp);
            hv_err_set(e, HV_FAILED, "verify_tmp", "cannot write the signer key for the verifier");
            return -1;
        }
    }
    if (c->system) {
        /* Entries first, the directory last, never following links: until
         * tmp changes owner, the helper uid cannot replace what is inside. */
        if ((signer && lchown(keyf, c->helper_uid, c->helper_gid) != 0) ||
            lchown(home, c->helper_uid, c->helper_gid) != 0 ||
            lchown(tmp, c->helper_uid, c->helper_gid) != 0) {
            hv_rmtree(tmp);
            hv_err_set(e, HV_FAILED, "verify_tmp", "cannot prepare the verifier's directory");
            return -1;
        }
    }
    const char *argv[10];
    int k = 0;
    argv[k++] = c->hull;
    argv[k++] = "verify";
    argv[k++] = "--binary";
    argv[k++] = app;
    if (signer) {
        argv[k++] = "--developer-key";
        argv[k++] = keyf;
    }
    argv[k++] = pkg;
    argv[k] = NULL;
    char eh[720], ec[720];
    snprintf(eh, sizeof eh, "HOME=%s", home);
    snprintf(ec, sizeof ec, "HULL_CACHE_DIR=%s", cache);
    const char *envp[] = {"PATH=/usr/bin:/bin", "LC_ALL=C", eh, ec, NULL};
    HvSpawn s = {.argv = argv, .envp = envp, .cwd = tmp, .uid = c->helper_uid,
                 .gid = c->helper_gid, .drop = c->system && geteuid() == 0, .timeout_s = 120,
                 .out_max = 16384, .stdout_fd = -1};
    int status = 0;
    char *out = NULL;
    size_t outn = 0;
    int ran = hv_run(&s, &status, &out, &outn);
    hv_rmtree(tmp);
    if (ran != 0) {
        free(out);
        hv_err_set(e, HV_DEPENDENCY, "hull_unavailable", "cannot run the verifier %s", c->hull);
        return -1;
    }
    int dev = !has_release_layer(r->sig);
    if (!(WIFEXITED(status) && WEXITSTATUS(status) == 0)) {
        /* Hull's verifier names it ("gethull layer: MISSING"); classify it
         * as a development build only when that is its one finding, so a
         * release package stripped of the layer stays signature_invalid. */
        if (dev && out && strstr(out, "gethull layer: MISSING") &&
            strstr(out, "FAILED - 1 issue(s)") && !strstr(out, "App layer: FAILED")) {
            dev_hull(r);
            free(out);
            return 0;
        }
        set(r, "invalid", "signature_invalid", NULL);
        keep_failures(r, out ? out : "");
        if (!r->detail.len) {
            char l[80];
            snprintf(l, sizeof l, "hull verify failed (status %d)", status);
            detail(r, l);
        }
        free(out);
        return 0;
    }
    free(out);
    if (dev) { /* a verifier without the pinned gethull key let it through */
        dev_hull(r);
        return 0;
    }
    if (!signer) {
        char l[700];
        snprintf(l, sizeof l, "the signature is valid, but its key is not in the host trust file (%s)",
                 c->trust_file);
        set(r, "untrusted", "unknown_signer", l);
        return 0;
    }
    r->signer = *signer;
    r->has_signer = 1;
    set(r, "trusted", "trusted_signer", NULL);
    return 0;
}
