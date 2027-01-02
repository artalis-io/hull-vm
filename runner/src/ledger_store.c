/*
 * ledger_store.c - the slot ledger in memory and on disk (ledger_store.h).
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#include "ledger_store.h"

#include "ledger_io.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>

static int fail(char *why, size_t n, const char *fmt, const char *detail)
{
    if (why && n) {
        if (detail && *detail) snprintf(why, n, "%s: %s", fmt, detail);
        else snprintf(why, n, "%s", fmt);
    }
    return -1;
}

static void slot_name(int s, char out[16]) { snprintf(out, 16, "%d.json", s); }

static uint64_t now(const HvLedger *L) { return L->env.now ? L->env.now(L->env.ctx) : 0; }

/* ── reading through the worker (§3.3) ─────────────────────────────────── */

/* 0 and the record; 1 none; -1 unreadable (why). */
static int read_rec(HvLedger *L, int s, HvSlotRec *out, char *why, size_t n)
{
    char name[16], buf[HV_LEDGER_BYTES_MAX + 1], digest[65];
    size_t len = 0;
    slot_name(s, name);
    int rc = hv_ledger_read(L->dfd, name, L->owner, buf, sizeof buf, &len, why, n);
    if (rc != 0) return rc;
    if (L->env.digest(buf, len, digest) != 0) return fail(why, n, "cannot digest the record", NULL);
    HvLedgerAnswer a;
    memset(&a, 0, sizeof a);
    uint64_t req = ++L->request;
    if (L->env.parse(L->env.ctx, 0, buf, len, req, s, &a, sizeof a) != 0) {
        L->dropped++;
        return fail(why, n, "the parse worker did not answer", NULL);
    }
    a.digest[64] = 0;
    if (hv_ledger_accept(buf, len, digest, req, s, &a, &L->x, why, n) != 0) {
        L->dropped++;
        return -1;
    }
    *out = a.rec;
    return 0;
}

static int read_marker(HvLedger *L, HvMarker *out, char *why, size_t n)
{
    char buf[HV_LEDGER_BYTES_MAX + 1], digest[65];
    size_t len = 0;
    int rc = hv_ledger_read(L->dfd, "LEDGER", L->owner, buf, sizeof buf, &len, why, n);
    if (rc != 0) return rc;
    if (L->env.digest(buf, len, digest) != 0) return fail(why, n, "cannot digest the marker", NULL);
    HvLedgerMarkerAnswer a;
    memset(&a, 0, sizeof a);
    uint64_t req = ++L->request;
    if (L->env.parse(L->env.ctx, 1, buf, len, req, -1, &a, sizeof a) != 0) {
        L->dropped++;
        return fail(why, n, "the parse worker did not answer", NULL);
    }
    a.digest[64] = 0;
    if (hv_ledger_marker_accept(buf, len, digest, req, &a, why, n) != 0) {
        L->dropped++;
        return -1;
    }
    *out = a.m;
    return 0;
}

/* ── writing (§5) ──────────────────────────────────────────────────────── */

static int write_marker(HvLedger *L, const HvMarker *m, char *why, size_t n)
{
    char buf[HV_LEDGER_BYTES_MAX + 1];
    int k = hv_ledger_marker_encode(m, buf, sizeof buf);
    if (k < 0) return fail(why, n, "cannot encode the marker", NULL);
    int rc = hv_ledger_write(L->dfd, "LEDGER", buf, (size_t)k, L->owner, why, n);
    /* The marker gates admission: an unknown durability is a failure here. */
    return rc == 0 ? 0 : -1;
}

/* 0, -1 or -2 (hv_ledger_write). */
static int write_rec(HvLedger *L, const HvSlotRec *r, char *why, size_t n)
{
    char buf[HV_LEDGER_BYTES_MAX + 1], name[16];
    int k = hv_ledger_rec_encode(r, buf, sizeof buf);
    if (k < 0) {
        char v[120] = "";
        hv_ledger_rec_valid(r, v, sizeof v);
        return fail(why, n, "cannot encode the record", v);
    }
    slot_name(r->slot, name);
    return hv_ledger_write(L->dfd, name, buf, (size_t)k, L->owner, why, n);
}

static int gen_in_use(const HvLedger *L, const char *g)
{
    for (int i = 0; i < L->cap; i++)
        if (L->slot[i].known && !strcmp(L->slot[i].rec.generation, g)) return 1;
    return 0;
}

static int new_generation(const HvLedger *L, char out[HV_LEDGER_GEN_LEN + 1])
{
    static const char hex[] = "0123456789abcdef";
    for (int tries = 0; tries < 4; tries++) {
        unsigned char b[HV_LEDGER_GEN_LEN / 2];
        if (L->env.entropy(b, sizeof b) != 0) return -1;
        int nonzero = 0;
        for (size_t i = 0; i < sizeof b; i++) {
            out[2 * i] = hex[b[i] >> 4];
            out[2 * i + 1] = hex[b[i] & 15];
            nonzero |= b[i];
        }
        out[HV_LEDGER_GEN_LEN] = 0;
        if (nonzero && !gen_in_use(L, out)) return 0;
    }
    return -1;
}

/* The evidence fields for slot s and generation g, from configuration only. */
static int set_evidence(const HvLedger *L, HvSlotRec *r)
{
    r->evidence = L->x.evidence;
    r->cgroup[0] = 0;
    r->uid = 0;
    if (r->evidence == HV_LE_CGROUP) {
        if (!L->x.cgroup_vms) return -1;
        int w = snprintf(r->cgroup, sizeof r->cgroup, "%s/%s", L->x.cgroup_vms, r->generation);
        if (w < 0 || (size_t)w >= sizeof r->cgroup) return -1;
    } else if (r->evidence == HV_LE_POOL) {
        uint64_t u = (uint64_t)L->x.uid_base + (uint64_t)r->slot;
        if (u == 0 || u > 0xFFFFFFFFu) return -1;
        r->uid = (uint32_t)u;
    }
    return 0;
}

/* A migration record (§9 step 2): a fresh, unowned generation, fenced for
 * migration; or released for a fresh host (nothing ran there before). */
static int establish(HvLedger *L, int s, int released, char *why, size_t n)
{
    HvSlotRec r;
    memset(&r, 0, sizeof r);
    r.slot = s;
    if (new_generation(L, r.generation) != 0) return fail(why, n, "no entropy for a generation", NULL);
    r.state = released ? HV_LS_RELEASED : HV_LS_FENCED;
    r.seq = 1;
    memcpy(r.boot_id, L->env.boot_id, sizeof r.boot_id);
    r.owner = HV_LO_NONE;
    if (!released) {
        r.fence = HV_LF_MIGRATION;
        r.fence_since = 1;
    }
    if (set_evidence(L, &r) != 0) return fail(why, n, "the evidence configuration does not fit a record", NULL);
    r.created_at = r.updated_at = now(L);
    /* Durability unknown is not durable: migration stops, a restart resumes. */
    if (write_rec(L, &r, why, n) != 0) return -1;
    L->slot[s].known = 1;
    L->slot[s].uncertain = 0;
    L->slot[s].rec = r;
    return 0;
}

/* ── the directory (§3.1, §7 step 1) ───────────────────────────────────── */

static int flush_parent(const char *dir)
{
    char p[1024];
    if (snprintf(p, sizeof p, "%s", dir) >= (int)sizeof p) return -1;
    char *slash = strrchr(p, '/');
    if (!slash) return -1;
    if (slash == p) slash[1] = 0;
    else *slash = 0;
    int fd = open(p, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (fd < 0) return -1;
    int rc = hv_ledger_flush(fd);
    close(fd);
    return rc;
}

static int take_lock(HvLedger *L, char *why, size_t n)
{
    int fd = openat(L->dfd, "LEDGER.lock", O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0) return fail(why, n, "cannot open LEDGER.lock", strerror(errno));
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_uid != L->owner || (st.st_mode & 07777) != 0600 ||
        st.st_nlink != 1) {
        close(fd);
        return fail(why, n, "LEDGER.lock is not a regular file of the runner's, mode 0600, one link", NULL);
    }
    if (flock(fd, LOCK_EX | LOCK_NB) != 0) {
        int err = errno;
        close(fd);
        if (err == EWOULDBLOCK) return fail(why, n, "LEDGER.lock is held: another runner or a ledger command is active", NULL);
        return fail(why, n, "cannot lock LEDGER.lock", strerror(err));
    }
    L->lockfd = fd;
    return 0;
}

/* Enumerate the directory once (§7 step 2). Leftover tmps of ledger names
 * are removed (their content was never acknowledged: §5); any other entry
 * outside §3.1 refuses. *records: whether any <s>.json exists; *marker:
 * whether LEDGER exists; *beyond: the highest record slot. */
static int enumerate(HvLedger *L, int readonly, int *marker, int *records, int *beyond, char *why, size_t n)
{
    *marker = 0;
    *records = 0;
    *beyond = -1;
    int fd = openat(L->dfd, ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (fd < 0) return fail(why, n, "cannot list the ledger directory", strerror(errno));
    DIR *d = fdopendir(fd);
    if (!d) {
        close(fd);
        return fail(why, n, "cannot list the ledger directory", strerror(errno));
    }
    /* Collected first, removed after: unlinking while iterating is unspecified. */
    char stale[8][24];
    int nstale = 0, rc = 0;
    struct dirent *e;
    while ((e = readdir(d))) {
        const char *nm = e->d_name;
        if (!strcmp(nm, ".") || !strcmp(nm, "..") || !strcmp(nm, "LEDGER.lock") || !strcmp(nm, "ADMIN.log") ||
            !strcmp(nm, "quarantine"))
            continue;
        int s;
        if (hv_ledger_name_ok(nm, &s)) {
            if (s < 0) *marker = 1;
            else {
                *records = 1;
                if (s > *beyond) *beyond = s;
            }
            continue;
        }
        size_t len = strlen(nm);
        char base[24];
        if (len > 4 && len - 4 < sizeof base && !strcmp(nm + len - 4, ".tmp")) {
            memcpy(base, nm, len - 4);
            base[len - 4] = 0;
            if (hv_ledger_name_ok(base, &s)) {
                if (nstale == 8) {
                    rc = fail(why, n, "too many leftover tmps in the ledger directory", NULL);
                    break;
                }
                memcpy(stale[nstale++], base, sizeof base);
                continue;
            }
        }
        rc = fail(why, n, "an entry that is not the ledger's", nm);
        break;
    }
    closedir(d);
    if (readonly) {
        L->stale_tmp = nstale;   /* counted, not removed */
        return rc;
    }
    for (int i = 0; rc == 0 && i < nstale; i++) {
        if (hv_ledger_remove_stale_tmp(L->dfd, stale[i], L->owner, why, n) < 0) rc = -1;
        else L->stale_tmp++;
    }
    if (rc == 0 && nstale && hv_ledger_flush(L->dfd) != 0) rc = fail(why, n, "cannot flush the ledger directory", NULL);
    return rc;
}

static int grow(HvLedger *L, int count)
{
    if (count <= L->cap) return 0;
    HvLedgerSlot *p = realloc(L->slot, (size_t)count * sizeof *p);
    if (!p) return -1;
    memset(&p[L->cap], 0, (size_t)(count - L->cap) * sizeof *p);
    L->slot = p;
    L->cap = count;
    return 0;
}

static int set_marker(HvLedger *L, HvMarkerState st, HvMarkerOrigin origin, int count, char *why, size_t n)
{
    HvMarker m = L->m;
    if (m.seq == 0) m.created_at = now(L);
    m.state = st;
    m.origin = origin;
    m.slot_count = count;
    m.seq++;
    memcpy(m.boot_id, L->env.boot_id, sizeof m.boot_id);
    m.updated_at = now(L);
    if (grow(L, count) != 0) return fail(why, n, "out of memory", NULL);
    if (write_marker(L, &m, why, n) != 0) return -1;
    L->m = m;
    L->x.slot_count = count;
    return 0;
}

/* Load every slot record below slot_count into the cache (§7 step 2): each
 * read through its own descriptor, then all parsed by one worker call when
 * the environment has one, each answer accepted on its own. */
static void load(HvLedger *L)
{
    int n = L->m.slot_count;
    for (int s = 0; s < n; s++) memset(&L->slot[s], 0, sizeof L->slot[s]);
    char *buf = L->env.parse_many ? malloc((size_t)n * (HV_LEDGER_BYTES_MAX + 1)) : NULL;
    int *slots = buf ? malloc((size_t)n * sizeof *slots) : NULL;
    const char **bytes = buf ? malloc((size_t)n * sizeof *bytes) : NULL;
    size_t *lens = buf ? malloc((size_t)n * sizeof *lens) : NULL;
    HvLedgerAnswer *ans = buf ? calloc((size_t)n, sizeof *ans) : NULL;
    if (!buf || !slots || !bytes || !lens || !ans) {
        free(buf), free(slots), free(bytes), free(lens), free(ans);
        for (int s = 0; s < n; s++) {
            HvLedgerSlot *e = &L->slot[s];
            int rc = read_rec(L, s, &e->rec, e->why, sizeof e->why);
            if (rc == 0) e->known = 1;
            else if (rc == 1) snprintf(e->why, sizeof e->why, "no record");
        }
        goto dups;
    }
    int k = 0;
    for (int s = 0; s < n; s++) {
        HvLedgerSlot *e = &L->slot[s];
        char name[16], *b = buf + (size_t)k * (HV_LEDGER_BYTES_MAX + 1);
        size_t len = 0;
        slot_name(s, name);
        int rc = hv_ledger_read(L->dfd, name, L->owner, b, HV_LEDGER_BYTES_MAX + 1, &len, e->why, sizeof e->why);
        if (rc == 1) snprintf(e->why, sizeof e->why, "no record");
        if (rc != 0) continue;
        slots[k] = s;
        bytes[k] = b;
        lens[k] = len;
        k++;
    }
    uint64_t base = L->request + 1;
    L->request += (uint64_t)(k ? k : 0);
    int ran = k == 0 || L->env.parse_many(L->env.ctx, k, slots, bytes, lens, base, ans) == 0;
    for (int i = 0; i < k; i++) {
        HvLedgerSlot *e = &L->slot[slots[i]];
        char digest[65];
        if (!ran) {
            snprintf(e->why, sizeof e->why, "the parse worker did not answer");
            L->dropped++;
            continue;
        }
        ans[i].digest[64] = 0;
        if (L->env.digest(bytes[i], lens[i], digest) != 0 ||
            hv_ledger_accept(bytes[i], lens[i], digest, base + (uint64_t)i, slots[i], &ans[i], &L->x, e->why,
                             sizeof e->why) != 0) {
            L->dropped++;
            continue;
        }
        e->rec = ans[i].rec;
        e->known = 1;
    }
    free(buf), free(slots), free(bytes), free(lens), free(ans);
dups:
    /* Two records with one generation: neither is trusted (§7 step 2). */
    for (int a = 0; a < L->m.slot_count; a++)
        for (int b = a + 1; b < L->m.slot_count; b++) {
            if (!L->slot[a].known || !L->slot[b].known) continue;
            if (strcmp(L->slot[a].rec.generation, L->slot[b].rec.generation)) continue;
            L->slot[a].known = L->slot[b].known = 0;
            snprintf(L->slot[a].why, sizeof L->slot[a].why, "a generation shared with slot %d", b);
            snprintf(L->slot[b].why, sizeof L->slot[b].why, "a generation shared with slot %d", a);
        }
}

/* §9 steps 2-3, resumable: every slot without a valid migration-era record
 * gets one; then the marker says initialized. */
static int migrate(HvLedger *L, char *why, size_t n)
{
    L->migrated = 1;
    load(L);
    int fresh = L->m.origin == HV_LMO_FRESH;
    for (int s = 0; s < L->m.slot_count; s++) {
        HvLedgerSlot *e = &L->slot[s];
        if (e->known) {
            /* Resumed: a record from this migration is kept. After a
             * rollback every slot is re-fenced: a pre-ledger runner may have
             * used any of them, whatever its record says. */
            const HvSlotRec *r = &e->rec;
            if (r->state == HV_LS_FENCED && r->fence == HV_LF_MIGRATION) continue;
            if (fresh && r->state == HV_LS_RELEASED && r->owner == HV_LO_NONE) continue;
            if (L->m.origin != HV_LMO_AFTER_ROLLBACK)
                return fail(why, n, "a record that this migration did not write", NULL);
        } else if (strcmp(e->why, "no record") != 0) {
            /* An unreadable record in a migrating ledger: never overwritten. */
            char w[220];
            snprintf(w, sizeof w, "slot %d: %s", s, e->why);
            return fail(why, n, "an unreadable record during migration", w);
        }
        if (L->m.origin == HV_LMO_AFTER_ROLLBACK && e->known) {
            /* Re-fence with a fresh generation: the record's seq continues. */
            HvSlotRec r = e->rec;
            if (new_generation(L, r.generation) != 0) return fail(why, n, "no entropy for a generation", NULL);
            r.state = HV_LS_FENCED;
            r.seq++;
            r.owner = HV_LO_NONE;
            r.owner_id[0] = 0;
            r.has_process = 0;
            r.pid = 0;
            r.starttime = 0;
            r.fence = HV_LF_MIGRATION;
            r.fence_since = r.seq;
            memcpy(r.boot_id, L->env.boot_id, sizeof r.boot_id);
            if (set_evidence(L, &r) != 0) return fail(why, n, "the evidence configuration does not fit a record", NULL);
            r.created_at = r.updated_at = now(L);
            if (write_rec(L, &r, why, n) != 0) return -1;
            e->rec = r;
            continue;
        }
        if (establish(L, s, fresh, why, n) != 0) return -1;
    }
    return set_marker(L, HV_LM_INITIALIZED, L->m.origin, L->m.slot_count, why, n);
}

/* vm.slots raised (§3.4): each new slot fenced for migration first (a
 * pre-ledger runner may have used it), then the marker. */
static int raise_count(HvLedger *L, char *why, size_t n)
{
    int old = L->m.slot_count, want = L->cfg_slots;
    if (want <= old) return 0;
    if (grow(L, want) != 0) return fail(why, n, "out of memory", NULL);
    L->x.slot_count = want;      /* the records below are for slots < want */
    for (int s = old; s < want; s++) {
        HvSlotRec r;
        int rc = read_rec(L, s, &r, why, n);
        if (rc == 0 && r.state == HV_LS_FENCED && r.fence == HV_LF_MIGRATION) {
            L->slot[s].known = 1;
            L->slot[s].rec = r;
            continue;
        }
        /* An interrupted raise left a migration record: kept (above). Any
         * other record beyond slot_count is not ours to replace. */
        if (rc != 1 || establish(L, s, 0, why, n) != 0) {
            L->x.slot_count = old;
            return rc == 1 ? -1 : fail(why, n, "a record beyond slot_count that is not a migration fence", NULL);
        }
    }
    return set_marker(L, L->m.state, L->m.origin, want, why, n);
}

int hv_ledger_open(HvLedger *L, const HvLedgerOpen *o, const HvLedgerEnv *env, char *why, size_t n)
{
    memset(L, 0, sizeof *L);
    L->dfd = L->lockfd = -1;
    L->owner = o->owner;
    L->env = *env;
    L->x = o->expect;
    L->cfg_slots = o->cfg_slots;
    if (o->cfg_slots < 1 || o->cfg_slots > HV_LEDGER_SLOTS_MAX) return fail(why, n, "vm.slots out of range", NULL);
    if (!env->parse || !env->digest || !env->entropy) return fail(why, n, "no parse worker, digest or entropy", NULL);
    struct stat st;
    int absent = lstat(o->dir, &st) != 0 && errno == ENOENT;
    if (absent && o->mode) return fail(why, n, "there is no ledger", NULL);
    if (absent) {
        if (o->prior_ledger_use) return fail(why, n, "the ledger is missing, but state/ shows it was in use", NULL);
        if (mkdir(o->dir, 0700) != 0 || flush_parent(o->dir) != 0)
            return fail(why, n, "cannot create the ledger directory", strerror(errno));
    }
    if (hv_ledger_dir_open(o->dir, o->owner, &L->dfd, why, n) != 0) return -1;
    if (o->mode != HV_LEDGER_INSPECT && take_lock(L, why, n) != 0) goto out;
    int marker, records, beyond;
    if (enumerate(L, o->mode == HV_LEDGER_INSPECT, &marker, &records, &beyond, why, n) != 0) goto out;
    if (!marker && o->mode) {
        fail(why, n, "the ledger has no marker", NULL);
        goto out;
    }
    if (!marker) {
        /* Uninitialized: only a directory created before the first marker was durable. */
        if (records) {
            fail(why, n, "slot records without a marker", NULL);
            goto out;
        }
        if (o->prior_ledger_use) {
            fail(why, n, "the ledger has no marker, but state/ shows it was in use", NULL);
            goto out;
        }
        if (set_marker(L, HV_LM_MIGRATING, o->pre_ledger_state ? HV_LMO_PRE_LEDGER : HV_LMO_FRESH, o->cfg_slots,
                       why, n) != 0)
            goto out;
    } else {
        HvMarker m;
        char w[160] = "";
        if (read_marker(L, &m, w, sizeof w) != 0) {
            fail(why, n, "the marker is unreadable", w);
            goto out;
        }
        /* Records beyond slot_count: only an interrupted raise of an
         * initialized ledger (checked record by record in raise_count). */
        if (beyond >= m.slot_count && (m.state != HV_LM_INITIALIZED || beyond >= o->cfg_slots)) {
            fail(why, n, "a record beyond the marker's slot_count", NULL);
            goto out;
        }
        if (grow(L, m.slot_count) != 0) {
            fail(why, n, "out of memory", NULL);
            goto out;
        }
        L->m = m;
        L->x.slot_count = m.slot_count;
        if (o->mode == HV_LEDGER_INSPECT) {
            load(L);              /* whatever the marker says: shown, never changed */
            return 0;
        }
        if (o->mode && m.state != HV_LM_INITIALIZED) {
            fail(why, n, "the ledger is not initialized (start the runner to complete it)", NULL);
            goto out;
        }
        if (m.state == HV_LM_ROLLED_BACK &&
            set_marker(L, HV_LM_MIGRATING, HV_LMO_AFTER_ROLLBACK, m.slot_count, why, n) != 0)
            goto out;
        /* Mid-migration, vm.slots raised: the marker first, then the records. */
        if (L->m.state == HV_LM_MIGRATING && o->cfg_slots > L->m.slot_count &&
            set_marker(L, HV_LM_MIGRATING, L->m.origin, o->cfg_slots, why, n) != 0)
            goto out;
    }
    if (L->m.state == HV_LM_MIGRATING && migrate(L, why, n) != 0) goto out;
    if (L->m.state != HV_LM_INITIALIZED) {
        fail(why, n, "the marker is not initialized", NULL);
        goto out;
    }
    if (!L->migrated) load(L);
    if (!o->mode && raise_count(L, why, n) != 0) goto out;
    return 0;
out:
    hv_ledger_close(L);
    return -1;
}

void hv_ledger_close(HvLedger *L)
{
    if (L->lockfd >= 0) close(L->lockfd);
    if (L->dfd >= 0) close(L->dfd);
    free(L->slot);
    L->slot = NULL;
    L->lockfd = L->dfd = -1;
}

/* ── transitions (§4, §5) ──────────────────────────────────────────────── */

static int apply(HvLedger *L, int s, const HvSlotRec *r, char *why, size_t n)
{
    int rc = write_rec(L, r, why, n);
    if (rc == -1) return -1;
    L->slot[s].rec = *r;
    L->slot[s].uncertain = rc == -2;
    return rc;
}

int hv_ledger_commit(HvLedger *L, int s, HvLedgerTrans t, const HvSlotRec *next, char *why, size_t n)
{
    if (s < 0 || s >= L->m.slot_count) return fail(why, n, "no such slot", NULL);
    HvLedgerSlot *e = &L->slot[s];
    if (!e->known) return fail(why, n, "the slot's generation is unknown: operator recovery only", NULL);
    HvLedgerState to;
    if (hv_ledger_step(e->rec.state, t, &to) != 0 || to != next->state)
        return fail(why, n, "not a transition from the slot's state", hv_ledger_state_name(e->rec.state));
    if (t == HV_LT_RESERVE && (e->uncertain || s >= L->cfg_slots))
        return fail(why, n, "the slot is not allocatable", NULL);
    HvSlotRec r = e->rec;
    r.state = to;
    r.seq = e->rec.seq + 1;
    memcpy(r.boot_id, L->env.boot_id, sizeof r.boot_id);
    r.updated_at = now(L);
    r.fence = 0;
    r.fence_since = 0;
    if (t == HV_LT_RESERVE || t == HV_LT_REFENCE) {
        if (new_generation(L, r.generation) != 0) return fail(why, n, "no entropy for a generation", NULL);
        r.owner = t == HV_LT_RESERVE ? next->owner : HV_LO_NONE;
        memcpy(r.owner_id, t == HV_LT_RESERVE ? next->owner_id : "", t == HV_LT_RESERVE ? sizeof r.owner_id : 1);
        r.has_process = 0;
        r.pid = 0;
        r.starttime = 0;
        r.created_at = r.updated_at;
        if (set_evidence(L, &r) != 0) return fail(why, n, "the evidence configuration does not fit a record", NULL);
    }
    if (t == HV_LT_LAUNCH) {
        r.has_process = 1;
        r.pid = next->pid;
        r.starttime = next->starttime;
    }
    if (to == HV_LS_FENCED) {
        r.fence = t == HV_LT_REFENCE ? HV_LF_RECOVERY : next->fence;
        r.fence_since = r.seq;
    }
    return apply(L, s, &r, why, n);
}

int hv_ledger_rewrite(HvLedger *L, int s, char *why, size_t n)
{
    if (s < 0 || s >= L->m.slot_count || !L->slot[s].known) return fail(why, n, "no such slot", NULL);
    if (!L->slot[s].uncertain) return 0;
    HvSlotRec r = L->slot[s].rec;
    r.seq++;
    r.updated_at = now(L);
    return apply(L, s, &r, why, n);
}

int hv_ledger_used(const HvLedger *L)
{
    int u = 0;
    for (int s = 0; s < L->m.slot_count; s++) {
        const HvLedgerSlot *e = &L->slot[s];
        if (!e->known || e->uncertain || e->quiet_owed || e->fence_owed || !hv_ledger_allocatable(e->rec.state))
            u++;
    }
    return u;
}

int hv_ledger_pick(const HvLedger *L)
{
    int lim = L->cfg_slots < L->m.slot_count ? L->cfg_slots : L->m.slot_count;
    for (int s = 0; s < lim; s++) {
        const HvLedgerSlot *e = &L->slot[s];
        if (e->known && !e->uncertain && !e->quiet_owed && !e->fence_owed && hv_ledger_allocatable(e->rec.state))
            return s;
    }
    return -1;
}

int hv_ledger_ambiguous(const HvLedger *L)
{
    int a = 0;
    for (int s = 0; s < L->m.slot_count; s++) a += !L->slot[s].known;
    return a;
}

int hv_ledger_quarantine_reset(HvLedger *L, int s, char *why, size_t n)
{
    if (L->lockfd < 0) return fail(why, n, "not opened under the lock", NULL);
    if (s < 0 || s >= L->m.slot_count) return fail(why, n, "no such slot", NULL);
    if (L->slot[s].known) return fail(why, n, "the slot's generation is known: release it on evidence", NULL);
    if (mkdirat(L->dfd, "quarantine", 0700) != 0 && errno != EEXIST)
        return fail(why, n, "cannot create quarantine/", strerror(errno));
    int q = openat(L->dfd, "quarantine", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    struct stat st;
    if (q < 0 || fstat(q, &st) != 0 || st.st_uid != L->owner || (st.st_mode & 07777) != 0700) {
        if (q >= 0) close(q);
        return fail(why, n, "quarantine/ is not the runner's, mode 0700", NULL);
    }
    char name[16], kept[64];
    slot_name(s, name);
    snprintf(kept, sizeof kept, "%s.%llu", name, (unsigned long long)now(L));
    if (renameat(L->dfd, name, q, kept) != 0 && errno != ENOENT) {
        int err = errno;
        close(q);
        return fail(why, n, "cannot move the record into quarantine/", strerror(err));
    }
    int fq = hv_ledger_flush(q);
    close(q);
    if (fq != 0 || hv_ledger_flush(L->dfd) != 0) return fail(why, n, "cannot flush the ledger directory", NULL);
    return establish(L, s, 1, why, n);
}

int hv_ledger_mark_rolled_back(HvLedger *L, char *why, size_t n)
{
    if (L->lockfd < 0) return fail(why, n, "not opened under the lock", NULL);
    return set_marker(L, HV_LM_ROLLED_BACK, L->m.origin, L->m.slot_count, why, n);
}
