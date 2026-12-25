/*
 * disk_ext4.c - the raw ext4 disk format (docs/architecture.md §2.5), shared by
 * the VMM drivers that attach raw images (Firecracker, Virtualization.framework):
 * a drive from a staged tree (mkfs.ext4 -d), and files read back from a
 * guest-written drive (debugfs, unprivileged, each under RLIMIT_FSIZE).
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#include "hv.h"

#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

int hv_ext4_drive_from_tree(const HvConfig *c, const char *tree, const char *out_base,
                              const char *label, int ro, int size_mib, uid_t owner,
                              char *path_out, size_t n, HvErr *e)
{
    (void)ro;
    snprintf(path_out, n, "%s.ext4", out_base);
    return hv_mkfs_ext4(c, tree, path_out, label, size_mib, owner, e);
}

/* A word on debugfs's command line (lib/ss): double-quoted, a quote inside
 * doubled. Control characters are refused: nothing the runner asks for has
 * one. */
static int ss_quote(char *out, size_t n, const char *s)
{
    size_t k = 0;
    if (n < 3) return -1;
    out[k++] = '"';
    for (; *s; s++) {
        unsigned char ch = (unsigned char)*s;
        if (ch < 0x20 || ch == 0x7f) return -1;
        if (k + (ch == '"' ? 2 : 1) + 2 > n) return -1;
        if (ch == '"') out[k++] = '"';
        out[k++] = (char)ch;
    }
    out[k++] = '"';
    out[k] = 0;
    return 0;
}

/* An absolute path in the image whose components are all plain names (no
 * empty, `.` or `..` component: the image has real `.` and `..` entries). */
static int image_path_ok(const char *p)
{
    if (p[0] != '/' || !p[1]) return 0;
    for (const char *c = p + 1; *c;) {
        const char *sl = strchr(c, '/');
        size_t l = sl ? (size_t)(sl - c) : strlen(c);
        if (l == 0 || (l == 1 && c[0] == '.') || (l == 2 && c[0] == '.' && c[1] == '.')) return 0;
        c += l + (sl ? 1 : 0);
    }
    return 1;
}

typedef struct {
    const HvConfig *c;
    const char *img, *dest;
    uid_t uid;
    gid_t gid;
    int drop;
} X4;

static int x4_run(const X4 *x, const char *cmd, uint64_t fsize, int *st, char **o)
{
    const char *argv[] = {x->c->vm.debugfs, "-R", cmd, x->img, NULL};
    HvSpawn s = {.argv = argv, .cwd = x->dest, .uid = x->uid, .gid = x->gid, .drop = x->drop,
                 .timeout_s = 300, .out_max = 4096, .stdout_fd = -1, .fsize_max = fsize};
    size_t on = 0;
    *st = 0;
    *o = NULL;
    return hv_run(&s, st, o, &on);
}

enum { X4_REGULAR, X4_DIRECTORY, X4_OTHER };

/* `stat` of one path in the image, which debugfs resolves following links in
 * every component but the last (so the caller checks each prefix in turn).
 * Returns 1 found (kind, inode, size), 0 absent, -1 failed. The text is
 * debugfs's own report, read by the extracting uid; only its fixed header is
 * used here: "Inode: N   Type: T    Mode: ..." and "Size: N". */
static int x4_stat(const X4 *x, const char *path, int *kind, unsigned long *ino, uint64_t *size)
{
    char q[600], cmd[700];
    if (ss_quote(q, sizeof q, path) != 0 || snprintf(cmd, sizeof cmd, "stat %s", q) >= (int)sizeof cmd)
        return -1;
    int st;
    char *o;
    int rc = -1;
    if (x4_run(x, cmd, 0, &st, &o) != 0 || !WIFEXITED(st) || WEXITSTATUS(st) != 0 || !o) goto out;
    char *h = strstr(o, "Inode: ");
    if (!h || (h != o && h[-1] != '\n')) {
        if (strstr(o, "File not found by ext2_lookup")) rc = 0;
        goto out;
    }
    char *end;
    errno = 0;
    unsigned long n = strtoul(h + 7, &end, 10);
    if (errno || end == h + 7 || n == 0) goto out;
    while (*end == ' ') end++;
    if (strncmp(end, "Type: ", 6) != 0) goto out;
    const char *t = end + 6;
    *kind = !strncmp(t, "regular ", 8) ? X4_REGULAR : !strncmp(t, "directory ", 10) ? X4_DIRECTORY : X4_OTHER;
    *ino = n;
    *size = 0;
    if (*kind == X4_REGULAR) {
        char *z = strstr(t, "  Size: ");
        if (!z) goto out;
        errno = 0;
        unsigned long long v = strtoull(z + 8, &end, 10);
        if (errno || end == z + 8) goto out;
        *size = (uint64_t)v;
    }
    rc = 1;
out:
    free(o);
    return rc;
}

/* The drive is moved out of the jail (the extractor cannot traverse it, and
 * root never reads the image), checked to be a plain file with one link, and
 * handed to the extracting uid: the VM's own slot uid when jailed (it owns
 * nothing else while the slot is held), never the shared helper uid. It goes
 * back into the jail afterwards, so a later extraction from the same drive
 * (a job's result, then each export) finds it there, and the jail's removal
 * removes it.
 *
 * Each file is looked up one component at a time: every directory on the way
 * a directory, the file itself a regular file, no link anywhere (debugfs
 * would follow one). Absent: skipped. A link, a directory, a device or a
 * non-directory on the way: extract_not_file. Larger than its cap:
 * extract_over_cap, before any byte is written. The file is then dumped by
 * inode number as the extracting uid, under RLIMIT_FSIZE as well. */
int hv_ext4_disk_extract(const HvConfig *c, HvVm *vm, const char *drive, const char *scratch,
                           const char *const *gpaths, const char *const *names,
                           const uint64_t *caps, int n, const char *dest, uid_t *uid_out,
                           gid_t *gid_out, HvErr *e)
{
    uid_t xuid;
    gid_t xgid;
    hv_confiner_select(c)->extract_identity(c, vm, &xuid, &xgid);
    int drop = hv_drop_for(xuid);   /* a root dev runner with confinement too */
    char jimg[700], img[700];
    if (snprintf(jimg, sizeof jimg, "%s/%s.ext4", vm->be.root, drive) >= (int)sizeof jimg ||
        snprintf(img, sizeof img, "%s/%s.ext4", scratch, drive) >= (int)sizeof img) {
        hv_err_set(e, HV_FAILED, "disk_extract", "path too long");
        return -1;
    }
    if (hv_move_file(jimg, img) != 0) {
        hv_err_set(e, HV_FAILED, "disk_extract", "cannot move the %s drive out of the jail", drive);
        return -1;
    }
    int rc = -1;
    if (drop) {
        /* The jail was writable by the VMM: a regular file, and never a link
         * root would follow. */
        int ifd = open(img, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
        struct stat ist;
        int ok = ifd >= 0 && fstat(ifd, &ist) == 0 && S_ISREG(ist.st_mode) && ist.st_nlink == 1 &&
                 fchown(ifd, xuid, xgid) == 0 && fchmod(ifd, 0400) == 0;
        if (ifd >= 0) close(ifd);
        if (!ok) {
            hv_err_set(e, HV_FAILED, "disk_extract", "cannot hand the %s drive to the extractor", drive);
            goto out;
        }
    }
    if (hv_mkdirs(dest, 0700) != 0 || (drop && chown(dest, xuid, xgid) != 0)) {
        hv_err_set(e, HV_FAILED, "disk_extract", "cannot create %s", dest);
        goto out;
    }
    X4 x = {c, img, dest, xuid, xgid, drop};
    for (int i = 0; i < n; i++) {
        const char *gp = gpaths[i];
        if (strlen(gp) >= 512 || !image_path_ok(gp)) {
            hv_err_set(e, HV_FAILED, "disk_extract", "bad path in the %s drive", drive);
            goto out;
        }
        char pre[512];
        int kind = X4_OTHER, found = 1;
        unsigned long ino = 0;
        uint64_t size = 0;
        for (const char *sl = strchr(gp + 1, '/');; sl = strchr(sl + 1, '/')) {
            size_t l = sl ? (size_t)(sl - gp) : strlen(gp);
            memcpy(pre, gp, l);
            pre[l] = 0;
            int r = x4_stat(&x, pre, &kind, &ino, &size);
            if (r < 0) {
                hv_err_set(e, HV_FAILED, "disk_extract", "debugfs cannot look up %s in the %s drive", gp, drive);
                goto out;
            }
            if (r == 0) {
                found = 0;
                break;
            }
            if (sl ? kind != X4_DIRECTORY : kind != X4_REGULAR) {
                hv_err_set(e, HV_FAILED, "extract_not_file", "%s in the %s drive is not a plain file", gp, drive);
                goto out;
            }
            if (!sl) break;
        }
        if (!found) continue;                       /* absent in the guest */
        if (size > caps[i]) {
            hv_err_set(e, HV_FAILED, "extract_over_cap", "%s in the %s drive is over %llu bytes", gp,
                       drive, (unsigned long long)caps[i]);
            goto out;
        }
        char dq[1300], cmd[1400];
        char dpath[1200];
        /* -p: the file's mode from the image (the built app is executable);
         * its owner cannot be set by this uid and is not used: the stage
         * worker keeps only the exec bit. */
        if (snprintf(dpath, sizeof dpath, "%s/%s", dest, names[i]) >= (int)sizeof dpath ||
            ss_quote(dq, sizeof dq, dpath) != 0 ||
            snprintf(cmd, sizeof cmd, "dump -p <%lu> %s", ino, dq) >= (int)sizeof cmd) {
            hv_err_set(e, HV_FAILED, "disk_extract", "path too long");
            goto out;
        }
        int st;
        char *o;
        /* RLIMIT_FSIZE 0 would mean none: a cap of 0 has been met above. */
        if (x4_run(&x, cmd, caps[i] ? caps[i] : 1, &st, &o) != 0 || !WIFEXITED(st) || WEXITSTATUS(st) != 0) {
            if (WIFSIGNALED(st) && WTERMSIG(st) == SIGXFSZ)
                hv_err_set(e, HV_FAILED, "extract_over_cap", "%s in the %s drive is over %llu bytes",
                           gp, drive, (unsigned long long)caps[i]);
            else
                hv_err_set(e, HV_FAILED, "disk_extract", "debugfs: %s", o ? o : "did not run");
            free(o);
            goto out;
        }
        free(o);
    }
    *uid_out = xuid;
    *gid_out = xgid;
    rc = 0;
out:
    if (hv_move_file(img, jimg) != 0) unlink(img);
    return rc;
}

/* Recovery, the VMM confirmed gone: the drive leaves the VM's root before the
 * root is removed. Only a plain file with one link moves, and never over an
 * existing dest; the extractor checks it again before reading it. */
int hv_ext4_keep_drive(const char *root, HvKeep *keep)
{
    if (!keep || !root || !root[0] || !keep->drive || !keep->dest) return -1;
    char p[800];
    struct stat sb;
    if (snprintf(p, sizeof p, "%s/%s.ext4", root, keep->drive) >= (int)sizeof p) return -1;
    if (lstat(p, &sb) != 0 || !S_ISREG(sb.st_mode) || sb.st_nlink != 1) return -1;
    if (lstat(keep->dest, &sb) == 0 || errno != ENOENT) return -1;
    if (hv_move_file(p, keep->dest) != 0) return -1;
    keep->kept = 1;
    return 0;
}
