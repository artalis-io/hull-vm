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

/* The drive is moved out of the jail (the extractor cannot traverse it, and
 * root never reads the image), checked to be a plain file with one link, and
 * handed to the extracting uid: the VM's own slot uid when jailed (it owns
 * nothing else while the slot is held), never the shared helper uid. debugfs
 * then dumps each listed file as that uid, under RLIMIT_FSIZE. */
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
    for (int i = 0; i < n; i++) {
        char cmd[1400];
        /* -p: the file's mode from the image (the built app is executable);
         * its owner cannot be set by this uid and is not used: the stage
         * worker keeps only the exec bit. */
        if (snprintf(cmd, sizeof cmd, "dump -p %s %s/%s", gpaths[i], dest, names[i]) >= (int)sizeof cmd) {
            hv_err_set(e, HV_FAILED, "disk_extract", "path too long");
            goto out;
        }
        const char *argv[] = {c->vm.debugfs, "-R", cmd, img, NULL};
        HvSpawn s = {.argv = argv, .cwd = dest, .uid = xuid, .gid = xgid, .drop = drop,
                     .timeout_s = 300, .out_max = 4096, .stdout_fd = -1, .fsize_max = caps[i]};
        int st = 0;
        char *o = NULL;
        size_t on = 0;
        if (hv_run(&s, &st, &o, &on) != 0 || !WIFEXITED(st) || WEXITSTATUS(st) != 0) {
            if (WIFSIGNALED(st) && WTERMSIG(st) == SIGXFSZ)
                hv_err_set(e, HV_FAILED, "extract_over_cap", "%s in the %s drive is over %llu bytes",
                           gpaths[i], drive, (unsigned long long)caps[i]);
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
    unlink(img);
    return rc;
}
