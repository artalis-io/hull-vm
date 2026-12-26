/*
 * images.c - image trees and ext4 images (mkfs.ext4 -d, e2fsprogs >= 1.43).
 *
 * The guest only ever sees block images, never a host directory. mkfs.ext4 -d
 * records the source tree's ownership and modes, so files are first copied
 * into a scratch tree with plain modes: 0444 / 0555, directories 0555.
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#include "hv.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

static int copy_one(const char *s, const char *d, int exec)
{
    int in = open(s, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (in < 0) return -1;
    int out = open(d, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (out < 0) {
        close(in);
        return -1;
    }
    char buf[65536];
    ssize_t r;
    int rc = 0;
    while ((r = read(in, buf, sizeof buf)) != 0) {
        if (r < 0) {
            if (errno == EINTR) continue;
            rc = -1;
            break;
        }
        for (ssize_t off = 0; off < r;) {
            ssize_t w = write(out, buf + off, (size_t)(r - off));
            if (w < 0 && errno == EINTR) continue;
            if (w <= 0) { rc = -1; break; }
            off += w;
        }
        if (rc) break;
    }
    close(in);
    if (fchmod(out, exec ? 0555 : 0444) != 0) rc = -1;
    if (close(out) != 0) rc = -1;
    return rc;
}

/* Copy the files of `only` from src_root into dst_root with plain modes,
 * then set every directory to 0555. */
int hv_copy_plain(const char *src_root, const char *dst_root, const HvFileSet *only, HvErr *e)
{
    if (hv_mkdirs(dst_root, 0755) != 0) {
        hv_err_set(e, HV_FAILED, "disk_make", "cannot create %s", dst_root);
        return -1;
    }
    char s[4096], d[4096];
    for (int i = 0; i < only->n; i++) {
        if (hv_path_join(s, sizeof s, src_root, only->f[i].name) ||
            hv_path_join(d, sizeof d, dst_root, only->f[i].name)) goto fail;
        char dir[4096];
        snprintf(dir, sizeof dir, "%s", d);
        char *slash = strrchr(dir, '/');
        if (slash) {
            *slash = 0;
            if (hv_mkdirs(dir, 0755) != 0) goto fail;
        }
        if (copy_one(s, d, only->f[i].exec) != 0) goto fail;
    }
    /* Directories read-only: walk each file's ancestors. */
    for (int i = 0; i < only->n; i++) {
        hv_path_join(d, sizeof d, dst_root, only->f[i].name);
        char *slash;
        while ((slash = strrchr(d, '/')) && strlen(d) > strlen(dst_root)) {
            *slash = 0;
            chmod(d, 0555);
        }
    }
    chmod(dst_root, 0555);
    return 0;
fail:
    hv_err_set(e, HV_FAILED, "disk_make", "cannot copy %s into the image tree", only->f[0].name);
    return -1;
}

int hv_mkfs_ext4(const HvConfig *c, const char *tree, const char *img, const char *label,
                 int size_mib, uid_t owner, HvErr *e)
{
    if (size_mib <= 0 || size_mib > 65536) {
        hv_err_set(e, HV_FAILED, "disk_make", "bad image size %d MiB for %s", size_mib, label);
        return -1;
    }
    int fd = open(img, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0 || ftruncate(fd, (off_t)size_mib << 20) != 0) {
        if (fd >= 0) close(fd);
        hv_err_set(e, HV_FAILED, "disk_make", "cannot create %s: %s", img, strerror(errno));
        return -1;
    }
    close(fd);
    char owner_opt[64];
    snprintf(owner_opt, sizeof owner_opt, "root_owner=%u:%u", (unsigned)owner, (unsigned)owner);
    const char *argv[16];
    int k = 0;
    argv[k++] = c->vm.mkfs;
    argv[k++] = "-q";
    argv[k++] = "-F";
    argv[k++] = "-L";
    argv[k++] = label;
    argv[k++] = "-b";
    argv[k++] = "4096";
    /* No journal. The guest syncs and powers off without unmounting, and
     * debugfs reads a drive without replaying its journal: a file whose
     * last transaction was still only in the journal was missing on the host
     * (a build's /result.json, about 1 in 20 on a loaded Mac). Without one,
     * the guest's sync writes the metadata in place. The drives are
     * disposable, so nothing needs the journal's crash recovery. */
    argv[k++] = "-O";
    argv[k++] = "^has_journal";
    argv[k++] = "-E";
    argv[k++] = owner_opt;
    if (tree) {
        argv[k++] = "-d";
        argv[k++] = tree;
    }
    argv[k++] = img;
    argv[k] = NULL;
    HvSpawn s = {.argv = argv, .timeout_s = 300, .out_max = 4096, .stdout_fd = -1};
    int status = 0;
    char *out = NULL;
    size_t n = 0;
    if (hv_run(&s, &status, &out, &n) != 0 || !WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        hv_err_set(e, HV_FAILED, "disk_make", "mkfs.ext4 %s: %s", label, out ? out : "did not run");
        free(out);
        return -1;
    }
    free(out);
    /* mke2fs always creates a root-only lost+found; the guest should see
     * exactly the staged files, so remove it from images made from a tree. */
    if (tree) {
        const char *dargv[] = {c->vm.debugfs, "-w", "-R", "rmdir /lost+found", img, NULL};
        HvSpawn d = {.argv = dargv, .timeout_s = 60, .out_max = 1024, .stdout_fd = -1};
        out = NULL;
        if (hv_run(&d, &status, &out, &n) != 0 || !WIFEXITED(status) || WEXITSTATUS(status) != 0) {
            hv_err_set(e, HV_FAILED, "disk_make", "debugfs (lost+found) %s: %s", label,
                       out ? out : "did not run");
            free(out);
            return -1;
        }
        free(out);
    }
    return 0;
}
