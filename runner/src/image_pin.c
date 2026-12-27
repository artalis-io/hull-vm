/*
 * image_pin.c - an image checked against its pinned digest.
 *
 * The build image is pinned at install (vm.build_rootfs_sha256, written by
 * the installer from the digests it verified). The runner never hashes it on
 * the event loop: it advertises the pin at once, verifies the file on a
 * worker, and every job's VM is prepared only after a check here has passed.
 *
 * A check opens the file without following links and hashes it only when its
 * identity changed since the last hash: device, inode, size and mtime.
 * Replacing the file gives a new inode; writing it in place changes its mtime.
 * Either way the next check hashes it again. The result for an identity is
 * kept, so a mismatch stays a mismatch until the file changes.
 *
 * Not the ctime: every backend places the image in a VM's root by a hard
 * link, so each VM's prepare and removal changes it. With the ctime in the
 * identity, every job hashed the whole image again, and a check that a link
 * overlapped failed as changed while hashed.
 *
 * Not covered, until the runner's next start (a new pin hashes in full):
 * an in-place rewrite of the same size with its mtime set back, or within one
 * file-timestamp tick of the last hash (Linux timestamps are coarse, a few
 * ms); and a change between a passed check and the backend's link or copy.
 * Each needs root: the image and every directory to it are root's and not
 * writable by others (config.c, system mode), and root can rewrite the pin.
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#include "hv.h"

#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#ifdef __APPLE__
#define MTIME(s) ((s).st_mtimespec)
#else
#define MTIME(s) ((s).st_mtim)
#endif

typedef struct {
    dev_t dev;
    ino_t ino;
    off_t size;
    struct timespec mtime;
} Ident;

struct HvImagePin {
    pthread_mutex_t mu;
    char path[512], want[65];
    int have;                      /* got and ok are for id */
    Ident id;
    char got[65];
    int ok;
    unsigned hashes;
};

static Ident ident_of(const struct stat *st)
{
    Ident i;
    memset(&i, 0, sizeof i);
    i.dev = st->st_dev;
    i.ino = st->st_ino;
    i.size = st->st_size;
    i.mtime = MTIME(*st);
    return i;
}

static int ident_eq(const Ident *a, const Ident *b)
{
    return a->dev == b->dev && a->ino == b->ino && a->size == b->size && a->mtime.tv_sec == b->mtime.tv_sec &&
           a->mtime.tv_nsec == b->mtime.tv_nsec;
}

HvImagePin *hv_image_pin_new(const char *path, const char *want_sha256)
{
    HvImagePin *p = hv_xcalloc(1, sizeof *p);
    pthread_mutex_init(&p->mu, NULL);
    snprintf(p->path, sizeof p->path, "%s", path ? path : "");
    snprintf(p->want, sizeof p->want, "%s", want_sha256 ? want_sha256 : "");
    return p;
}

void hv_image_pin_free(HvImagePin *p)
{
    if (!p) return;
    pthread_mutex_destroy(&p->mu);
    free(p);
}

unsigned hv_image_pin_hashes(HvImagePin *p)
{
    pthread_mutex_lock(&p->mu);
    unsigned n = p->hashes;
    pthread_mutex_unlock(&p->mu);
    return n;
}

/* 0: the file is a plain file and, when pinned, matches the pin; got is its
 * digest. -1: image_unreadable or image_mismatch (got is the digest found,
 * or ""). */
int hv_image_pin_check(HvImagePin *p, char got[65], HvErr *e)
{
    got[0] = 0;
    pthread_mutex_lock(&p->mu);
    int rc = -1;
    struct stat st;
    int fd = open(p->path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0 || fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        hv_err_set(e, HV_DEPENDENCY, "image_unreadable", "the build image is not a readable plain file: %s",
                   p->path);
        p->have = 0;
        goto out;
    }
    Ident id = ident_of(&st);
    if (!p->have || !ident_eq(&id, &p->id)) {
        char h[65];
        p->hashes++;
        if (hv_sha256_fd(fd, h, NULL) != 0) {
            hv_err_set(e, HV_DEPENDENCY, "image_unreadable", "cannot read the build image: %s", p->path);
            p->have = 0;
            goto out;
        }
        /* Changed while hashed: the digest is of no one identity. */
        struct stat st2;
        int same = fstat(fd, &st2) == 0;
        if (same) {
            Ident after = ident_of(&st2);
            same = ident_eq(&id, &after);
        }
        if (!same) {
            hv_err_set(e, HV_DEPENDENCY, "image_unreadable", "the build image changed while it was checked: %s",
                       p->path);
            p->have = 0;
            goto out;
        }
        memcpy(p->got, h, sizeof h);
        p->id = id;
        p->ok = !p->want[0] || !strcmp(h, p->want);
        p->have = 1;
    }
    memcpy(got, p->got, 65);
    if (!p->ok) {
        hv_err_set(e, HV_VERIFY, "image_mismatch", "the build image %s is %.16s..., not its pin %.16s...", p->path,
                   p->got, p->want);
        goto out;
    }
    rc = 0;
out:
    if (fd >= 0) close(fd);
    pthread_mutex_unlock(&p->mu);
    return rc;
}
