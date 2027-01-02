/*
 * ledger_io.c - the slot ledger's files (ledger_io.h).
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#include "ledger_io.h"

#include "ledger.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#ifdef HV_FAULT_HOOKS
int (*hv_ledger_fault)(int step);
#define FAULT(step) (hv_ledger_fault && hv_ledger_fault(step))
#else
#define FAULT(step) 0
#endif

static int fail(char *why, size_t n, const char *what, int err)
{
    if (why && n) {
        if (err) snprintf(why, n, "%s: %s", what, strerror(err));
        else snprintf(why, n, "%s", what);
    }
    return -1;
}

/* Flush a descriptor's data to stable storage. On macOS fsync() does not
 * flush the drive's cache: F_FULLFSYNC does, and there is no fallback. */
static int flush_fd(int fd)
{
#if defined(__APPLE__)
    return fcntl(fd, F_FULLFSYNC) == -1 ? -1 : 0;
#else
    return fsync(fd);
#endif
}

int hv_ledger_dir_open(const char *path, uid_t owner, int *dfd, char *why, size_t n)
{
    int fd = open(path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return fail(why, n, "cannot open the ledger directory", errno);
    struct stat st;
    if (fstat(fd, &st) != 0) {
        int err = errno;
        close(fd);
        return fail(why, n, "cannot stat the ledger directory", err);
    }
    if (!S_ISDIR(st.st_mode) || st.st_uid != owner || (st.st_mode & 07777) != 0700) {
        close(fd);
        return fail(why, n, "the ledger directory is not a directory of the runner's, mode 0700", 0);
    }
    *dfd = fd;
    return 0;
}

int hv_ledger_name_ok(const char *name, int *slot)
{
    if (!strcmp(name, "LEDGER")) {
        *slot = -1;
        return 1;
    }
    int v = 0, digits = 0;
    const char *p = name;
    for (; *p >= '0' && *p <= '9'; p++) {
        if (digits == 4) return 0;
        v = v * 10 + (*p - '0');
        digits++;
    }
    if (digits == 0 || (digits > 1 && name[0] == '0') || strcmp(p, ".json") || v >= HV_LEDGER_SLOTS_MAX) return 0;
    *slot = v;
    return 1;
}

static int same(const struct stat *a, const struct stat *b)
{
#if defined(__APPLE__)
    return a->st_ino == b->st_ino && a->st_dev == b->st_dev && a->st_size == b->st_size &&
           a->st_mtimespec.tv_sec == b->st_mtimespec.tv_sec && a->st_mtimespec.tv_nsec == b->st_mtimespec.tv_nsec &&
           a->st_ctimespec.tv_sec == b->st_ctimespec.tv_sec && a->st_ctimespec.tv_nsec == b->st_ctimespec.tv_nsec;
#else
    return a->st_ino == b->st_ino && a->st_dev == b->st_dev && a->st_size == b->st_size &&
           a->st_mtim.tv_sec == b->st_mtim.tv_sec && a->st_mtim.tv_nsec == b->st_mtim.tv_nsec &&
           a->st_ctim.tv_sec == b->st_ctim.tv_sec && a->st_ctim.tv_nsec == b->st_ctim.tv_nsec;
#endif
}

static int file_ok(const struct stat *st, uid_t owner)
{
    return S_ISREG(st->st_mode) && st->st_uid == owner && (st->st_mode & 07777) == 0600 && st->st_nlink == 1;
}

int hv_ledger_read(int dfd, const char *name, uid_t owner, char *buf, size_t cap, size_t *len,
                   char *why, size_t n)
{
    int slot;
    if (!hv_ledger_name_ok(name, &slot)) return fail(why, n, "not a ledger file name", 0);
    if (cap < HV_LEDGER_BYTES_MAX + 1) return fail(why, n, "read buffer too small", 0);
    int fd = openat(dfd, name, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) {
        if (errno == ENOENT) return 1;
        return fail(why, n, "cannot open", errno);
    }
    struct stat a, b;
    if (fstat(fd, &a) != 0) {
        int err = errno;
        close(fd);
        return fail(why, n, "cannot stat", err);
    }
    if (!file_ok(&a, owner)) {
        close(fd);
        return fail(why, n, "not a regular file of the runner's, mode 0600, with one link", 0);
    }
    if (a.st_size > HV_LEDGER_BYTES_MAX) {
        close(fd);
        return fail(why, n, "over 4096 bytes", 0);
    }
    size_t got = 0;
    for (;;) {
        if (got > HV_LEDGER_BYTES_MAX) break;
        ssize_t r = read(fd, buf + got, HV_LEDGER_BYTES_MAX + 1 - got);
        if (r < 0 && errno == EINTR) continue;
        if (r < 0) {
            int err = errno;
            close(fd);
            return fail(why, n, "cannot read", err);
        }
        if (r == 0) break;
        got += (size_t)r;
    }
    if (got > HV_LEDGER_BYTES_MAX) {
        close(fd);
        return fail(why, n, "over 4096 bytes", 0);
    }
    int again = fstat(fd, &b);
    close(fd);
    if (again != 0 || !same(&a, &b) || (off_t)got != b.st_size) return fail(why, n, "changed while it was read", 0);
    buf[got] = 0;
    *len = got;
    return 0;
}

int hv_ledger_flush(int fd) { return flush_fd(fd); }

int hv_ledger_remove_stale_tmp(int dfd, const char *name, uid_t owner, char *why, size_t n)
{
    int slot;
    if (!hv_ledger_name_ok(name, &slot)) return fail(why, n, "not a ledger file name", 0);
    char tmp[32];
    if (snprintf(tmp, sizeof tmp, "%s.tmp", name) >= (int)sizeof tmp) return fail(why, n, "name too long", 0);
    /* A stale tmp (a crash during an earlier write): only ours is removed. */
    struct stat st;
    if (fstatat(dfd, tmp, &st, AT_SYMLINK_NOFOLLOW) != 0) {
        if (errno == ENOENT) return 0;
        return fail(why, n, "cannot check for a leftover tmp", errno);
    }
    if (!S_ISREG(st.st_mode) || st.st_uid != owner || st.st_nlink != 1)
        return fail(why, n, "a leftover tmp that is not the runner's", 0);
    if (unlinkat(dfd, tmp, 0) != 0) return fail(why, n, "cannot remove a leftover tmp", errno);
    return 1;
}

int hv_ledger_write(int dfd, const char *name, const char *bytes, size_t len, uid_t owner,
                    char *why, size_t n)
{
    int slot;
    if (!hv_ledger_name_ok(name, &slot)) return fail(why, n, "not a ledger file name", 0);
    if (len > HV_LEDGER_BYTES_MAX) return fail(why, n, "over 4096 bytes", 0);
    char tmp[32];
    if (snprintf(tmp, sizeof tmp, "%s.tmp", name) >= (int)sizeof tmp) return fail(why, n, "name too long", 0);
    if (hv_ledger_remove_stale_tmp(dfd, name, owner, why, n) < 0) return -1;
    if (FAULT(1)) return fail(why, n, "create (fault hook)", 0);
    int fd = openat(dfd, tmp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0) return fail(why, n, "cannot create the tmp", errno);
    int err = 0;
    const char *what = NULL;
    size_t off = 0, want = len;
    if (FAULT(2)) {
        want = len / 2;
        what = "write (fault hook)";
    }
    while (off < want) {
        ssize_t w = write(fd, bytes + off, want - off);
        if (w < 0 && errno == EINTR) continue;
        if (w <= 0) {
            err = w < 0 ? errno : EIO;
            what = "cannot write the tmp";
            break;
        }
        off += (size_t)w;
    }
    if (!what && fchmod(fd, 0600) != 0) {
        err = errno;
        what = "cannot set the tmp's mode";
    }
    if (!what && (FAULT(3) || flush_fd(fd) != 0)) {
        err = errno;
        what = "cannot flush the tmp";
    }
    int closed = close(fd);
    if (!what && (FAULT(4) || closed != 0)) {
        err = errno;
        what = "cannot close the tmp";
    }
    if (!what && (FAULT(5) || renameat(dfd, tmp, dfd, name) != 0)) {
        err = errno;
        what = "cannot rename the tmp";
    }
    if (what) {
        (void)unlinkat(dfd, tmp, 0);
        return fail(why, n, what, err);
    }
    if (FAULT(6) || flush_fd(dfd) != 0) {
        fail(why, n, "renamed, but cannot flush the directory", errno);
        return -2;
    }
    return 0;
}
