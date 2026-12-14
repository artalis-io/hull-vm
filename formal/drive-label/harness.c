/*
 * formal/drive-label - CBMC harness for the guest init's drive lookup
 * (guest/init/hull-vm-init.c: find_label). Every guest finds its drives
 * (pkg, data, input, src, out) by the ext4 label the host wrote, never by
 * device name; a wrong answer would mount the wrong drive. The production file
 * is included unchanged.
 *
 * Check (memory safety from the flags in checks.json):
 *   check_find_label_N   /sys/block lists N (0..DEVS) entries, each with any
 *                        name of up to HV_CBMC_LEN bytes; each device may
 *                        fail to open, return a short read, or have any
 *                        ext4 magic and any 16-byte volume name. Then
 *                        find_label("data", dev, sizeof dev):
 *                          - returns 0 exactly when one device matches (not
 *                            ".*", "loop*" or "ram*"; opened; full 136-byte
 *                            read; magic 0xEF53; volume name, cut at 16
 *                            bytes, equal to the label), and dev is then
 *                            "/dev/<its name>";
 *                          - otherwise returns -1 with errno ENOENT (none)
 *                            or EEXIST (two or more);
 *                          - every device it opened is closed, and the
 *                            directory is closed exactly once.
 *
 * Not covered: two or more devices (check_find_label_2, _3), which is where
 * uniqueness (EEXIST) lives. CBMC 6.11.0 reports counterexamples for them
 * that cannot happen: a native build of this harness, replaying one, holds
 * every assertion, and CBMC's own trace shows dev equal to the expected path
 * while reporting the comparison failed. With --no-simplify it aborts on an
 * internal invariant. The entries stay here for a later CBMC.
 *
 * Environment (stubs, each with its contract):
 *   opendir(path)        a directory handle, or NULL.
 *   readdir(d)           the next of DEVS entries (name: any HV_CBMC_LEN
 *                        bytes, then NUL), then NULL.
 *   closedir(d)          counted; returns 0.
 *   open(path, ...)      an fd >= 0, or -1, for each device in turn.
 *   pread(fd, buf, n, off)
 *                        off is 1024 and n is 136 (asserted); returns -1, a
 *                        short count, or n, having written the device's magic
 *                        (offsets 56-57) and volume name (120-135).
 *   close(fd)            counted; returns 0.
 *   snprintf             the C standard's snprintf for a format made of
 *                        literal text and one "%s" (asserted): copies at most
 *                        size - 1 bytes and always terminates (size > 0).
 *                        CBMC's vsnprintf model makes the formula too large.
 *   strncmp              the C standard's strncmp (below). With CBMC
 *                        6.11.0's own, the check reports strncmp("", "loop",
 *                        4) == 0, which cannot happen, and --no-simplify
 *                        aborts on an internal invariant.
 * Bounds: DEVS devices, names of HV_CBMC_LEN bytes (checks.json "length").
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#include "hull-vm-init.c"

#include <assert.h>

#ifndef HV_CBMC_LEN
#define HV_CBMC_LEN 4
#endif
#define DEVS 3

int nondet_int(void);
char nondet_char(void);
ssize_t nondet_ssize(void);

/* ---- the devices --------------------------------------------------------- */

static struct dirent ents[DEVS];
static int ndev, next_ent;
static int dev_opens[DEVS];          /* open() result per device: 1 ok, 0 fails */
static ssize_t dev_read[DEVS];       /* pread() result per device */
static int dev_magic[DEVS];          /* ext4 magic present */
static char dev_vol[DEVS][16];       /* volume name bytes */
static int cur = -1;                 /* the device open() was last called for */
static int dir_open, dir_closes, opens, closes;
static int dir_handle;

/* ---- stubs ------------------------------------------------------------- */

DIR *opendir(const char *path)
{
    (void)path;
    if (nondet_int()) return NULL;
    dir_open = 1;
    return (DIR *)&dir_handle;
}

struct dirent *readdir(DIR *d)
{
    assert(d == (DIR *)&dir_handle);
    if (next_ent >= ndev) return NULL;
    return &ents[next_ent++];
}

int closedir(DIR *d)
{
    assert(d == (DIR *)&dir_handle);
    dir_closes++;
    return 0;
}

int open(const char *path, int flags, ...)
{
    (void)path;
    (void)flags;
    cur = next_ent - 1;              /* find_label opens the entry it just read */
    assert(cur >= 0 && cur < ndev);
    if (!dev_opens[cur]) return -1;
    opens++;
    return 3 + cur;
}

ssize_t pread(int fd, void *buf, size_t n, off_t off)
{
    assert(fd == 3 + cur && off == 1024 && n == 136);
    unsigned char *b = buf;
    b[56] = dev_magic[cur] ? 0x53 : 0;
    b[57] = dev_magic[cur] ? 0xEF : 0;
    for (int i = 0; i < 16; i++) b[120 + i] = (unsigned char)dev_vol[cur][i];
    return dev_read[cur];
}

int close(int fd)
{
    (void)fd;
    closes++;
    return 0;
}

int snprintf(char *dst, size_t size, const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    const char *arg = va_arg(ap, const char *);
    va_end(ap);
    size_t n = 0;
    int seen = 0;
    for (const char *f = fmt; *f; f++) {
        if (*f == '%') {
            assert(f[1] == 's' && !seen);   /* one %s, nothing else */
            seen = 1;
            f++;
            for (const char *a = arg; *a; a++, n++)
                if (n + 1 < size) dst[n] = *a;
        } else {
            if (n + 1 < size) dst[n] = *f;
            n++;
        }
    }
    assert(seen);
    if (size > 0) dst[n < size ? n : size - 1] = 0;
    return (int)n;
}

int strncmp(const char *a, const char *b, size_t n)
{
    for (size_t i = 0; i < n; i++) {
        unsigned char x = (unsigned char)a[i], y = (unsigned char)b[i];
        if (x != y) return x < y ? -1 : 1;
        if (!x) return 0;
    }
    return 0;
}

/* ---- check ------------------------------------------------------------- */

static int starts(const char *s, const char *p)
{
    for (; *p; s++, p++)
        if (*s != *p) return 0;
    return 1;
}

static void find_label_case(int devices)
{
    ndev = devices;
    int matches = 0, which = -1;
    for (int i = 0; i < ndev; i++) {
        for (int j = 0; j < HV_CBMC_LEN; j++) ents[i].d_name[j] = nondet_char();
        ents[i].d_name[HV_CBMC_LEN] = 0;
        dev_opens[i] = nondet_int() != 0;
        dev_read[i] = nondet_ssize();
        __CPROVER_assume(dev_read[i] >= -1 && dev_read[i] <= 136);
        dev_magic[i] = nondet_int() != 0;
        for (int j = 0; j < 16; j++) dev_vol[i][j] = nondet_char();
        /* The spec: does device i carry the label "data"? */
        const char *nm = ents[i].d_name;
        int skipped = nm[0] == '.' || starts(nm, "loop") || starts(nm, "ram");
        int vol_is_data = dev_vol[i][0] == 'd' && dev_vol[i][1] == 'a' &&
                          dev_vol[i][2] == 't' && dev_vol[i][3] == 'a' && dev_vol[i][4] == 0;
        if (!skipped && dev_opens[i] && dev_read[i] == 136 && dev_magic[i] && vol_is_data) {
            if (matches == 0) which = i;
            matches++;
        }
    }

    char dev[300];
    errno = 0;
    int r = find_label("data", dev, sizeof dev);

    assert(opens == closes);
    if (!dir_open) {
        assert(r == -1);
        return;
    }
    assert(dir_closes == 1);
    if (matches == 1) {
        assert(r == 0);
        const char *pre = "/dev/";
        for (int j = 0; j < 5; j++) assert(dev[j] == pre[j]);
        const char *nm = ents[which].d_name;
        int j = 0;
        for (; nm[j]; j++) assert(dev[5 + j] == nm[j]);
        assert(dev[5 + j] == 0);
    } else {
        assert(r == -1);
        assert(errno == (matches == 0 ? ENOENT : EEXIST));
    }
}

/* One entry per device count: a symbolic count makes CBMC 6.11.0 report
 * counterexamples that cannot happen (formal/README.md). */
void check_find_label_0(void) { find_label_case(0); }
void check_find_label_1(void) { find_label_case(1); }
void check_find_label_2(void) { find_label_case(2); }
void check_find_label_3(void) { find_label_case(3); }
