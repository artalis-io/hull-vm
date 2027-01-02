/*
 * test_ledger_io.c - the ledger's files (ledger_io.c), built with
 * HV_FAULT_HOOKS (its own Makefile rule; the runner never has them):
 * descriptor-bound reads refusing links, other modes, owners, sizes and
 * non-regular files; and the write protocol failing at each of its six
 * steps, with what is on disk afterwards.
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#include "ledger_io.h"

#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "ledger.h"
#include "utest.h"

static char base[256];

static int mkledger(void)
{
    snprintf(base, sizeof base, "%s/hv-ledger-io-XXXXXX", getenv("TMPDIR") ? getenv("TMPDIR") : "/tmp");
    if (!mkdtemp(base)) return -1;
    if (chmod(base, 0700) != 0) return -1;
    int dfd = -1;
    char why[200];
    return hv_ledger_dir_open(base, geteuid(), &dfd, why, sizeof why) == 0 ? dfd : -1;
}

static void rmledger(int dfd)
{
    char cmd[400];
    snprintf(cmd, sizeof cmd, "rm -rf '%s'", base);
    if (dfd >= 0) close(dfd);
    (void)!system(cmd);
}

static void put(const char *name, const char *text, mode_t mode)
{
    char p[400];
    snprintf(p, sizeof p, "%s/%s", base, name);
    int fd = open(p, O_WRONLY | O_CREAT | O_TRUNC, mode);
    if (fd >= 0) {
        (void)!write(fd, text, strlen(text));
        fchmod(fd, mode);
        close(fd);
    }
}

static int rd(int dfd, const char *name, char *buf, size_t *len)
{
    char why[200];
    return hv_ledger_read(dfd, name, geteuid(), buf, HV_LEDGER_BYTES_MAX + 1, len, why, sizeof why);
}

static int exists(const char *name)
{
    char p[400];
    struct stat st;
    snprintf(p, sizeof p, "%s/%s", base, name);
    return lstat(p, &st) == 0;
}

UTEST(ledger_io, names)
{
    int s;
    EXPECT_TRUE(hv_ledger_name_ok("LEDGER", &s) && s == -1);
    EXPECT_TRUE(hv_ledger_name_ok("0.json", &s) && s == 0);
    EXPECT_TRUE(hv_ledger_name_ok("4095.json", &s) && s == 4095);
    const char *bad[] = {"4096.json", "07.json", "00.json", "-1.json", "1.json.tmp", "1.jsonx", ".json", "12345.json",
                         "ledger", "../1.json", "1/.json", ""};
    for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++) EXPECT_FALSE(hv_ledger_name_ok(bad[i], &s));
}

UTEST(ledger_io, dir_must_be_0700_and_not_a_link)
{
    int dfd = mkledger();
    ASSERT_GE(dfd, 0);
    char why[200], link[400];
    int d2;
    chmod(base, 0750);
    EXPECT_EQ(-1, hv_ledger_dir_open(base, geteuid(), &d2, why, sizeof why));
    chmod(base, 0700);
    EXPECT_EQ(-1, hv_ledger_dir_open(base, geteuid() + 1, &d2, why, sizeof why));
    snprintf(link, sizeof link, "%s.link", base);
    ASSERT_EQ(0, symlink(base, link));
    EXPECT_EQ(-1, hv_ledger_dir_open(link, geteuid(), &d2, why, sizeof why));
    unlink(link);
    rmledger(dfd);
}

UTEST(ledger_io, reads_only_a_plain_private_file)
{
    int dfd = mkledger();
    ASSERT_GE(dfd, 0);
    char buf[HV_LEDGER_BYTES_MAX + 1];
    size_t len = 0;
    EXPECT_EQ(1, rd(dfd, "3.json", buf, &len));                   /* missing */
    put("3.json", "{\"x\":1}\n", 0600);
    EXPECT_EQ(0, rd(dfd, "3.json", buf, &len));
    EXPECT_EQ((size_t)8, len);
    EXPECT_STREQ("{\"x\":1}\n", buf);
    put("4.json", "{}\n", 0644);                                  /* another mode */
    EXPECT_EQ(-1, rd(dfd, "4.json", buf, &len));
    char a[400], b[400];
    snprintf(a, sizeof a, "%s/3.json", base);
    snprintf(b, sizeof b, "%s/5.json", base);
    ASSERT_EQ(0, link(a, b));                                     /* a second link */
    EXPECT_EQ(-1, rd(dfd, "5.json", buf, &len));
    EXPECT_EQ(-1, rd(dfd, "3.json", buf, &len));
    unlink(b);
    snprintf(b, sizeof b, "%s/6.json", base);
    ASSERT_EQ(0, symlink(a, b));                                  /* a symlink */
    EXPECT_EQ(-1, rd(dfd, "6.json", buf, &len));
    snprintf(b, sizeof b, "%s/7.json", base);
    ASSERT_EQ(0, mkfifo(b, 0600));                                /* not regular; must not block */
    EXPECT_EQ(-1, rd(dfd, "7.json", buf, &len));
    snprintf(b, sizeof b, "%s/8.json", base);
    ASSERT_EQ(0, mkdir(b, 0700));
    EXPECT_EQ(-1, rd(dfd, "8.json", buf, &len));
    char big[HV_LEDGER_BYTES_MAX + 2];
    memset(big, 'a', sizeof big - 1);
    big[sizeof big - 1] = 0;
    put("9.json", big, 0600);                                     /* 4097 bytes */
    EXPECT_EQ(-1, rd(dfd, "9.json", buf, &len));
    big[HV_LEDGER_BYTES_MAX] = 0;
    put("10.json", big, 0600);                                    /* exactly 4096 */
    EXPECT_EQ(0, rd(dfd, "10.json", buf, &len));
    EXPECT_EQ((size_t)HV_LEDGER_BYTES_MAX, len);
    EXPECT_EQ(-1, rd(dfd, "../3.json", buf, &len));               /* not a ledger name */
    rmledger(dfd);
}

static int fault_at;
static int fault(int step) { return step == fault_at; }

static int wr(int dfd, const char *name, const char *text)
{
    char why[200];
    return hv_ledger_write(dfd, name, text, strlen(text), geteuid(), why, sizeof why);
}

UTEST(ledger_io, write_is_atomic_at_every_failing_step)
{
    int dfd = mkledger();
    ASSERT_GE(dfd, 0);
    hv_ledger_fault = fault;
    char buf[HV_LEDGER_BYTES_MAX + 1];
    size_t len;
    fault_at = 0;
    ASSERT_EQ(0, wr(dfd, "2.json", "old\n"));
    for (int step = 1; step <= 5; step++) {                       /* before the rename: nothing changes */
        fault_at = step;
        EXPECT_EQ(-1, wr(dfd, "2.json", "new-content\n"));
        EXPECT_EQ(0, rd(dfd, "2.json", buf, &len));
        EXPECT_STREQ("old\n", buf);
        EXPECT_FALSE(exists("2.json.tmp"));
    }
    fault_at = 6;                                                 /* after it: unknown durability */
    EXPECT_EQ(-2, wr(dfd, "2.json", "new-content\n"));
    EXPECT_EQ(0, rd(dfd, "2.json", buf, &len));
    EXPECT_STREQ("new-content\n", buf);
    fault_at = 0;
    EXPECT_EQ(0, wr(dfd, "2.json", "third\n"));
    EXPECT_EQ(0, rd(dfd, "2.json", buf, &len));
    EXPECT_STREQ("third\n", buf);
    struct stat st;
    char p[400];
    snprintf(p, sizeof p, "%s/2.json", base);
    ASSERT_EQ(0, stat(p, &st));
    EXPECT_EQ(0600, (int)(st.st_mode & 07777));
    hv_ledger_fault = NULL;
    rmledger(dfd);
}

UTEST(ledger_io, stale_tmp_is_replaced_only_if_ours)
{
    int dfd = mkledger();
    ASSERT_GE(dfd, 0);
    put("1.json.tmp", "half", 0600);                              /* a crash mid-write */
    EXPECT_EQ(0, wr(dfd, "1.json", "whole\n"));
    EXPECT_FALSE(exists("1.json.tmp"));
    char a[400], b[400];
    snprintf(a, sizeof a, "%s/1.json", base);
    snprintf(b, sizeof b, "%s/3.json.tmp", base);
    ASSERT_EQ(0, symlink(a, b));                                  /* a planted link: refused, kept */
    EXPECT_EQ(-1, wr(dfd, "3.json", "x\n"));
    EXPECT_TRUE(exists("3.json.tmp"));
    EXPECT_FALSE(exists("3.json"));
    EXPECT_EQ(-1, wr(dfd, "../escape.json", "x\n"));
    rmledger(dfd);
}

UTEST_MAIN();
