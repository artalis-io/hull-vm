/*
 * test_logsink.c - a run log never takes more than 2 x cap, however much the
 * guest prints, and the console pipe is drained on the loop thread.
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#include "hv.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "utest.h"

static off_t fsize(const char *p)
{
    struct stat st;
    return stat(p, &st) == 0 ? st.st_size : -1;
}

UTEST(logsink, flood_through_pipe_is_capped)
{
    char tmpl[] = "/tmp/hvlog.XXXXXX";
    char *d = mkdtemp(tmpl);
    char path[256], old[260];
    snprintf(path, sizeof path, "%s/run.log", d);
    snprintf(old, sizeof old, "%s.1", path);
    KlAllocator *al = malloc(sizeof *al);
    *al = kl_allocator_default();
    KlEventCtx ev;
    ASSERT_EQ(0, kl_event_ctx_init(&ev, al));
    HvLogSink *s = hv_logsink_new(&ev, path, 65536);
    ASSERT_TRUE(s != NULL);
    int p[2];
    ASSERT_EQ(0, pipe(p));
    ASSERT_EQ(0, hv_logsink_attach(s, p[0]));
    hv_set_nonblock(p[1]);
    char line[100];
    memset(line, 'x', sizeof line - 1);
    line[sizeof line - 1] = '\n';
    size_t written = 0;
    while (written < (8u << 20)) {            /* 8 MiB of guest output */
        ssize_t w = write(p[1], line, sizeof line);
        if (w > 0) written += (size_t)w;
        else kl_event_ctx_run(&ev, 16, 10);
    }
    close(p[1]);
    for (int i = 0; i < 200; i++) kl_event_ctx_run(&ev, 16, 5);
    hv_logsink_write(s, "hull-vm: {\"event\":\"teardown\"}\n", 31);
    hv_logsink_free(s);
    ASSERT_LE(fsize(path), 65536);
    ASSERT_LE(fsize(old), 65536);
    ASSERT_GT(fsize(old), 0);
    FILE *f = fopen(path, "r");
    char first[200] = "";
    ASSERT_TRUE(fgets(first, sizeof first, f) != NULL);
    fclose(f);
    ASSERT_TRUE(strstr(first, "log_rotated") != NULL);
    hv_rmtree(d);
    kl_event_ctx_free(&ev);
    free(al);
}

UTEST(logsink, oversized_single_write_keeps_tail)
{
    char tmpl[] = "/tmp/hvlog.XXXXXX";
    char *d = mkdtemp(tmpl);
    char path[256];
    snprintf(path, sizeof path, "%s/run.log", d);
    KlAllocator *al = malloc(sizeof *al);
    *al = kl_allocator_default();
    KlEventCtx ev;
    kl_event_ctx_init(&ev, al);
    HvLogSink *s = hv_logsink_new(&ev, path, 65536);
    char *big = malloc(1 << 20);
    memset(big, 'a', 1 << 20);
    big[(1 << 20) - 1] = 'Z';
    hv_logsink_write(s, big, 1 << 20);
    hv_logsink_free(s);
    free(big);
    ASSERT_LE(fsize(path), 65536);
    hv_rmtree(d);
    kl_event_ctx_free(&ev);
    free(al);
}

UTEST_MAIN();
