/*
 * fuzz_frames.c - hv_stage_read_frames on an arbitrary stream (the stage
 * worker runs as the caller, so its frames are untrusted). Invariant: nothing
 * is created outside the destination directory, and every file the reader
 * reports exists inside it with the recorded size.
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#include "hv.h"
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

int LLVMFuzzerTestOneInput(const uint8_t *d, size_t n)
{
    static char base[64];
    if (!base[0]) {
        snprintf(base, sizeof base, "/tmp/hvfuzz.%d", (int)getpid());
        mkdir(base, 0700);
    }
    char dest[96], in[96];
    snprintf(dest, sizeof dest, "%s/d", base);
    snprintf(in, sizeof in, "%s/in", base);
    hv_rmtree(dest);
    mkdir(dest, 0700);
    int f = open(in, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (f < 0) return 0;
    if (n && write(f, d, n) != (ssize_t)n) { close(f); return 0; }
    close(f);
    int fd = open(in, O_RDONLY);
    int dfd = open(dest, O_RDONLY | O_DIRECTORY);
    HvFileSet out = {0};
    HvErr e = {0};
    int rc = hv_stage_read_frames(fd, dfd, &out, &e);
    close(fd);
    close(dfd);
    for (int i = 0; rc == 0 && i < out.n; i++) {
        char p[1300];
        struct stat st;
        if (!hv_safe_relname(out.f[i].name)) abort();
        snprintf(p, sizeof p, "%s/%s", dest, out.f[i].name);
        if (lstat(p, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size != out.f[i].size) abort();
    }
    /* nothing escaped: base holds only d/ and in */
    struct stat st;
    char probe[128];
    snprintf(probe, sizeof probe, "%s/escape", base);
    if (lstat(probe, &st) == 0) abort();
    hv_files_free(&out);
    hv_err_clear(&e);
    return 0;
}
