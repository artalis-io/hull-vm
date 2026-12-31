/*
 * fuzz_hvj.c - hvj_parse (guest/build/hull-vm-job.c, the job guest's reading
 * of its command line) on arbitrary lines, with its production 4096-byte copy,
 * against the independent specification in formal/hvj-parse/spec.h.
 *
 * Invariants: the result is 0 exactly when the spec accepts; on -1, *s is all
 * zero (#72); on 0 the job and
 * every env value are the spec's, each value NUL-terminated within its 33
 * bytes and either empty or valid; on every return *s is defined (it starts
 * as 'Q' bytes and a bogus sub).
 *
 * The first input byte picks a padding so that lines reach the 4096 boundary
 * (libFuzzer's default -max_len is 4096): 0 none; else a run of 'x' (one
 * ignored token, then a space) of 4096 - 64 + (b % 128) bytes before the
 * rest, which puts the line's end and its last tokens on either side of the
 * 4095/4096 boundary.
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#include "../../guest/build/hull-vm-job.c"
#include "../../formal/hvj-parse/spec.h"

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static char line[2 * 4096 + 256];

int LLVMFuzzerTestOneInput(const uint8_t *d, size_t n)
{
    (void)hv_job_steps;
    (void)hv_build_steps;
    (void)hvj_open;
    (void)hvj_read_all;
    if (n == 0) return 0;
    size_t len = 0, pad = d[0] ? 4096 - 64 + d[0] % 128 : 0;
    for (; len < pad; len++) line[len] = 'x';
    if (pad) line[len - 1] = ' ';
    for (size_t i = 1; i < n && len < sizeof line - 1; i++) line[len++] = (char)d[i];
    line[len] = 0;

    HvJobSpec s;
    memset(&s, 'Q', sizeof s);
    s.sub = (const char *)1;
    int r = hvj_parse(line, &s);
    HvjSpecResult w;
    hvj_spec(line, 4096, &w);

    if (r != 0 && r != -1) abort();
    if ((r == 0) != (w.accept == 1)) abort();
    if (r != 0) {                              /* every refusal clears *s (#72) */
        if (s.sub) abort();
        for (int i = 0; i < 3; i++)
            for (size_t j = 0; j < sizeof s.env[i]; j++)
                if (s.env[i][j]) abort();
    }
    if (s.sub && strcmp(s.sub, "test") && strcmp(s.sub, "build")) abort();
    for (int i = 0; i < 3; i++)
        if (!memchr(s.env[i], 0, sizeof s.env[i])) abort();
    if (r == 0) {
        if (strcmp(s.sub, w.job == 1 ? "test" : "build")) abort();
        for (int i = 0; i < 3; i++) {
            if (strcmp(s.env[i], w.env[i])) abort();
            if (s.env[i][0] && !hvj_value_ok(s.env[i])) abort();
        }
    }
    return 0;
}
