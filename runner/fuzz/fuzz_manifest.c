/*
 * fuzz_manifest.c - a signed manifest is still untrusted input to the policy
 * mapping. Input: JSON manifest, then a NUL, then an origin string. Checks
 * that the review JSON it produces parses, and that a grant is only ever
 * accepted for a valid lowercase host the manifest requests.
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#include "hv.h"
#include <stdlib.h>
#include <string.h>

int LLVMFuzzerTestOneInput(const uint8_t *d, size_t n)
{
    const uint8_t *z = memchr(d, 0, n);
    size_t mlen = z ? (size_t)(z - d) : n;
    char origin[512] = "";
    if (z) {
        size_t ol = n - mlen - 1;
        if (ol >= sizeof origin) ol = sizeof origin - 1;
        memcpy(origin, z + 1, ol);
        origin[ol] = 0;
    }
    SHArena *a = NULL;
    ShJsonValue *m = hv_json_parse((const char *)d, mlen, &a);
    static HvConfig c;
    c.vm.vcpus = 1;
    c.vm.mem_mib = 512;
    c.vm.data_mib = 64;
    char *deny = "blocked.example";
    HvLocalPolicy lp = {.default_ttl_s = 300, .max_ttl_s = 3600, .allow_input = 1,
                        .max_input_bytes = 1 << 20, .deny_n = 1};
    lp.deny_hosts[0] = deny;
    HvInputInfo in = {"in.txt", 10, "00"};
    HvReview r;
    hv_review_build(m, &lp, &c, (mlen & 1) ? &in : NULL, &r);
    SHArena *b = NULL;
    const char *outs[] = {r.permissions_json, r.effective_json, r.problems_json};
    for (int i = 0; i < 3; i++) {
        if (!outs[i] || !hv_json_parse(outs[i], strlen(outs[i]), &b)) abort();
        sh_arena_free(b);
    }
    hv_review_free(&r);
    char host[254];
    int ttl = 0;
    HvErr e = {0};
    if (origin[0] && hv_check_grant(origin, m, &lp, 0, host, &ttl, &e) == 0) {
        if (!hv_valid_hostname(host) || ttl <= 0 || ttl > lp.max_ttl_s) abort();
        if (hv_host_matches("blocked.example", host)) abort();
    }
    hv_err_clear(&e);
    if (a) sh_arena_free(a);
    return 0;
}
