/*
 * fuzz_sni.c - hv_parse_sni on arbitrary bytes (a guest controls them).
 * Invariant: a found name is lowercase [a-z0-9.-], 1..253 bytes, NUL-terminated.
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#include "hv.h"
#include <stdlib.h>
#include <string.h>

int LLVMFuzzerTestOneInput(const uint8_t *d, size_t n)
{
    char host[254];
    memset(host, 'Q', sizeof host);
    int r = hv_parse_sni(d, n, host);
    if (r == 1) {
        size_t l = strnlen(host, sizeof host);
        if (l == 0 || l > 253) abort();
        for (size_t i = 0; i < l; i++) {
            char c = host[i];
            if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '-')) abort();
        }
    }
    return 0;
}
