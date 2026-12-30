/*
 * formal/models/builtins/mutants - wrong versions of the functions props.c
 * states, one per -DBAD_* flag, substituted by macro. Each must break a
 * property, natively (../difftest.sh) and in CBMC (cbmc.sh), so the properties can
 * fail and a proof of them is not vacuous.
 *
 *   BAD_STRCMP   compares bytes as (signed) char
 *   BAD_STRNCMP  ignores n
 *   BAD_STRCHR   never returns the terminator (strchr(s, 0))
 *   BAD_MEMCPY   copies one byte too few
 *   BAD_MEMSET   writes only every other byte
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#include <stddef.h>
#include <string.h>

#ifdef BAD_STRCMP
static int bad_strcmp(const char *a, const char *b)
{
    while (*a && *a == *b) a++, b++;
    return *a - *b;
}
#define strcmp bad_strcmp
#endif

#ifdef BAD_STRNCMP
static int bad_strncmp(const char *a, const char *b, size_t n)
{
    (void)n;
    return strcmp(a, b);
}
#define strncmp bad_strncmp
#endif

#ifdef BAD_STRCHR
static char *bad_strchr(const char *s, int c)
{
    for (; *s; s++)
        if (*s == (char)c) return (char *)s;
    return NULL;
}
#define strchr bad_strchr
#endif

#ifdef BAD_MEMCPY
static void *bad_memcpy(void *d, const void *s, size_t n)
{
    unsigned char *dp = d;
    const unsigned char *sp = s;
    for (size_t i = 0; i + 1 < n; i++) dp[i] = sp[i];
    return d;
}
#define memcpy bad_memcpy
#endif

#ifdef BAD_MEMSET
static void *bad_memset(void *s, int c, size_t n)
{
    unsigned char *p = s;
    for (size_t i = 0; i < n; i += 2) p[i] = (unsigned char)c;
    return s;
}
#define memset bad_memset
#endif

#include "props.c"
