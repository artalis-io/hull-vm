/*
 * formal/models - the libc models (libc_models.h says how a harness selects
 * them; formal/README.md, "Assumptions: models", is the inventory).
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#include "libc_models.h"

#include <assert.h>
#include <errno.h>
#include <limits.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>

/* dst has size writable bytes. A CBMC harness (no HVM_RENAME) checks exactly
 * that. A native build (difftest.c) can check only that dst + size does not
 * wrap around the address space, where glibc 2.39 writes a truncated output
 * (difftest.c, "rejected"). */
#ifdef HVM_RENAME
#define HVM_WRITABLE(p, n) ((uintptr_t)(p) <= UINTPTR_MAX - (n))
#else
#define HVM_WRITABLE(p, n) __CPROVER_w_ok((p), (n))
#endif

#ifdef HVM_MODEL_STRTOL10
/* strtol for base 10 (asserted), as the C standard and glibc define it in
 * the C locale. glibc 2.38 and later name it __isoc23_strtol under
 * _GNU_SOURCE (the C23 strtol), which CBMC 6.11.0 does not model.
 *   - leading isspace (' ', '\t' .. '\r'), then one optional sign, then
 *     decimal digits;
 *   - no digits: returns 0, *end = s, errno unchanged;
 *   - overflow: LONG_MAX or LONG_MIN by the sign, errno ERANGE, *end after
 *     the last digit;
 *   - otherwise the value, *end after the last digit, errno unchanged;
 *   - end may be NULL. */
long HVM_FN(__isoc23_strtol, strtol10)(const char *s, char **end, int base)
{
    assert(base == 10);   /* the init only parses decimal */
    const char *p = s;
    while (*p == ' ' || (*p >= '\t' && *p <= '\r')) p++;
    int neg = 0;
    if (*p == '+' || *p == '-') neg = *p++ == '-';
    const char *digits = p;
    long v = 0;
    int over = 0;
    for (; *p >= '0' && *p <= '9'; p++) {
        int d = *p - '0';
        if (!neg && v > (LONG_MAX - d) / 10) over = 1;
        else if (neg && v < (LONG_MIN + d) / 10) over = 1;
        if (!over) v = neg ? v * 10 - d : v * 10 + d;
    }
    if (p == digits) {
        if (end) *end = (char *)s;
        return 0;
    }
    if (end) *end = (char *)p;
    if (over) {
        errno = ERANGE;
        return neg ? LONG_MIN : LONG_MAX;
    }
    return v;
}
#endif

#if defined(HVM_MODEL_STRTOK) || defined(HVM_MODEL_STRTOK_R)
static int hvm_is_delim(char c, const char *delims)
{
    for (; *delims; delims++)
        if (c == *delims) return 1;
    return 0;
}
#endif

#ifdef HVM_MODEL_STRTOK
static char *hvm_tok_next;

/* strtok: skip leading delimiters, end the token at the next one (writing a
 * NUL there), remember the rest; NULL at the end. glibc's strtok is its
 * strtok_r on a hidden saveptr, and the model keeps the same state:
 * hvm_tok_next is the byte after the token's NUL, or the string's
 * terminating NUL once the string is used up (so continuing after the end
 * keeps returning NULL). strtok(NULL, d) before any strtok(s, d) is
 * undefined; glibc dereferences NULL, and the model asserts. */
char *HVM_FN(strtok, strtok)(char *s, const char *delims)
{
    if (!s) s = hvm_tok_next;
    assert(s != NULL);   /* continuing with no string: glibc dereferences NULL */
    while (*s && hvm_is_delim(*s, delims)) s++;
    if (!*s) {
        hvm_tok_next = s;
        return NULL;
    }
    char *t = s;
    while (*s && !hvm_is_delim(*s, delims)) s++;
    if (*s) {
        *s = 0;
        hvm_tok_next = s + 1;
    } else {
        hvm_tok_next = s;
    }
    return t;
}
#endif

#ifdef HVM_MODEL_STRTOK_R
/* strtok_r as glibc 2.39 implements it (string/strtok_r.c), saveptr
 * included: s == NULL continues from *save; skip leading delimiters; none
 * left: *save = the terminating NUL, NULL; else end the token at the next
 * delimiter (writing a NUL there) and *save = the byte after it, or, at the
 * end of the string, *save = the terminating NUL. A non-NULL s ignores
 * *save. strtok_r(NULL, d, save) with *save == NULL (no earlier call) is
 * undefined; glibc dereferences NULL, and the model asserts. */
char *HVM_FN(strtok_r, strtok_r)(char *s, const char *delims, char **save)
{
    if (!s) s = *save;
    assert(s != NULL);   /* continuing with no string: glibc dereferences NULL */
    while (*s && hvm_is_delim(*s, delims)) s++;
    if (!*s) {
        *save = s;
        return NULL;
    }
    char *t = s;
    while (*s && !hvm_is_delim(*s, delims)) s++;
    if (*s) {
        *s = 0;
        *save = s + 1;
    } else {
        *save = s;
    }
    return t;
}
#endif

#ifdef HVM_MODEL_SNPRINTF_S
/* snprintf for the format "%s" only (asserted): copies at most size - 1
 * bytes of the string and always terminates (size > 0; dst is not touched
 * for size 0); returns the string's length. size is at most dst's writable
 * room (asserted). */
int HVM_FN(snprintf, snprintf_s)(char *dst, size_t size, const char *fmt, ...)
{
    assert(fmt[0] == '%' && fmt[1] == 's' && fmt[2] == 0);
    assert(size == 0 || HVM_WRITABLE(dst, size));
    va_list ap;
    va_start(ap, fmt);
    const char *src = va_arg(ap, const char *);
    va_end(ap);
    size_t n = 0;
    while (src[n]) n++;
    if (size > 0) {
        size_t k = n < size - 1 ? n : size - 1;
        for (size_t i = 0; i < k; i++) dst[i] = src[i];
        dst[k] = 0;
    }
    return (int)n;
}
#endif

#ifdef HVM_MODEL_SNPRINTF_LIT_S
/* snprintf for a format of literal text and exactly one "%s" (asserted; no
 * other conversion, no "%%"): writes at most size - 1 bytes of the output
 * and always terminates (size > 0; dst is not touched for size 0); returns
 * the output's full length. size is at most dst's writable room
 * (asserted). */
int HVM_FN(snprintf, snprintf_lit_s)(char *dst, size_t size, const char *fmt, ...)
{
    assert(size == 0 || HVM_WRITABLE(dst, size));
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
#endif

#ifdef HVM_MODEL_STRNCMP
/* strncmp: compares at most n bytes as unsigned char, stopping after the
 * first NUL; returns -1, 0 or 1 (the C standard gives only the sign). */
int HVM_FN(strncmp, strncmp)(const char *a, const char *b, size_t n)
{
    for (size_t i = 0; i < n; i++) {
        unsigned char x = (unsigned char)a[i], y = (unsigned char)b[i];
        if (x != y) return x < y ? -1 : 1;
        if (!x) return 0;
    }
    return 0;
}
#endif
