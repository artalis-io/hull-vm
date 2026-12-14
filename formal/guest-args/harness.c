/*
 * formal/guest-args - CBMC harness for the guest init's boot-argument parsing
 * (guest/init/hull-vm-init.c: num, parse_cmdline, read_cmdline). The kernel command line is
 * written by the host, but the guest is the side that runs untrusted code, and
 * PID 1 must never misread or overrun on any command line. The production file
 * is included unchanged.
 *
 * Checks (one harness entry each; memory safety from the flags in checks.json):
 *   check_num            num(v, lo, hi, &out) for any string v of up to
 *                        HV_CBMC_LEN bytes and any lo <= hi:
 *                          - out is changed only to a value in [lo, hi];
 *                          - a plain decimal string ("0".."9" only, no sign,
 *                            no spaces) whose value is in [lo, hi] is taken;
 *                          - a string with any byte that is not a digit,
 *                            sign or leading space is never taken.
 *   check_parse_cmdline_bytes
 *                        parse_cmdline(line) on any line of HV_CBMC_LEN
 *                        bytes (any bytes; a NUL ends it early), and
 *   check_key_<key>      and on "hullvm.<key>=<value>", for each key the
 *                        init knows, value any HV_CBMC_LEN bytes but NUL:
 *                          - no out-of-bounds access, overflow or leak;
 *                          - afterwards every setting is in its domain:
 *                            port 1..65535; ingress, egress 1..INT_MAX;
 *                            control 0 (unset) or 1..INT_MAX; input 0..1;
 *                            test_exit_s 0 (unset) or 1..3600; exit
 *                            RB_AUTOBOOT or RB_POWER_OFF; mode NUL-terminated
 *                            within its 16 bytes.
 *   check_parse_cmdline_values
 *                        parse_cmdline on a fixed line setting port, input,
 *                        exit and mode, with a bad ingress: each value is
 *                        taken and the bad one refused. Guards against a
 *                        parser that never takes anything (which the
 *                        domain checks alone would accept).
 *
 * Not covered: read_cmdline itself (open, one read of at most 4095 bytes,
 * the terminator, then parse_cmdline). With its 4 KiB buffer CBMC runs out of
 * memory even on a fixed line; it is covered by review and by every boot in
 * the KVM acceptance suite.
 *
 * Environment (stubs, each with its contract):
 *   strtol               glibc (with _GNU_SOURCE) calls it __isoc23_strtol,
 *                        which CBMC does not model; hv_strtol10 below is
 *                        the C standard's strtol for base 10: optional
 *                        leading isspace, one optional sign, digits; on
 *                        overflow LONG_MAX/LONG_MIN and errno ERANGE; *end
 *                        is the first byte not used (s when no digits).
 *   strtok               the C standard's strtok (below): skip leading
 *                        delimiters, end the token at the next one (writing
 *                        a NUL there), remember the rest; NULL at the end.
 *                        CBMC's own model makes the formula too large.
 *   snprintf             the C standard's snprintf for the one format
 *                        parse_cmdline uses, "%s" (asserted): copies at
 *                        most size - 1 bytes of the string and always
 *                        terminates (size > 0); returns the string's length.
 *                        CBMC's vsnprintf model makes the formula too large.
 *   strchr, strcmp, strncmp: CBMC's library models.
 * Bounds: lines of HV_CBMC_LEN bytes (checks.json "length"). The kernel's
 * limit is 4095 bytes (read_cmdline reads at most that), so this is a bounded
 * proof: the loops scan the line byte by byte and keep no state between
 * tokens other than the settings, but that general argument is not itself
 * checked.
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#include "hull-vm-init.c"

#include <assert.h>
#include <limits.h>

#ifndef HV_CBMC_LEN
#define HV_CBMC_LEN 8
#endif

int nondet_int(void);
long nondet_long(void);
char nondet_char(void);

/* ---- stubs ------------------------------------------------------------- */

long __isoc23_strtol(const char *s, char **end, int base)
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

static char *tok_next;

static int is_delim(char c, const char *delims)
{
    for (; *delims; delims++)
        if (c == *delims) return 1;
    return 0;
}

char *strtok(char *s, const char *delims)
{
    if (!s) s = tok_next;
    if (!s) return NULL;
    while (*s && is_delim(*s, delims)) s++;
    if (!*s) {
        tok_next = NULL;
        return NULL;
    }
    char *t = s;
    while (*s && !is_delim(*s, delims)) s++;
    if (*s) {
        *s = 0;
        tok_next = s + 1;
    } else {
        tok_next = NULL;
    }
    return t;
}

int snprintf(char *dst, size_t size, const char *fmt, ...)
{
    assert(fmt[0] == '%' && fmt[1] == 's' && fmt[2] == 0);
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

/* ---- checks ------------------------------------------------------------ */

void check_num(void)
{
    char v[HV_CBMC_LEN + 1];
    for (int i = 0; i < HV_CBMC_LEN; i++) v[i] = nondet_char();
    v[HV_CBMC_LEN] = 0;
    long lo = nondet_long(), hi = nondet_long();
    __CPROVER_assume(lo <= hi && lo >= INT_MIN && hi <= INT_MAX);
    int before = nondet_int(), out = before;

    num(v, lo, hi, &out);

    /* Changed only to a value in range. */
    if (out != before) assert(out >= lo && out <= hi);

    /* Spec on the string's shape. */
    size_t len = strlen(v);
    int digits = len > 0, junk = 0;
    long val = 0;
    for (size_t i = 0; i < len; i++) {
        char c = v[i];
        if (c < '0' || c > '9') digits = 0;
        else if (digits) val = val * 10 + (c - '0');
        int lead_space = (c == ' ' || (c >= '\t' && c <= '\r'));
        if (!(c >= '0' && c <= '9') && c != '-' && c != '+' && !lead_space) junk = 1;
    }
    if (digits && val >= lo && val <= hi) assert(out == val);
    if (junk) assert(out == before);
}

static void domains(void)
{
    assert(g_port >= 1 && g_port <= 65535);
    assert(g_ingress >= 1);
    assert(g_egress >= 1);
    assert(g_control >= 0);
    assert(g_input == 0 || g_input == 1);
    assert(g_test_exit_s >= 0 && g_test_exit_s <= 3600);
    assert(g_exit_cmd == RB_AUTOBOOT || g_exit_cmd == RB_POWER_OFF);
    int nul = 0;
    for (size_t i = 0; i < sizeof g_mode; i++) nul |= g_mode[i] == 0;
    assert(nul);
}

void check_parse_cmdline_bytes(void)
{
    char line[HV_CBMC_LEN + 1];
    for (int i = 0; i < HV_CBMC_LEN; i++) line[i] = nondet_char();
    line[HV_CBMC_LEN] = 0;
    parse_cmdline(line);
    domains();
}

/* "hullvm.<key>=<value>" for one key the init knows: one entry per key, so
 * the key's text is concrete and only the value is arbitrary (a nondet key
 * multiplies every string comparison by the number of keys). */
static void key_case(const char *key)
{
    char line[7 + 11 + 1 + HV_CBMC_LEN + 1];
    size_t n = 0;
    for (const char *c = "hullvm."; *c; c++) line[n++] = *c;
    for (const char *c = key; *c; c++) line[n++] = *c;
    line[n++] = '=';
    for (int i = 0; i < HV_CBMC_LEN; i++) {
        char c = nondet_char();
        __CPROVER_assume(c != 0);
        line[n++] = c;
    }
    line[n] = 0;
    parse_cmdline(line);
    domains();
}

void check_key_mode(void) { key_case("mode"); }
void check_key_port(void) { key_case("port"); }
void check_key_ingress(void) { key_case("ingress"); }
void check_key_egress(void) { key_case("egress"); }
void check_key_control(void) { key_case("control"); }
void check_key_input(void) { key_case("input"); }
void check_key_test_exit_s(void) { key_case("test_exit_s"); }
void check_key_exit(void) { key_case("exit"); }

void check_parse_cmdline_values(void)
{
    char line[] = "quiet hullvm.port=7 hullvm.input=1 hullvm.exit=poweroff "
                  "hullvm.mode=build hullvm.ingress=x9";
    parse_cmdline(line);
    assert(g_port == 7);
    assert(g_input == 1);
    assert(g_exit_cmd == RB_POWER_OFF);
    assert(!strcmp(g_mode, "build"));
    assert(g_ingress == 80);   /* "x9" is refused: the default stays */
}
