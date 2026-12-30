/*
 * formal/models/builtins/oob - the other half of props.c, CBMC only: inputs
 * outside glibc's contract for strlen, strchr, strcmp, strncmp, memcpy and
 * memset, where CBMC 6.11.0's model must report a failed check (glibc does
 * not report them: they are undefined behaviour or read memory it may not),
 * and the edge inputs inside the contract, where it must not.
 *
 * cbmc.sh runs every entry with the areas' flags and states the expected
 * verdict and the failing property's text. "flag_*" entries must fail, and
 * only inside the library function; "ok_*" entries must verify.
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#include <stddef.h>
#include <string.h>

char nondet_char(void);
size_t nondet_size_t(void);
int nondet_int(void);

static void any(char *s, size_t n)
{
    for (size_t i = 0; i < n; i++) s[i] = nondet_char();
}

static void nonzero(char *s, size_t n)
{
    for (size_t i = 0; i < n; i++) {
        s[i] = nondet_char();
        __CPROVER_assume(s[i] != 0);
    }
}

/* ---- strlen */

/* No terminator in the object: the read past its end is reported. */
void flag_strlen_unterminated(void)
{
    char s[4];
    nonzero(s, sizeof s);
    (void)strlen(s);
}

void flag_strlen_null(void) { (void)strlen(NULL); }

/* A terminator in the last byte: no read past it. */
void ok_strlen_last_byte(void)
{
    char s[4];
    nonzero(s, 3);
    s[3] = 0;
    (void)strlen(s);
}

/* ---- strchr */

void flag_strchr_unterminated(void)
{
    char s[4];
    nonzero(s, sizeof s);
    __CPROVER_assume(s[0] != '=' && s[1] != '=' && s[2] != '=' && s[3] != '=');
    (void)strchr(s, '=');
}

/* Searching for NUL reads up to and including the terminator, no further. */
void ok_strchr_nul_last_byte(void)
{
    char s[4];
    nonzero(s, 3);
    s[3] = 0;
    (void)strchr(s, 0);
}

/* A found byte ends the scan: the model reads no further, so an array
 * without a terminator after the match is not reported. C requires a string
 * here, so this is weaker than the contract; the proofs pass only
 * terminated strings (see the audit). Recorded, not relied on. */
void ok_strchr_found_before_end(void)
{
    char s[4];
    nonzero(s, sizeof s);
    s[1] = '=';
    (void)strchr(s, '=');
}

/* ---- strcmp */

/* Equal bytes and no terminator: reads past both. */
void flag_strcmp_unterminated(void)
{
    char a[4], b[4];
    nonzero(a, sizeof a);
    for (size_t i = 0; i < sizeof b; i++) b[i] = a[i];
    (void)strcmp(a, b);
}

/* A short string against a longer unterminated array: the scan stops at the
 * short one's NUL (a mismatch), so nothing past it is read. */
void ok_strcmp_stops_at_mismatch(void)
{
    char a[2] = {'x', 0}, b[4];
    nonzero(b, sizeof b);
    (void)strcmp(a, b);
}

/* The string in an array longer than the string (g_mode[16] vs "build"):
 * no read past the shorter object. */
void ok_strcmp_literal(void)
{
    char m[16];
    any(m, sizeof m - 1);
    m[15] = 0;
    (void)strcmp(m, "build");
}

/* ---- strncmp */

/* n larger than both arrays, equal and unterminated: reported. */
void flag_strncmp_past_n_object(void)
{
    char a[4], b[4];
    nonzero(a, sizeof a);
    for (size_t i = 0; i < sizeof b; i++) b[i] = a[i];
    (void)strncmp(a, b, 5);
}

/* Unterminated arrays are fine within n (C allows arrays here). */
void ok_strncmp_unterminated_within_n(void)
{
    char a[4], b[4];
    nonzero(a, sizeof a);
    nonzero(b, sizeof b);
    (void)strncmp(a, b, 4);
}

/* n = 0 reads nothing: even NULL is not dereferenced. */
void ok_strncmp_n0(void) { (void)strncmp(NULL, NULL, 0); }

/* n = SIZE_MAX with terminated strings: stops at the NUL. */
void ok_strncmp_n_max(void)
{
    char a[4], b[4];
    any(a, 3);
    any(b, 3);
    a[3] = b[3] = 0;
    (void)strncmp(a, b, nondet_size_t());
}

/* The "hullvm." prefix of a token shorter than the prefix: stops at the
 * token's NUL, never reading the literal or the token past it. */
void ok_strncmp_short_token(void)
{
    char t[3];
    nonzero(t, 2);
    t[2] = 0;
    (void)strncmp(t, "hullvm.", 7);
}

/* ---- memcpy */

void flag_memcpy_overlap(void)
{
    char s[8];
    any(s, sizeof s);
    (void)memcpy(s + 1, s, 4);
}

void flag_memcpy_src_short(void)
{
    char s[4], d[8];
    any(s, sizeof s);
    (void)memcpy(d, s, 5);
}

void flag_memcpy_dst_short(void)
{
    char s[8], d[4];
    any(s, sizeof s);
    (void)memcpy(d, s, 5);
}

/* find_label: 16 bytes at offset 120 of a 136-byte buffer, into char[17]. */
void ok_memcpy_volume(void)
{
    unsigned char sb[136];
    char vol[17];
    any((char *)sb, sizeof sb);
    memcpy(vol, sb + 120, 16);
    vol[16] = 0;
}

void flag_memcpy_volume_off_by_one(void)
{
    unsigned char sb[136];
    char vol[17];
    any((char *)sb, sizeof sb);
    memcpy(vol, sb + 121, 16);
}

/* Adjacent but not overlapping: fine. */
void ok_memcpy_adjacent(void)
{
    char s[8];
    any(s, sizeof s);
    (void)memcpy(s + 4, s, 4);
}

/* NULL with n = 0: undefined in C17 (glibc declares memcpy nonnull), and
 * what CBMC reports is recorded by cbmc.sh. The proofs never pass NULL. */
void edge_memcpy_null_0(void) { (void)memcpy(NULL, NULL, 0); }

/* ---- memset */

void flag_memset_past_end(void)
{
    char s[4];
    (void)memset(s, 0, 5);
}

/* hvj_parse: memset(s, 0, sizeof *s) on a struct with a pointer member. */
void ok_memset_struct(void)
{
    struct {
        const char *sub;
        char env[3][65];
    } spec;
    (void)memset(&spec, 0, sizeof spec);
    __CPROVER_assert(spec.sub == NULL, "memset zeroes a pointer member to NULL");
    __CPROVER_assert(spec.env[2][64] == 0, "memset reaches the last byte");
}
