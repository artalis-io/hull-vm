/*
 * sni.c - the server name from a TLS ClientHello record (RFC 8446 §4.1.2,
 * RFC 6066 §3). Bounds-checked at every step; the input is guest-controlled.
 *
 * Returns 1 and a lowercase host name when one record holds a ClientHello
 * with a host_name entry; 0 when it is a ClientHello without SNI; -1 when it
 * is not a well-formed ClientHello record.
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#include "hv.h"

#include <ctype.h>
#include <string.h>

static int u16(const uint8_t *p) { return (p[0] << 8) | p[1]; }

int hv_parse_sni(const uint8_t *rec, size_t n, char host[254])
{
    host[0] = 0;
    if (n < 5 || rec[0] != 0x16) return -1;
    size_t rlen = (size_t)u16(rec + 3);
    if (rlen > 16384 || 5 + rlen > n) return -1;
    const uint8_t *b = rec + 5;
    if (rlen < 4 || b[0] != 0x01) return -1;
    size_t hlen = ((size_t)b[1] << 16) | ((size_t)b[2] << 8) | b[3];
    if (4 + hlen > rlen) return -1;      /* a ClientHello split across records: refused */
    const uint8_t *h = b + 4, *end = h + hlen;
    const uint8_t *p = h;
    if (end - p < 2 + 32 + 1) return -1;
    p += 2 + 32;                          /* legacy_version, random */
    size_t sid = *p++;
    if ((size_t)(end - p) < sid + 2) return -1;
    p += sid;
    size_t cs = (size_t)u16(p);
    p += 2;
    if ((size_t)(end - p) < cs + 1) return -1;
    p += cs;
    size_t comp = *p++;
    if ((size_t)(end - p) < comp) return -1;
    p += comp;
    if (p == end) return 0;               /* no extensions */
    if (end - p < 2) return -1;
    size_t elen = (size_t)u16(p);
    p += 2;
    if ((size_t)(end - p) < elen) return -1;
    const uint8_t *eend = p + elen;
    while (eend - p >= 4) {
        int type = u16(p);
        size_t len = (size_t)u16(p + 2);
        p += 4;
        if ((size_t)(eend - p) < len) return -1;
        if (type == 0) {                  /* server_name */
            const uint8_t *s = p, *send = p + len;
            if (send - s < 2) return -1;
            size_t list = (size_t)u16(s);
            s += 2;
            if ((size_t)(send - s) < list) return -1;
            send = s + list;
            while (send - s >= 3) {
                int nt = s[0];
                size_t nl = (size_t)u16(s + 1);
                s += 3;
                if ((size_t)(send - s) < nl) return -1;
                if (nt == 0) {
                    if (nl == 0 || nl > 253) return -1;
                    for (size_t i = 0; i < nl; i++) {
                        char c = (char)tolower(s[i]);
                        if (!(isalnum((unsigned char)c) || c == '.' || c == '-')) return -1;
                        host[i] = c;
                    }
                    host[nl] = 0;
                    while (nl && host[nl - 1] == '.') host[--nl] = 0;
                    return nl ? 1 : -1;
                }
                s += nl;
            }
            return 0;
        }
        p += len;
    }
    return 0;
}
