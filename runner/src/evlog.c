/*
 * evlog.c - a job's event log (hull-vm-jobs/1, docs/jobs.md "Events").
 *
 * One file of fixed 32-byte records, appended on the loop thread. Record n
 * (from 0) is the event with seq n + 1, so a cursor is a file offset and a
 * read never scans. An output event holds no bytes: it names a range of the
 * stream's spool (`offset`, `len`), which is where the bytes are, once. The
 * log is therefore small (output events are coalesced and at most 64 KiB
 * each; see jobs.c) and needs no index in memory.
 *
 * A record is written whole or the tail is torn by a crash; opening an
 * existing log drops a torn tail, so seq numbers stay dense.
 *
 * Layout (little-endian): offset u64, t_ms u32, len u32, type u8, arg u8,
 * then 14 zero bytes.
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#include "hv.h"

#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define REC 32

static void put_u64(unsigned char *p, uint64_t v)
{
    for (int i = 0; i < 8; i++) p[i] = (unsigned char)(v >> (8 * i));
}
static void put_u32(unsigned char *p, uint32_t v)
{
    for (int i = 0; i < 4; i++) p[i] = (unsigned char)(v >> (8 * i));
}
static uint64_t get_u64(const unsigned char *p)
{
    uint64_t v = 0;
    for (int i = 7; i >= 0; i--) v = (v << 8) | p[i];
    return v;
}
static uint32_t get_u32(const unsigned char *p)
{
    uint32_t v = 0;
    for (int i = 3; i >= 0; i--) v = (v << 8) | p[i];
    return v;
}

static void decode(const unsigned char *b, HvEvent *ev)
{
    ev->offset = get_u64(b);
    ev->t_ms = get_u32(b + 8);
    ev->len = get_u32(b + 12);
    ev->type = b[16];
    ev->arg = b[17];
}

static int read_rec(int fd, uint32_t i, unsigned char *b)
{
    size_t got = 0;
    while (got < REC) {
        ssize_t r = pread(fd, b + got, REC - got, (off_t)i * REC + (off_t)got);
        if (r < 0 && errno == EINTR) continue;
        if (r <= 0) return -1;
        got += (size_t)r;
    }
    return 0;
}

int hv_evlog_open(HvEvLog *l, const char *path, int create)
{
    memset(l, 0, sizeof *l);
    l->fd = open(path, O_RDWR | O_APPEND | O_CLOEXEC | O_NOFOLLOW | (create ? O_CREAT | O_EXCL : 0), 0600);
    if (l->fd < 0) return -1;
    struct stat sb;
    if (fstat(l->fd, &sb) != 0 || !S_ISREG(sb.st_mode) || sb.st_size / REC > HV_EVLOG_MAX) {
        hv_evlog_close(l);
        return -1;
    }
    off_t whole = sb.st_size - sb.st_size % REC;
    if (whole != sb.st_size && ftruncate(l->fd, whole) != 0) {
        hv_evlog_close(l);
        return -1;
    }
    l->n = (uint32_t)(whole / REC);
    for (uint32_t i = 0; i < l->n; i++) {
        unsigned char b[REC];
        HvEvent ev;
        if (read_rec(l->fd, i, b) != 0) {
            hv_evlog_close(l);
            return -1;
        }
        decode(b, &ev);
        if (ev.type == HV_EV_OUTPUT && ev.arg < 2 && ev.offset + ev.len > l->emitted[ev.arg])
            l->emitted[ev.arg] = ev.offset + ev.len;
        l->ended = ev.type == HV_EV_END;
    }
    return 0;
}

int hv_evlog_append(HvEvLog *l, const HvEvent *ev)
{
    if (l->fd < 0 || l->ended || l->n >= HV_EVLOG_MAX) return -1;
    unsigned char b[REC] = {0};
    put_u64(b, ev->offset);
    put_u32(b + 8, ev->t_ms);
    put_u32(b + 12, ev->len);
    b[16] = ev->type;
    b[17] = ev->arg;
    size_t done = 0;
    while (done < REC) {
        ssize_t w = write(l->fd, b + done, REC - done);
        if (w < 0 && errno == EINTR) continue;
        if (w <= 0) break;
        done += (size_t)w;
    }
    if (done < REC) {
        /* A partial record would shift every later seq: cut it off. */
        if (ftruncate(l->fd, (off_t)l->n * REC) != 0) {
            close(l->fd);
            l->fd = -1;
        }
        return -1;
    }
    l->n++;
    if (ev->type == HV_EV_OUTPUT && ev->arg < 2 && ev->offset + ev->len > l->emitted[ev->arg])
        l->emitted[ev->arg] = ev->offset + ev->len;
    if (ev->type == HV_EV_END) {
        l->ended = 1;
        (void)fsync(l->fd);
    }
    return 0;
}

int hv_evlog_get(const HvEvLog *l, uint32_t seq, HvEvent *ev)
{
    unsigned char b[REC];
    if (l->fd < 0 || seq == 0 || seq > l->n || read_rec(l->fd, seq - 1, b) != 0) return -1;
    decode(b, ev);
    return 0;
}

void hv_evlog_close(HvEvLog *l)
{
    if (l->fd >= 0) close(l->fd);
    l->fd = -1;
}
