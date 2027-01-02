/*
 * ledger_io.h - the slot ledger's files (docs/proposals/2026-12-30-slot-ledger.md
 * §3.1, §3.2, §5): the directory opened once and checked by descriptor,
 * every file opened relative to it and read through the descriptor it was
 * checked on, and the durable write protocol. libc only.
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#ifndef HV_LEDGER_IO_H
#define HV_LEDGER_IO_H

#include <stddef.h>
#include <sys/types.h>

/* Open the ledger directory: O_DIRECTORY|O_NOFOLLOW, then fstat on that
 * descriptor: a directory, owned by `owner`, mode exactly 0700. The caller
 * has already checked the ancestors (hv_check_trusted_path). 0 and *dfd, or
 * -1 with a reason. */
int hv_ledger_dir_open(const char *path, uid_t owner, int *dfd, char *why, size_t n);

/* A name the ledger may hold as a file: "LEDGER", or a canonical slot file
 * "<s>.json" (s: 0, or 1..4095 without leading zeros). The slot (or -1 for
 * LEDGER) in *slot. */
int hv_ledger_name_ok(const char *name, int *slot);

/* Read `name` in the directory dfd: opened O_NOFOLLOW|O_NONBLOCK relative to
 * dfd, checked by fstat on that descriptor (a regular file, owned by owner,
 * mode exactly 0600, one link, at most 4096 bytes), read through it to EOF,
 * and checked again (size, inode, mtime and ctime unchanged).
 *   0   the bytes, NUL-terminated, in buf (cap >= 4097), length in *len;
 *   1   no such file;
 *   -1  anything else (the reason in why): the file is unreadable. */
int hv_ledger_read(int dfd, const char *name, uid_t owner, char *buf, size_t cap, size_t *len,
                   char *why, size_t n);

/* The durable write (§5): "<name>.tmp" created O_EXCL|O_NOFOLLOW 0600 (a
 * stale one is checked and removed first), the bytes written in full, the
 * file flushed (fsync; F_FULLFSYNC on macOS, with no fallback), closed,
 * renamed over name, and the directory flushed the same way.
 *   0   durable;
 *   -1  did not take effect (failed before the rename; the tmp removed);
 *   -2  unknown: the rename happened, the directory flush did not succeed
 *       (the caller takes the more conservative state, §5). */
int hv_ledger_write(int dfd, const char *name, const char *bytes, size_t len, uid_t owner,
                    char *why, size_t n);

/* fsync on Linux, F_FULLFSYNC on macOS (no fallback). 0 or -1. */
int hv_ledger_flush(int fd);

/* "<name>.tmp" left by a write that did not complete: never read. If it is a
 * regular file of owner's with one link, it is removed: 1; none: 0; anything
 * else (not ours, or the check or unlink failed): -1. The write path calls
 * this first (§5 step 1); so does reconstruction, for every leftover. */
int hv_ledger_remove_stale_tmp(int dfd, const char *name, uid_t owner, char *why, size_t n);

#ifdef HV_FAULT_HOOKS
/* Test builds only (absent from the runner: tests/check_fault_hooks.sh).
 * Called before each step of hv_ledger_write (1 create, 2 write, 3 flush,
 * 4 close, 5 rename, 6 directory flush); nonzero makes that step fail. Step
 * 2 then writes only the first half of the bytes before failing. */
extern int (*hv_ledger_fault)(int step);
#endif

#endif
