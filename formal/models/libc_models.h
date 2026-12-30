/*
 * formal/models - the hand-written libc models the CBMC harnesses share.
 *
 * Every model is an assumption: a proof that goes through one holds only as
 * far as the model matches the guest's C library (glibc 2.39,
 * guest/images/deps.lock) on the inputs involved. formal/README.md
 * ("Assumptions: models") is the inventory: each model's contract,
 * preconditions, semantics, what it does not support, the properties that
 * depend on it and how it was validated. difftest.c compares each one with
 * glibc (formal/models/difftest.sh).
 *
 * A harness selects the models it uses, then includes libc_models.c after
 * the production file:
 *
 *   #define HVM_MODEL_STRTOL10       long __isoc23_strtol(s, end, base): base 10
 *   #define HVM_MODEL_STRTOK         char *strtok(s, delims)
 *   #define HVM_MODEL_STRTOK_R       char *strtok_r(s, delims, save)
 *   #define HVM_MODEL_SNPRINTF_S     int snprintf(dst, size, "%s", str)
 *   #define HVM_MODEL_SNPRINTF_LIT_S int snprintf(dst, size, "<text>%s<text>", str)
 *   #define HVM_MODEL_STRNCMP        int strncmp(a, b, n)
 *   #include "../models/libc_models.c"
 *
 * Only the selected models are compiled, so a harness gets exactly the
 * functions it names. Each model asserts the subset it supports (a format
 * other than its own, a base other than 10, ...): a call outside it fails
 * the check instead of proving something about a function glibc does not
 * have. Models defined under a libc name replace it for the whole program,
 * so two models of one function (the two snprintf) cannot both be selected.
 *
 * With HVM_RENAME defined (difftest.c), every selected model is compiled
 * under its own name instead (hvm_strtol10, hvm_strtok, hvm_strtok_r,
 * hvm_snprintf_s, hvm_snprintf_lit_s, hvm_strncmp), so it can run beside
 * the real function it models.
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#ifndef HVM_LIBC_MODELS_H
#define HVM_LIBC_MODELS_H

#include <stddef.h>

#ifdef HVM_RENAME
#define HVM_FN(libc_name, model_name) hvm_##model_name
#else
#define HVM_FN(libc_name, model_name) libc_name
#endif

#if !defined(HVM_RENAME) && defined(HVM_MODEL_SNPRINTF_S) && defined(HVM_MODEL_SNPRINTF_LIT_S)
#error "select one snprintf model: both would define snprintf"
#endif

#ifdef HVM_RENAME
long hvm_strtol10(const char *s, char **end, int base);
char *hvm_strtok(char *s, const char *delims);
char *hvm_strtok_r(char *s, const char *delims, char **save);
int hvm_snprintf_s(char *dst, size_t size, const char *fmt, ...);
int hvm_snprintf_lit_s(char *dst, size_t size, const char *fmt, ...);
int hvm_strncmp(const char *a, const char *b, size_t n);
#endif

#endif
