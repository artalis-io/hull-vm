# hull-vm-runner: C on Keel + libhull (docs/design.md §1.1).
#
#   make            deps (verified libhull.a, libkeel.a) then the runner
#   make test       unit tests (utest.h)
#   make deps       fetch libhull-<platform>.a from the pinned Hull release and
#                   check it against hull.sha256, whose Ed25519 signature
#                   `hull verify-release` checks against Hull's release key
#   make clean
#
# Pins: HULL_VERSION (repo root), Keel = the vendor/keel submodule,
# mbedTLS headers = third_party/hull/mbedtls
# (from the same Hull tag; the mbedTLS objects themselves are inside libhull.a).

HULL       ?= hull
HULL_PIN   := $(shell cat ../HULL_VERSION)
UNAME_S    := $(shell uname -s)
UNAME_M    := $(shell uname -m)
ifeq ($(UNAME_S),Darwin)
  PLATFORM := darwin-$(subst arm64,arm64,$(UNAME_M))
else
  PLATFORM := linux-$(subst amd64,x86_64,$(UNAME_M))
endif

BUILD      ?= build/$(PLATFORM)
DEPS       := build/deps/$(HULL_PIN)
LIBHULL    := $(DEPS)/libhull-$(PLATFORM).a
KEEL       := vendor/keel
LIBKEEL    := $(KEEL)/libkeel.a

CC         ?= cc
# -Wno-format-truncation: every snprintf into a fixed path buffer derives from
# config base paths capped in config.c (state_dir, jail_base <= 200 bytes), or
# its result is checked where a truncated path would matter.
WARN       := -Wall -Wextra -Wshadow -Wformat=2 -Wno-unused-parameter
ifneq ($(UNAME_S),Darwin)
  WARN     += -Wno-format-truncation
endif
OPT        ?= -O2 -g
SANFLAGS   ?=
# No build directory in the binaries (debug info, __FILE__): the same tree gives
# the same runner wherever it is checked out.
PREFIX_MAP := -ffile-prefix-map=$(abspath ..)/=
# Hardening: the set Hull's release build uses (mk/hardening.mk at HULL_VERSION),
# so the runner's objects match libhull's. Each flag is kept only if the
# compiler accepts it without a warning (Apple clang rejects some; on x86-64
# -fcf-protection, on ARM64 -mbranch-protection): with the pinned release
# toolchains the set is fixed. -U first: the compiler may predefine
# _FORTIFY_SOURCE (as 0 under ASan).
hv_cflag    = $(shell printf 'int main(void){return 0;}\n' | $(CC) -Werror $(1) -x c -c -o /dev/null - >/dev/null 2>&1 && echo '$(1)')
HARDEN     := -fstack-protector-strong -fPIE -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=3 \
              $(call hv_cflag,-fstack-clash-protection) $(call hv_cflag,-fno-plt) \
              $(call hv_cflag,-fno-common) $(call hv_cflag,-ftrivial-auto-var-init=zero) \
              $(call hv_cflag,-fzero-call-used-regs=used-gpr) \
              $(call hv_cflag,-fcf-protection=full) $(call hv_cflag,-mbranch-protection=standard)
CFLAGS     := $(OPT) $(SANFLAGS) $(PREFIX_MAP) -std=c11 $(WARN) -D_GNU_SOURCE -D_DARWIN_C_SOURCE $(HARDEN) \
              -Isrc -Ithird_party/hull/include -I$(KEEL)/include \
              -Ithird_party/hull/mbedtls/include -Ithird_party/hull/mbedtls \
              -DMBEDTLS_CONFIG_FILE='"hull_config.h"'
LDLIBS     := -lm -lpthread
# macOS automatic pool release (src/pool_reclaim.c, slot-ledger proposal §12.3):
# 0 (off) on main and in every ordinary release; 1 only for a qualification
# candidate (the release workflow's candidate input). The runner reports it
# (`hull-vm-runner build-config`); $(BUILD)/build-config records it, and a
# change rebuilds what reads it.
POOL_RECLAIM_AUTO ?= 0
ifeq ($(filter 0 1,$(POOL_RECLAIM_AUTO)),)
  $(error POOL_RECLAIM_AUTO is 0 or 1, not '$(POOL_RECLAIM_AUTO)')
endif
BUILD_CONFIG_LINE := pool_reclaim_auto=$(POOL_RECLAIM_AUTO)
# A position-independent executable with full RELRO and immediate binding, a
# non-executable stack and code in pages of its own, explicitly rather than by
# the distribution's compiler defaults (packaging/release/check-hardening.sh).
ifneq ($(UNAME_S),Darwin)
  LDFLAGS  += -pie -Wl,-z,relro,-z,now -Wl,-z,noexecstack -Wl,-z,separate-code
else
  # The same on macOS: ld64's debug map records each object's absolute path
  # and modification time. Strip the checkout path, and zero the times.
  LDFLAGS  += -Wl,-oso_prefix,$(abspath ..)/
  export ZERO_AR_DATE := 1
  # The oldest macOS the binaries run on, stated rather than taken from the
  # build host's OS (clang, ld, swiftc and Keel's make all read it). The
  # release's compiler and SDK: packaging/release/macos-toolchain.
  export MACOSX_DEPLOYMENT_TARGET := 15.0
endif

SRCS       := $(wildcard src/*.c)
OBJS       := $(SRCS:src/%.c=$(BUILD)/%.o)
GLUE       := $(BUILD)/keel_tls_mbedtls.o
MAIN_OBJS  := $(OBJS)
LIB_OBJS   := $(filter-out $(BUILD)/main.o,$(OBJS))

all: $(BUILD)/hull-vm-runner $(BUILD)/hull-vm-build $(BUILD)/hull-vm-job

# The build guest's steps (compiled into the guest init), standalone for the
# test-only process backend: the same code the build guest runs.
$(BUILD)/hull-vm-build: ../guest/build/hull-vm-build.c | $(BUILD)
	$(CC) $(OPT) $(SANFLAGS) $(PREFIX_MAP) -std=c11 $(WARN) -D_GNU_SOURCE -D_DARWIN_C_SOURCE $(HARDEN) -DHV_BUILD_MAIN $(LDFLAGS) -o $@ $<

# A job guest's steps, likewise (hull-vm-jobs/1, docs/jobs.md).
$(BUILD)/hull-vm-job: ../guest/build/hull-vm-job.c ../guest/build/hull-vm-build.c | $(BUILD)
	$(CC) $(OPT) $(SANFLAGS) $(PREFIX_MAP) -std=c11 $(WARN) -D_GNU_SOURCE -D_DARWIN_C_SOURCE $(HARDEN) -DHV_JOB_MAIN $(LDFLAGS) -o $@ $<

# macOS: the Virtualization.framework VMM helper (backend_vz.c execs it), signed
# ad hoc with the virtualization entitlement it needs. The target and the
# signature's page size are stated: codesign's default differs between Xcode
# and the Command Line Tools, and either changes the bytes.
ifeq ($(UNAME_S),Darwin)
TEST_EXTRA := $(BUILD)/hull-vm-sandbox
all: $(BUILD)/hull-vm-vz $(BUILD)/hull-vm-sandbox $(BUILD)/hull-vm-confine-probe
$(BUILD)/hull-vm-vz: vz/hull-vm-vz.swift vz/vz.entitlements | $(BUILD)
	swiftc -O -swift-version 5 -target arm64-apple-macos$(MACOSX_DEPLOYMENT_TARGET) -o $@ vz/hull-vm-vz.swift
	codesign -s - --force --pagesize 16384 --entitlements vz/vz.entitlements $@
# A test build of the helper, never packaged: start's completion runs 3 s late
# (HV_TEST_LATE_START), as on a loaded host. Same name, its own directory, so the
# suites' process checks still match it: VZ_HELPER=$(BUILD)/test/hull-vm-vz.
test-helper: $(BUILD)/test/hull-vm-vz
$(BUILD)/test/hull-vm-vz: vz/hull-vm-vz.swift vz/vz.entitlements | $(BUILD)
	mkdir -p $(BUILD)/test
	swiftc -O -swift-version 5 -D HV_TEST_LATE_START -target arm64-apple-macos$(MACOSX_DEPLOYMENT_TARGET) -o $@ vz/hull-vm-vz.swift
	codesign -s - --force --pagesize 16384 --entitlements vz/vz.entitlements $@
# The "sandbox" confinement provider's exec wrapper (confine.c): run by the
# root runner, it drops to the VM's pool account and applies the profile.
# Compiled to an object in $(BUILD) first: a one-step compile and link records
# a random temporary object path in the debug map, so no two builds match.
$(BUILD)/hull-vm-sandbox.o: vz/hull-vm-sandbox.c | $(BUILD)
	$(CC) $(OPT) $(SANFLAGS) $(PREFIX_MAP) -std=c11 $(WARN) $(HARDEN) -c -o $@ $<
$(BUILD)/hull-vm-sandbox: $(BUILD)/hull-vm-sandbox.o
	$(CC) $(LDFLAGS) $(SANFLAGS) -o $@ $<
# A test program, never installed: e2e_kvm.sh runs it through the wrapper in
# place of the helper, to check the confinement from inside (macos-sandbox,
# macos-system).
$(BUILD)/confine_probe.o: tests/confine_probe.c | $(BUILD)
	$(CC) $(OPT) $(SANFLAGS) $(PREFIX_MAP) -std=c11 $(WARN) -D_DARWIN_C_SOURCE -c -o $@ $<
$(BUILD)/hull-vm-confine-probe: $(BUILD)/confine_probe.o
	$(CC) $(LDFLAGS) $(SANFLAGS) -o $@ $<
endif

$(BUILD)/hull-vm-runner: $(MAIN_OBJS) $(GLUE) $(LIBHULL) $(LIBKEEL)
	$(CC) $(LDFLAGS) $(SANFLAGS) -o $@ $(MAIN_OBJS) $(LIBHULL) $(LIBKEEL) $(GLUE) $(LIBHULL) $(LDLIBS)

# TEST ONLY: the runner with pool_reclaim.c's fault hooks, scripted by a
# root-owned control file (tests/pool_fault_control.c), for the macOS
# system-mode qualification's fault cases (slot-ledger proposal §12.4). Never
# installed by the bundle; tests/check_fault_hooks.sh refuses it.
$(BUILD)/pool_reclaim_hooked.o: src/pool_reclaim.c src/hv.h $(BUILD)/build-config | $(BUILD)
	$(CC) $(CFLAGS) -DHV_POOL_RECLAIM_AUTO=$(POOL_RECLAIM_AUTO) -DHV_FAULT_HOOKS -c -o $@ $<
$(BUILD)/pool_fault_control.o: tests/pool_fault_control.c src/hv.h | $(BUILD)
	$(CC) $(CFLAGS) -DHV_FAULT_HOOKS -c -o $@ $<
HOOKED_OBJS := $(filter-out $(BUILD)/pool_reclaim.o,$(MAIN_OBJS)) $(BUILD)/pool_reclaim_hooked.o $(BUILD)/pool_fault_control.o
$(BUILD)/hull-vm-runner-hooked: $(HOOKED_OBJS) $(GLUE) $(LIBHULL) $(LIBKEEL)
	$(CC) $(LDFLAGS) $(SANFLAGS) -o $@ $(HOOKED_OBJS) $(LIBHULL) $(LIBKEEL) $(GLUE) $(LIBHULL) $(LDLIBS)

$(BUILD)/%.o: src/%.c src/hv.h | $(BUILD)
	$(CC) $(CFLAGS) -c -o $@ $<

# The build setting, in the one object that reads it.
$(BUILD)/pool_reclaim.o: src/pool_reclaim.c src/hv.h $(BUILD)/build-config | $(BUILD)
	$(CC) $(CFLAGS) -DHV_POOL_RECLAIM_AUTO=$(POOL_RECLAIM_AUTO) -c -o $@ $<
# Rewritten only when the setting changes, so a change rebuilds what reads it.
.PHONY: build-config-check
$(BUILD)/build-config: build-config-check | $(BUILD)
	@[ "$$(cat $@ 2>/dev/null)" = "$(BUILD_CONFIG_LINE)" ] || echo "$(BUILD_CONFIG_LINE)" > $@

# Keel's mbedTLS adapter: libhull's TLS transport links against it.
$(GLUE): $(KEEL)/integrations/tls/mbedtls/tls_mbedtls.c | $(BUILD)
	$(CC) -std=c11 -O2 $(PREFIX_MAP) $(HARDEN) -I$(KEEL)/include -I$(KEEL)/src -I$(KEEL)/integrations/tls/mbedtls \
	  -Ithird_party/hull/mbedtls/include -Ithird_party/hull/mbedtls \
	  -DMBEDTLS_CONFIG_FILE='"hull_config.h"' -c -o $@ $<

# Recheck Keel's own dependencies after a submodule update, even when an
# archive already exists. Recompile consumers when the Keel version changes.
$(OBJS) $(GLUE): $(KEEL)/VERSION
.PHONY: check-keel
check-keel:

$(LIBKEEL): check-keel
	$(MAKE) -C $(KEEL) libkeel.a KEEL_EXTRA_CFLAGS="$(PREFIX_MAP) $(HARDEN)"

$(BUILD):
	mkdir -p $@

deps: $(LIBHULL)

$(LIBHULL):
	mkdir -p $(DEPS)
	cd $(DEPS) && for f in hull.sha256 hull.sha256.sig libhull-$(PLATFORM).a; do \
	  curl -fsSL --retry 5 -o $$f https://github.com/artalis-io/hull/releases/download/$(HULL_PIN)/$$f || exit 1; done
	cd $(DEPS) && $(HULL) verify-release hull.sha256 hull.sha256.sig
	cd $(DEPS) && want=$$(awk '$$2=="libhull-$(PLATFORM).a"{print $$1}' hull.sha256) && \
	  got=$$( (sha256sum libhull-$(PLATFORM).a 2>/dev/null || shasum -a 256 libhull-$(PLATFORM).a) | awk '{print $$1}') && \
	  [ -n "$$want" ] && [ "$$want" = "$$got" ] || { echo "libhull-$(PLATFORM).a: checksum mismatch"; rm -f libhull-$(PLATFORM).a; exit 1; }

# ── tests ──────────────────────────────────────────────────────────────────
TESTS      := $(filter-out tests/test_pool_reclaim.c,$(wildcard tests/test_*.c))
# The pool sequence in both settings of the build switch, whatever this build's.
TEST_BINS  := $(TESTS:tests/%.c=$(BUILD)/%) $(BUILD)/test_pool_reclaim_auto0 $(BUILD)/test_pool_reclaim_auto1

test: $(TEST_BINS) $(BUILD)/hull-vm-runner $(BUILD)/hull-vm-runner-hooked $(TEST_EXTRA)
	@sh tests/check_priv_boundary.sh
	@sh tests/check_sandbox_ports.sh
	@sh tests/check_fork_sites.sh
	@sh tests/check_fault_hooks.sh $(BUILD)/hull-vm-runner
	@if sh tests/check_fault_hooks.sh $(BUILD)/hull-vm-runner-hooked >/dev/null 2>&1; then \
	    echo "check_fault_hooks: it does not detect the hooks in hull-vm-runner-hooked" >&2; exit 1; fi
	@echo "check_fault_hooks: detects the hooks in $(BUILD)/hull-vm-runner-hooked"
	@for t in $(TEST_BINS); do echo "== $$t"; $$t || exit 1; done

# The ledger's files, with the fault hooks: built from the sources directly, so
# the hooks exist only in this test (tests/check_fault_hooks.sh checks the runner).
$(BUILD)/test_ledger_io: tests/test_ledger_io.c src/ledger_io.c src/ledger.c src/ledger_io.h src/ledger.h
	$(CC) $(CFLAGS) -DHV_FAULT_HOOKS -Itests -Ithird_party/utest -o $@ tests/test_ledger_io.c src/ledger_io.c src/ledger.c $(SANFLAGS)

# The store, with the same hooks: ledger_io.c and ledger_store.c from source,
# everything else (the parser, sha256) from the runner's objects.
LEDGER_HOOKED := $(BUILD)/ledger_io.o $(BUILD)/ledger_store.o
$(BUILD)/test_ledger_store: tests/test_ledger_store.c src/ledger_store.c src/ledger_io.c src/ledger_store.h src/ledger_io.h $(LIB_OBJS) $(GLUE) $(LIBHULL) $(LIBKEEL)
	$(CC) $(CFLAGS) -DHV_FAULT_HOOKS -Itests -Ithird_party/utest -o $@ tests/test_ledger_store.c src/ledger_store.c src/ledger_io.c $(filter-out $(LEDGER_HOOKED),$(LIB_OBJS)) $(LIBHULL) $(LIBKEEL) $(GLUE) $(LIBHULL) $(LDLIBS) $(SANFLAGS)

# The ledger's privileged orchestration (priv_ledger.c, included by the test)
# with the store's write faults: the store from source with the hooks, the
# rest from the runner's objects. It runs the runner binary as its parse worker.
PRIV_LEDGER_HOOKED := $(BUILD)/priv_ledger.o $(BUILD)/ledger_io.o $(BUILD)/ledger_store.o
$(BUILD)/test_priv_ledger: tests/test_priv_ledger.c src/priv_ledger.c src/ledger_store.c src/ledger_io.c src/ledger_store.h src/ledger_io.h $(LIB_OBJS) $(GLUE) $(LIBHULL) $(LIBKEEL) $(BUILD)/hull-vm-runner
	$(CC) $(CFLAGS) -DHV_FAULT_HOOKS -DHV_TEST_BUILD='"$(BUILD)"' -Itests -Ithird_party/utest -o $@ tests/test_priv_ledger.c src/ledger_store.c src/ledger_io.c $(filter-out $(PRIV_LEDGER_HOOKED),$(LIB_OBJS)) $(LIBHULL) $(LIBKEEL) $(GLUE) $(LIBHULL) $(LDLIBS) $(SANFLAGS)

# The macOS termination protocol's sequence, with the pool fault hooks, once
# with automatic release off and once on.
$(BUILD)/test_pool_reclaim_auto%: tests/test_pool_reclaim.c src/pool_reclaim.c $(LIB_OBJS) $(GLUE) $(LIBHULL) $(LIBKEEL)
	$(CC) $(CFLAGS) -DHV_POOL_RECLAIM_AUTO=$* -DHV_FAULT_HOOKS -Itests -Ithird_party/utest -o $@ tests/test_pool_reclaim.c src/pool_reclaim.c $(filter-out $(BUILD)/pool_reclaim.o,$(LIB_OBJS)) $(LIBHULL) $(LIBKEEL) $(GLUE) $(LIBHULL) $(LDLIBS) $(SANFLAGS)

$(BUILD)/test_%: tests/test_%.c $(LIB_OBJS) $(GLUE) $(LIBHULL) $(LIBKEEL)
	$(CC) $(CFLAGS) -DHV_TEST_BUILD='"$(BUILD)"' -Itests -Ithird_party/utest -o $@ $< $(LIB_OBJS) $(LIBHULL) $(LIBKEEL) $(GLUE) $(LIBHULL) $(LDLIBS) $(SANFLAGS)

clean:
	rm -rf build/$(PLATFORM)

.PHONY: all deps test clean test-helper

# ── sanitizers and fuzzing ────────────────────────────────────────────────
# make asan     the runner + tests with ASan/UBSan (build/<platform>-asan)
# make fuzz     libFuzzer targets (needs clang with libFuzzer, e.g. Homebrew llvm:
#               make fuzz FUZZ_CC=/opt/homebrew/opt/llvm@18/bin/clang)
# make fuzz-run FUZZ_SECONDS=60   run each target for that long
SAN        := -fsanitize=address,undefined -fno-omit-frame-pointer -fno-sanitize-recover=undefined
asan:
	$(MAKE) BUILD=build/$(PLATFORM)-asan OPT="-O1 -g" SANFLAGS="$(SAN)" all test

FUZZ_CC    ?= clang
FUZZ_BUILD := build/$(PLATFORM)-fuzz
FUZZERS    := sni frames manifest hvj
FUZZ_SECONDS ?= 60
FUZZ_LIB_SRCS := $(filter-out src/main.c,$(SRCS))

fuzz: $(FUZZERS:%=$(FUZZ_BUILD)/fuzz_%)

$(FUZZ_BUILD)/fuzz_%: fuzz/fuzz_%.c $(FUZZ_LIB_SRCS) src/hv.h $(GLUE) $(LIBHULL) $(LIBKEEL)
	mkdir -p $(FUZZ_BUILD)
	$(FUZZ_CC) -std=c11 -g -O1 -fsanitize=fuzzer,address,undefined -D_GNU_SOURCE -D_DARWIN_C_SOURCE \
	  -Isrc -Ithird_party/hull/include -I$(KEEL)/include -Ithird_party/hull/mbedtls/include \
	  -Ithird_party/hull/mbedtls -DMBEDTLS_CONFIG_FILE='"hull_config.h"' \
	  -o $@ $< $(FUZZ_LIB_SRCS) $(LIBHULL) $(LIBKEEL) $(GLUE) $(LIBHULL) $(LDLIBS)

fuzz-run: fuzz
	@for f in $(FUZZERS); do echo "== fuzz_$$f ($(FUZZ_SECONDS)s)"; \
	  mkdir -p $(FUZZ_BUILD)/corpus_$$f; \
	  $(FUZZ_BUILD)/fuzz_$$f -max_total_time=$(FUZZ_SECONDS) -print_final_stats=1 \
	    -artifact_prefix=$(FUZZ_BUILD)/ \
	    $(FUZZ_BUILD)/corpus_$$f fuzz/corpus_$$f > $(FUZZ_BUILD)/fuzz_$$f.log 2>&1; rc=$$?; \
	  grep -E 'stat::number_of_executed_units|stat::new_units_added|ERROR|SUMMARY|crash-' $(FUZZ_BUILD)/fuzz_$$f.log; \
	  [ $$rc -eq 0 ] || exit 1; done

# Formal checks (formal/, tools/formal.py). Needs the pinned CBMC: HV_CBMC, or
# tools/formal.py --fetch DIR. Never a build or runtime dependency.
formal-check:
	python3 ../tools/formal.py --output $(BUILD)/formal

.PHONY: asan fuzz fuzz-run formal-check
