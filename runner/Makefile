# hull-vm-runner: C on Keel + libhull (docs/design.md §1.1).
#
#   make            deps (verified libhull.a, libkeel.a) then the runner
#   make test       unit tests (utest.h)
#   make deps       fetch libhull-<platform>.a from the pinned Hull release and
#                   check it against hull.sha256, whose Ed25519 signature
#                   `hull verify-release` checks against Hull's release key
#   make clean
#
# Pins: HULL_VERSION (repo root), Keel = the vendor/keel submodule (the commit
# that Hull's release builds with), mbedTLS headers = third_party/hull/mbedtls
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

BUILD      := build/$(PLATFORM)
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
CFLAGS     ?= -O2 -g
CFLAGS     += -std=c11 $(WARN) -D_GNU_SOURCE -D_DARWIN_C_SOURCE -fstack-protector-strong \
              -D_FORTIFY_SOURCE=2 -fPIE \
              -Isrc -Ithird_party/hull/include -I$(KEEL)/include \
              -Ithird_party/hull/mbedtls/include -Ithird_party/hull/mbedtls \
              -DMBEDTLS_CONFIG_FILE='"hull_config.h"'
LDLIBS     := -lm -lpthread

SRCS       := $(wildcard src/*.c)
OBJS       := $(SRCS:src/%.c=$(BUILD)/%.o)
GLUE       := $(BUILD)/keel_tls_mbedtls.o
MAIN_OBJS  := $(OBJS)
LIB_OBJS   := $(filter-out $(BUILD)/main.o,$(OBJS))

all: $(BUILD)/hull-vm-runner

$(BUILD)/hull-vm-runner: $(MAIN_OBJS) $(GLUE) $(LIBHULL) $(LIBKEEL)
	$(CC) $(LDFLAGS) -o $@ $(MAIN_OBJS) $(LIBHULL) $(LIBKEEL) $(GLUE) $(LIBHULL) $(LDLIBS)

$(BUILD)/%.o: src/%.c src/hv.h | $(BUILD)
	$(CC) $(CFLAGS) -c -o $@ $<

# Keel's mbedTLS adapter: libhull's TLS transport links against it.
$(GLUE): $(KEEL)/integrations/tls/mbedtls/tls_mbedtls.c | $(BUILD)
	$(CC) -std=c11 -O2 -I$(KEEL)/include -I$(KEEL)/src -I$(KEEL)/integrations/tls/mbedtls \
	  -Ithird_party/hull/mbedtls/include -Ithird_party/hull/mbedtls \
	  -DMBEDTLS_CONFIG_FILE='"hull_config.h"' -c -o $@ $<

$(LIBKEEL):
	$(MAKE) -C $(KEEL) libkeel.a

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
TESTS      := $(wildcard tests/test_*.c)
TEST_BINS  := $(TESTS:tests/%.c=$(BUILD)/%)

test: $(TEST_BINS) $(BUILD)/hull-vm-runner
	@for t in $(TEST_BINS); do echo "== $$t"; $$t || exit 1; done

$(BUILD)/test_%: tests/test_%.c $(LIB_OBJS) $(GLUE) $(LIBHULL) $(LIBKEEL)
	$(CC) $(CFLAGS) -Itests -Ithird_party/utest -o $@ $< $(LIB_OBJS) $(LIBHULL) $(LIBKEEL) $(GLUE) $(LIBHULL) $(LDLIBS)

clean:
	rm -rf build/$(PLATFORM)

.PHONY: all deps test clean
