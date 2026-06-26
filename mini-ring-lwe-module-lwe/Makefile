# Makefile for mini-ring-lwe-module-lwe
# Ring-LWE and Module-LWE Cryptographic Primitives
#
# Reference: Lyubashevsky, Peikert, Regev (2013)
#            Langlois & Stehle (2015)
#
# Knowledge coverage: L1-L8 across Ring-LWE and Module-LWE

CC       = gcc
CFLAGS   = -Wall -Wextra -O2 -std=c11
LDFLAGS  = -lm

INCDIR   = include
SRCDIR   = src
TESTDIR  = tests
EXAMDIR  = examples
BUILDDIR = build

# --- Source files ---
SRCS = $(SRCDIR)/polynomial.c \
       $(SRCDIR)/ntt.c \
       $(SRCDIR)/rlwe.c \
       $(SRCDIR)/module_lwe.c \
       $(SRCDIR)/error_sampler.c \
       $(SRCDIR)/params.c

OBJS = $(patsubst $(SRCDIR)/%.c,$(BUILDDIR)/%.o,$(SRCS))

# --- Test files ---
TESTS = $(TESTDIR)/test_polynomial.c \
        $(TESTDIR)/test_ntt.c \
        $(TESTDIR)/test_rlwe.c \
        $(TESTDIR)/test_module_lwe.c

TEST_BINS = $(patsubst $(TESTDIR)/%.c,$(BUILDDIR)/%,$(TESTS))

# --- Examples ---
EXAMPLES = $(EXAMDIR)/example_rlwe_basic.c \
           $(EXAMDIR)/example_module_lwe.c \
           $(EXAMDIR)/example_noise_analysis.c

EXAMPLE_BINS = $(patsubst $(EXAMDIR)/%.c,$(BUILDDIR)/%,$(EXAMPLES))

# --- Targets ---
.PHONY: all clean test examples lib

all: lib test examples

lib: $(OBJS)
	@echo "--- Library compiled ---"

test: lib $(TEST_BINS)
	@echo "--- Running tests ---"
	@for t in $(TEST_BINS); do \
		echo "==> $$t"; \
		./$$t || exit 1; \
	done
	@echo "--- All tests passed ---"

examples: lib $(EXAMPLE_BINS)
	@echo "--- Running examples ---"
	@for e in $(EXAMPLE_BINS); do \
		echo "==> $$e"; \
		./$$e; \
	done

$(BUILDDIR)/%.o: $(SRCDIR)/%.c $(INCDIR)/*.h | $(BUILDDIR)
	$(CC) $(CFLAGS) -I$(INCDIR) -c $< -o $@

$(BUILDDIR)/%: $(TESTDIR)/%.c $(OBJS) | $(BUILDDIR)
	$(CC) $(CFLAGS) -I$(INCDIR) $< $(OBJS) -o $@ $(LDFLAGS)

$(BUILDDIR)/%: $(EXAMDIR)/%.c $(OBJS) | $(BUILDDIR)
	$(CC) $(CFLAGS) -I$(INCDIR) $< $(OBJS) -o $@ $(LDFLAGS)

$(BUILDDIR):
	mkdir -p $(BUILDDIR)

clean:
	rm -rf $(BUILDDIR)

help:
	@echo "Targets:"
	@echo "  make all      - build lib + tests + examples"
	@echo "  make test     - build and run tests"
	@echo "  make examples - build and run examples"
	@echo "  make clean    - remove build artifacts"
