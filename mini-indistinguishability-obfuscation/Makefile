# Makefile — mini-indistinguishability-obfuscation
# 
# Builds the mini-iO library, tests, examples, and demos.
# Run: make all    — build everything
#      make test   — build and run tests
#      make clean  — remove build artifacts

CC       = gcc
CFLAGS   = -std=c11 -Wall -Wextra -pedantic -O2 -g
LDFLAGS  = -lm

INCDIR   = include
SRCDIR   = src
TESTDIR  = tests
EXAMDIR  = examples
BUILDDIR = build

# Library sources
LIBSRCS = $(SRCDIR)/circuit.c $(SRCDIR)/io_core.c
LIBOBJS = $(patsubst $(SRCDIR)/%.c,$(BUILDDIR)/%.o,$(LIBSRCS))

# Test sources
TESTSRCS = $(wildcard $(TESTDIR)/*.c)
TESTBINS = $(patsubst $(TESTDIR)/%.c,$(BUILDDIR)/%,$(TESTSRCS))

# Example sources
EXAMSRCS = $(wildcard $(EXAMDIR)/*.c)
EXAMBINS = $(patsubst $(EXAMDIR)/%.c,$(BUILDDIR)/%,$(EXAMSRCS))

.PHONY: all clean test examples

all: $(LIBOBJS) $(TESTBINS) $(EXAMBINS)
	@echo "=== Build complete ==="

$(BUILDDIR)/%.o: $(SRCDIR)/%.c
	@mkdir -p $(BUILDDIR)
	$(CC) $(CFLAGS) -I$(INCDIR) -c $< -o $@

$(BUILDDIR)/%: $(TESTDIR)/%.c $(LIBOBJS)
	@mkdir -p $(BUILDDIR)
	$(CC) $(CFLAGS) -I$(INCDIR) $< $(LIBOBJS) -o $@ $(LDFLAGS)

$(BUILDDIR)/%: $(EXAMDIR)/%.c $(LIBOBJS)
	@mkdir -p $(BUILDDIR)
	$(CC) $(CFLAGS) -I$(INCDIR) $< $(LIBOBJS) -o $@ $(LDFLAGS)

test: $(TESTBINS)
	@echo "=== Running tests ==="
	@for t in $(TESTBINS); do echo "--- $$t ---"; $$t || exit 1; done
	@echo "=== All tests passed ==="

examples: $(EXAMBINS)
	@echo "=== Running examples ==="
	@for e in $(EXAMBINS); do echo "--- $$e ---"; $$e; done

clean:
	rm -rf $(BUILDDIR)

# Count lines in include/ + src/ (admission condition)
count:
	@find $(INCDIR) $(SRCDIR) -name '*.h' -o -name '*.c' | xargs cat | wc -l
