# Makefile for mini-fully-homomorphic-encryption

CC       = gcc
CFLAGS   = -Wall -Wextra -std=c11 -O2 -g -Iinclude
LDFLAGS  = -lm
AR       = ar
ARFLAGS  = rcs

SRCDIR   = src
INCDIR   = include
BUILDDIR = build
TESTDIR  = tests
EXAMDIR  = examples

SRCS = $(SRCDIR)/fhe_core.c $(SRCDIR)/fhe_math.c $(SRCDIR)/fhe_scheme.c $(SRCDIR)/fhe_bootstrapping.c
OBJS = $(SRCS:$(SRCDIR)/%.c=$(BUILDDIR)/%.o)
LIB  = $(BUILDDIR)/libfhe.a

.PHONY: all clean test examples lib

all: lib test

lib: $(LIB)

$(BUILDDIR):
	mkdir -p $(BUILDDIR)

$(BUILDDIR)/%.o: $(SRCDIR)/%.c | $(BUILDDIR)
	$(CC) $(CFLAGS) -c $< -o $@

$(LIB): $(OBJS)
	$(AR) $(ARFLAGS) $@ $^

$(BUILDDIR)/test_%: $(TESTDIR)/%.c $(LIB)
	$(CC) $(CFLAGS) -o $@ $< -L$(BUILDDIR) -lfhe $(LDFLAGS)

test: $(LIB)
	@for t in $(TESTDIR)/*.c; do \
		bn=$$(basename $$t .c); \
		echo "=== $$bn ==="; \
		$(CC) $(CFLAGS) -o $(BUILDDIR)/test_$$bn $$t -L$(BUILDDIR) -lfhe $(LDFLAGS) && \
		$(BUILDDIR)/test_$$bn && echo "PASS: $$bn" || echo "FAIL: $$bn"; \
	done

$(BUILDDIR)/example_%: $(EXAMDIR)/%.c $(LIB)
	$(CC) $(CFLAGS) -o $@ $< -L$(BUILDDIR) -lfhe $(LDFLAGS)

examples: $(LIB)
	@for e in $(EXAMDIR)/*.c; do \
		bn=$$(basename $$e .c); \
		echo "=== $$bn ==="; \
		$(CC) $(CFLAGS) -o $(BUILDDIR)/example_$$bn $$e -L$(BUILDDIR) -lfhe $(LDFLAGS) && \
		$(BUILDDIR)/example_$$bn; \
	done

clean:
	rm -rf $(BUILDDIR)

help:
	@echo "make all       - Build library and tests"
	@echo "make test      - Build and run tests"
	@echo "make examples  - Build and run examples"
	@echo "make clean     - Remove build artifacts"
