# Makefile for mini-gentry-blueprint-bootstrapping
# Gentry's FHE Bootstrapping Blueprint — RLWE-based Implementation

CC       = gcc
CFLAGS   = -Wall -Wextra -O2 -std=c99 -I./include
LDFLAGS  = -lm

SRC_DIR  = src
TEST_DIR = tests
EX_DIR   = examples
BUILD_DIR = build

# Source files
SRCS = $(wildcard $(SRC_DIR)/*.c)
OBJS = $(SRCS:$(SRC_DIR)/%.c=$(BUILD_DIR)/%.o)

# Test
TEST_SRC  = $(TEST_DIR)/test_all.c
TEST_BIN  = $(BUILD_DIR)/test_all

# Examples
EX_SRCS   = $(wildcard $(EX_DIR)/*.c)
EX_BINS   = $(EX_SRCS:$(EX_DIR)/%.c=$(BUILD_DIR)/%)

# Default
.PHONY: all clean test examples

all: $(OBJS) $(TEST_BIN) $(EX_BINS)

# Object files
$(BUILD_DIR)/%.o: $(SRC_DIR)/%.c
	@mkdir -p $(BUILD_DIR)
	$(CC) $(CFLAGS) -c $< -o $@

# Test binary
$(TEST_BIN): $(OBJS) $(TEST_SRC)
	@mkdir -p $(BUILD_DIR)
	$(CC) $(CFLAGS) $(TEST_SRC) $(OBJS) -o $@ $(LDFLAGS)

# Example binaries
$(BUILD_DIR)/%: $(EX_DIR)/%.c $(OBJS)
	@mkdir -p $(BUILD_DIR)
	$(CC) $(CFLAGS) $< $(OBJS) -o $@ $(LDFLAGS)

# Run tests
test: $(TEST_BIN)
	$(TEST_BIN)

# Build examples
examples: $(EX_BINS)

# Run individual example
run-example-basic: $(BUILD_DIR)/example_basic_encrypt
	$(BUILD_DIR)/example_basic_encrypt

run-example-nand: $(BUILD_DIR)/example_homomorphic_nand
	$(BUILD_DIR)/example_homomorphic_nand

run-example-bootstrap: $(BUILD_DIR)/example_bootstrapping_cycle
	$(BUILD_DIR)/example_bootstrapping_cycle

run-all-examples: $(EX_BINS)
	@for ex in $(EX_BINS); do echo "Running $$ex..."; $$ex; echo ""; done

# Clean
clean:
	rm -rf $(BUILD_DIR)

# Line count
count:
	@echo "=== Line Counts ==="
	@echo "include/ headers:"
	@wc -l include/*.h
	@echo "src/ implementations:"
	@wc -l src/*.c
	@echo "tests:"
	@wc -l tests/*.c
	@echo "examples:"
	@wc -l examples/*.c
	@echo "---"
	@echo -n "Total include/ + src/: "
	@cat include/*.h src/*.c | wc -l
	@echo "---"
	@echo -n "Grand total: "
	@cat include/*.h src/*.c tests/*.c examples/*.c | wc -l
