# Makefile - mini-learning-with-errors-lwe
# LWE (Learning With Errors) library

CC       = gcc
CFLAGS   = -Wall -Wextra -std=c11 -O2 -g
INCLUDES = -Iinclude
LDFLAGS  = -lm

SRC_DIR  = src
TST_DIR  = tests
EXM_DIR  = examples
BLD_DIR  = build

SRCS = $(wildcard $(SRC_DIR)/*.c)
OBJS = $(SRCS:$(SRC_DIR)/%.c=$(BLD_DIR)/%.o)

TEST_SRC = $(TST_DIR)/test_all.c
TEST_BIN = $(BLD_DIR)/test_all

.PHONY: all test examples clean

all: $(OBJS) test examples

$(BLD_DIR):
	mkdir -p $(BLD_DIR)

$(BLD_DIR)/%.o: $(SRC_DIR)/%.c | $(BLD_DIR)
	$(CC) $(CFLAGS) $(INCLUDES) -c $< -o $@

$(TEST_BIN): $(OBJS) $(TEST_SRC) | $(BLD_DIR)
	$(CC) $(CFLAGS) $(INCLUDES) -o $@ $(TEST_SRC) $(OBJS) $(LDFLAGS)

$(BLD_DIR)/lwe_demo_basic: $(OBJS) $(EXM_DIR)/lwe_demo_basic.c | $(BLD_DIR)
	$(CC) $(CFLAGS) $(INCLUDES) -o $@ $(EXM_DIR)/lwe_demo_basic.c $(OBJS) $(LDFLAGS)

$(BLD_DIR)/lwe_demo_encrypt: $(OBJS) $(EXM_DIR)/lwe_demo_encrypt.c | $(BLD_DIR)
	$(CC) $(CFLAGS) $(INCLUDES) -o $@ $(EXM_DIR)/lwe_demo_encrypt.c $(OBJS) $(LDFLAGS)

$(BLD_DIR)/lwe_demo_lattice: $(OBJS) $(EXM_DIR)/lwe_demo_lattice.c | $(BLD_DIR)
	$(CC) $(CFLAGS) $(INCLUDES) -o $@ $(EXM_DIR)/lwe_demo_lattice.c $(OBJS) $(LDFLAGS)

test: $(TEST_BIN)
	$(TEST_BIN)

examples: $(BLD_DIR)/lwe_demo_basic $(BLD_DIR)/lwe_demo_encrypt $(BLD_DIR)/lwe_demo_lattice

clean:
	rm -rf $(BLD_DIR)
