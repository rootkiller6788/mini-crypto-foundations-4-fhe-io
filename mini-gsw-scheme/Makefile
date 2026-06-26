CC = gcc
CFLAGS = -Wall -Wextra -std=c99 -Iinclude -O2 -g
LDFLAGS = -lm

SRC = src/gsw_core.c src/gsw_lwe.c src/gsw_keygen.c src/gsw_encrypt.c \
      src/gsw_decrypt.c src/gsw_homomorphic.c src/gsw_bootstrapping.c \
      src/gsw_noise.c

OBJ = $(SRC:.c=.o)

TEST_SRC = tests/test_gsw.c
TEST_BIN = test_gsw

EXAMPLES = example_homomorphic_nand example_add_circuit example_noise_budget

.PHONY: all clean test examples

all: test

$(TEST_BIN): $(OBJ) $(TEST_SRC)
	$(CC) $(CFLAGS) -o $@ $(TEST_SRC) $(OBJ) $(LDFLAGS)

test: $(TEST_BIN)
	./$(TEST_BIN)

examples: $(EXAMPLES)

example_homomorphic_nand: $(OBJ) examples/example_homomorphic_nand.c
	$(CC) $(CFLAGS) -o $@ examples/example_homomorphic_nand.c $(OBJ) $(LDFLAGS)

example_add_circuit: $(OBJ) examples/example_add_circuit.c
	$(CC) $(CFLAGS) -o $@ examples/example_add_circuit.c $(OBJ) $(LDFLAGS)

example_noise_budget: $(OBJ) examples/example_noise_budget.c
	$(CC) $(CFLAGS) -o $@ examples/example_noise_budget.c $(OBJ) $(LDFLAGS)

clean:
	rm -f $(OBJ) $(TEST_BIN) $(EXAMPLES)
