CC = gcc
CFLAGS = -std=c11 -Wall -Wextra -O2 -Iinclude
LDFLAGS = -lm

SRC = $(wildcard src/*.c)
OBJ = $(SRC:.c=.o)
TEST_SRC = $(wildcard tests/*.c)
TEST_BIN = $(TEST_SRC:.c=.out)
EXAMPLE_SRC = $(wildcard examples/*.c)
EXAMPLE_BIN = $(EXAMPLE_SRC:.c=.out)
BENCH_SRC = $(wildcard benches/*.c)
BENCH_BIN = $(BENCH_SRC:.c=.out)
DEMO_SRC = $(wildcard demos/*.c)
DEMO_BIN = $(DEMO_SRC:.c=.out)

.PHONY: all test clean examples demos bench

all: test

test: $(TEST_BIN)
	@passed=0; failed=0; \
	for t in $(TEST_BIN); do \
		echo "== Running $$t =="; \
		if ./$$t; then passed=$$((passed+1)); \
		else failed=$$((failed+1)); fi; \
	done; \
	echo "== Test Summary: $$passed passed, $$failed failed =="; \
	exit $$failed

examples: $(EXAMPLE_BIN)
	@for e in $(EXAMPLE_BIN); do \
		echo "== Running $$e =="; \
		./$$e; \
	done

demos: $(DEMO_BIN)
	@for d in $(DEMO_BIN); do \
		echo "== Running $$d =="; \
		./$$d; \
	done

bench: $(BENCH_BIN)
	@for b in $(BENCH_BIN); do ./$$b; done

tests/%.out: tests/%.c $(OBJ)
	$(CC) $(CFLAGS) -o $@ $< $(OBJ) $(LDFLAGS)

examples/%.out: examples/%.c $(OBJ)
	$(CC) $(CFLAGS) -o $@ $< $(OBJ) $(LDFLAGS)

demos/%.out: demos/%.c $(OBJ)
	$(CC) $(CFLAGS) -o $@ $< $(OBJ) $(LDFLAGS)

benches/%.out: benches/%.c $(OBJ)
	$(CC) $(CFLAGS) -o $@ $< $(OBJ) $(LDFLAGS)

src/%.o: src/%.c
	$(CC) $(CFLAGS) -c -o $@ $<

clean:
	rm -f src/*.o tests/*.out examples/*.out benches/*.out demos/*.out
