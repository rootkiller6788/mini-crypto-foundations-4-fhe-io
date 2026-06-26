CC       = gcc
CFLAGS   = -std=c99 -Wall -Wextra -O2 -g -Iinclude
LDFLAGS  = -lm
BUILD    = build

SRC_CORE     = src/abe_core.c src/abe_policy.c src/abe_secret_sharing.c
SRC_CPABE    = $(SRC_CORE) src/abe_cpabe.c
SRC_KPABE    = $(SRC_CORE) src/abe_kpabe.c

TESTS       = $(BUILD)/test_abe $(BUILD)/test_policy \
              $(BUILD)/test_secret_sharing $(BUILD)/test_cpabe $(BUILD)/test_kpabe
EXAMPLES    = $(BUILD)/example_healthcare $(BUILD)/example_military \
              $(BUILD)/example_corporate
DEMOS       = $(BUILD)/demo_policy_tree
BENCHES     = $(BUILD)/bench_pairing

.PHONY: all test examples demos benches clean

all: test examples demos benches

$(BUILD):
	mkdir -p $(BUILD)

# --- Tests ---
$(BUILD)/test_abe: tests/test_abe.c $(SRC_CORE) | $(BUILD)
	$(CC) $(CFLAGS) -o $@ tests/test_abe.c $(SRC_CORE) $(LDFLAGS)

$(BUILD)/test_policy: tests/test_policy.c $(SRC_CORE) | $(BUILD)
	$(CC) $(CFLAGS) -o $@ tests/test_policy.c $(SRC_CORE) $(LDFLAGS)

$(BUILD)/test_secret_sharing: tests/test_secret_sharing.c $(SRC_CORE) | $(BUILD)
	$(CC) $(CFLAGS) -o $@ tests/test_secret_sharing.c $(SRC_CORE) $(LDFLAGS)

$(BUILD)/test_cpabe: tests/test_cpabe.c $(SRC_CPABE) | $(BUILD)
	$(CC) $(CFLAGS) -o $@ tests/test_cpabe.c $(SRC_CPABE) $(LDFLAGS)

$(BUILD)/test_kpabe: tests/test_kpabe.c $(SRC_KPABE) | $(BUILD)
	$(CC) $(CFLAGS) -o $@ tests/test_kpabe.c $(SRC_KPABE) $(LDFLAGS)

# --- Examples ---
$(BUILD)/example_healthcare: examples/example_healthcare.c $(SRC_CPABE) | $(BUILD)
	$(CC) $(CFLAGS) -o $@ examples/example_healthcare.c $(SRC_CPABE) $(LDFLAGS)

$(BUILD)/example_military: examples/example_military.c $(SRC_CPABE) | $(BUILD)
	$(CC) $(CFLAGS) -o $@ examples/example_military.c $(SRC_CPABE) $(LDFLAGS)

$(BUILD)/example_corporate: examples/example_corporate.c $(SRC_KPABE) | $(BUILD)
	$(CC) $(CFLAGS) -o $@ examples/example_corporate.c $(SRC_KPABE) $(LDFLAGS)

# --- Demos ---
$(BUILD)/demo_policy_tree: demos/demo_policy_tree.c $(SRC_CORE) | $(BUILD)
	$(CC) $(CFLAGS) -o $@ demos/demo_policy_tree.c $(SRC_CORE) $(LDFLAGS)

# --- Benches ---
$(BUILD)/bench_pairing: benches/bench_pairing.c $(SRC_CORE) | $(BUILD)
	$(CC) $(CFLAGS) -o $@ benches/bench_pairing.c $(SRC_CORE) $(LDFLAGS)

test: $(TESTS)
	@echo "=== Running All Tests ==="
	@$(BUILD)/test_abe
	@$(BUILD)/test_policy
	@$(BUILD)/test_secret_sharing
	@$(BUILD)/test_cpabe
	@$(BUILD)/test_kpabe
	@echo "=== All Tests Complete ==="

examples: $(EXAMPLES)
	@echo "=== Running Examples ==="
	@$(BUILD)/example_healthcare
	@$(BUILD)/example_military
	@$(BUILD)/example_corporate
	@echo "=== All Examples Complete ==="

demos: $(DEMOS)
	@echo "=== Running Demo ==="
	@$(BUILD)/demo_policy_tree
	@echo "=== Demo Complete ==="

benches: $(BENCHES)
	@echo "=== Running Benchmarks ==="
	@$(BUILD)/bench_pairing
	@echo "=== Benchmarks Complete ==="

clean:
	rm -rf $(BUILD)
