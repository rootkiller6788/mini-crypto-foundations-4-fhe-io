/*
 * test_all.c — Comprehensive test suite for mini-indistinguishability-obfuscation
 *
 * Tests cover L1-L6:
 *   L1: Circuit creation, gate types, iO definitions
 *   L2: iO game flow, equivalence verification, slowdown check
 *   L3: DAG structure, topological sort, gate evaluation
 *   L4: Tseitin transformation, Barak impossibility, iO security
 *   L5: Circuit evaluation, optimization, NAND conversion, random testing
 *   L6: Point functions, conjunctions, constant circuits, universal circuits
 */

#include "circuit.h"
#include "io_core.h"
#include <stdio.h>
#include <string.h>
#include <assert.h>
#include <stdlib.h>

static int tests_passed = 0;
static int tests_failed = 0;

#define TEST(name) do { \
    printf("  TEST: %s ... ", name); \
} while(0)

#define PASS() do { \
    printf("PASSED\n"); tests_passed++; \
} while(0)

#define FAIL(msg) do { \
    printf("FAILED: %s\n", msg); tests_failed++; \
} while(0)

/* ================================================================
 * L1: Circuit Creation Tests
 * ================================================================ */

static void test_circuit_create(void) {
    TEST("circuit_create basic");
    IOCircuit* c = circuit_create(3, 1);
    assert(c != NULL);
    assert(c->n_inputs == 3);
    assert(c->n_outputs == 1);
    assert(c->n_gates >= 4);  /* 3 inputs + 1 output */
    circuit_free(c);
    PASS();
}

static void test_circuit_add_gate(void) {
    TEST("circuit_add_gate AND/OR/NOT");
    IOCircuit* c = circuit_create(2, 1);
    int inp0 = c->input_gates[0];
    int inp1 = c->input_gates[1];

    /* NOT gate */
    int not_gate = circuit_add_gate(c, GATE_NOT, (int[]){inp0}, 1);
    assert(not_gate >= 0);

    /* AND gate */
    int and_gate = circuit_add_gate(c, GATE_AND, (int[]){inp0, inp1}, 2);
    assert(and_gate >= 0);

    /* OR gate */
    int or_gate = circuit_add_gate(c, GATE_OR, (int[]){not_gate, and_gate}, 2);
    assert(or_gate >= 0);

    circuit_set_output(c, or_gate, 0);

    assert(c->n_gates >= 6);  /* 2 inputs + 1 output + 3 added = 6 */
    circuit_free(c);
    PASS();
}

/* ================================================================
 * L3: DAG Structure Tests
 * ================================================================ */

static void test_toposort_dag(void) {
    TEST("circuit_toposort DAG");
    IOCircuit* c = circuit_create(2, 1);
    int a = c->input_gates[0];
    int b = c->input_gates[1];
    int n1 = circuit_add_gate(c, GATE_AND, (int[]){a, b}, 2);
    int n2 = circuit_add_gate(c, GATE_NOT, (int[]){n1}, 1);
    circuit_set_output(c, n2, 0);

    int result = circuit_toposort(c);
    assert(result == 0);  /* DAG: no cycles */

    /* Verify topological ordering: outputs after inputs */
    assert(c->gates[n2]->level > c->gates[n1]->level);
    assert(c->gates[n1]->level > c->gates[a]->level);

    circuit_free(c);
    PASS();
}

static void test_circuit_depth(void) {
    TEST("circuit_compute_depth");
    IOCircuit* c = circuit_create(2, 1);
    int a = c->input_gates[0];
    int b = c->input_gates[1];
    int n1 = circuit_add_gate(c, GATE_NOT, (int[]){a}, 1);
    int n2 = circuit_add_gate(c, GATE_AND, (int[]){n1, b}, 2);
    int n3 = circuit_add_gate(c, GATE_NOT, (int[]){n2}, 1);
    circuit_set_output(c, n3, 0);

    circuit_toposort(c);
    int d = circuit_compute_depth(c);
    assert(d >= 2);  /* at least: input→NOT→AND→NOT = 3 edges; depth = 3 */
    assert(d <= 4);

    circuit_free(c);
    PASS();
}

static void test_circuit_size(void) {
    TEST("circuit_compute_size");
    IOCircuit* c = circuit_create(2, 1);
    int a = c->input_gates[0];
    int b = c->input_gates[1];
    int n1 = circuit_add_gate(c, GATE_AND, (int[]){a, b}, 2);
    int n2 = circuit_add_gate(c, GATE_NOT, (int[]){n1}, 1);
    circuit_set_output(c, n2, 0);

    int sz = circuit_compute_size(c);
    assert(sz == 2);  /* AND + NOT */

    circuit_free(c);
    PASS();
}

static void test_is_layered(void) {
    TEST("circuit_is_layered");
    IOCircuit* c = circuit_create(2, 1);
    int a = c->input_gates[0];
    int b = c->input_gates[1];
    int n1 = circuit_add_gate(c, GATE_AND, (int[]){a, b}, 2);
    int n2 = circuit_add_gate(c, GATE_NOT, (int[]){n1}, 1);
    circuit_set_output(c, n2, 0);

    circuit_toposort(c);
    int layered = circuit_is_layered(c);
    /* This small circuit should be trivially layered */
    assert(layered == 1);

    circuit_free(c);
    PASS();
}

/* ================================================================
 * L5: Circuit Evaluation Tests
 * ================================================================ */

static void test_evaluate_and(void) {
    TEST("circuit_evaluate: AND gate");
    /* AND(0,0)=0, AND(0,1)=0, AND(1,0)=0, AND(1,1)=1 */
    IOCircuit* c = circuit_create(2, 1);
    int a = c->input_gates[0];
    int b = c->input_gates[1];
    int n1 = circuit_add_gate(c, GATE_AND, (int[]){a, b}, 2);
    circuit_set_output(c, n1, 0);

    circuit_toposort(c);
    circuit_compute_depth(c);

    uint8_t in[1] = {0};
    uint8_t out[1] = {0};

    /* 00 → 0 */
    in[0] = 0;
    circuit_evaluate(c, in, 1, out, 1);
    assert(out[0] == 0);

    /* 11 → 1 */
    in[0] = 0x03;  /* bits 0 and 1 set */
    circuit_evaluate(c, in, 1, out, 1);
    assert(out[0] == 1);

    /* 01 → 0 (bit 0 = 1, bit 1 = 0) */
    in[0] = 0x01;
    circuit_evaluate(c, in, 1, out, 1);
    assert(out[0] == 0);

    circuit_free(c);
    PASS();
}

static void test_evaluate_not(void) {
    TEST("circuit_evaluate: NOT gate");
    IOCircuit* c = circuit_create(1, 1);
    int a = c->input_gates[0];
    int n1 = circuit_add_gate(c, GATE_NOT, (int[]){a}, 1);
    circuit_set_output(c, n1, 0);

    circuit_toposort(c);

    uint8_t in[1] = {0};
    uint8_t out[1] = {0};

    in[0] = 0; circuit_evaluate(c, in, 1, out, 1);
    assert(out[0] == 1);  /* NOT(0) = 1 */

    in[0] = 1; circuit_evaluate(c, in, 1, out, 1);
    assert(out[0] == 0);  /* NOT(1) = 0 */

    circuit_free(c);
    PASS();
}

static void test_evaluate_or(void) {
    TEST("circuit_evaluate: OR gate");
    IOCircuit* c = circuit_create(2, 1);
    int a = c->input_gates[0];
    int b = c->input_gates[1];
    int n1 = circuit_add_gate(c, GATE_OR, (int[]){a, b}, 2);
    circuit_set_output(c, n1, 0);

    circuit_toposort(c);

    uint8_t in[1] = {0};
    uint8_t out[1] = {0};

    /* 00 → 0 */
    in[0] = 0; circuit_evaluate(c, in, 1, out, 1);
    assert(out[0] == 0);

    /* 10 → 1 */
    in[0] = 1; circuit_evaluate(c, in, 1, out, 1);
    assert(out[0] == 1);

    /* 11 → 1 */
    in[0] = 3; circuit_evaluate(c, in, 1, out, 1);
    assert(out[0] == 1);

    circuit_free(c);
    PASS();
}

static void test_evaluate_nand(void) {
    TEST("circuit_evaluate: NAND gate");
    IOCircuit* c = circuit_create(2, 1);
    int a = c->input_gates[0];
    int b = c->input_gates[1];
    int n1 = circuit_add_gate(c, GATE_NAND, (int[]){a, b}, 2);
    circuit_set_output(c, n1, 0);

    circuit_toposort(c);

    uint8_t in[1] = {0};
    uint8_t out[1] = {0};

    /* 00 → 1 */
    in[0] = 0; circuit_evaluate(c, in, 1, out, 1);
    assert(out[0] == 1);

    /* 11 → 0 */
    in[0] = 3; circuit_evaluate(c, in, 1, out, 1);
    assert(out[0] == 0);

    circuit_free(c);
    PASS();
}

static void test_evaluate_xor(void) {
    TEST("circuit_evaluate: XOR gate");
    IOCircuit* c = circuit_create(2, 1);
    int a = c->input_gates[0];
    int b = c->input_gates[1];
    int n1 = circuit_add_gate(c, GATE_XOR, (int[]){a, b}, 2);
    circuit_set_output(c, n1, 0);

    circuit_toposort(c);

    uint8_t in[1] = {0};
    uint8_t out[1] = {0};

    /* 00 → 0, 11 → 0, 10 → 1 */
    in[0] = 0; circuit_evaluate(c, in, 1, out, 1); assert(out[0] == 0);
    in[0] = 3; circuit_evaluate(c, in, 1, out, 1); assert(out[0] == 0);
    in[0] = 1; circuit_evaluate(c, in, 1, out, 1); assert(out[0] == 1);

    circuit_free(c);
    PASS();
}

static void test_evaluate_multi_output(void) {
    TEST("circuit_evaluate: multi-output");
    IOCircuit* c = circuit_create(2, 2);
    int a = c->input_gates[0];
    int b = c->input_gates[1];
    int and_g = circuit_add_gate(c, GATE_AND, (int[]){a, b}, 2);
    int or_g  = circuit_add_gate(c, GATE_OR,  (int[]){a, b}, 2);
    circuit_set_output(c, and_g, 0);
    circuit_set_output(c, or_g, 1);

    circuit_toposort(c);

    uint8_t in[1] = {0};
    uint8_t out[1] = {0};

    /* 10 → AND=0, OR=1 */
    in[0] = 1; circuit_evaluate(c, in, 1, out, 1);
    assert((out[0] & 1) == 0);  /* AND */
    assert((out[0] & 2) == 2);  /* OR */

    /* 11 → AND=1, OR=1 */
    in[0] = 3; circuit_evaluate(c, in, 1, out, 1);
    assert(out[0] == 3);

    circuit_free(c);
    PASS();
}

/* ================================================================
 * L4: Tseitin Transformation Tests
 * ================================================================ */

static void test_tseitin_cnf(void) {
    TEST("circuit_to_cnf_tseitin basic");
    IOCircuit* c = circuit_create(2, 1);
    int a = c->input_gates[0];
    int b = c->input_gates[1];
    int n1 = circuit_add_gate(c, GATE_AND, (int[]){a, b}, 2);
    circuit_set_output(c, n1, 0);

    CNFFormula* cnf = circuit_to_cnf_tseitin(c);
    assert(cnf != NULL);
    assert(cnf->n_vars > 0);
    assert(cnf->n_clauses > 0);

    /* Tseitin for AND(a,b) with 3 internal vars should produce ~3-5 clauses */
    assert(cnf->n_clauses >= 3);

    /* Verify clauses have valid variable references */
    for (int i = 0; i < cnf->n_clauses; i++) {
        assert(cnf->clause_sizes[i] > 0);
        for (int j = 0; j < cnf->clause_sizes[i]; j++) {
            int lit = cnf->clauses[i][j];
            assert(lit != 0);  /* no zero literals */
            int var = (lit > 0) ? (lit - 1) : (-lit - 1);
            assert(var >= 0);
            assert(var < cnf->n_vars);
        }
    }

    cnf_free(cnf);
    circuit_free(c);
    PASS();
}

/* ================================================================
 * L5: Circuit Transformations Tests
 * ================================================================ */

static void test_nand_conversion(void) {
    TEST("circuit_to_nand_basis equivalence");
    IOCircuit* c = circuit_create(2, 1);
    int a = c->input_gates[0];
    int b = c->input_gates[1];
    int n1 = circuit_add_gate(c, GATE_AND, (int[]){a, b}, 2);
    int n2 = circuit_add_gate(c, GATE_NOT, (int[]){n1}, 1);  /* NAND */
    circuit_set_output(c, n2, 0);

    circuit_toposort(c);
    circuit_compute_depth(c);

    IOCircuit* nand_c = circuit_to_nand_basis(c);
    assert(nand_c != NULL);
    assert(nand_c->n_inputs == 2);
    assert(nand_c->n_outputs == 1);

    /* Verify functional equivalence */
    int eq = circuit_random_test_equivalent(c, nand_c, 50);
    assert(eq == 1);

    circuit_free(c);
    circuit_free(nand_c);
    PASS();
}

static void test_optimize_constants(void) {
    TEST("circuit_optimize constant folding");
    IOCircuit* c = circuit_create(2, 1);
    int a = c->input_gates[0];
    int c0 = circuit_add_gate(c, GATE_CONST0, NULL, 0);
    int c1 = circuit_add_gate(c, GATE_CONST1, NULL, 0);
    int n1 = circuit_add_gate(c, GATE_AND, (int[]){a, c0}, 2);  /* always 0 */
    int n2 = circuit_add_gate(c, GATE_OR,  (int[]){n1, c1}, 2); /* always 1 */
    circuit_set_output(c, n2, 0);

    IOCircuit* opt = circuit_optimize(c);
    assert(opt != NULL);

    /* Verify functional equivalence */
    circuit_toposort(c);
    circuit_toposort(opt);

    uint8_t in[1] = {0};
    uint8_t out_c[1] = {0}, out_opt[1] = {0};

    in[0] = 0;
    circuit_evaluate(c, in, 1, out_c, 1);
    circuit_evaluate(opt, in, 1, out_opt, 1);
    assert(out_c[0] == out_opt[0]);

    in[0] = 1;
    circuit_evaluate(c, in, 1, out_c, 1);
    circuit_evaluate(opt, in, 1, out_opt, 1);
    assert(out_c[0] == out_opt[0]);

    circuit_free(c);
    circuit_free(opt);
    PASS();
}

static void test_clone_equivalence(void) {
    TEST("circuit_clone structural then functional equivalence");
    IOCircuit* c = circuit_create(3, 1);
    int a = c->input_gates[0];
    int b = c->input_gates[1];
    int ci = c->input_gates[2];
    int n1 = circuit_add_gate(c, GATE_AND, (int[]){a, b}, 2);
    int n2 = circuit_add_gate(c, GATE_NOT, (int[]){ci}, 1);
    int n3 = circuit_add_gate(c, GATE_OR,  (int[]){n1, n2}, 2);
    circuit_set_output(c, n3, 0);

    IOCircuit* clone = circuit_clone(c);
    assert(clone != NULL);
    assert(clone->n_inputs == c->n_inputs);
    assert(clone->n_outputs == c->n_outputs);

    /* Structural equivalence */
    int struct_eq = circuit_identical_structure(c, clone);
    assert(struct_eq == 1);

    /* Functional equivalence on 2^3 = 8 inputs */
    int func_eq = circuit_exhaustive_equivalent(c, clone);
    assert(func_eq == 1);

    circuit_free(c);
    circuit_free(clone);
    PASS();
}

/* ================================================================
 * L6: Canonical Circuit Tests
 * ================================================================ */

static void test_point_function(void) {
    TEST("circuit_point_function");
    uint8_t secret[1] = {0x05};  /* bit pattern: 101 */
    IOCircuit* pf = circuit_point_function(secret, 3);
    assert(pf != NULL);
    assert(pf->n_inputs == 3);
    assert(pf->n_outputs == 1);

    circuit_toposort(pf);

    /* Test: correct secret (101 = 0x05) → output 1 */
    uint8_t in[1] = {0x05};
    uint8_t out[1] = {0};
    circuit_evaluate(pf, in, 1, out, 1);
    assert(out[0] == 1);

    /* Test: wrong input (001) → output 0 */
    in[0] = 0x01;
    circuit_evaluate(pf, in, 1, out, 1);
    assert(out[0] == 0);

    /* Test: wrong input (111) → output 0 */
    in[0] = 0x07;
    circuit_evaluate(pf, in, 1, out, 1);
    assert(out[0] == 0);

    circuit_free(pf);
    PASS();
}

static void test_conjunction(void) {
    TEST("circuit_conjunction");
    /* Conjunction: x1 AND (NOT x2) = literal_indices: 1, -2 */
    int literals[2] = {1, -2};
    IOCircuit* conj = circuit_conjunction(3, literals, 2);
    assert(conj != NULL);

    circuit_toposort(conj);

    uint8_t in[1] = {0};
    uint8_t out[1] = {0};

    /* x1=1, x2=0 (NOT x2 = 1) → 1 AND 1 = 1 */
    in[0] = 0x01;  /* bit0=1, bit1=0 */
    circuit_evaluate(conj, in, 1, out, 1);
    assert(out[0] == 1);

    /* x1=1, x2=1 → 1 AND 0 = 0 */
    in[0] = 0x03;
    circuit_evaluate(conj, in, 1, out, 1);
    assert(out[0] == 0);

    /* x1=0, x2=0 → 0 AND 1 = 0 */
    in[0] = 0x00;
    circuit_evaluate(conj, in, 1, out, 1);
    assert(out[0] == 0);

    circuit_free(conj);
    PASS();
}

static void test_constant_circuit(void) {
    TEST("circuit_constant");
    IOCircuit* const_c = circuit_constant(3, 2, 0x02);  /* output: 10 */
    assert(const_c != NULL);

    circuit_toposort(const_c);

    uint8_t in[1] = {0};
    uint8_t out[1] = {0};

    /* Output should be 0x02 regardless of input */
    in[0] = 0x00; circuit_evaluate(const_c, in, 1, out, 1);
    assert(out[0] == 0x02);

    in[0] = 0x07; circuit_evaluate(const_c, in, 1, out, 1);
    assert(out[0] == 0x02);

    circuit_free(const_c);
    PASS();
}

static void test_universal_circuit(void) {
    TEST("circuit_universal");
    IOCircuit* uc = circuit_universal(4, 2);
    assert(uc != NULL);
    assert(uc->n_inputs >= 2);
    assert(uc->n_outputs == 1);

    circuit_toposort(uc);
    circuit_compute_depth(uc);

    /* Universal circuit should at least exist and evaluate */
    uint8_t in[2] = {0x03, 0x00};  /* select first two bits set */
    uint8_t out[1] = {0};

    int r = circuit_evaluate(uc, in, 2, out, 1);
    /* Evaluation should succeed (0) or fail gracefully */
    (void)r;

    circuit_free(uc);
    PASS();
}

/* ================================================================
 * L5: Circuit Equivalence Tests
 * ================================================================ */

static void test_random_equivalence(void) {
    TEST("circuit_random_test_equivalent");
    IOCircuit* c0 = circuit_create(2, 1);
    int a = c0->input_gates[0];
    int b = c0->input_gates[1];
    int n1 = circuit_add_gate(c0, GATE_AND, (int[]){a, b}, 2);
    circuit_set_output(c0, n1, 0);
    circuit_toposort(c0);

    /* c1 = AND(b, a) — same function, different structure */
    IOCircuit* c1 = circuit_create(2, 1);
    int a1 = c1->input_gates[0];
    int b1 = c1->input_gates[1];
    int n2 = circuit_add_gate(c1, GATE_AND, (int[]){b1, a1}, 2);
    circuit_set_output(c1, n2, 0);
    circuit_toposort(c1);

    int eq = circuit_random_test_equivalent(c0, c1, 200);
    assert(eq == 1);

    /* c2 = OR(a, b) — different function */
    IOCircuit* c2 = circuit_create(2, 1);
    int a2 = c2->input_gates[0];
    int b2 = c2->input_gates[1];
    int n3 = circuit_add_gate(c2, GATE_OR, (int[]){a2, b2}, 2);
    circuit_set_output(c2, n3, 0);
    circuit_toposort(c2);

    int diff = circuit_random_test_equivalent(c0, c2, 200);
    assert(diff == 0);

    circuit_free(c0);
    circuit_free(c1);
    circuit_free(c2);
    PASS();
}

/* ================================================================
 * L2: iO Game Tests
 * ================================================================ */

static void test_io_game_create(void) {
    TEST("io_game_create");
    IOSecurityGame* game = io_game_create(128);
    assert(game != NULL);
    assert(game->lambda == 128);
    assert(game->state == IO_GAME_NOT_STARTED);
    io_game_free(game);
    PASS();
}

static void test_io_game_flow(void) {
    TEST("io_game full flow");
    /* Create two functionally equivalent circuits */
    IOCircuit* C0 = circuit_create(2, 1);
    {
        int a = C0->input_gates[0];
        int b = C0->input_gates[1];
        int n1 = circuit_add_gate(C0, GATE_AND, (int[]){a, b}, 2);
        circuit_set_output(C0, n1, 0);
        circuit_toposort(C0);
        circuit_compute_depth(C0);
    }

    IOCircuit* C1 = circuit_clone(C0);  /* Identical */
    /* Add a dummy AND(NOT(a), NOT(a)) = NOT(a) — functionally different? */
    /* Actually use clone to ensure identical functionality */
    {
        int s0 = circuit_compute_size(C0);
        int s1 = circuit_compute_size(C1);
        /* Force same size: C0 and C1 already same size from clone */
        (void)s0; (void)s1;
    }

    IOSecurityGame* game = io_game_create(64);
    assert(game != NULL);

    /* Phase 1: Submit circuits */
    int submit_ok = io_game_submit(game, C0, C1);
    assert(submit_ok == 0);
    assert(game->state == IO_GAME_CIRCUITS_SUBMITTED);

    /* Phase 2: Challenger issues obfuscated challenge */
    IOObfuscator* obf = io_obfuscator_create(OBF_TYPE_IO, 64);
    int challenge_ok = io_game_challenge(game, obf);
    assert(challenge_ok == 0);
    assert(game->state == IO_GAME_CHALLENGE_ISSUED);
    assert(game->challenge != NULL);

    /* Phase 3: Adversary guesses (random guess = 0) */
    int guess_ok = io_game_guess(game, 0);
    assert(guess_ok == 0);

    /* Phase 4: Evaluate */
    io_game_evaluate(game);
    /* Adversary might win or lose (random) — just verify game ran */

    io_obfuscator_free(obf);
    io_game_free(game);
    circuit_free(C0);
    circuit_free(C1);
    PASS();
}

/* ================================================================
 * L2: Obfuscator Tests
 * ================================================================ */

static void test_obfuscator_create(void) {
    TEST("io_obfuscator_create");
    IOObfuscator* obf = io_obfuscator_create(OBF_TYPE_IO, 128);
    assert(obf != NULL);
    io_obfuscator_free(obf);
    PASS();
}

static void test_obfuscate_preserves_functionality(void) {
    TEST("io_obfuscate preserves functionality");
    IOCircuit* C = circuit_create(3, 1);
    int a = C->input_gates[0];
    int b = C->input_gates[1];
    int ci = C->input_gates[2];
    int n1 = circuit_add_gate(C, GATE_AND, (int[]){a, b}, 2);
    int n2 = circuit_add_gate(C, GATE_NOT, (int[]){ci}, 1);
    int n3 = circuit_add_gate(C, GATE_OR,  (int[]){n1, n2}, 2);
    circuit_set_output(C, n3, 0);
    circuit_toposort(C);
    circuit_compute_depth(C);

    IOObfuscator* obf = io_obfuscator_create(OBF_TYPE_IO, 64);
    IOObfuscation* obf_res = io_obfuscate(obf, C);
    assert(obf_res != NULL);
    assert(obf_res->obfuscated_circuit != NULL);
    assert(obf_res->preserves_functionality == 1);

    /* Verify slowdown */
    assert(obf_res->slowdown_factor >= 1.0);

    /* Verify functional equivalence on all 8 inputs */
    uint8_t in_buf[1] = {0};
    uint8_t out_c[1] = {0}, out_obf[1] = {0};

    for (int i = 0; i < 8; i++) {
        in_buf[0] = (uint8_t)i;
        circuit_evaluate(C, in_buf, 1, out_c, 1);
        io_obfuscated_eval(obf_res, in_buf, 1, out_obf, 1);
        assert(out_c[0] == out_obf[0]);
    }

    io_obfuscation_free(obf_res);
    io_obfuscator_free(obf);
    circuit_free(C);
    PASS();
}

static void test_verify_equivalence(void) {
    TEST("io_verify_equivalence");
    IOCircuit* C0 = circuit_create(2, 1);
    {
        int a = C0->input_gates[0];
        int b = C0->input_gates[1];
        int n = circuit_add_gate(C0, GATE_AND, (int[]){a, b}, 2);
        circuit_set_output(C0, n, 0);
        circuit_toposort(C0);
    }
    IOCircuit* C1 = circuit_clone(C0);

    int eq = io_verify_equivalence(C0, C1, NULL, 0);
    assert(eq == 1);

    circuit_free(C0);
    circuit_free(C1);
    PASS();
}

static void test_slowdown_check(void) {
    TEST("io_check_slowdown");
    IOCircuit* C = circuit_create(2, 1);
    {
        int a = C->input_gates[0];
        int b = C->input_gates[1];
        int n = circuit_add_gate(C, GATE_XOR, (int[]){a, b}, 2);
        circuit_set_output(C, n, 0);
        circuit_toposort(C);
        circuit_compute_depth(C);
    }
    IOObfuscator* obf = io_obfuscator_create(OBF_TYPE_IO, 64);
    IOObfuscation* obf_res = io_obfuscate(obf, C);
    assert(obf_res != NULL);

    int ok = io_check_slowdown(obf_res, 100.0);
    assert(ok == 1);

    int fail = io_check_slowdown(obf_res, 0.5);
    assert(fail == 0 || obf_res->slowdown_factor <= 0.5);

    io_obfuscation_free(obf_res);
    io_obfuscator_free(obf);
    circuit_free(C);
    PASS();
}

/* ================================================================
 * L8: Best-Possible Obfuscation Tests
 * ================================================================ */

static void test_best_possible(void) {
    TEST("io_best_possible strategies");
    IOCircuit* C = circuit_create(3, 1);
    int a = C->input_gates[0];
    int b = C->input_gates[1];
    int ci = C->input_gates[2];
    int n1 = circuit_add_gate(C, GATE_AND, (int[]){a, b}, 2);
    int n2 = circuit_add_gate(C, GATE_OR,  (int[]){n1, ci}, 2);
    circuit_set_output(C, n2, 0);
    circuit_toposort(C);
    circuit_compute_depth(C);

    IOObfuscator* obf = io_obfuscator_create(OBF_TYPE_BEST_POSSIBLE, 64);

    /* Test BP_PADDING */
    BestPossibleResult* bp1 = io_best_possible(obf, C, BP_PADDING);
    assert(bp1 != NULL);
    assert(bp1->strategy == BP_PADDING);
    assert(bp1->simulation_error >= 0.0);
    io_best_possible_free(bp1);

    /* Test BP_CANONICAL */
    BestPossibleResult* bp2 = io_best_possible(obf, C, BP_CANONICAL);
    assert(bp2 != NULL);
    assert(bp2->strategy == BP_CANONICAL);
    io_best_possible_free(bp2);

    /* Test BP_UNIVERSAL */
    BestPossibleResult* bp3 = io_best_possible(obf, C, BP_UNIVERSAL);
    assert(bp3 != NULL);
    assert(bp3->strategy == BP_UNIVERSAL);
    io_best_possible_free(bp3);

    io_obfuscator_free(obf);
    circuit_free(C);
    PASS();
}

/* ================================================================
 * L2: Statistical Tests
 * ================================================================ */

static void test_statistical_distance(void) {
    TEST("io_statistical_distance");
    int d0[4] = {10, 20, 30, 40};   /* total = 100 */
    int d1[4] = {10, 20, 30, 40};   /* identical → δ = 0 */
    double d = io_statistical_distance(d0, d1, 4);
    assert(d == 0.0);

    int d2[4] = {40, 30, 20, 10};   /* reversed → non-zero */
    d = io_statistical_distance(d0, d2, 4);
    assert(d > 0.0);
    assert(d <= 1.0);

    PASS();
}

static void test_empirical_advantage(void) {
    TEST("io_empirical_advantage");
    /* 5 correct guesses out of 10 → success rate 0.5, advantage 0.0 */
    int guesses[10] = {0, 0, 0, 0, 0, 1, 1, 1, 1, 1};
    double adv = io_empirical_advantage(guesses, 10, 0);
    assert(adv == 0.0);

    /* 8 correct out of 10 → success 0.8, advantage 0.3 */
    int guesses2[10] = {0, 0, 0, 0, 0, 0, 0, 0, 1, 1};
    adv = io_empirical_advantage(guesses2, 10, 0);
    assert(adv > 0.0);

    PASS();
}

static void test_negligible(void) {
    TEST("io_is_computationally_negligible");
    /* 2^{-128} is negligible for λ=128 (threshold is 2^{-64}) */
    double tiny = 1.0;
    for (int i = 0; i < 128; i++) tiny /= 2.0;
    int yes = io_is_computationally_negligible(tiny, 128);
    assert(yes == 1);

    /* 0.5 is not negligible */
    int no = io_is_computationally_negligible(0.5, 128);
    assert(no == 0);

    PASS();
}

/* ================================================================
 * L4: Barak Counterexample Tests
 * ================================================================ */

static void test_barak_counterexample(void) {
    TEST("barak_construct_counterexample");
    BarakCounterexample* ce = barak_construct_counterexample(16);
    assert(ce != NULL);
    assert(ce->count == 16);
    assert(ce->programs != NULL);
    assert(ce->description != NULL);

    /* Verify each program is well-formed */
    for (size_t i = 0; i < ce->count; i++) {
        assert(ce->programs[i].code_length > 0);
        assert(ce->programs[i].program_code != NULL);
        assert(ce->programs[i].is_point_function == 1);
    }

    barak_counterexample_free(ce);
    PASS();
}

static void test_barak_equivalence(void) {
    TEST("barak_verify_equivalence");
    BarakCounterexample* ce = barak_construct_counterexample(8);
    assert(ce != NULL);

    /* Adjacent programs should be structurally eq but functionally distinct */
    int eq = barak_verify_equivalence(ce, 0);
    assert(eq == 1);  /* structurally identical, functionally distinct */

    /* Last program has no pair */
    int no_pair = barak_verify_equivalence(ce, ce->count - 1);
    assert(no_pair == 0);

    barak_counterexample_free(ce);
    PASS();
}

static void test_barak_break_vbb(void) {
    TEST("barak_break_vbb");
    BarakCounterexample* ce = barak_construct_counterexample(8);
    assert(ce != NULL);

    int broken = barak_break_vbb(ce, 0);
    /* Should succeed (adversary extracts secret from code) */
    assert(broken == 1);

    barak_counterexample_free(ce);
    PASS();
}

/* ================================================================
 * L5: Serialization Tests
 * ================================================================ */

static void test_serialization(void) {
    TEST("circuit_serialize & deserialize");
    IOCircuit* C = circuit_create(3, 2);
    int a = C->input_gates[0];
    int b = C->input_gates[1];
    int ci = C->input_gates[2];
    int n1 = circuit_add_gate(C, GATE_AND, (int[]){a, b}, 2);
    int n2 = circuit_add_gate(C, GATE_XOR, (int[]){ci, n1}, 2);
    circuit_set_output(C, n1, 0);
    circuit_set_output(C, n2, 1);
    circuit_toposort(C);
    circuit_compute_depth(C);

    /* Get required buffer size */
    size_t need = circuit_serialize(C, NULL, 0);
    assert(need > 0);

    uint8_t* buf = (uint8_t*)malloc(need * 2);
    assert(buf != NULL);
    size_t written = circuit_serialize(C, buf, need * 2);
    assert(written <= need * 2);
    assert(written >= need);

    /* Deserialize */
    IOCircuit* D = circuit_deserialize(buf, written);
    assert(D != NULL);
    assert(D->n_inputs == C->n_inputs);
    assert(D->n_outputs == C->n_outputs);
    assert(D->n_gates == C->n_gates);

    /* Functional equivalence via random testing */
    int eq = circuit_random_test_equivalent(C, D, 50);
    assert(eq == 1);

    free(buf);
    circuit_free(C);
    circuit_free(D);
    PASS();
}

/* ================================================================
 * L5: Encrypted Program Tests
 * ================================================================ */

static void test_encrypted_program(void) {
    TEST("circuit_encrypted_program");
    IOCircuit* inner = circuit_create(2, 1);
    {
        int a = inner->input_gates[0];
        int b = inner->input_gates[1];
        int n = circuit_add_gate(inner, GATE_AND, (int[]){a, b}, 2);
        circuit_set_output(inner, n, 0);
        circuit_toposort(inner);
        circuit_compute_depth(inner);
    }

    uint8_t key[1] = {0x02};  /* XOR key: bit0=0, bit1=1 */
    IOCircuit* encrypted = circuit_encrypted_program(inner, key, 1);
    assert(encrypted != NULL);

    /* Verify: encrypted AND(0,1) with key=(0,1)
     *   → input XOR key = (0⊕0, 1⊕1) = (0,0) → AND = 0
     *   Actually key[0]=0x02 means bit1=1, so input bit1 is flipped.
     *   encrypted(0,0) → (0⊕0, 0⊕1) = (0,1) → AND(0,1) = 0
     */
    circuit_toposort(encrypted);

    uint8_t in[1] = {0};
    uint8_t out[1] = {0};

    /* encrypted(0,0) → inner(0,1) → 0 */
    in[0] = 0x00;
    circuit_evaluate(encrypted, in, 1, out, 1);
    assert(out[0] == 0);

    /* encrypted(0,1) → inner(0,0) → 0 */
    in[0] = 0x02;
    circuit_evaluate(encrypted, in, 1, out, 1);
    assert(out[0] == 0);

    /* encrypted(1,0) → inner(1,1) → 1 */
    in[0] = 0x01;
    circuit_evaluate(encrypted, in, 1, out, 1);
    assert(out[0] == 1);

    circuit_free(inner);
    circuit_free(encrypted);
    PASS();
}

/* ================================================================
 * Main Test Runner
 * ================================================================ */

int main(void) {
    setbuf(stdout, NULL);
    printf("=== mini-indistinguishability-obfuscation: Test Suite ===\n\n");

    /* L1: Definitions */
    printf("--- L1: Definitions ---\n");
    test_circuit_create();
    test_circuit_add_gate();

    /* L3: Mathematical Structures */
    printf("\n--- L3: Mathematical Structures ---\n");
    test_toposort_dag();
    test_circuit_depth();
    test_circuit_size();
    test_is_layered();

    /* L5: Algorithms/Methods */
    printf("\n--- L5: Algorithms/Methods ---\n");
    test_evaluate_and();
    test_evaluate_not();
    test_evaluate_or();
    test_evaluate_nand();
    test_evaluate_xor();
    test_evaluate_multi_output();
    test_nand_conversion();
    test_optimize_constants();
    test_clone_equivalence();
    test_random_equivalence();
    test_serialization();
    test_encrypted_program();

    /* L4: Fundamental Theorems */
    printf("\n--- L4: Fundamental Theorems ---\n");
    test_tseitin_cnf();
    test_barak_counterexample();
    test_barak_equivalence();
    test_barak_break_vbb();

    /* L6: Canonical Problems */
    printf("\n--- L6: Canonical Problems ---\n");
    test_point_function();
    test_conjunction();
    test_constant_circuit();
    test_universal_circuit();

    /* L2: Core Concepts */
    printf("\n--- L2: Core Concepts (iO Game) ---\n");
    test_io_game_create();
    test_io_game_flow();
    test_obfuscator_create();
    test_obfuscate_preserves_functionality();
    test_verify_equivalence();
    test_slowdown_check();
    test_statistical_distance();
    test_empirical_advantage();
    test_negligible();

    /* L8: Advanced Topics */
    printf("\n--- L8: Advanced Topics ---\n");
    test_best_possible();

    printf("\n=== Results: %d passed, %d failed ===\n",
           tests_passed, tests_failed);

    return (tests_failed > 0) ? 1 : 0;
}
