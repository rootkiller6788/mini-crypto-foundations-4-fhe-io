/*
 * ex1_circuit_basics.c — Circuit Construction and Evaluation
 *
 * Demonstrates L1-L5 fundamentals:
 *   - Creating circuits from basic gates
 *   - Topological sorting and depth computation
 *   - Evaluating circuits on all possible inputs (truth table)
 *   - Circuit analysis (gate counting, size, depth)
 *
 * Example: Build a 3-input majority circuit:
 *   MAJ(x0, x1, x2) = (x0∧x1) ∨ (x1∧x2) ∨ (x0∧x2)
 *
 * L6 Canonical Problem: MAJORITY function
 *   MAJORITY is in TC^0 (computable by threshold circuits of constant depth)
 *   but not in AC^0 (cannot be computed by constant-depth AND/OR circuits
 *   of polynomial size with unbounded fan-in — Furst-Saxse-Sipser 1984,
 *   Håstad 1987 via Switching Lemma).
 *
 * Reference:
 *   Arora-Barak Section 6.1.1
 *   Vollmer (1999) Chapter 3
 */

#include "circuit.h"
#include <stdio.h>
#include <stdlib.h>
#include <assert.h>

int main(void) {
    printf("=== Example 1: Circuit Construction and Truth Table ===\n\n");

    /* Build MAJORITY circuit:
     *   t0 = AND(x0, x1)
     *   t1 = AND(x1, x2)
     *   t2 = AND(x0, x2)
     *   t3 = OR(t0, t1)
     *   t4 = OR(t3, t2)  → output
     */
    IOCircuit* maj = circuit_create(3, 1);
    assert(maj != NULL);

    int x0 = maj->input_gates[0];
    int x1 = maj->input_gates[1];
    int x2 = maj->input_gates[2];

    int t0 = circuit_add_gate(maj, GATE_AND, (int[]){x0, x1}, 2);
    int t1 = circuit_add_gate(maj, GATE_AND, (int[]){x1, x2}, 2);
    int t2 = circuit_add_gate(maj, GATE_AND, (int[]){x0, x2}, 2);
    int t3 = circuit_add_gate(maj, GATE_OR,  (int[]){t0, t1}, 2);
    int t4 = circuit_add_gate(maj, GATE_OR,  (int[]){t3, t2}, 2);
    circuit_set_output(maj, t4, 0);

    /* Analyze circuit */
    circuit_toposort(maj);
    circuit_compute_depth(maj);
    maj->size = circuit_compute_size(maj);

    printf("Circuit structure:\n");
    circuit_print(maj);
    printf("\n");

    /* Verify layering */
    int layered = circuit_is_layered(maj);
    printf("Is layered? %s\n\n", layered ? "YES" : "NO");

    /* Truth table: evaluate on all 2^3 = 8 inputs */
    printf("Truth table for MAJORITY(x0, x1, x2):\n");
    printf("  x0 x1 x2 | out\n");
    printf("  ---------+----\n");

    uint8_t in[1] = {0};
    uint8_t out[1] = {0};

    for (int i = 0; i < 8; i++) {
        in[0] = (uint8_t)i;
        circuit_evaluate(maj, in, 1, out, 1);
        int x0v = (i >> 0) & 1;
        int x1v = (i >> 1) & 1;
        int x2v = (i >> 2) & 1;
        printf("   %d  %d  %d  |  %d\n", x0v, x1v, x2v, out[0] & 1);
    }

    /* Verify majority property: output = 1 iff at least 2 inputs are 1 */
    int correct = 1;
    for (int i = 0; i < 8; i++) {
        in[0] = (uint8_t)i;
        circuit_evaluate(maj, in, 1, out, 1);
        int popcount = __builtin_popcount(i);
        int expected = (popcount >= 2) ? 1 : 0;
        if ((out[0] & 1) != expected) {
            correct = 0;
            printf("ERROR at input %d: expected %d, got %d\n",
                   i, expected, out[0] & 1);
        }
    }
    printf("\nMajority correctness: %s\n\n", correct ? "PASSED" : "FAILED");

    /* Convert to NAND basis and verify equivalence */
    printf("Converting to NAND basis...\n");
    IOCircuit* nand_maj = circuit_to_nand_basis(maj);
    assert(nand_maj != NULL);

    circuit_print(nand_maj);
    printf("\nNAND-basis equivalence check: ");
    int eq = circuit_random_test_equivalent(maj, nand_maj, 500);
    printf("%s\n", eq ? "PASSED (500 random tests)" : "FAILED");

    /* Count gates */
    int counts[10] = {0};
    circuit_count_gates(nand_maj, counts);
    printf("  NAND gates: %d\n", counts[GATE_NAND]);

    /* Serialize and deserialize to verify persistence */
    printf("\nSerialization test...\n");
    size_t need = circuit_serialize(maj, NULL, 0);
    uint8_t* buf = (uint8_t*)malloc(need * 2);
    size_t sz = circuit_serialize(maj, buf, need * 2);
    IOCircuit* restored = circuit_deserialize(buf, sz);
    assert(restored != NULL);

    int eq2 = circuit_random_test_equivalent(maj, restored, 200);
    printf("Serialization round-trip equivalence: %s\n",
           eq2 ? "PASSED" : "FAILED");

    /* Export DOT for visualization */
    printf("\nExporting DOT...\n");
    FILE* dot = fopen("build/ex1_majority.dot", "w");
    if (dot) {
        circuit_print_dot(maj, dot);
        fclose(dot);
        printf("  Written to build/ex1_majority.dot\n");
    }

    free(buf);
    circuit_free(maj);
    circuit_free(nand_maj);
    circuit_free(restored);
    assert(correct);
    assert(eq);
    assert(eq2);

    printf("\n=== Example 1 Complete ===\n");
    return 0;
}
