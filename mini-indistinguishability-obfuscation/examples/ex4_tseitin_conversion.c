/*
 * ex4_tseitin_conversion.c — Tseitin CNF Transformation & Circuit Optimization
 *
 * Demonstrates L4-L5:
 *   - Tseitin transformation: circuit → CNF-SAT encoding
 *   - Circuit optimization (constant propagation, dead gate elimination)
 *   - NAND basis conversion (universal completeness)
 *   - Structural vs functional equivalence
 *   - Circuit serialization
 *
 * L5 Algorithm: Tseitin CNF encoding
 *   Converts any Boolean circuit to an equisatisfiable CNF formula
 *   with O(|C|) blowup. Named after Grigori Tseitin (1968).
 *   This is the foundational encoding used in SAT-based verification.
 *
 * L6 Canonical Problem: Circuit-SAT
 *   Given a circuit C, does there exist x such that C(x) = 1?
 *   NP-complete, and the Tseitin encoding reduces it to CNF-SAT.
 *
 * Reference:
 *   Tseitin (1968) "On the complexity of derivation in propositional calculus"
 *   Arora-Barak Section 2.4 (Cook-Levin via circuits)
 */

#include "circuit.h"
#include <stdio.h>
#include <stdlib.h>
#include <assert.h>

int main(void) {
    printf("=== Example 4: Tseitin CNF Conversion & Circuit Optimization ===\n\n");

    /* Part 1: Build a non-trivial circuit */
    printf("Part 1: Building a test circuit...\n\n");
    printf("  Circuit function: f(a,b,c) = ((a ∧ b) ∨ ¬c) ⊕ (a ∧ c)\n");

    IOCircuit* C = circuit_create(3, 1);
    int a = C->input_gates[0];
    int b = C->input_gates[1];
    int c = C->input_gates[2];

    int n1 = circuit_add_gate(C, GATE_AND, (int[]){a, b}, 2);   /* a ∧ b */
    int n2 = circuit_add_gate(C, GATE_NOT, (int[]){c}, 1);      /* ¬c */
    int n3 = circuit_add_gate(C, GATE_OR,  (int[]){n1, n2}, 2); /* (a∧b) ∨ ¬c */
    int n4 = circuit_add_gate(C, GATE_AND, (int[]){a, c}, 2);   /* a ∧ c */
    int n5 = circuit_add_gate(C, GATE_XOR, (int[]){n3, n4}, 2); /* XOR */
    circuit_set_output(C, n5, 0);

    circuit_toposort(C);
    circuit_compute_depth(C);
    C->size = circuit_compute_size(C);

    printf("  Original circuit:\n");
    circuit_print(C);
    printf("\n");

    /* Part 2: Truth table */
    printf("Part 2: Truth table of f(a,b,c)\n");
    printf("  a b c | f\n");
    printf("  ------+---\n");

    uint8_t in[1] = {0};
    uint8_t out[1] = {0};

    for (int i = 0; i < 8; i++) {
        in[0] = (uint8_t)i;
        circuit_evaluate(C, in, 1, out, 1);
        printf("  %d %d %d | %d\n",
               (i>>0)&1, (i>>1)&1, (i>>2)&1, out[0]&1);
    }
    printf("\n");

    /* Part 3: Convert to CNF via Tseitin transformation */
    printf("Part 3: Tseitin CNF Transformation\n\n");

    CNFFormula* cnf = circuit_to_cnf_tseitin(C);
    assert(cnf != NULL);

    printf("  CNF statistics:\n");
    printf("    Variables: %d (original + auxiliary)\n", cnf->n_vars);
    printf("    Clauses:   %d\n", cnf->n_clauses);
    printf("\n");

    /* Print CNF clauses */
    printf("  CNF clauses (DIMACS-like format):\n");
    for (int i = 0; i < cnf->n_clauses; i++) {
        printf("    Clause %3d: ", i);
        for (int j = 0; j < cnf->clause_sizes[i]; j++) {
            printf("%4d ", cnf->clauses[i][j]);
        }
        printf("\n");
    }
    printf("\n");

    /* Analyze clause size distribution */
    int size_counts[10] = {0};
    for (int i = 0; i < cnf->n_clauses; i++) {
        int sz = cnf->clause_sizes[i];
        if (sz < 10) size_counts[sz]++;
    }
    printf("  Clause size distribution:\n");
    for (int i = 1; i < 10; i++) {
        if (size_counts[i] > 0) {
            printf("    Size %d: %d clauses\n", i, size_counts[i]);
        }
    }
    printf("  Total clause width: ");
    int total_lits = 0;
    for (int i = 0; i < cnf->n_clauses; i++) total_lits += cnf->clause_sizes[i];
    printf("%d literals (avg %.2f per clause)\n",
           total_lits, (double)total_lits / cnf->n_clauses);

    cnf_free(cnf);

    /* Part 4: Circuit optimization */
    printf("\nPart 4: Circuit Optimization\n\n");

    IOCircuit* opt = circuit_optimize(C);
    assert(opt != NULL);

    printf("  Before optimization:\n");
    circuit_print(C);

    printf("\n  After optimization:\n");
    circuit_print(opt);

    int eq_opt = circuit_exhaustive_equivalent(C, opt);
    printf("\n  Optimization preserves functionality: %s\n",
           eq_opt ? "YES" : "NO");
    assert(eq_opt);

    /* Part 5: NAND basis conversion */
    printf("\nPart 5: NAND Basis Conversion (Universal Completeness)\n\n");

    IOCircuit* nand_c = circuit_to_nand_basis(C);
    assert(nand_c != NULL);

    printf("  NAND-basis circuit:\n");
    circuit_print(nand_c);

    int eq_nand = circuit_random_test_equivalent(C, nand_c, 500);
    printf("\n  NAND conversion preserves functionality: %s (500 random tests)\n",
           eq_nand ? "YES" : "NO");
    assert(eq_nand);

    /* Verify {NAND} is universal: can we build the circuit using only NAND? */
    int counts[10] = {0};
    circuit_count_gates(nand_c, counts);
    printf("  Gate types in NAND circuit:\n");
    printf("    AND: %d, OR: %d, NOT: %d, NAND: %d, XOR: %d\n",
           counts[GATE_AND], counts[GATE_OR], counts[GATE_NOT],
           counts[GATE_NAND], counts[GATE_XOR]);
    printf("  Non-NAND gates: %d (should be minimal, ideally 0)\n",
           counts[0] + counts[1] + counts[2] + counts[3] + counts[5]);

    /* Part 6: DOT export */
    printf("\nPart 6: Exporting circuit graphs...\n");
    FILE* dot1 = fopen("build/ex4_original.dot", "w");
    if (dot1) { circuit_print_dot(C, dot1); fclose(dot1); }

    FILE* dot2 = fopen("build/ex4_nand.dot", "w");
    if (dot2) { circuit_print_dot(nand_c, dot2); fclose(dot2); }

    printf("  DOT files written to build/ex4_original.dot and build/ex4_nand.dot\n");

    /* Cleanup */
    circuit_free(C);
    circuit_free(opt);
    circuit_free(nand_c);

    printf("\n=== Example 4 Complete ===\n");
    return 0;
}
