/*
 * ex3_barak_vbb.c — Barak's VBB Impossibility Demonstration
 *
 * Demonstrates L4 Fundamental Theorem:
 *   Barak, Goldreich, Impagliazzo, Rudich, Sahai, Vadhan, Yang (CRYPTO 2001)
 *   "On the (Im)possibility of Obfuscating Programs"
 *
 * Theorem: Under the assumption that one-way functions exist, there
 *   exists a family of functions that cannot be VBB-obfuscated.
 *
 * The key idea:
 *   Construct programs P_{α,β} where:
 *     P_{α,β}(x) = β if x = α, else 0
 *   Given ORACLE access: need 2^{|α|} queries to find α (guess)
 *   Given CODE access: can read α, β directly from code
 *   → Code reveals more than oracle access → VBB impossible
 *
 * This example:
 *   1. Creates a family of unobfuscatable point functions
 *   2. Shows each has a hidden secret (auxiliary string)
 *   3. Demonstrates that the code reveals the secret
 *   4. Compares VBB vs iO security models
 *
 * L4: Barak Counterexample — VBB impossibility
 * L7: Application — Understanding obfuscation limits
 * L8: Advanced — VBB vs iO tradeoffs
 *
 * Reference:
 *   Barak et al. (CRYPTO 2001)
 *   Wee (STOC 2005) — Point function obfuscation
 */

#include "circuit.h"
#include "io_core.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <assert.h>

int main(void) {
    printf("=== Example 3: Barak's VBB Impossibility ===\n\n");

    /* Part 1: Construct Barak's unobfuscatable family */
    printf("Part 1: Constructing Barak's unobfuscatable function family...\n");
    size_t sec_param = 12;

    BarakCounterexample* family = barak_construct_counterexample(sec_param);
    assert(family != NULL);
    assert(family->count == sec_param);

    printf("  Family description: %s\n", family->description);
    printf("  Number of programs: %zu\n", family->count);
    printf("\n");

    /* Part 2: Examine each program's structure */
    printf("Part 2: Examining program structures...\n");
    printf("  %-4s %-12s %-12s %s\n", "ID", "Code Len", "Aux Len", "Point Func?");
    printf("  %-4s %-12s %-12s %s\n", "---", "--------", "-------", "-----------");

    for (size_t i = 0; i < family->count; i++) {
        UnobfuscatableProgram* p = &family->programs[i];
        printf("  %-4zu %-12zu %-12zu %s\n",
               i, p->code_length, p->aux_length,
               p->is_point_function ? "YES" : "NO");
    }
    printf("\n");

    /* Part 3: Verify structural equivalence but functional distinction */
    printf("Part 3: Verifying structural equivalence + functional distinction...\n");

    for (size_t i = 0; i < family->count - 1; i++) {
        int eq = barak_verify_equivalence(family, i);
        printf("  Programs %zu and %zu: ", i, i + 1);
        if (eq) {
            printf("structurally IDENTICAL, functionally DISTINCT (different secrets)\n");
        } else {
            printf("UNEXPECTED RESULT\n");
        }
    }
    printf("\n");

    /* Part 4: Demonstrate VBB break */
    printf("Part 4: Demonstrating VBB break...\n");
    printf("  (Adversary extracts secrets from program code)\n\n");

    for (size_t i = 0; i < family->count; i++) {
        int broken = barak_break_vbb(family, i);
        printf("  Program %zu: ", i);
        if (broken == 1) {
            const uint8_t* aux = family->programs[i].auxiliary_string;
            printf("BROKEN! Secret extracted: ");
            for (size_t j = 0; j < family->programs[i].aux_length && j < 4; j++) {
                printf("%02x ", aux[j]);
            }
            printf("\n");
        } else {
            printf("NOT broken\n");
        }
    }

    printf("\n");

    /* Part 5: Compare black-box vs code access */
    printf("Part 5: Black-Box vs Code Access Comparison\n\n");
    printf("  ┌────────────────────┬─────────────────┬─────────────────┐\n");
    printf("  │ Capability          │ Black-Box Access│ Code Access     │\n");
    printf("  ├────────────────────┼─────────────────┼─────────────────┤\n");
    printf("  │ Evaluate P(x)       │ ✓               │ ✓               │\n");
    printf("  │ Find secret α       │ 2^{|α|} queries │ O(|code|) time  │\n");
    printf("  │ Determine if P≡Q    │ Hard (on avg)   │ Easy (strings)  │\n");
    printf("  │ Extract auxiliary   │ Impossible      │ Trivial         │\n");
    printf("  │ Obfuscate (hide α)  │ VBB-impossible  │ —               │\n");
    printf("  └────────────────────┴─────────────────┴─────────────────┘\n\n");

    /* Part 6: VBB vs iO distinction */
    printf("Part 6: VBB vs iO Distinction\n\n");

    printf("  VBB (Virtual Black-Box):\n");
    printf("    ∀A ∃S: |Pr[A(OBF(C)) = 1] - Pr[S^{C}(1^{|C|}) = 1]| ≤ negl\n");
    printf("    Result: IMPOSSIBLE for general programs (Barak et al. 2001)\n\n");

    printf("  iO (Indistinguishability Obfuscation):\n");
    printf("    For all C0 ≡ C1 with |C0| = |C1|:\n");
    printf("      {OBF(C0)} ≈_c {OBF(C1)}\n");
    printf("    Result: CANDIDATE constructions exist (Garg et al. 2013)\n\n");

    printf("  Key insight:\n");
    printf("    VBB requires: OBF(C) ≈_c simulator with ORACLE access to C\n");
    printf("    iO requires:   OBF(C0) ≈_c OBF(C1) for equivalent C0, C1\n");
    printf("    iO is a strictly WEAKER security notion than VBB.\n");
    printf("    iO may be ACHIEVABLE even though VBB is IMPOSSIBLE.\n\n");

    /* Part 7: Show iO obfuscator handles point functions gracefully */
    printf("Part 7: iO Obfuscation of Point Functions\n");
    printf("  (iO does NOT claim VBB security, only indistinguishability)\n\n");

    uint8_t secret_a[1] = {0x55};
    uint8_t secret_b[1] = {0xAA};

    IOCircuit* pf_a = circuit_point_function(secret_a, 8);
    IOCircuit* pf_b = circuit_point_function(secret_b, 8);

    IOObfuscator* io_obf = io_obfuscator_create(OBF_TYPE_IO, 64);

    IOObfuscation* obf_a = io_obfuscate(io_obf, pf_a);
    IOObfuscation* obf_b = io_obfuscate(io_obf, pf_b);

    printf("  PF_A: size %zu → obfuscated size %zu (factor %.2f)\n",
           obf_a->original_size, obf_a->obfuscated_size,
           obf_a->slowdown_factor);
    printf("  PF_B: size %zu → obfuscated size %zu (factor %.2f)\n",
           obf_b->original_size, obf_b->obfuscated_size,
           obf_b->slowdown_factor);

    /* Verify iO preserves functionality */
    uint8_t test_in[1], out_a_orig[1], out_a_obf[1];
    test_in[0] = 0x55;
    circuit_evaluate(pf_a, test_in, 1, out_a_orig, 1);
    io_obfuscated_eval(obf_a, test_in, 1, out_a_obf, 1);
    printf("  PF_A(0x55): orig=%d obf=%d %s\n",
           out_a_orig[0], out_a_obf[0],
           (out_a_orig[0] == out_a_obf[0]) ? "✓" : "✗");

    test_in[0] = 0xAA;
    circuit_evaluate(pf_a, test_in, 1, out_a_orig, 1);
    io_obfuscated_eval(obf_a, test_in, 1, out_a_obf, 1);
    printf("  PF_A(0xAA): orig=%d obf=%d %s\n",
           out_a_orig[0], out_a_obf[0],
           (out_a_orig[0] == out_a_obf[0]) ? "✓" : "✗");

    /* Demonstrate: iO guarantees C0 ≈_c C1 for equivalent circuits,
     * but pf_a and pf_b are NOT functionally equivalent, so iO does
     * NOT guarantee their obfuscations are indistinguishable. */
    int pf_eq = circuit_exhaustive_equivalent(pf_a, pf_b);
    printf("\n  PF_A ≡ PF_B? %s\n", pf_eq ? "YES" : "NO");
    printf("  iO guarantee applies only when PF_A ≡ PF_B\n");
    printf("  For non-equivalent circuits, iO makes no promise.\n");

    /* Cleanup */
    io_obfuscation_free(obf_a);
    io_obfuscation_free(obf_b);
    io_obfuscator_free(io_obf);
    circuit_free(pf_a);
    circuit_free(pf_b);

    barak_counterexample_free(family);

    printf("\n=== Example 3 Complete ===\n");
    return 0;
}
