/*
 * ex2_io_game.c — Indistinguishability Obfuscation Security Game
 *
 * Demonstrates L2 Core Concepts:
 *   - The iO game (Ind-Circuit game) flow
 *   - Circuit submission, challenge, and guessing phases
 *   - Obfuscator construction and obfuscation operation
 *   - Functional equivalence verification
 *   - Polynomial slowdown checking
 *   - Empirical advantage computation
 *
 * Scenario: Adversary submits two equivalent circuits computing
 *   f(x,y,z) = (x ∧ y) ∨ ¬z
 * Both circuits compute the same function but have different
 * internal structures (different gate arrangements).
 *
 * L2 Core Concept: Indistinguishability Game
 *   The iO game captures the security requirement:
 *   an obfuscated version of C0 should be computationally
 *   indistinguishable from an obfuscated version of C1,
 *   provided C0 and C1 are functionally equivalent.
 *
 * Reference:
 *   Barak et al. (CRYPTO 2001)
 *   Sahai-Waters (STOC 2014)
 */

#include "circuit.h"
#include "io_core.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <assert.h>

/*
 * Build circuit C0 computing f(x,y,z) = (x AND y) OR (NOT z)
 * Implementation: level-by-level
 *   n1 = AND(x, y)
 *   n2 = NOT(z)
 *   n3 = OR(n1, n2) → output
 */
static IOCircuit* build_circuit_c0(void) {
    IOCircuit* c = circuit_create(3, 1);
    int x = c->input_gates[0];
    int y = c->input_gates[1];
    int z = c->input_gates[2];

    int n1 = circuit_add_gate(c, GATE_AND, (int[]){x, y}, 2);
    int n2 = circuit_add_gate(c, GATE_NOT, (int[]){z}, 1);
    int n3 = circuit_add_gate(c, GATE_OR,  (int[]){n1, n2}, 2);
    circuit_set_output(c, n3, 0);

    circuit_toposort(c);
    circuit_compute_depth(c);
    c->size = circuit_compute_size(c);
    return c;
}

/*
 * Build circuit C1 computing the SAME function with different structure:
 * f(x,y,z) = OR(NOT(z), AND(x, y))   [commutative OR, same function]
 *
 * Implementation: reversed gate order for OR
 *   n1 = NOT(z)
 *   n2 = AND(x, y)
 *   n3 = OR(n1, n2) → output
 */
static IOCircuit* build_circuit_c1(void) {
    IOCircuit* c = circuit_create(3, 1);
    int x = c->input_gates[0];
    int y = c->input_gates[1];
    int z = c->input_gates[2];

    int n1 = circuit_add_gate(c, GATE_NOT, (int[]){z}, 1);
    int n2 = circuit_add_gate(c, GATE_AND, (int[]){x, y}, 2);
    int n3 = circuit_add_gate(c, GATE_OR,  (int[]){n1, n2}, 2);
    circuit_set_output(c, n3, 0);

    circuit_toposort(c);
    circuit_compute_depth(c);
    c->size = circuit_compute_size(c);
    return c;
}

int main(void) {
    printf("=== Example 2: Indistinguishability Obfuscation Game ===\n\n");

    /* Step 1: Construct two functionally equivalent circuits */
    printf("Step 1: Constructing circuits C0 and C1...\n");
    IOCircuit* C0 = build_circuit_c0();
    IOCircuit* C1 = build_circuit_c1();

    printf("  C0: "); circuit_print(C0);
    printf("  C1: "); circuit_print(C1);

    /* Verify functional equivalence */
    printf("\n  Verifying functional equivalence: ");
    int eq = circuit_exhaustive_equivalent(C0, C1);
    printf("%s (exhaustive on 2^3=8 inputs)\n", eq ? "PASSED" : "FAILED");
    assert(eq);

    /* Step 2: Initialize iO game */
    printf("\nStep 2: Initializing iO game with security parameter λ=128...\n");
    security_param_t lambda = 128;
    IOSecurityGame* game = io_game_create(lambda);
    assert(game != NULL);

    /* Step 3: Adversary submits circuits */
    printf("Step 3: Adversary submits C0 and C1...\n");
    int submit_ok = io_game_submit(game, C0, C1);
    printf("  Submission result: %s\n", submit_ok == 0 ? "ACCEPTED" : "REJECTED");
    assert(submit_ok == 0);

    /* Step 4: Create obfuscator */
    printf("\nStep 4: Creating iO obfuscator...\n");
    IOObfuscator* obf = io_obfuscator_create(OBF_TYPE_IO, lambda);
    assert(obf != NULL);

    /* Step 5: Challenger issues obfuscated challenge */
    printf("Step 5: Challenger generates obfuscated circuit...\n");
    int challenge_ok = io_game_challenge(game, obf);
    printf("  Challenge issued: %s\n",
           challenge_ok == 0 ? "SUCCESS" : "FAILED");
    assert(challenge_ok == 0);
    assert(game->challenge != NULL);

    printf("  Original size:     %zu\n", game->challenge->original_size);
    printf("  Obfuscated size:   %zu\n", game->challenge->obfuscated_size);
    printf("  Slowdown factor:   %.2f\n", game->challenge->slowdown_factor);

    /* Step 6: Verify polynomial slowdown */
    printf("\nStep 6: Checking polynomial slowdown (max factor = 10.0)...\n");
    int slowdown_ok = io_check_slowdown(game->challenge, 10.0);
    printf("  Slowdown check: %s\n", slowdown_ok ? "PASSED" : "FAILED");

    /* Step 7: Verify functional correctness of obfuscated circuit */
    printf("\nStep 7: Verifying O(C_b)(x) = C_b(x) for all x...\n");
    uint8_t in[1] = {0};
    uint8_t out_orig[1] = {0}, out_obf[1] = {0};
    int correct = 1;

    for (int i = 0; i < 8; i++) {
        in[0] = (uint8_t)i;
        circuit_evaluate(C0, in, 1, out_orig, 1);
        io_obfuscated_eval(game->challenge, in, 1, out_obf, 1);
        if (out_orig[0] != out_obf[0]) {
            correct = 0;
            printf("  MISMATCH at input %d: orig=%d obf=%d\n",
                   i, out_orig[0], out_obf[0]);
        }
    }
    printf("  Functional correctness: %s\n", correct ? "PASSED" : "FAILED");
    assert(correct);

    /* Step 8: Adversary makes a guess */
    printf("\nStep 8: Adversary attempts to guess b...\n");

    /* Run multiple trials and compute empirical advantage */
    int n_trials = 50;
    int n_wins = 0;
    int guesses[50];

    for (int trial = 0; trial < n_trials; trial++) {
        IOSecurityGame* trial_game = io_game_create(lambda);
        io_game_submit(trial_game, C0, C1);

        IOObfuscator* trial_obf = io_obfuscator_create(OBF_TYPE_IO, lambda);
        io_game_challenge(trial_game, trial_obf);

        /* Simulate adversary guessing randomly (no advantage) */
        int guess = trial & 1;  /* deterministic "random" for reproducibility */
        io_game_guess(trial_game, guess);
        int result = io_game_evaluate(trial_game);

        guesses[trial] = guess;
        n_wins += result;

        io_obfuscator_free(trial_obf);
        io_game_free(trial_game);
    }

    printf("  Trials:       %d\n", n_trials);
    printf("  Adversary wins: %d\n", n_wins);
    printf("  Win rate:     %.2f\n", (double)n_wins / (double)n_trials);

    double adv = io_empirical_advantage(guesses, n_trials, 0);
    printf("  Advantage:    %.4f\n", adv);

    int negl = io_is_computationally_negligible(adv, lambda);
    printf("  Negligible?   %s\n", negl ? "YES (< 2^{-λ/2})" : "NO");

    /* Step 9: Also try VBB-type obfuscator for point functions */
    printf("\nStep 9: Testing VBB-type obfuscator for point functions...\n");
    IOCircuit* pf = circuit_point_function(
        (uint8_t[]){0xAA}, 8);  /* 8-bit secret 0xAA */
    assert(pf != NULL);

    IOObfuscator* vbb_obf = io_obfuscator_create(OBF_TYPE_VBB_POINT, lambda);
    IOObfuscation* pf_obf = io_obfuscate(vbb_obf, pf);
    assert(pf_obf != NULL);

    printf("  Point function obfuscated: size %zu → %zu (factor %.2f)\n",
           pf_obf->original_size, pf_obf->obfuscated_size,
           pf_obf->slowdown_factor);

    /* Verify: OBF(pf)(0xAA) = 1 and OBF(pf)(0x00) = 0 */
    uint8_t secret_in[1] = {0xAA};
    uint8_t wrong_in[1] = {0x00};
    uint8_t pout1[1] = {0}, pout2[1] = {0};

    circuit_evaluate(pf, secret_in, 1, pout1, 1);
    io_obfuscated_eval(pf_obf, secret_in, 1, pout2, 1);
    printf("  PF(secret): orig=%d obf=%d — %s\n",
           pout1[0], pout2[0],
           (pout1[0] == pout2[0]) ? "CORRECT" : "ERROR");

    circuit_evaluate(pf, wrong_in, 1, pout1, 1);
    io_obfuscated_eval(pf_obf, wrong_in, 1, pout2, 1);
    printf("  PF(wrong):  orig=%d obf=%d — %s\n",
           pout1[0], pout2[0],
           (pout1[0] == pout2[0]) ? "CORRECT" : "ERROR");

    /* Cleanup */
    io_obfuscation_free(pf_obf);
    io_obfuscator_free(vbb_obf);
    circuit_free(pf);

    /* Final report */
    printf("\n=== iO Game Summary ===\n");
    printf("  Security parameter: λ = %d\n", lambda);
    printf("  Circuits C0, C1: functionally equivalent (%d inputs, %d outputs)\n",
           C0->n_inputs, C0->n_outputs);
    printf("  Obfuscation size: original=%zu, obfuscated=%zu\n",
           game->challenge->original_size,
           game->challenge->obfuscated_size);
    printf("  Adversary advantage: %.4f (over %d trials)\n", adv, n_trials);
    printf("  VBB obfuscation for point functions: supported\n");

    io_obfuscator_free(obf);
    io_game_free(game);
    circuit_free(C0);
    circuit_free(C1);

    printf("\n=== Example 2 Complete ===\n");
    return 0;
}
