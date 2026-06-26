/*
 * demo: noise_budget_tracker.c — Visual noise budget monitor
 *
 * Demonstrates the "fuel gauge" concept for FHE noise budget.
 * Every homomorphic operation consumes budget; bootstrapping refills it.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>
#include "she_scheme.h"
#include "noise_model.h"
#include "gentry_bootstrapping.h"

int main(void) {
    printf("══════════════════════════════════════════════\n");
    printf("  Demo: FHE Noise Budget Tracker\n");
    printf("══════════════════════════════════════════════\n\n");

    SHEParams params = she_params_toy();
    NoiseBudget* budget = noise_budget_create(&params);

    printf("Initial budget: ");
    noise_budget_print_bar(budget, 40);

    /* Simulate a series of homomorphic operations */
    int operations[] = {GATE_ADD, GATE_ADD, GATE_MULT,
                        GATE_ADD, GATE_MULT, GATE_MULT,
                        GATE_ADD, GATE_MULT, GATE_ADD};
    int n_ops = sizeof(operations) / sizeof(operations[0]);

    for (int i = 0; i < n_ops; i++) {
        const char* op_name = (operations[i] == GATE_ADD) ? "ADD " : "MULT";
        printf("\nOp %d (%s): ", i + 1, op_name);

        if (operations[i] == GATE_ADD) {
            noise_budget_consume_add(budget, 1);
        } else {
            noise_budget_consume_mul(budget, 1);
        }

        noise_budget_print_bar(budget, 40);

        /* Check if bootstrapping is needed */
        if (!noise_budget_can_multiply(budget)) {
            printf("  ⚠ Bootstrap triggered! Refreshing budget...\n");
            noise_budget_replenish(budget, params.noise_fresh);
            noise_budget_print_bar(budget, 40);
        }
    }

    printf("\nFinal state:\n");
    printf("  Total operations: %d\n", budget->operations_done);
    printf("  Bootstraps: %d\n", budget->bootstraps_done);
    printf("  Budget consumed: %.1f / %.1f\n",
           budget->consumed, budget->initial_budget);

    int depth_remaining = noise_to_depth_remaining(
        params.noise_fresh, params.noise_max,
        noise_model_create(NOISE_MODEL_SIMPLE, &params));

    printf("  Remaining multiplicative depth: ~%d levels\n", depth_remaining);

    noise_budget_free(budget);
    printf("\n✅ Demo complete.\n");
    return 0;
}
