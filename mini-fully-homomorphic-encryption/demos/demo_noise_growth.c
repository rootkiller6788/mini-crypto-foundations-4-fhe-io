/**
 * demo_noise_growth.c -- Noise Growth Visualization Demo
 *
 * Demonstrates how noise grows with homomorphic operations,
 * the central limiting factor in FHE.
 */
#include "fhe_core.h"
#include "fhe_scheme.h"
#include <stdio.h>
#include <math.h>

int main(void) {
    printf("=== FHE Noise Growth Demo ===\n\n");

    fhe_params_t params = fhe_params_init(80, 8);
    params.N = 1024;

    printf("Parameters: N=%zu, sigma=%.1f, q=2^%zu\n",
           (size_t)params.N, params.sigma, (size_t)params.ell);
    printf("Decryption threshold: q/(2p) = %.2e\n",
           (double)params.q / (2.0 * params.p));

    printf("\nNoise growth with circuit depth (GSW scheme):\n");
    printf("  Depth |  Noise magnitude  |  log2(noise)  |  Status\n");
    printf("  ------|-------------------|---------------|--------\n");

    for (int d = 0; d <= 15; d++) {
        double noise = fhe_gsw_noise_after_depth(d, &params);
        double log_noise = log2(noise);
        double threshold = (double)params.q / (2.0 * params.p);
        const char *status = (noise < threshold) ? "OK" : "FAIL";

        printf("   %2d   |  %15.2e |  %10.1f  |  %s\n",
               d, noise, log_noise, status);
    }

    /* Noise budget visualization */
    printf("\nNoise budget consumption:\n");
    fhe_noise_budget_t budget = fhe_noise_budget_init(&params);
    printf("  Initial budget: %.1f bits\n", budget.total_budget);

    for (int i = 0; i < 10; i++) {
        fhe_noise_budget_update_mul(&budget);
        printf("  After %d mult(s): %.1f bits remaining\n",
               i + 1, budget.remaining_budget);
    }

    printf("\n=== Demo Complete ===\n");
    return 0;
}
