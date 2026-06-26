/**
 * example_bootstrap_demo.c -- Bootstrapping Concept Demo
 *
 * Demonstrates the core concept of Gentry's bootstrapping theorem:
 * refreshing a noisy ciphertext to enable unbounded homomorphic computation.
 *
 * Knowledge: L4 - Gentry's Bootstrapping Theorem
 *            L5 - Recrypt and modulus switching operations
 *            L8 - FHEW-style bootstrapping approach
 */

#include "fhe_core.h"
#include "fhe_bootstrapping.h"
#include <stdio.h>
#include <stdlib.h>
#include <math.h>

int main(void) {
    printf("=== Bootstrapping Concept Demo ===\n\n");

    /* Part 1: Demonstrate noise growth without bootstrapping */
    printf("--- Part 1: Noise Growth Without Bootstrapping ---\n\n");

    fhe_params_t params = fhe_params_init(80, 4);
    params.N = 64;
    printf("Parameters: N=%zu, q=2^%zu\n",
           (size_t)params.N, (size_t)params.ell);

    /* Generate keys */
    fhe_public_key_t *pk = fhe_pk_alloc(params.N, params.q);
    fhe_secret_key_t *sk = fhe_sk_alloc(params.N, params.q);
    fhe_eval_key_t *ek = fhe_ek_alloc(params.N, params.q, 4);
    fhe_keygen(pk, sk, ek, &params);

    /* Initialize noise budget */
    fhe_noise_budget_t budget = fhe_noise_budget_init(&params);
    printf("Initial noise budget: %.1f bits\n", budget.total_budget);
    printf("Decryption threshold: q/(4p) ? %.0f\n",
           (double)params.q / (4.0 * params.p));

    /* Simulate circuit evaluation: track noise after each operation */
    printf("\nSimulating circuit depth noise growth:\n");
    printf("  Depth  |  Noise (bits remaining)  |  Status\n");
    printf("  ------ | ----------------------- | --------\n");

    for (int d = 0; d <= 10; d++) {
        double noise = fhe_gsw_noise_after_depth(d, &params);
        double bits_remaining = budget.total_budget - d * budget.growth_mul;
        int ok = noise < (double)params.q / (4.0 * params.p);

        printf("   %3d   |        %.1f             |  %s\n",
               d, bits_remaining > 0 ? bits_remaining : 0.0,
               ok ? "OK" : "NOISE TOO HIGH");
    }

    /* Part 2: Demonstrate modulus switching */
    printf("\n--- Part 2: Modulus Switching (Noise Reduction) ---\n\n");

    /* Create a fresh ciphertext */
    fhe_plaintext_t pt;
    pt.mx = *fhe_poly_alloc(params.N, params.p);
    pt.mx.coeffs[0] = 1;
    pt.scale = 1.0; pt.is_complex = 0;
    pt.mx.q = params.p;

    fhe_ciphertext_t *ct = fhe_ct_alloc(params.N, params.q);
    fhe_encrypt(ct, &pt, pk, &params);

    printf("Original ciphertext:\n");
    printf("  Modulus q: %llu\n", (unsigned long long)ct->Q);
    printf("  Noise estimate: %.2f\n", ct->noise_estimate);
    printf("  Level: %d\n", ct->level);

    /* Apply modulus switching */
    uint64_t new_q = params.q / 4;
    fhe_ciphertext_t *ct_switched = fhe_ct_alloc(params.N, new_q);

    printf("\nApplying modulus switch: q -> q/4...\n");
    int ret = fhe_modulus_switch(ct_switched, ct, new_q);
    if (ret == 0) {
        printf("Switched ciphertext:\n");
        printf("  New modulus q: %llu\n", (unsigned long long)ct_switched->Q);
        printf("  New noise estimate: %.2f\n", ct_switched->noise_estimate);
        printf("  New level: %d\n", ct_switched->level);
        printf("  Noise reduction factor: %.1fx\n",
               ct->noise_estimate / (ct_switched->noise_estimate + 1e-10));
    } else {
        printf("  Modulus switch failed\n");
    }

    /* Part 3: Demonstrate squashing */
    printf("\n--- Part 3: Squashing the Decryption Circuit ---\n\n");
    printf("Creating sparse subset-sum hints for squashed decryption...\n");

    size_t num_hints = 8;
    fhe_poly_t **hints = (fhe_poly_t**)malloc(num_hints * sizeof(fhe_poly_t*));
    for (size_t i = 0; i < num_hints; i++) {
        hints[i] = fhe_poly_alloc(params.N, params.q);
    }

    ret = fhe_squash_decryption_circuit(hints, num_hints, sk, &params);
    if (ret == 0) {
        printf("  Squashed: %zu hints generated\n", num_hints);
        /* Verify: sum of hints should equal secret key */
        uint64_t sum0 = 0;
        for (size_t h = 0; h < num_hints; h++)
            sum0 = (sum0 + hints[h]->coeffs[0]) % params.q;
        printf("  Verification: sum(hints[0]) mod q = %llu\n",
               (unsigned long long)sum0);
        printf("  sk.coeffs[0] = %llu\n",
               (unsigned long long)sk->s.coeffs[0]);
    }

    for (size_t i = 0; i < num_hints; i++) fhe_poly_free(hints[i]);
    free(hints);

    /* Part 4: Demonstrate Recrypt principle */
    printf("\n--- Part 4: Recrypt Principle ---\n\n");
    printf("Bootstrapping Theorem (Gentry 2009):\n");
    printf("  If an SHE scheme E can homomorphically evaluate its own\n");
    printf("  augmented decryption circuit Dec+, then E is bootstrappable\n");
    printf("  and can be transformed into an FHE scheme.\n\n");

    printf("Recrypt algorithm:\n");
    printf("  1. ct_old = Enc(pk1, m)  [noisy, near failure]\n");
    printf("  2. bsk    = Enc(pk2, sk1) [bootstrapping key]\n");
    printf("  3. ct_new = Eval(pk2, Decrypt, bsk, Enc(pk2, ct_old))\n");
    printf("  4. ct_new has fresh noise: can compute more!\n\n");

    printf("Circular security assumption: encrypting sk1 under a key\n");
    printf("derived from sk1 is secure (1-circular security).\n");
    printf("This is standard but not implied by LWE alone.\n\n");

    /* Demonstrate with actual recrypt */
    fhe_bootstrap_params_t bparams;
    bparams.inner_params = params;
    bparams.outer_params = params;
    bparams.dec_depth = 8;
    bparams.use_squashing = 0;
    bparams.squashing_s = 0;

    /* Create a "noisy" ciphertext (simulate by marking high noise) */
    fhe_ciphertext_t *ct_noisy = fhe_ct_alloc(params.N, params.q);
    fhe_encrypt(ct_noisy, &pt, pk, &params);
    ct_noisy->noise_estimate = (double)params.q / 3.0;  /* artificially high */

    printf("Noisy ciphertext:\n");
    printf("  Noise: %.2f (threshold: %.2f)\n",
           ct_noisy->noise_estimate,
           (double)params.q / (2.0 * params.p));

    /* Create enc_sk: encrypt sk under pk (simplified) */
    fhe_ciphertext_t *enc_sk = fhe_ct_alloc(params.N, params.q);
    fhe_plaintext_t sk_pt;
    sk_pt.mx = sk->s;  /* share the secret key polynomial */
    sk_pt.scale = 1.0; sk_pt.is_complex = 0;
    fhe_encrypt(enc_sk, &sk_pt, pk, &params);

    /* Recrypt */
    fhe_ciphertext_t *ct_fresh = fhe_ct_alloc(params.N, params.q);
    ret = fhe_recrypt(ct_fresh, ct_noisy, enc_sk, pk, &bparams);

    if (ret == 0) {
        printf("\nFresh (recrypted) ciphertext:\n");
        printf("  Noise: %.2f\n", ct_fresh->noise_estimate);
        printf("  Noise reduced by: %.1fx\n",
               ct_noisy->noise_estimate / (ct_fresh->noise_estimate + 1e-10));
    }

    /* Cleanup */
    fhe_ct_free(ct); fhe_ct_free(ct_switched);
    fhe_ct_free(ct_noisy); fhe_ct_free(enc_sk); fhe_ct_free(ct_fresh);
    fhe_pk_free(pk); fhe_sk_free(sk); fhe_ek_free(ek);
    free(pt.mx.coeffs);

    printf("\n=== Bootstrapping Demo Complete ===\n");
    return 0;
}
