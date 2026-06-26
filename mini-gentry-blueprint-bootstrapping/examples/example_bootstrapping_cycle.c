/*
 * example_bootstrapping_cycle.c — Full bootstrapping cycle demonstration
 *
 * Shows Gentry's bootstrapping theorem in action:
 *   1. Encrypt a message
 *   2. Perform multiple homomorphic multiplications
 *      (each one roughly doubles the noise)
 *   3. When noise is high, call Recrypt to "refresh" the ciphertext
 *   4. The refreshed ciphertext encrypts the SAME message
 *      but with RESET noise — enabling further computation
 *
 * This is the key insight of Gentry's 2009 STOC paper.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>
#include <assert.h>
#include "she_scheme.h"
#include "homomorphic_ops.h"
#include "noise_model.h"
#include "gentry_bootstrapping.h"

int main(void) {
    printf("══════════════════════════════════════════════\n");
    printf("  Example: Gentry's Bootstrapping Cycle\n");
    printf("══════════════════════════════════════════════\n\n");

    /* Use small params for more depth headroom */
    SHEParams params = she_params_small();
    she_params_print(&params);

    SHEScheme* scheme = she_init(&params);
    assert(scheme);
    SHEKeyPair* kp = she_keygen(scheme);
    assert(kp);

    /* Encrypt message bit '0' */
    int message = 0;
    SHECiphertext* ct = she_encrypt(scheme, kp->pk, message);
    assert(ct);
    printf("\nFresh ciphertext: noise=%.2f depth_left=%d\n",
           ct->noise, ct->depth_left);

    /* Setup bootstrapping context */
    BootstrapParameters bp;
    memset(&bp, 0, sizeof(bp));
    bp.max_eval_depth = params.depth;
    bp.dec_circuit_depth = 2;
    bp.fresh_noise = params.noise_fresh;
    bp.noise_ceiling = params.noise_max;

    NoiseBudget* budget = noise_budget_create(&params);
    assert(budget);

    printf("\n══════════════════════════════════════════════\n");
    printf("  Phase 1: Accumulate noise via multiplications\n");
    printf("══════════════════════════════════════════════\n\n");

    /* Multiply repeatedly to accumulate noise */
    int max_muls = 3;
    for (int i = 0; i < max_muls; i++) {
        printf("Mul step %d: ", i + 1);
        noise_budget_print_bar(budget, 30);

        /* Multiply by a fresh encryption of 1 (neutral element) */
        SHECiphertext* one = she_encrypt(scheme, kp->pk, 1);
        if (!one) { printf("  encrypt failed\n"); break; }

        /* Create output ct */
        SHECiphertext* new_ct = (SHECiphertext*)calloc(1, sizeof(SHECiphertext));
        assert(new_ct);
        new_ct->c0 = ring_create(params.n, params.q);
        new_ct->c1 = ring_create(params.n, params.q);

        int ret = hom_mul(new_ct, ct, one, scheme, kp);
        if (ret != 0) {
            printf("  mul failed\n");
            she_ct_free(one);
            she_ct_free(new_ct);
            break;
        }

        printf("noise: %.2f → %.2f\n", ct->noise, new_ct->noise);

        /* Verify message integrity */
        int dec = she_decrypt(scheme, kp->sk, new_ct);
        printf("            Dec = %d (expected %d) %s\n",
               dec, message,
               (dec == message) ? "✓" : "NOISE OVERFLOW ⚠");

        she_ct_free(ct);
        ct = new_ct;
        she_ct_free(one);

        noise_budget_consume_mul(budget, 1);

        if (!she_is_decryptable(scheme, ct)) {
            printf("  ⚠ Decryption failure: noise exceeded ceiling!\n");
            break;
        }
    }

    printf("\n══════════════════════════════════════════════\n");
    printf("  Phase 2: Bootstrapping — Refresh the noise\n");
    printf("══════════════════════════════════════════════\n\n");

    printf("Before bootstrapping:\n");
    printf("  noise: %.2f\n", ct->noise);
    printf("  depth_left: %d\n", ct->depth_left);
    printf("  budget: %s\n", "");
    noise_budget_print_bar(budget, 30);

    /* Execute Recrypt */
    RecryptState* state = gentry_recrypt_init(kp, kp, ct);
    assert(state);
    int recrypt_ret = gentry_recrypt_execute(state, scheme, &bp);
    printf("\nRecrypt execution: %s\n", (recrypt_ret == 0) ? "success ✓" : "failed ✗");

    SHECiphertext* refreshed = gentry_recrypt_get_output(state);
    if (refreshed) {
        printf("\nAfter bootstrapping:\n");
        printf("  noise: %.2f (was %.2f)\n", refreshed->noise, ct->noise);
        printf("  depth_left: %d (was %d)\n",
               refreshed->depth_left, ct->depth_left);

        /* Verify: the refreshed ciphertext should still decrypt correctly */
        int dec_before = she_decrypt(scheme, kp->sk, ct);
        int dec_after  = she_decrypt(scheme, kp->sk, refreshed);
        printf("\n  Decryption: before=%d after=%d (both should be %d) %s\n",
               dec_before, dec_after, message,
               (dec_before == message && dec_after == message) ? "✓" : "✗");
    }

    /* Replenish budget */
    noise_budget_replenish(budget, params.noise_fresh);
    printf("\nAfter bootstrapping budget replenish: ");
    noise_budget_print_bar(budget, 30);

    printf("\n══════════════════════════════════════════════\n");
    printf("  Gentry's Bootstrapping Theorem (simplified):\n");
    printf("  If ε is bootstrapable, then ε is fully\n");
    printf("  homomorphic — circuits of ANY depth can be\n");
    printf("  evaluated via periodic noise refresh.\n");
    printf("══════════════════════════════════════════════\n");

    /* Cleanup */
    gentry_recrypt_free(state);
    she_ct_free(ct);
    noise_budget_free(budget);
    she_keypair_free(kp);
    she_free(scheme);

    printf("\n✅ Example complete.\n");
    return 0;
}
