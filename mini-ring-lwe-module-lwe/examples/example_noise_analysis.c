/**
 * example_noise_analysis.c - RLWE Noise Growth Analysis
 *
 * Demonstrates how noise grows under homomorphic operations
 * and validates the correctness bound q/4.
 *
 * The experiment:
 *   1. Generate RLWE key pair
 *   2. Encrypt a message
 *   3. Repeatedly add ciphertexts homomorphically
 *   4. Track noise growth until decryption fails
 *
 * Theorem (Noise Growth, LPR'13):
 *   After t homomorphic additions, noise = sum_{i=1}^{t} e_i
 *   Expected inf-norm grows as O(sqrt(t)) for Gaussian noise.
 *
 * Knowledge coverage: L4, L7, L8
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include "rlwe.h"
#include "polynomial.h"

int main(void) {
    printf("=== RLWE Noise Growth Analysis ===\n\n");

    /* Use small parameters for quick demonstration */
    const RLWEParams *params = rlwe_params_get_recommended(RLWE_SEC_128);
    printf("Parameters: n=%zu, q=%llu, sigma=%.2f\n",
           (unsigned long long)params->n,
           (unsigned long long)params->q,
           params->sigma);
    printf("Decryption bound: q/4 = %llu\n\n",
           (unsigned long long)(params->q / 4));

    /* Generate key pair */
    RLWE_SecretKey sk;
    RLWE_PublicKey pk;
    memset(&sk, 0, sizeof(sk));
    memset(&pk, 0, sizeof(pk));
    if (rlwe_keygen(&sk, &pk, params) != 0) {
        printf("ERROR: Key generation failed\n");
        return 1;
    }

    /* Encrypt a simple message */
    uint8_t msg[1] = {0x01};
    RLWE_Ciphertext ct;
    memset(&ct, 0, sizeof(ct));
    if (rlwe_encrypt(&ct, &pk, msg, 1) != 0) {
        printf("ERROR: Encryption failed\n");
        rlwe_sk_free(&sk); rlwe_pk_free(&pk);
        return 1;
    }

    printf("Initial noise: %llu\n",
           (unsigned long long)rlwe_noise_estimate(&ct, &sk));
    printf("\nHomomorphic addition chain:\n");
    printf("  Additions | Noise | Status\n");
    printf("  ----------|-------|--------\n");

    RLWE_Ciphertext ct_accum;
    memset(&ct_accum, 0, sizeof(ct_accum));

    /* Initialize accumulator with first ciphertext */
    ct_accum.c0 = poly_clone(ct.c0);
    ct_accum.c1 = poly_clone(ct.c1);
    ct_accum.message_bits = ct.message_bits;
    ct_accum.params = ct.params;

    uint64_t q4 = params->q / 4;
    int max_adds = 20;

    for (int t = 0; t <= max_adds; t++) {
        uint64_t noise = rlwe_noise_estimate(&ct_accum, &sk);
        const char *status = (noise > q4) ? "DECRYPTION FAILS" :
                             (noise > q4 / 2) ? "WARNING" : "OK";

        printf("  %9d | %5llu | %s\n", t,
               (unsigned long long)noise, status);

        if (noise > q4) break;

        /* Add one more ciphertext */
        if (t < max_adds) {
            RLWE_Ciphertext ct_new;
            memset(&ct_new, 0, sizeof(ct_new));
            rlwe_encrypt(&ct_new, &pk, msg, 1);

            RLWE_Ciphertext ct_temp;
            memset(&ct_temp, 0, sizeof(ct_temp));
            rlwe_hom_add(&ct_temp, &ct_accum, &ct_new);

            /* Replace accumulator */
            rlwe_ct_free(&ct_accum);
            memcpy(&ct_accum, &ct_temp, sizeof(ct_temp));

            rlwe_ct_free(&ct_new);
        }
    }

    printf("\nNoise growth demonstrates the fundamental limitation\n");
    printf("of pure additive homomorphic encryption: noise accumulates\n");
    printf("linearly (Gaussian) or faster (arbitrary distributions),\n");
    printf("eventually exceeding q/4 and causing decryption errors.\n\n");
    printf("This motivates: (1) bootstrapping for FHE, (2) noise-aware\n");
    printf("circuit design, (3) modulus-switching in BGV/BFV schemes.\n");

    rlwe_sk_free(&sk);
    rlwe_pk_free(&pk);
    rlwe_ct_free(&ct);
    rlwe_ct_free(&ct_accum);

    printf("\n=== Analysis Complete ===\n");
    return 0;
}
