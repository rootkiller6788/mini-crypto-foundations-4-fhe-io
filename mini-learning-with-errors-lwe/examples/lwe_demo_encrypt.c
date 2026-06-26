/**
 * lwe_demo_encrypt.c - Regev's PKE encryption scheme demonstration
 *
 * End-to-end demonstration of LWE-based public-key encryption:
 * key generation, bit encryption, decryption, homomorphic operations,
 * and multi-bit message encryption.
 *
 * This is a canonical L6 example: encryption as a computational problem
 * whose security reduces to the LWE hardness assumption.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>
#include "lwe_core.h"
#include "lwe_distributions.h"
#include "lwe_encryption.h"

int main(void) {
    printf("=== Regev PKE from LWE ===\n\n");

    /* Setup parameters with adequate noise budget */
    LWE_Params params = lwe_params_create(128, 1048573, 512, 0.002, 4.0);
    printf("Parameters: n=%zu, q=%lu, m=%zu\n",
           params.n, (unsigned long)params.q, params.m);
    printf("Noise budget: fresh=%zu, max depth=%zu\n",
           (size_t)lwe_noise_bound_fresh(&params),
           lwe_max_add_depth(&params));

    /* PRNG and Gaussian parameters */
    LWE_PRNG rng;
    lwe_prng_seed(&rng, 0xDEADBEEF);
    DiscreteGaussianParams dg = dg_params_create(3.0, 6.0, 0);

    /* Key generation */
    printf("\n--- Key Generation ---\n");
    LWE_KeyPair kp;
    if (lwe_keygen(&kp, &params, &rng, &dg) != 0) {
        printf("Key generation failed!\n");
        return 1;
    }
    printf("Public key: A(%zux%zu), b(%zu)\n",
           kp.pk.A.rows, kp.pk.A.cols, kp.pk.b.dim);
    printf("Secret key: s(%zu)\n", kp.sk.n);

    /* Encrypt a single bit */
    printf("\n--- Single Bit Encryption ---\n");
    for (int bit = 0; bit <= 1; bit++) {
        LWE_Ciphertext ct = lwe_ciphertext_alloc(params.n, params.q);
        if (lwe_encrypt_bit(&ct, &kp.pk, bit, &rng) != 0) {
            printf("Encrypt(%d) failed!\n", bit);
            lwe_ciphertext_free(&ct);
            continue;
        }
        int dec = lwe_decrypt_bit(&ct, &kp.sk);
        double noise = lwe_ciphertext_noise(&ct, &kp.sk);
        printf("  Enc(%d): c1[0..3]=[%ld,%ld,%ld,%ld], c2=%ld\n",
               bit,
               (long)ct.c1[0], (long)ct.c1[1],
               (long)ct.c1[2], (long)ct.c1[3],
               (long)ct.c2);
        printf("  Dec: %d, noise=%.1f, correct=%s\n",
               dec, noise, (dec == bit) ? "YES" : "NO");
        lwe_ciphertext_free(&ct);
    }

    /* Homomorphic XOR */
    printf("\n--- Homomorphic XOR (0 XOR 1 = 1) ---\n");
    LWE_Ciphertext ct0 = lwe_ciphertext_alloc(params.n, params.q);
    LWE_Ciphertext ct1 = lwe_ciphertext_alloc(params.n, params.q);
    LWE_Ciphertext ct_xor = lwe_ciphertext_alloc(params.n, params.q);

    lwe_encrypt_bit(&ct0, &kp.pk, 0, &rng);
    lwe_encrypt_bit(&ct1, &kp.pk, 1, &rng);
    lwe_homomorphic_add(&ct_xor, &ct0, &ct1);

    int dec_xor = lwe_decrypt_bit(&ct_xor, &kp.sk);
    double noise_xor = lwe_ciphertext_noise(&ct_xor, &kp.sk);
    printf("  0 XOR 1 = %d (noise=%.1f, correct=%s)\n",
           dec_xor, noise_xor, (dec_xor == 1) ? "YES" : "NO");

    lwe_ciphertext_free(&ct0);
    lwe_ciphertext_free(&ct1);
    lwe_ciphertext_free(&ct_xor);

    /* Multi-bit message encryption */
    printf("\n--- 16-bit Message Encryption ---\n");
    LWE_MultiCiphertext mct = lwe_multict_alloc(16, &params);
    if (mct.k == 16) {
        uint64_t original = 0xCAFE;
        lwe_encrypt_message(&mct, &kp.pk, original, &rng);
        uint64_t decrypted = lwe_decrypt_message(&mct, &kp.sk);
        printf("  Original:  0x%04llX\n", (unsigned long long)original);
        printf("  Decrypted: 0x%04llX\n", (unsigned long long)decrypted);
        printf("  Correct:   %s\n", (original == decrypted) ? "YES" : "NO");
        lwe_multict_free(&mct);
    }

    /* Noise accumulation demo */
    printf("\n--- Noise Accumulation under 5 XORs ---\n");
    LWE_Ciphertext ct_acc = lwe_ciphertext_alloc(params.n, params.q);
    LWE_Ciphertext ct_tmp = lwe_ciphertext_alloc(params.n, params.q);
    lwe_encrypt_bit(&ct_acc, &kp.pk, 0, &rng);

    for (int i = 0; i < 5; i++) {
        lwe_encrypt_bit(&ct_tmp, &kp.pk, i % 2, &rng);
        LWE_Ciphertext ct_new = lwe_ciphertext_alloc(params.n, params.q);
        lwe_homomorphic_add(&ct_new, &ct_acc, &ct_tmp);
        lwe_ciphertext_free(&ct_acc);
        ct_acc = ct_new;
        double n = lwe_ciphertext_noise(&ct_acc, &kp.sk);
        printf("  After %d additions: noise=%.1f, ceiling=%.1f\n",
               i+1, n, (double)params.q / 4.0);
    }
    lwe_ciphertext_free(&ct_acc);
    lwe_ciphertext_free(&ct_tmp);

    /* Cleanup */
    lwe_keypair_free(&kp);
    printf("\n=== PKE Demo Complete ===\n");
    return 0;
}
