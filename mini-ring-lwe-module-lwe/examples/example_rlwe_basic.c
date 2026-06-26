/**
 * example_rlwe_basic.c - Basic Ring-LWE Encryption Demo
 *
 * Demonstrates:
 *   1. Parameter selection
 *   2. Key generation
 *   3. Encryption of a message
 *   4. Decryption and verification
 *   5. Noise measurement
 *
 * This example shows the complete RLWE public-key encryption
 * lifecycle with the LPR'13 scheme.
 *
 * Knowledge coverage: L5, L7
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include "rlwe.h"
#include "polynomial.h"

int main(void) {
    printf("=== Ring-LWE Basic Encryption Demo ===\n\n");

    /* Step 1: Select parameters */
    printf("[1] Selecting RLWE parameters (128-bit security)...\n");
    const RLWEParams *params = rlwe_params_get_recommended(RLWE_SEC_128);
    if (!params) {
        printf("ERROR: Failed to get parameters\n");
        return 1;
    }
    printf("    n = %zu, q = %llu, sigma = %.2f\n",
           (unsigned long long)params->n,
           (unsigned long long)params->q,
           params->sigma);

    /* Step 2: Generate key pair */
    printf("[2] Generating key pair...\n");
    RLWE_SecretKey sk;
    RLWE_PublicKey pk;
    memset(&sk, 0, sizeof(sk));
    memset(&pk, 0, sizeof(pk));

    if (rlwe_keygen(&sk, &pk, params) != 0) {
        printf("ERROR: Key generation failed\n");
        return 1;
    }
    printf("    Secret key: polynomial s (degree %zu, inf-norm <= %llu)\n",
           (unsigned long long)sk.s->degree,
           (unsigned long long)poly_inf_norm(sk.s));
    printf("    Public key: (a, b) with b = a*s + e\n");

    /* Step 3: Prepare and encrypt a message */
    printf("[3] Encrypting message...\n");
    const char *text_msg = "Hi RLWE!";
    uint8_t message[16] = {0};
    size_t msg_bits = strlen(text_msg) * 8;
    if (msg_bits > 128) msg_bits = 64;  /* limit to 64 bits */
    memcpy(message, text_msg, strlen(text_msg));

    printf("    Message: \"%s\" (%zu bits)\n", text_msg, msg_bits);

    RLWE_Ciphertext ct;
    memset(&ct, 0, sizeof(ct));
    if (rlwe_encrypt(&ct, &pk, message, msg_bits) != 0) {
        printf("ERROR: Encryption failed\n");
        rlwe_sk_free(&sk); rlwe_pk_free(&pk);
        return 1;
    }
    printf("    Ciphertext: (c0, c1) each degree %zu\n",
           (unsigned long long)ct.c0->degree);

    /* Step 4: Decrypt */
    printf("[4] Decrypting...\n");
    uint8_t decrypted[16] = {0};
    if (rlwe_decrypt(decrypted, &sk, &ct) != 0) {
        printf("ERROR: Decryption failed\n");
        rlwe_sk_free(&sk); rlwe_pk_free(&pk); rlwe_ct_free(&ct);
        return 1;
    }

    /* Compare */
    int correct = 1;
    for (size_t i = 0; i < (msg_bits + 7) / 8 && i < 16; i++) {
        if (message[i] != decrypted[i]) {
            correct = 0;
            break;
        }
    }
    printf("    Decryption %s\n", correct ? "SUCCESSFUL" : "FAILED");

    /* Step 5: Noise analysis */
    printf("[5] Noise analysis...\n");
    uint64_t noise = rlwe_noise_estimate(&ct, &sk);
    printf("    Estimated noise inf-norm: %llu\n", (unsigned long long)noise);
    printf("    Noise bound for decryption: q/4 = %llu\n",
           (unsigned long long)(params->q / 4));
    printf("    Ciphertext at limit: %s\n",
           rlwe_ct_at_limit(&ct, &sk) ? "YES" : "NO");

    /* Cleanup */
    rlwe_sk_free(&sk);
    rlwe_pk_free(&pk);
    rlwe_ct_free(&ct);

    printf("\n=== Demo Complete ===\n");
    return correct ? 0 : 1;
}
