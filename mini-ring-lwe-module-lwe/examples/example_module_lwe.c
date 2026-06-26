/**
 * example_module_lwe.c - Module-LWE Encryption Demo
 *
 * Demonstrates Module-LWE with Kyber-style parameters.
 * Shows the added dimension of module rank k:
 *   - Secret key is a vector of k polynomials
 *   - Public key is a k x k matrix plus vector
 *   - Ciphertext is a vector u (k entries) + scalar v
 *
 * Knowledge coverage: L5, L7
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include "module_lwe.h"
#include "polynomial.h"

int main(void) {
    printf("=== Module-LWE Encryption Demo ===\n\n");

    /* Step 1: Use Kyber-512 parameters (k=2, n=256) */
    printf("[1] Selecting Kyber-512 parameters...\n");
    const MLWEParams *params = mlwe_params_kyber(RLWE_SEC_128);
    if (!params) {
        printf("ERROR: Failed to get MLWE parameters\n");
        return 1;
    }
    printf("    k = %zu, n = %zu, q = %llu, eta = %zu\n",
           (unsigned long long)params->k,
           (unsigned long long)params->n,
           (unsigned long long)params->q,
           (unsigned long long)params->eta);

    /* Step 2: Generate key pair */
    printf("[2] Generating MLWE key pair...\n");
    MLWE_SecretKey sk;
    MLWE_PublicKey pk;
    memset(&sk, 0, sizeof(sk));
    memset(&pk, 0, sizeof(pk));

    if (mlwe_keygen(&sk, &pk, params) != 0) {
        printf("ERROR: Key generation failed\n");
        return 1;
    }
    printf("    Secret key: vector s in R_q^%zu\n", params->k);
    printf("    Public key: %zux%zu matrix A + vector t\n",
           params->k, params->k);

    /* Step 3: Encrypt short message */
    printf("[3] Encrypting message...\n");
    uint8_t message[4] = {0xAA, 0x55, 0x00, 0x00};
    size_t msg_bits = 16;  /* 16 bits */

    MLWE_Ciphertext ct;
    memset(&ct, 0, sizeof(ct));
    if (mlwe_encrypt(&ct, &pk, message, msg_bits) != 0) {
        printf("ERROR: Encryption failed\n");
        mlwe_sk_free(&sk); mlwe_pk_free(&pk);
        return 1;
    }
    printf("    Ciphertext: u (vector of %zu polynomials) + v (scalar)\n",
           params->k);

    /* Step 4: Decrypt */
    printf("[4] Decrypting...\n");
    uint8_t decrypted[4] = {0};
    if (mlwe_decrypt(decrypted, &sk, &ct) != 0) {
        printf("ERROR: Decryption failed\n");
        mlwe_sk_free(&sk); mlwe_pk_free(&pk); mlwe_ct_free(&ct);
        return 1;
    }

    int correct = 1;
    for (size_t i = 0; i < (msg_bits + 7) / 8; i++) {
        if (message[i] != decrypted[i]) correct = 0;
    }
    printf("    Decryption %s\n", correct ? "SUCCESSFUL" : "FAILED");

    /* Step 5: Estimate security */
    printf("[5] Security estimation...\n");
    int sec_bits = mlwe_estimate_security(params);
    printf("    Estimated bit security: %d bits\n", sec_bits);

    /* Step 6: Noise capacity */
    printf("[6] Homomorphic capacity...\n");
    size_t cap = mlwe_additive_capacity(params);
    printf("    Estimated additive capacity: %zu additions\n", cap);

    mlwe_sk_free(&sk);
    mlwe_pk_free(&pk);
    mlwe_ct_free(&ct);

    printf("\n=== Demo Complete ===\n");
    return correct ? 0 : 1;
}
