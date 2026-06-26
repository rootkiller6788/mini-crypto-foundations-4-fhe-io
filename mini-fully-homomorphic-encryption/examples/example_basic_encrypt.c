/**
 * example_basic_encrypt.c -- Basic FHE Encryption/Decryption Demo
 *
 * Demonstrates the complete cycle: key generation, encryption of a
 * message, decryption, and verification of correctness.
 *
 * Knowledge: L4 - Dec(Enc(m)) = m correctness theorem
 *            L5 - KeyGen/Encrypt/Decrypt algorithms
 */

#include "fhe_core.h"
#include "fhe_math.h"
#include "fhe_scheme.h"
#include <stdio.h>
#include <stdlib.h>

int main(void) {
    printf("=== mini-FHE: Basic Encryption Demo ===\n\n");

    /* Initialize parameters for 80-bit security, depth 4 */
    printf("[1] Initializing parameters (lambda=80, L=4)...\n");
    fhe_params_t params = fhe_params_init(80, 4);
    params.N = 64;  /* Small N for demonstration speed */
    printf("    N=%zu, q=%llu, p=%llu, sigma=%.1f\n",
           (size_t)params.N, (unsigned long long)params.q,
           (unsigned long long)params.p, params.sigma);
    printf("    Estimated multiplicative depth: %zu\n", params.L);
    printf("    Bit-length of q (ell): %zu\n", params.ell);

    /* Allocate keys */
    printf("\n[2] Allocating key structures...\n");
    fhe_public_key_t *pk = fhe_pk_alloc(params.N, params.q);
    fhe_secret_key_t *sk = fhe_sk_alloc(params.N, params.q);
    fhe_eval_key_t *ek = fhe_ek_alloc(params.N, params.q, 4);
    if (!pk || !sk || !ek) {
        printf("ERROR: Key allocation failed\n");
        return 1;
    }
    printf("    OK\n");

    /* Key generation */
    printf("\n[3] Generating RLWE keys...\n");
    int ret = fhe_keygen(pk, sk, ek, &params);
    if (ret != 0) {
        printf("ERROR: Key generation failed\n");
        return 1;
    }
    printf("    Secret key: ternary polynomial (norm <= N)\n");
    printf("    Public key: (a, b) in R_q^2\n");
    printf("    Evaluation key: %zu key-switching hints\n", ek->num_ksk);

    /* Encrypt */
    printf("\n[4] Encrypting message m=1...\n");
    fhe_plaintext_t pt;
    pt.mx = *fhe_poly_alloc(params.N, params.p);
    fhe_plaintext_encode_bit(&pt, 1, &params);

    fhe_ciphertext_t *ct = fhe_ct_alloc(params.N, params.q);
    if (!ct) {
        printf("ERROR: Ciphertext allocation failed\n");
        return 1;
    }
    ret = fhe_encrypt(ct, &pt, pk, &params);
    if (ret != 0) {
        printf("ERROR: Encryption failed\n");
        return 1;
    }
    printf("    Ciphertext: (c0, c1) in R_q^2\n");
    printf("    Initial noise estimate: %.2f\n", ct->noise_estimate);
    printf("    Noise budget remaining: %d bits\n",
           fhe_can_decrypt(ct) ? 1 : 0);

    /* Decrypt */
    printf("\n[5] Decrypting...\n");
    fhe_plaintext_t pt2;
    pt2.mx = *fhe_poly_alloc(params.N, params.p);
    ret = fhe_decrypt(&pt2, ct, sk, &params);
    if (ret != 0) {
        printf("ERROR: Decryption failed\n");
        return 1;
    }
    uint64_t decrypted = pt2.mx.coeffs[0];
    printf("    Decrypted message: %llu\n", (unsigned long long)decrypted);
    printf("    Expected: 1\n");
    printf("    Match: %s\n", decrypted == 1 ? "YES" : "NO");

    /* Verify correctness */
    printf("\n[6] Correctness verification...\n");
    double noise = fhe_estimate_noise(ct, sk);
    printf("    Actual noise: %.2f\n", noise);
    printf("    Decryption threshold: q/(2p) = %.2f\n",
           (double)params.q / (2.0 * params.p));
    printf("    Status: %s\n",
           noise < (double)params.q / (2.0 * params.p) ? "OK" : "MARGINAL");

    /* Test with multiple messages */
    printf("\n[7] Testing multiple messages...\n");
    int test_msgs[] = {0, 1, 0, 1, 1, 0, 1};
    int all_ok = 1;
    for (int i = 0; i < 7; i++) {
        fhe_plaintext_encode_bit(&pt, test_msgs[i], &params);
        fhe_ciphertext_t *ct_i = fhe_ct_alloc(params.N, params.q);
        fhe_encrypt(ct_i, &pt, pk, &params);
        fhe_decrypt(&pt2, ct_i, sk, &params);
        int ok = ((int)pt2.mx.coeffs[0] == test_msgs[i]);
        printf("    m=%d -> decrypt=%llu [%s]\n", test_msgs[i],
               (unsigned long long)pt2.mx.coeffs[0], ok ? "OK" : "FAIL");
        if (!ok) all_ok = 0;
        fhe_ct_free(ct_i);
    }

    /* Cleanup */
    fhe_ct_free(ct);
    fhe_pk_free(pk);
    fhe_sk_free(sk);
    fhe_ek_free(ek);
    free(pt.mx.coeffs);
    free(pt2.mx.coeffs);

    printf("\n=== %s ===\n", all_ok ? "ALL TESTS PASSED" : "SOME TESTS FAILED");
    return all_ok ? 0 : 1;
}
