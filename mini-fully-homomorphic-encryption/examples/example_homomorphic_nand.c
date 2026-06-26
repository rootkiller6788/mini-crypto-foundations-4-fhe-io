/**
 * example_homomorphic_nand.c -- Homomorphic NAND Gate Demo
 *
 * Demonstrates homomorphic computation of a NAND gate on encrypted data.
 * Since NAND is functionally complete, any boolean circuit can be built
 * from NAND gates. This example shows the fundamental building block.
 *
 * Knowledge: L5 - GSW Homomorphic NAND algorithm
 *            L6 - NAND gate functional completeness (canonical problem)
 */

#include "fhe_core.h"
#include "fhe_scheme.h"
#include <stdio.h>
#include <stdlib.h>

int main(void) {
    printf("=== Homomorphic NAND Gate Demo ===\n\n");

    /* Setup */
    fhe_params_t params = fhe_params_init(80, 4);
    params.N = 64;
    printf("Parameters: N=%zu, q=%llu, p=%llu\n",
           (size_t)params.N, (unsigned long long)params.q,
           (unsigned long long)params.p);

    /* Generate keys */
    fhe_public_key_t *pk = fhe_pk_alloc(params.N, params.q);
    fhe_secret_key_t *sk = fhe_sk_alloc(params.N, params.q);
    fhe_eval_key_t *ek = fhe_ek_alloc(params.N, params.q, 4);
    if (!pk || !sk || !ek) { printf("Key alloc failed\n"); return 1; }
    fhe_keygen(pk, sk, ek, &params);
    printf("Keys generated.\n\n");

    /* Demonstrate NAND truth table via homomorphic computation */
    printf("NAND Truth Table (homomorphically computed):\n");
    printf("  A  B  |  NAND(A,B)  |  Expected\n");
    printf(" ------ | ----------- | ---------\n");

    fhe_plaintext_t pt;
    pt.mx = *fhe_poly_alloc(params.N, params.p);

    int inputs[4][2] = {{0,0}, {0,1}, {1,0}, {1,1}};

    for (int t = 0; t < 4; t++) {
        int a = inputs[t][0];
        int b = inputs[t][1];

        /* Encrypt a */
        fhe_gsw_ct_t *ca = fhe_gsw_ct_alloc(params.N, params.q);
        fhe_plaintext_encode_bit(&pt, a, &params);
        fhe_gsw_encrypt(ca, &pt, pk, &params);

        /* Encrypt b */
        fhe_gsw_ct_t *cb = fhe_gsw_ct_alloc(params.N, params.q);
        fhe_plaintext_encode_bit(&pt, b, &params);
        fhe_gsw_encrypt(cb, &pt, pk, &params);

        /* Homomorphic NAND */
        fhe_gsw_ct_t *cnand = fhe_gsw_ct_alloc(params.N, params.q);
        fhe_gsw_nand(cnand, ca, cb, &params);

        /* Also compute using add and mult for demonstration */
        fhe_gsw_ct_t *cadd = fhe_gsw_ct_alloc(params.N, params.q);
        fhe_gsw_add(cadd, ca, cb, &params);

        /* Decrypt results */
        fhe_plaintext_t res;
        res.mx = *fhe_poly_alloc(params.N, params.p);
        fhe_gsw_decrypt(&res, cnand, sk, &params);
        int nand_val = fhe_plaintext_decode_bit(&res, &params);

        int expected = !(a && b) ? 1 : 0;

        printf("   %d  %d  |      %d       |     %d       %s\n",
               a, b, nand_val, expected,
               nand_val == expected ? "OK" : "FAIL");

        fhe_gsw_ct_free(ca); fhe_gsw_ct_free(cb);
        fhe_gsw_ct_free(cnand); fhe_gsw_ct_free(cadd);
        free(res.mx.coeffs);
    }

    printf("\n--- Building a Circuit from NAND Gates ---\n\n");

    /* Build XOR(a,b) using NAND gates:
     * XOR(a,b) = NAND(NAND(a,NAND(a,b)), NAND(b,NAND(a,b)))
     * 4 NAND gates total.
     */
    printf("XOR via NAND gates (homomorphically):\n");
    printf("  A  B  |  XOR(A,B)  |  Expected\n");

    for (int t = 0; t < 4; t++) {
        int a = inputs[t][0];
        int b = inputs[t][1];

        fhe_gsw_ct_t *ca = fhe_gsw_ct_alloc(params.N, params.q);
        fhe_gsw_ct_t *cb = fhe_gsw_ct_alloc(params.N, params.q);
        fhe_plaintext_encode_bit(&pt, a, &params);
        fhe_gsw_encrypt(ca, &pt, pk, &params);
        fhe_plaintext_encode_bit(&pt, b, &params);
        fhe_gsw_encrypt(cb, &pt, pk, &params);

        /* nand1 = NAND(a, b) */
        fhe_gsw_ct_t *n1 = fhe_gsw_ct_alloc(params.N, params.q);
        fhe_gsw_nand(n1, ca, cb, &params);

        /* nand2 = NAND(a, nand1) */
        fhe_gsw_ct_t *n2 = fhe_gsw_ct_alloc(params.N, params.q);
        fhe_gsw_nand(n2, ca, n1, &params);

        /* nand3 = NAND(b, nand1) */
        fhe_gsw_ct_t *n3 = fhe_gsw_ct_alloc(params.N, params.q);
        fhe_gsw_nand(n3, cb, n1, &params);

        /* xor = NAND(nand2, nand3) */
        fhe_gsw_ct_t *nxor = fhe_gsw_ct_alloc(params.N, params.q);
        fhe_gsw_nand(nxor, n2, n3, &params);

        fhe_plaintext_t res;
        res.mx = *fhe_poly_alloc(params.N, params.p);
        fhe_gsw_decrypt(&res, nxor, sk, &params);
        int xor_val = fhe_plaintext_decode_bit(&res, &params);
        int expected = a ^ b;

        printf("   %d  %d  |      %d       |     %d       %s\n",
               a, b, xor_val, expected,
               xor_val == expected ? "OK" : "FAIL");

        fhe_gsw_ct_free(ca); fhe_gsw_ct_free(cb);
        fhe_gsw_ct_free(n1); fhe_gsw_ct_free(n2);
        fhe_gsw_ct_free(n3); fhe_gsw_ct_free(nxor);
        free(res.mx.coeffs);
    }

    /* Cleanup */
    fhe_pk_free(pk); fhe_sk_free(sk); fhe_ek_free(ek);
    free(pt.mx.coeffs);

    printf("\n=== Homomorphic NAND Demo Complete ===\n");
    return 0;
}
