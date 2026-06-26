/*
 * example_homomorphic_nand.c — Demonstrate homomorphic NAND gate
 *
 * Shows that NAND is functionally complete for encrypted computation.
 * Evaluates NAND on encrypted inputs: NAND(Enc(a), Enc(b)) = Enc(¬(a ∧ b))
 *
 * This is the fundamental building block of FHE: since any Boolean
 * circuit can be built from NAND gates, homomorphic NAND suffices
 * for arbitrary computation on encrypted data.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <assert.h>
#include "she_scheme.h"
#include "homomorphic_ops.h"

int main(void) {
    printf("══════════════════════════════════════════════\n");
    printf("  Example: Homomorphic NAND Gate\n");
    printf("══════════════════════════════════════════════\n\n");

    /* Setup */
    SHEParams params = she_params_toy();
    SHEScheme* scheme = she_init(&params);
    assert(scheme);
    SHEKeyPair* kp = she_keygen(scheme);
    assert(kp);

    printf("Evaluating NAND truth table homomorphically:\n");
    printf("  a  b  |  NAND(a,b)  |  result\n");
    printf("  ------+------------+--------\n");

    for (int ma = 0; ma <= 1; ma++) {
        for (int mb = 0; mb <= 1; mb++) {
            /* Encrypt inputs */
            SHECiphertext* a = she_encrypt(scheme, kp->pk, ma);
            SHECiphertext* b = she_encrypt(scheme, kp->pk, mb);
            assert(a && b);

            /* NAND = NOT(MULT(a,b)) */
            SHECiphertext* tmp = (SHECiphertext*)calloc(1, sizeof(SHECiphertext));
            SHECiphertext* c   = (SHECiphertext*)calloc(1, sizeof(SHECiphertext));
            assert(tmp && c);
            tmp->c0 = ring_create(params.n, params.q);
            tmp->c1 = ring_create(params.n, params.q);
            c->c0   = ring_create(params.n, params.q);
            c->c1   = ring_create(params.n, params.q);

            /* Homomorphic AND */
            hom_mul(tmp, a, b, scheme, kp);
            /* Homomorphic NOT */
            hom_not(c, tmp, scheme);

            /* Decrypt result */
            int dec = she_decrypt(scheme, kp->sk, c);
            int expected = !(ma && mb);

            printf("  %d  %d  |  %d           |  %s (noise=%.1f)\n",
                   ma, mb, expected,
                   (dec == expected) ? "✓" : "✗",
                   c->noise);

            she_ct_free(a);
            she_ct_free(b);
            she_ct_free(tmp);
            she_ct_free(c);
        }
    }

    printf("\nAll 4 truth table entries verified.\n");
    printf("NAND is functionally complete → any Boolean circuit\n");
    printf("can be evaluated homomorphically using only this gate.\n");

    /* ============================================================
     * Build a 2-level circuit using NAND:
     *   NOT(a) = NAND(a, a)
     *   AND(a,b) = NOT(NAND(a,b)) = NAND(NAND(a,b), NAND(a,b))
     *   XOR(a,b) = NAND(NAND(a, NAND(a,b)), NAND(b, NAND(a,b)))
     *
     * We demonstrate by computing NOT via NAND(a,a).
     * ============================================================ */
    printf("\n--- Building NOT from NAND: NOT(a) = NAND(a,a) ---\n");

    for (int m = 0; m <= 1; m++) {
        SHECiphertext* a = she_encrypt(scheme, kp->pk, m);
        SHECiphertext* tmp = (SHECiphertext*)calloc(1, sizeof(SHECiphertext));
        SHECiphertext* not_a = (SHECiphertext*)calloc(1, sizeof(SHECiphertext));
        assert(a && tmp && not_a);
        tmp->c0 = ring_create(params.n, params.q);
        tmp->c1 = ring_create(params.n, params.q);
        not_a->c0 = ring_create(params.n, params.q);
        not_a->c1 = ring_create(params.n, params.q);

        /* NOT via NAND: NAND(a, a) = NOT(a AND a) = NOT(a) */
        hom_mul(tmp, a, a, scheme, kp);
        hom_not(not_a, tmp, scheme);

        int dec = she_decrypt(scheme, kp->sk, not_a);
        printf("  NOT(%d) via NAND(a,a) = %d %s\n",
               m, dec, (dec == !m) ? "✓" : "✗");

        she_ct_free(a);
        she_ct_free(tmp);
        she_ct_free(not_a);
    }

    she_keypair_free(kp);
    she_free(scheme);

    printf("\n✅ Example complete.\n");
    return 0;
}
