/*
 * example_basic_encrypt.c — Basic SHE encryption/decryption demo
 *
 * Demonstrates the fundamental FHE operation:
 * encrypt → decrypt → verify correctness.
 *
 * This is the simplest possible FHE example.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>
#include <assert.h>
#include "she_scheme.h"
#include "noise_model.h"

int main(void) {
    printf("══════════════════════════════════════════════\n");
    printf("  Example: Basic SHE Encryption & Decryption\n");
    printf("══════════════════════════════════════════════\n\n");

    /* Initialize scheme with toy parameters */
    SHEParams params = she_params_toy();
    she_params_print(&params);
    printf("\n");

    SHEScheme* scheme = she_init(&params);
    assert(scheme);

    /* Generate keys */
    SHEKeyPair* kp = she_keygen(scheme);
    assert(kp);
    printf("Key generation complete. Secret key length: %d coefficients\n",
           params.n);

    /* Encrypt individual bits */
    printf("\nEncrypting bits 0 and 1:\n");
    for (int m = 0; m <= 1; m++) {
        SHECiphertext* ct = she_encrypt(scheme, kp->pk, m);
        assert(ct);
        int dec = she_decrypt(scheme, kp->sk, ct);
        printf("  Enc(%d) → noise=%.2f → Dec=%d %s\n",
               m, ct->noise, dec, (dec == m) ? "✓" : "✗");
        she_ct_free(ct);
    }

    /* Encrypt a message bit-by-bit */
    printf("\nEncrypting multi-bit message '10110':\n");
    int msg[] = {1, 0, 1, 1, 0};
    int nbits = 5;
    SHECiphertext** cts = she_encrypt_bits(scheme, kp->pk, msg, nbits);
    assert(cts);
    int* decs = she_decrypt_bits(scheme, kp->sk, cts, nbits);
    assert(decs);
    printf("  Original: ");
    for (int i = 0; i < nbits; i++) printf("%d", msg[i]);
    printf("\n  Decrypted: ");
    for (int i = 0; i < nbits; i++) printf("%d", decs[i]);
    printf("\n  Match: %s\n",
           memcmp(msg, decs, nbits * sizeof(int)) == 0 ? "✓" : "✗");

    /* Noise budget analysis */
    NoiseBudget* budget = noise_budget_create(&params);
    printf("\nNoise budget: %s\n", "");
    noise_budget_print_bar(budget, 40);

    /* Cleanup */
    noise_budget_free(budget);
    for (int i = 0; i < nbits; i++) she_ct_free(cts[i]);
    free(cts);
    free(decs);
    she_keypair_free(kp);
    she_free(scheme);

    printf("\n✅ Example complete.\n");
    return 0;
}
