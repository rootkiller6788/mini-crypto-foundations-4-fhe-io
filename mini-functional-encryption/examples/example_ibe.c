
#include "fe_ibe.h"
#include <stdio.h>
#include <string.h>

/*
 * Example: Identity-Based Encryption — Encrypted Email
 *
 * Demonstrates the full Boneh-Franklin IBE workflow:
 *   1. PKG publishes mpk (public parameters)
 *   2. Alice requests her secret key for "alice@example.com"
 *   3. Bob encrypts a message to "alice@example.com" using mpk
 *   4. Alice decrypts using her secret key
 *
 * This solves the "key distribution problem" of traditional PKI:
 * Bob does not need Alice's certificate — just her email address.
 *
 * Reference: Boneh & Franklin, Crypto 2001, Section 6
 */

static void print_hex(const char *label, const uint8_t *data, size_t len) {
    printf("%s: ", label);
    for (size_t i = 0; i < len && i < 32; i++)
        printf("%02x", data[i]);
    printf("\n");
}

int main(void) {
    printf("=== IBE Encrypted Email Example ===\n\n");

    /* Phase 1: PKG Setup */
    printf("--- Phase 1: PKG Setup ---\n");
    fe_ibe_params_t params;
    fe_status_t rc = fe_ibe_setup(128, &params);
    printf("Setup status: %s\n", fe_status_string(rc));
    print_hex("mpk (public params)", params.mpk.public_params, 16);

    /* Phase 2: Alice registers and gets her secret key */
    printf("\n--- Phase 2: Key Extraction ---\n");
    fe_ibe_id_t alice_id;
    const char *alice_email = "alice@example.com";
    memcpy(alice_id.identity, alice_email, strlen(alice_email));
    alice_id.id_len = strlen(alice_email);
    printf("Identity: %s\n", alice_email);

    fe_sk_t alice_sk;
    rc = fe_ibe_extract(&params, &alice_id, &alice_sk);
    printf("Extract status: %s\n", fe_status_string(rc));
    printf("Secret key length: %zu bytes\n", alice_sk.key_len);

    /* Phase 3: Bob encrypts a message for Alice */
    printf("\n--- Phase 3: Encryption ---\n");
    fe_message_t msg;
    const char *plaintext = "Meet me at Crypto 2026 in Santa Barbara!";
    memcpy(msg.data, plaintext, strlen(plaintext));
    msg.len = strlen(plaintext);
    printf("Plaintext (%zu bytes): %s\n", msg.len, plaintext);

    fe_ct_t ct;
    rc = fe_ibe_encrypt(&params, &alice_id, &msg, &ct);
    printf("Encrypt status: %s\n", fe_status_string(rc));
    print_hex("Ciphertext", ct.ct_data, ct.ct_len);

    /* Phase 4: Alice decrypts */
    printf("\n--- Phase 4: Decryption ---\n");
    fe_message_t decrypted;
    rc = fe_ibe_decrypt(&params, &alice_sk, &ct, &decrypted);
    printf("Decrypt status: %s\n", fe_status_string(rc));

    char result[256];
    memcpy(result, decrypted.data, decrypted.len);
    result[decrypted.len] = '\0';
    printf("Decrypted: %s\n", result);

    /* Verify correctness */
    int match = (decrypted.len == msg.len &&
                 memcmp(decrypted.data, msg.data, msg.len) == 0);
    printf("\n=== %s ===\n", match ? "CORRECTNESS VERIFIED" : "DECRYPTION FAILED");

    fe_ibe_params_clear(&params);
    return match ? 0 : 1;
}
