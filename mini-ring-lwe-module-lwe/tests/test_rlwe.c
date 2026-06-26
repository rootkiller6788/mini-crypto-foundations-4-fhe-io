/**
 * test_rlwe.c - Tests for Ring-LWE encryption.
 *
 * Tests key generation, encryption, decryption correctness,
 * additive homomorphism, and noise analysis.
 *
 * Knowledge coverage: L4, L5, L7
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <assert.h>
#include <stdint.h>
#include "rlwe.h"
#include "polynomial.h"

static int tests_run = 0;
static int tests_passed = 0;

#define TEST(name) do { tests_run++; printf("  TEST: %s ... ", name); } while(0)
#define PASS() do { tests_passed++; printf("PASSED\n"); } while(0)

/* Test key generation produces valid keys */
static void test_keygen(void) {
    TEST("rlwe_keygen produces valid keys");

    const RLWEParams *params = rlwe_params_get_recommended(RLWE_SEC_128);
    RLWE_SecretKey sk;
    RLWE_PublicKey pk;
    memset(&sk, 0, sizeof(sk));
    memset(&pk, 0, sizeof(pk));

    int rc = rlwe_keygen(&sk, &pk, params);
    assert(rc == 0);
    assert(sk.s != NULL);
    assert(pk.a != NULL);
    assert(pk.b != NULL);
    assert(poly_validate(sk.s));
    assert(poly_validate(pk.a));
    assert(poly_validate(pk.b));

    rlwe_sk_free(&sk);
    rlwe_pk_free(&pk);
    PASS();
}

/* Test encryption/decryption round-trip for single bit */
static void test_encrypt_decrypt(void) {
    TEST("rlwe encrypt/decrypt round-trip");

    const RLWEParams *params = rlwe_params_get_recommended(RLWE_SEC_128);
    RLWE_SecretKey sk;
    RLWE_PublicKey pk;
    memset(&sk, 0, sizeof(sk));
    memset(&pk, 0, sizeof(pk));

    int rc = rlwe_keygen(&sk, &pk, params);
    assert(rc == 0);

    /* Encrypt a message */
    uint8_t msg[1] = {0xAA};  /* 8 bits: 10101010 */
    size_t msg_bits = 4;      /* Only test first 4 bits */

    RLWE_Ciphertext ct;
    memset(&ct, 0, sizeof(ct));
    rc = rlwe_encrypt(&ct, &pk, msg, msg_bits);
    assert(rc == 0);

    /* Decrypt */
    uint8_t decrypted[1] = {0};
    rc = rlwe_decrypt(decrypted, &sk, &ct);
    assert(rc == 0);

    /* Check first 4 bits match */
    for (size_t i = 0; i < msg_bits; i++) {
        uint8_t orig_bit = (msg[i / 8] >> (i % 8)) & 1;
        uint8_t dec_bit  = (decrypted[i / 8] >> (i % 8)) & 1;
        if (orig_bit != dec_bit) {
            printf("FAIL (bit %zu: orig=%u, dec=%u)\n",
                   (unsigned long long)i, orig_bit, dec_bit);
            assert(0);
        }
    }

    rlwe_sk_free(&sk);
    rlwe_pk_free(&pk);
    rlwe_ct_free(&ct);
    PASS();
}

/* Test additive homomorphism: Dec(ct1+ct2) = Dec(ct1)+Dec(ct2) */
static void test_homomorphic_add(void) {
    TEST("rlwe additive homomorphism");

    const RLWEParams *params = rlwe_params_get_recommended(RLWE_SEC_128);
    RLWE_SecretKey sk;
    RLWE_PublicKey pk;
    memset(&sk, 0, sizeof(sk));
    memset(&pk, 0, sizeof(pk));

    rlwe_keygen(&sk, &pk, params);

    /* Two single-bit messages */
    uint8_t msg1[1] = {0x01};  /* bit 0 = 1 */
    uint8_t msg2[1] = {0x01};  /* bit 0 = 1 */
    size_t msg_bits = 1;

    RLWE_Ciphertext ct1, ct2;
    memset(&ct1, 0, sizeof(ct1));
    memset(&ct2, 0, sizeof(ct2));

    rlwe_encrypt(&ct1, &pk, msg1, msg_bits);
    rlwe_encrypt(&ct2, &pk, msg2, msg_bits);

    /* Homomorphic add: ct_sum = ct1 + ct2 */
    RLWE_Ciphertext ct_sum;
    memset(&ct_sum, 0, sizeof(ct_sum));
    rlwe_hom_add(&ct_sum, &ct1, &ct2);

    /* Decrypt sum: should be 1+1=0 mod 2, or 1+1=2 (overflow) */
    uint8_t decrypted[1] = {0};
    rlwe_decrypt(decrypted, &sk, &ct_sum);

    /* With RLWE encoding: floor(q/2)*m, adding two 1s gives 2*floor(q/2)
     * = q or q-1 depending on rounding. This decodes as 0 mod 2. */
    uint8_t sum_bit = decrypted[0] & 1;
    /* Expected: 1+1=0 mod 2 for additive-only scheme */
    assert(sum_bit == 0);

    rlwe_sk_free(&sk);
    rlwe_pk_free(&pk);
    rlwe_ct_free(&ct1);
    rlwe_ct_free(&ct2);
    rlwe_ct_free(&ct_sum);
    PASS();
}

/* Test noise estimation */
static void test_noise_estimate(void) {
    TEST("rlwe noise estimation");

    const RLWEParams *params = rlwe_params_get_recommended(RLWE_SEC_128);
    RLWE_SecretKey sk;
    RLWE_PublicKey pk;
    memset(&sk, 0, sizeof(sk));
    memset(&pk, 0, sizeof(pk));
    rlwe_keygen(&sk, &pk, params);

    uint8_t msg[1] = {0xFF};
    RLWE_Ciphertext ct;
    memset(&ct, 0, sizeof(ct));
    rlwe_encrypt(&ct, &pk, msg, 1);

    /* Noise should be bounded */
    uint64_t noise = rlwe_noise_estimate(&ct, &sk);
    assert(noise < params->q / 4);  /* Must decrypt */

    /* Ciphertext should not be at limit */
    assert(!rlwe_ct_at_limit(&ct, &sk));

    rlwe_sk_free(&sk);
    rlwe_pk_free(&pk);
    rlwe_ct_free(&ct);
    PASS();
}

/* Test parameter listing */
static void test_params(void) {
    TEST("rlwe parameter presets");

    RLWEParams presets[10];
    size_t count = rlwe_params_list_presets(presets, 10);
    assert(count >= 3);

    /* Verify each preset has valid fields */
    for (size_t i = 0; i < count; i++) {
        assert(presets[i].n > 0);
        assert(presets[i].q > 0);
        assert(presets[i].n % 2 == 0);
    }

    PASS();
}

int main(void) {
    printf("=== Ring-LWE Tests ===\n");

    test_keygen();
    test_encrypt_decrypt();
    test_homomorphic_add();
    test_noise_estimate();
    test_params();

    printf("\n=== Results: %d/%d tests passed ===\n",
           tests_passed, tests_run);
    return (tests_passed == tests_run) ? 0 : 1;
}
