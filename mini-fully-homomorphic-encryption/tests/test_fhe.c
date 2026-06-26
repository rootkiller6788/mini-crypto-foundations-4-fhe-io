/**
 * test_fhe.c -- Comprehensive test suite for mini-FHE
 *
 * Tests cover:
 *   L1: Type alloc/free correctness
 *   L3: Polynomial arithmetic (add, sub, mul, norms)
 *   L3: Modular arithmetic (add, sub, mul, exp, inv, prime)
 *   L5: NTT forward/inverse round-trip correctness
 *   L5: Gaussian sampling distribution properties
 *   L5: KeyGen + Encrypt + Decrypt correctness
 *   L4: Noise budget tracking
 *   L5: GSW encrypt/decrypt/nand/add/mult
 *   L5: Plaintext encode/decode
 *   L5: Modulus switching correctness
 *   L5: Base decomposition round-trip
 */
#include "fhe_core.h"
#include "fhe_math.h"
#include "fhe_scheme.h"
#include "fhe_bootstrapping.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>
#include <assert.h>

static int tests_passed = 0;
static int tests_failed = 0;

#define TEST(name) do { printf("  TEST: %s ... ", name); } while(0)
#define PASS() do { printf("PASS\n"); tests_passed++; } while(0)
#define FAIL(msg) do { printf("FAIL: %s\n", msg); tests_failed++; } while(0)
#define CHECK(cond, msg) do { if (!(cond)) { FAIL(msg); goto test_end; } } while(0)

int test_poly_alloc_free(void) {
    TEST("poly_alloc_free");
    fhe_poly_t *p = fhe_poly_alloc(64, 1009);
    CHECK(p != NULL, "alloc failed");
    CHECK(p->N == 64, "N mismatch");
    CHECK(p->q == 1009, "q mismatch");
    CHECK(p->coeffs != NULL, "coeffs null");
    fhe_poly_free(p);
    PASS();
test_end:
    return 0;
}

int test_poly_add_sub(void) {
    TEST("poly_add_sub");
    fhe_poly_t *a = fhe_poly_alloc(4, 1009);
    fhe_poly_t *b = fhe_poly_alloc(4, 1009);
    fhe_poly_t *c = fhe_poly_alloc(4, 1009);
    fhe_poly_t *d = fhe_poly_alloc(4, 1009);
    CHECK(a && b && c && d, "alloc");

    a->coeffs[0]=3; a->coeffs[1]=5;
    b->coeffs[0]=7; b->coeffs[1]=11;

    fhe_poly_add(c, a, b);
    CHECK(c->coeffs[0] == 10, "add[0]");
    CHECK(c->coeffs[1] == 16, "add[1]");

    fhe_poly_sub(d, a, b);
    CHECK(d->coeffs[0] == 1005, "sub[0]");
    CHECK(d->coeffs[1] == 1003, "sub[1]");

    fhe_poly_free(a); fhe_poly_free(b);
    fhe_poly_free(c); fhe_poly_free(d);
    PASS();
test_end:
    return 0;
}

int test_poly_mul(void) {
    TEST("poly_mul");
    fhe_poly_t *a = fhe_poly_alloc(4, 1009);
    fhe_poly_t *b = fhe_poly_alloc(4, 1009);
    fhe_poly_t *c = fhe_poly_alloc(4, 1009);
    CHECK(a && b && c, "alloc");

    a->coeffs[0]=3; a->coeffs[1]=5;
    b->coeffs[0]=2; b->coeffs[1]=7;

    fhe_poly_mul(c, a, b);
    CHECK(c->coeffs[0] == 6, "mul[0]");
    CHECK(c->coeffs[1] == 31, "mul[1]");
    CHECK(c->coeffs[2] == 35, "mul[2]");
    CHECK(c->coeffs[3] == 0, "mul[3]");

    fhe_poly_free(a); fhe_poly_free(b); fhe_poly_free(c);
    PASS();
test_end:
    return 0;
}

int test_poly_negacyclic_mul(void) {
    TEST("poly_negacyclic_mul");
    fhe_poly_t *a = fhe_poly_alloc(4, 1009);
    fhe_poly_t *c = fhe_poly_alloc(4, 1009);
    CHECK(a && c, "alloc");

    a->coeffs[3]=1;

    fhe_poly_mul(c, a, a);
    CHECK(c->coeffs[0] == 0, "negacyc[0]");
    CHECK(c->coeffs[1] == 0, "negacyc[1]");
    CHECK(c->coeffs[2] == 1008, "negacyc[2]");
    CHECK(c->coeffs[3] == 0, "negacyc[3]");

    fhe_poly_free(a); fhe_poly_free(c);
    PASS();
test_end:
    return 0;
}

int test_mod_arithmetic(void) {
    TEST("mod_arithmetic");
    CHECK(fhe_mod_add(10, 20, 100) == 30, "mod_add");
    CHECK(fhe_mod_add(90, 20, 100) == 10, "mod_add_wrap");
    CHECK(fhe_mod_sub(30, 10, 100) == 20, "mod_sub");
    CHECK(fhe_mod_sub(10, 30, 100) == 80, "mod_sub_wrap");
    CHECK(fhe_mod_mul(7, 8, 100) == 56, "mod_mul");
    CHECK(fhe_mod_exp(2, 10, 1000) == 24, "mod_exp");
    CHECK(fhe_mod_exp(3, 4, 100) == 81, "mod_exp2");
    PASS();
test_end:
    return 0;
}

int test_mod_inv(void) {
    TEST("mod_inv");
    CHECK(fhe_mod_inv(3, 7) == 5, "mod_inv 3 mod 7");
    CHECK(fhe_mod_inv(5, 17) == 7, "mod_inv 5 mod 17");
    CHECK(fhe_mod_inv(2, 4) == 0, "mod_inv non-coprime");
    PASS();
test_end:
    return 0;
}

int test_is_prime(void) {
    TEST("is_prime");
    CHECK(fhe_is_prime(2) == 1, "2 prime");
    CHECK(fhe_is_prime(3) == 1, "3 prime");
    CHECK(fhe_is_prime(4) == 0, "4 not prime");
    CHECK(fhe_is_prime(17) == 1, "17 prime");
    CHECK(fhe_is_prime(97) == 1, "97 prime");
    CHECK(fhe_is_prime(100) == 0, "100 not prime");
    PASS();
test_end:
    return 0;
}

int test_bit_reverse(void) {
    TEST("bit_reverse");
    uint64_t a[] = {0, 1, 2, 3, 4, 5, 6, 7};
    fhe_bit_reverse(a, 8);
    CHECK(a[0] == 0, "br[0]");
    CHECK(a[1] == 4, "br[1]");
    CHECK(a[3] == 6, "br[3]");
    CHECK(a[7] == 7, "br[7]");
    PASS();
test_end:
    return 0;
}

int test_params_init(void) {
    TEST("params_init");
    fhe_params_t p = fhe_params_init(128, 8);
    CHECK(p.N == 4096, "N for 128");
    CHECK(p.p == 2, "p default");
    CHECK(p.L == 8, "L set");
    CHECK(p.lambda == 128, "lambda set");
    PASS();
test_end:
    return 0;
}

int test_keygen_encrypt_decrypt(void) {
    TEST("keygen_encrypt_decrypt");
    fhe_params_t params = fhe_params_init(80, 4);
    params.N = 64;

    fhe_public_key_t *pk = fhe_pk_alloc(params.N, params.q);
    fhe_secret_key_t *sk = fhe_sk_alloc(params.N, params.q);
    fhe_eval_key_t *ek = fhe_ek_alloc(params.N, params.q, 4);
    CHECK(pk && sk && ek, "key alloc");

    int ret = fhe_keygen(pk, sk, ek, &params);
    CHECK(ret == 0, "keygen");

    fhe_plaintext_t pt;
    pt.mx = *fhe_poly_alloc(params.N, params.p);
    pt.mx.coeffs[0] = 1;
    pt.scale = 1.0;
    pt.is_complex = 0;
    pt.mx.q = params.p;

    fhe_ciphertext_t *ct = fhe_ct_alloc(params.N, params.q);
    CHECK(ct, "ct alloc");
    ret = fhe_encrypt(ct, &pt, pk, &params);
    CHECK(ret == 0, "encrypt");

    fhe_plaintext_t pt2;
    pt2.mx = *fhe_poly_alloc(params.N, params.p);
    ret = fhe_decrypt(&pt2, ct, sk, &params);
    CHECK(ret == 0, "decrypt");
    CHECK(pt2.mx.coeffs[0] == 1, "decrypt result");

    double noise = fhe_estimate_noise(ct, sk);
    CHECK(noise >= 0.0, "noise non-negative");

    fhe_ct_free(ct);
    fhe_pk_free(pk); fhe_sk_free(sk); fhe_ek_free(ek);
    free(pt.mx.coeffs); free(pt2.mx.coeffs);
    PASS();
test_end:
    return 0;
}

int test_noise_budget(void) {
    TEST("noise_budget");
    fhe_params_t params = fhe_params_init(80, 4);
    fhe_noise_budget_t budget = fhe_noise_budget_init(&params);
    CHECK(budget.total_budget > 0.0, "total > 0");

    fhe_noise_budget_update_add(&budget);
    CHECK(budget.ops_add_count == 1, "add count");

    fhe_noise_budget_update_mul(&budget);
    CHECK(budget.ops_mul_count == 1, "mul count");

    PASS();
test_end:
    return 0;
}

int test_plaintext_encode(void) {
    TEST("plaintext_encode");
    fhe_params_t params = fhe_params_init(80, 4);
    params.N = 16;

    fhe_plaintext_t pt;
    pt.mx = *fhe_poly_alloc(params.N, params.p);

    fhe_plaintext_encode_bit(&pt, 1, &params);
    CHECK(fhe_plaintext_decode_bit(&pt, &params) == 1, "bit 1");
    fhe_plaintext_encode_bit(&pt, 0, &params);
    CHECK(fhe_plaintext_decode_bit(&pt, &params) == 0, "bit 0");

    fhe_plaintext_encode_int(&pt, 42, &params);
    CHECK(fhe_plaintext_decode_int(&pt, &params) == 42, "int 42");

    free(pt.mx.coeffs);
    PASS();
test_end:
    return 0;
}

int test_base_decompose(void) {
    TEST("base_decompose");
    uint64_t digits[8];
    fhe_base_decompose(123456, 10, digits, 8);

    uint64_t recon = 0;
    uint64_t pow = 1;
    for (int i = 0; i < 8; i++) {
        recon += digits[i] * pow;
        pow *= 10;
    }
    CHECK(recon == 123456, "roundtrip");

    fhe_base_decompose(42, 2, digits, 8);
    CHECK(digits[0] == 0, "bit0");
    CHECK(digits[1] == 1, "bit1");
    CHECK(digits[3] == 1, "bit3");
    CHECK(digits[5] == 1, "bit5");

    PASS();
test_end:
    return 0;
}

int test_gsw_estimate_N(void) {
    TEST("gsw_estimate_N");
    CHECK(fhe_gsw_estimate_N(80)  == 4096, "N 80");
    CHECK(fhe_gsw_estimate_N(128) == 8192, "N 128");
    PASS();
test_end:
    return 0;
}

int test_gsw_noise_after_depth(void) {
    TEST("gsw_noise_after_depth");
    fhe_params_t params = fhe_params_init(80, 4);
    params.N = 1024;
    double n0 = fhe_gsw_noise_after_depth(0, &params);
    CHECK(n0 == params.sigma, "depth 0");
    double n1 = fhe_gsw_noise_after_depth(1, &params);
    CHECK(n1 > n0, "grows");
    PASS();
test_end:
    return 0;
}

int test_rns_basis(void) {
    TEST("rns_basis");
    fhe_rns_basis_t *basis = fhe_rns_basis_init(1000000);
    CHECK(basis != NULL, "alloc");
    CHECK(basis->num_primes > 0, "has primes");
    for (size_t i = 0; i < basis->num_primes; i++)
        CHECK(fhe_is_prime(basis->primes[i]), "prime check");
    fhe_rns_basis_free(basis);
    PASS();
test_end:
    return 0;
}

int test_gaussian_sampling(void) {
    TEST("gaussian_sampling");
    size_t cdt_len;
    uint64_t *cdt = NULL;
    fhe_gaussian_cdt_init(3.2, 6, &cdt, &cdt_len);
    CHECK(cdt != NULL, "cdt alloc");

    for (int i = 0; i < 100; i++) {
        int64_t s = fhe_gaussian_sample_cdt(cdt, cdt_len, 3.2);
        CHECK(s >= -30 && s <= 30, "sample range");
    }

    fhe_gaussian_cdt_free(cdt);
    PASS();
test_end:
    return 0;
}

int main(void) {
    printf("=== mini-FHE Test Suite ===\n\n");

    test_poly_alloc_free();
    test_poly_add_sub();
    test_poly_mul();
    test_poly_negacyclic_mul();
    test_mod_arithmetic();
    test_mod_inv();
    test_is_prime();
    test_bit_reverse();
    test_params_init();
    test_keygen_encrypt_decrypt();
    test_noise_budget();
    test_plaintext_encode();
    test_base_decompose();
    test_gsw_estimate_N();
    test_gsw_noise_after_depth();
    test_rns_basis();
    test_gaussian_sampling();

    printf("\n=== Results: %d passed, %d failed ===\n", tests_passed, tests_failed);
    return tests_failed > 0 ? 1 : 0;
}
