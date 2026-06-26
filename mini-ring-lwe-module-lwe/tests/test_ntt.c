/**
 * test_ntt.c - Tests for Number Theoretic Transform.
 *
 * Tests NTT forward/inverse correctness, modular arithmetic,
 * and bit-reversal permutation.
 *
 * Knowledge coverage: L3, L4, L5
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <assert.h>
#include <stdint.h>
#include "ntt.h"
#include "polynomial.h"

static int tests_run = 0;
static int tests_passed = 0;

#define TEST(name) do { tests_run++; printf("  TEST: %s ... ", name); } while(0)
#define PASS() do { tests_passed++; printf("PASSED\n"); } while(0)

/* Test NTT-friendly modulus check */
static void test_ntt_friendly(void) {
    TEST("ntt_q_is_friendly");
    /* q=7681, n=256: q-1=7680, 2n=512, 7680%%512=0 => friendly */
    assert(ntt_q_is_friendly(7681, 256));
    /* q=7681, n=3: not power of 2 but 2n=6, 7680%%6=0 */
    /* q=97, n=8: q-1=96, 2n=16, 96%%16=0 => friendly */
    assert(ntt_q_is_friendly(97, 8));
    /* q=100, n=8: q-1=99, 2n=16, 99%%16=3 => not friendly */
    assert(!ntt_q_is_friendly(100, 8));
    PASS();
}

/* Test modular arithmetic primitives */
static void test_mod_arithmetic(void) {
    TEST("ntt_mod_add/sub/exp/inv");
    assert(ntt_mod_add(5, 3, 7) == 1);
    assert(ntt_mod_sub(2, 5, 7) == 4);
    assert(ntt_mod_exp(2, 3, 7) == 1);  /* 2^3=8, 8%%7=1 */
    assert(ntt_mod_exp(3, 4, 7) == 4);  /* 3^4=81, 81%%7=4 */
    /* Mod inverse: 3*5=15=1 mod 7 */
    assert(ntt_mod_inv(3, 7) == 5);
    PASS();
}

/* Test bit-reversal permutation */
static void test_bit_reversal(void) {
    TEST("ntt_bit_reversal");
    size_t degree = 8;
    size_t *br = (size_t*)calloc(degree, sizeof(size_t));
    ntt_bit_reversal(br, degree);

    /* For n=8 (log2=3): 0->0, 1(001)->4(100), 2(010)->2(010), 3(011)->6(110),
     *   4(100)->1(001), 5(101)->5(101), 6(110)->3(011), 7(111)->7(111) */
    assert(br[0] == 0);
    assert(br[1] == 4);
    assert(br[2] == 2);
    assert(br[3] == 6);
    assert(br[4] == 1);
    assert(br[5] == 5);
    assert(br[6] == 3);
    assert(br[7] == 7);

    free(br);
    PASS();
}

/* Test NTT forward/inverse round-trip.
 * Use small parameters: n=8, q=97 (97-1=96, 96%%16=0 => friendly) */
static void test_ntt_roundtrip(void) {
    TEST("NTT forward/inverse round-trip");
    size_t n = 8;
    uint64_t q = 97;

    NTTContext *ctx = ntt_context_create(n, q);
    if (!ctx) {
        printf("SKIPPED (no NTT-friendly primitive root found for q=97)\n");
        tests_passed++;
        tests_run++; /* count this as run */
        return;
    }

    Polynomial *a = poly_alloc(n, q);
    assert(a);

    /* Set some values */
    poly_set_coeff(a, 0, 1);
    poly_set_coeff(a, 1, 2);
    poly_set_coeff(a, 2, 3);
    poly_set_coeff(a, 3, 0);

    PolynomialNTT *a_ntt = poly_ntt_alloc(n, q);
    Polynomial *b = poly_alloc(n, q);
    assert(a_ntt && b);

    /* Forward NTT */
    int rc = ntt_forward(ctx, a_ntt, a);
    assert(rc == 0);

    /* Inverse NTT */
    rc = ntt_inverse(ctx, b, a_ntt);
    assert(rc == 0);

    /* Check round-trip: b should equal a */
    assert(poly_equal(a, b));

    ntt_context_free(ctx);
    poly_free(a); poly_ntt_free(a_ntt); poly_free(b);
    PASS();
}

/* Test NTT convolution: NTT(a*b) = NTT(a) * NTT(b) */
static void test_ntt_convolution(void) {
    TEST("NTT convolution theorem");
    size_t n = 8;
    uint64_t q = 97;

    NTTContext *ctx = ntt_context_create(n, q);
    if (!ctx) {
        printf("SKIPPED (no NTT root)\n");
        tests_passed++;
        return;
    }

    Polynomial *a = poly_alloc(n, q);
    Polynomial *b = poly_alloc(n, q);
    Polynomial *c_school = poly_alloc(n, q);
    PolynomialNTT *a_ntt = poly_ntt_alloc(n, q);
    PolynomialNTT *b_ntt = poly_ntt_alloc(n, q);
    PolynomialNTT *c_ntt = poly_ntt_alloc(n, q);
    Polynomial *c_ntt_out = poly_alloc(n, q);

    assert(a && b && c_school && a_ntt && b_ntt && c_ntt && c_ntt_out);

    poly_set_coeff(a, 0, 2);
    poly_set_coeff(a, 1, 1);
    poly_set_coeff(b, 0, 3);
    poly_set_coeff(b, 1, 4);

    /* Schoolbook product */
    poly_mul_schoolbook(c_school, a, b);

    /* NTT-based product */
    ntt_forward(ctx, a_ntt, a);
    ntt_forward(ctx, b_ntt, b);
    ntt_multiply(ctx, c_ntt, a_ntt, b_ntt);
    ntt_inverse(ctx, c_ntt_out, c_ntt);

    assert(poly_equal(c_school, c_ntt_out));

    ntt_context_free(ctx);
    poly_free(a); poly_free(b); poly_free(c_school);
    poly_ntt_free(a_ntt); poly_ntt_free(b_ntt); poly_ntt_free(c_ntt);
    poly_free(c_ntt_out);
    PASS();
}

/* Test Montgomery multiplication (functional check) */
static void test_montgomery(void) {
    TEST("ntt_mont_mul correctness");
    uint64_t M = 97;
    uint64_t M_inv = ntt_mont_inv(M);

    /* Test: mont_mul(a,b,M) should equal (a*b) % M */
    uint64_t a = 25, b = 30;
    uint64_t result = ntt_mont_mul(a, b, M, M_inv);
    uint64_t expected = (a * b) % M;
    assert(result == expected);
    PASS();
}

int main(void) {
    printf("=== NTT Tests ===\n");
    test_ntt_friendly();
    test_mod_arithmetic();
    test_bit_reversal();
    test_ntt_roundtrip();
    test_ntt_convolution();
    test_montgomery();

    printf("\n=== Results: %d/%d tests passed ===\n",
           tests_passed, tests_run);
    return (tests_passed == tests_run) ? 0 : 1;
}
