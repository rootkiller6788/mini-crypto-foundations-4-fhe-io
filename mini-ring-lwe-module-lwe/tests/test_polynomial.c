/**
 * test_polynomial.c - Tests for polynomial arithmetic in cyclotomic rings.
 *
 * Tests all polynomial operations: allocation, clone, arithmetic,
 * norms, serialization, and validation.
 *
 * Knowledge coverage: L1, L3, L4, L5
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <assert.h>
#include <stdint.h>
#include "polynomial.h"

static int tests_run = 0;
static int tests_passed = 0;

#define TEST(name) do { \
    tests_run++; \
    printf("  TEST: %s ... ", name); \
} while(0)

#define PASS() do { \
    tests_passed++; \
    printf("PASSED\n"); \
} while(0)

/* Test allocation and basic properties */
static void test_alloc(void) {
    TEST("poly_alloc(256, 7681)");
    Polynomial *p = poly_alloc(256, 7681);
    assert(p != NULL);
    assert(p->degree == 256);
    assert(p->modulus == 7681);
    assert(poly_validate(p));
    poly_free(p);
    PASS();
}

/* Test clone produces independent copy */
static void test_clone(void) {
    TEST("poly_clone independence");
    Polynomial *a = poly_alloc(64, 1009);
    poly_set_coeff(a, 0, 5);
    poly_set_coeff(a, 10, 7);

    Polynomial *b = poly_clone(a);
    assert(b != NULL);
    assert(poly_equal(a, b));

    /* Modify b, ensure a unchanged */
    poly_set_coeff(b, 0, 99);
    assert(poly_get_coeff(a, 0) == 5);
    assert(poly_get_coeff(b, 0) == 99 % 1009);

    poly_free(a);
    poly_free(b);
    PASS();
}

/* Test addition: (a + b) + c = a + (b + c) (associativity) */
static void test_add(void) {
    TEST("poly_add associativity");
    size_t n = 64;
    uint64_t q = 1009;

    Polynomial *a = poly_alloc(n, q);
    Polynomial *b = poly_alloc(n, q);
    Polynomial *c = poly_alloc(n, q);
    Polynomial *ab = poly_alloc(n, q);
    Polynomial *bc = poly_alloc(n, q);
    Polynomial *left = poly_alloc(n, q);
    Polynomial *right = poly_alloc(n, q);

    /* Set some values */
    poly_set_coeff(a, 0, 100);
    poly_set_coeff(a, 1, 200);
    poly_set_coeff(b, 0, 300);
    poly_set_coeff(b, 2, 400);
    poly_set_coeff(c, 0, 500);
    poly_set_coeff(c, 3, 600);

    /* left = (a+b)+c */
    poly_add(ab, a, b);
    poly_add(left, ab, c);

    /* right = a+(b+c) */
    poly_add(bc, b, c);
    poly_add(right, a, bc);

    assert(poly_equal(left, right));
    printf("PASSED\n"); tests_passed++;
}

/* Test schoolbook multiplication and cyclotomic reduction */
static void test_mul_schoolbook(void) {
    TEST("poly_mul_schoolbook + reduction mod x^n+1");
    size_t n = 4;
    uint64_t q = 97;

    Polynomial *a = poly_alloc(n, q);
    Polynomial *b = poly_alloc(n, q);
    Polynomial *c = poly_alloc(n, q);

    /* a(x) = 1 + 2x, b(x) = 3 + 4x
     * Raw product: 3 + 10x + 8x^2
     * Mod x^4+1: 3 + 10x + 8x^2 + 0x^3
     */
    poly_set_coeff(a, 0, 1);
    poly_set_coeff(a, 1, 2);
    poly_set_coeff(b, 0, 3);
    poly_set_coeff(b, 1, 4);

    poly_mul_schoolbook(c, a, b);

    assert(poly_get_coeff(c, 0) == 3 % q);
    assert(poly_get_coeff(c, 1) == 10 % q);
    assert(poly_get_coeff(c, 2) == 8 % q);
    assert(poly_get_coeff(c, 3) == 0);

    poly_free(a); poly_free(b); poly_free(c);
    PASS();
}

/* Test cyclic reduction: x^n = -1
 * Multiply x^(n-1) * x = x^n = -1 => coeff[0] = q-1 */
static void test_reduction_xn_plus_1(void) {
    TEST("reduction: x^(n-1) * x = -1 mod x^n+1");
    size_t n = 4;
    uint64_t q = 97;

    Polynomial *a = poly_alloc(n, q);
    Polynomial *b = poly_alloc(n, q);
    Polynomial *c = poly_alloc(n, q);

    /* a(x) = x^3 (coeff 3 = 1), b(x) = x (coeff 1 = 1) */
    poly_set_coeff(a, 3, 1);
    poly_set_coeff(b, 1, 1);

    poly_mul_schoolbook(c, a, b);

    /* x^3 * x = x^4 = -1 mod x^4+1, so coeff[0] = q-1 */
    assert(poly_get_coeff(c, 0) == q - 1);
    assert(poly_get_coeff(c, 1) == 0);
    assert(poly_get_coeff(c, 2) == 0);
    assert(poly_get_coeff(c, 3) == 0);

    poly_free(a); poly_free(b); poly_free(c);
    PASS();
}

/* Test subtraction is inverse of addition */
static void test_sub(void) {
    TEST("poly_sub: a + b - b = a");
    size_t n = 8;
    uint64_t q = 12289;

    Polynomial *a = poly_alloc(n, q);
    Polynomial *b = poly_alloc(n, q);
    Polynomial *sum = poly_alloc(n, q);
    Polynomial *result = poly_alloc(n, q);

    for (size_t i = 0; i < n; i++) {
        poly_set_coeff(a, i, (uint64_t)(i * 100));
        poly_set_coeff(b, i, (uint64_t)(i * 50 + 7));
    }

    poly_add(sum, a, b);
    poly_sub(result, sum, b);
    assert(poly_equal(result, a));

    poly_free(a); poly_free(b); poly_free(sum); poly_free(result);
    PASS();
}

/* Test negation */
static void test_neg(void) {
    TEST("poly_neg: a + (-a) = 0");
    size_t n = 8;
    uint64_t q = 12289;

    Polynomial *a = poly_alloc(n, q);
    Polynomial *neg_a = poly_alloc(n, q);
    Polynomial *sum = poly_alloc(n, q);

    poly_set_coeff(a, 0, 42);
    poly_set_coeff(a, 1, 100);

    poly_neg(neg_a, a);
    poly_add(sum, a, neg_a);
    assert(poly_is_zero(sum));

    poly_free(a); poly_free(neg_a); poly_free(sum);
    PASS();
}

/* Test inf-norm */
static void test_inf_norm(void) {
    TEST("poly_inf_norm");
    size_t n = 8;
    uint64_t q = 7681;

    Polynomial *p = poly_alloc(n, q);
    poly_set_coeff(p, 3, q - 5);  /* = -5 in centered */
    poly_set_coeff(p, 5, 10);

    uint64_t norm = poly_inf_norm(p);
    assert(norm == 10);  /* max(|-5|, |10|) = 10 */

    poly_free(p);
    PASS();
}

/* Test serialization round-trip */
static void test_serialization(void) {
    TEST("poly_to_bytes / poly_from_bytes round-trip");
    size_t n = 16;
    uint64_t q = 7681;

    Polynomial *a = poly_alloc(n, q);
    for (size_t i = 0; i < n; i++) {
        poly_set_coeff(a, i, (uint64_t)(i * 123 % q));
    }

    size_t len = poly_bytes_len(a);
    uint8_t *buf = (uint8_t*)malloc(len);
    int written = poly_to_bytes(a, buf, len);
    assert(written == (int)len);

    Polynomial *b = poly_alloc(n, q);
    int rc = poly_from_bytes(b, buf, (size_t)written);
    assert(rc == 0);
    assert(poly_equal(a, b));

    free(buf);
    poly_free(a);
    poly_free(b);
    PASS();
}

/* Test ternary sampling produces valid polynomial */
static void test_ternary(void) {
    TEST("poly_ternary valid output");
    size_t n = 64;
    uint64_t q = 12289;
    Polynomial *p = poly_alloc(n, q);

    int rc = poly_ternary(p, 16);
    assert(rc == 0);

    /* Count non-zero coefficients (should be approx 16) */
    size_t nonzero = 0;
    for (size_t i = 0; i < n; i++) {
        uint64_t v = p->coeffs[i] % q;
        if (v != 0) nonzero++;
    }
    assert(nonzero <= 16 && nonzero >= 10);  /* Allow some collisions */

    poly_free(p);
    PASS();
}

/* Test edge cases */
static void test_edge_cases(void) {
    TEST("edge cases: null, zero, degree=0");
    assert(poly_alloc(0, 100) == NULL);
    assert(poly_alloc(3, 100) == NULL);  /* not power of 2 */
    assert(poly_alloc(POLY_MAX_DEGREE + 1, 100) == NULL);
    assert(poly_validate(NULL) == false);

    Polynomial *p = poly_alloc(128, 97);
    assert(poly_is_zero(p));
    poly_free(p);

    /* free(NULL) should be safe */
    poly_free(NULL);
    poly_ntt_free(NULL);
    poly_crt_free(NULL);

    PASS();
}

int main(void) {
    printf("=== Polynomial Arithmetic Tests ===\n");

    test_alloc();
    test_clone();
    test_add();
    test_mul_schoolbook();
    test_reduction_xn_plus_1();
    test_sub();
    test_neg();
    test_inf_norm();
    test_serialization();
    test_ternary();
    test_edge_cases();

    printf("\n=== Results: %d/%d tests passed ===\n",
           tests_passed, tests_run);
    return (tests_passed == tests_run) ? 0 : 1;
}
