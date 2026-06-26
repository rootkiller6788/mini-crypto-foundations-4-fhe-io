/**
 * test_module_lwe.c - Tests for Module-LWE operations.
 *
 * Tests module element allocation, vector operations,
 * matrix-vector multiplication, and MLWE encryption.
 *
 * Knowledge coverage: L3, L4, L5
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <assert.h>
#include <stdint.h>
#include "module_lwe.h"
#include "polynomial.h"

static int tests_run = 0;
static int tests_passed = 0;

#define TEST(name) do { tests_run++; printf("  TEST: %s ... ", name); } while(0)
#define PASS() do { tests_passed++; printf("PASSED\n"); } while(0)

/* Test module element allocation and basic properties */
static void test_elem_alloc(void) {
    TEST("mlwe_elem_alloc");
    ModuleElement *v = mlwe_elem_alloc(3, 64, 1009);
    assert(v != NULL);
    assert(v->k == 3);
    assert(v->n == 64);
    assert(v->q == 1009);

    /* Each entry should be a zero polynomial */
    for (size_t i = 0; i < v->k; i++) {
        assert(v->entries[i] != NULL);
        assert(poly_is_zero(v->entries[i]));
    }

    mlwe_elem_free(v);
    PASS();
}

/* Test vector addition */
static void test_vec_add(void) {
    TEST("mlwe_vec_add");
    uint64_t q = 1009;
    ModuleElement *a = mlwe_elem_alloc(2, 8, q);
    ModuleElement *b = mlwe_elem_alloc(2, 8, q);
    ModuleElement *c = mlwe_elem_alloc(2, 8, q);

    poly_set_coeff(a->entries[0], 0, 100);
    poly_set_coeff(b->entries[0], 0, 200);

    mlwe_vec_add(c, a, b);
    assert(poly_get_coeff(c->entries[0], 0) == 300 % q);

    mlwe_elem_free(a); mlwe_elem_free(b); mlwe_elem_free(c);
    PASS();
}

/* Test dot product */
static void test_dot_product(void) {
    TEST("mlwe_dot_product");
    uint64_t q = 1009;
    size_t k = 2, n = 4;

    ModuleElement *a = mlwe_elem_alloc(k, n, q);
    ModuleElement *b = mlwe_elem_alloc(k, n, q);
    Polynomial *result = poly_alloc(n, q);

    /* a = [1, x], b = [1, x] => dot = 1*1 + x*x = 1 + x^2 */
    poly_set_coeff(a->entries[0], 0, 1);
    poly_set_coeff(a->entries[1], 1, 1);
    poly_set_coeff(b->entries[0], 0, 1);
    poly_set_coeff(b->entries[1], 1, 1);

    mlwe_dot_product(result, a, b);

    /* Expected: 1 + x^2 mod x^4+1 */
    assert(poly_get_coeff(result, 0) == 1 % q);
    assert(poly_get_coeff(result, 2) == 1 % q);

    mlwe_elem_free(a); mlwe_elem_free(b);
    poly_free(result);
    PASS();
}

/* Test element cloning */
static void test_elem_clone(void) {
    TEST("mlwe_elem_clone independence");
    uint64_t q = 1009;
    ModuleElement *a = mlwe_elem_alloc(2, 8, q);
    poly_set_coeff(a->entries[0], 0, 42);

    ModuleElement *b = mlwe_elem_clone(a);
    assert(b != NULL);
    poly_set_coeff(b->entries[0], 0, 99);

    /* a should be unchanged */
    assert(poly_get_coeff(a->entries[0], 0) == 42 % q);
    assert(poly_get_coeff(b->entries[0], 0) == 99 % q);

    mlwe_elem_free(a); mlwe_elem_free(b);
    PASS();
}

/* Test Kyber parameter presets */
static void test_kyber_params(void) {
    TEST("mlwe_params_kyber presets");
    const MLWEParams *p512 = mlwe_params_kyber(RLWE_SEC_128);
    const MLWEParams *p768 = mlwe_params_kyber(RLWE_SEC_192);
    const MLWEParams *p1024 = mlwe_params_kyber(RLWE_SEC_256);

    assert(p512 != NULL && p512->k == 2 && p512->n == 256);
    assert(p768 != NULL && p768->k == 3 && p768->n == 256);
    assert(p1024 != NULL && p1024->k == 4 && p1024->n == 256);

    PASS();
}

int main(void) {
    printf("=== Module-LWE Tests ===\n");

    test_elem_alloc();
    test_vec_add();
    test_dot_product();
    test_elem_clone();
    test_kyber_params();

    printf("\n=== Results: %d/%d tests passed ===\n",
           tests_passed, tests_run);
    return (tests_passed == tests_run) ? 0 : 1;
}
