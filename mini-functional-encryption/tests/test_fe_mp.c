
#include "fe_mp.h"
#include <stdio.h>
#include <assert.h>
#include <string.h>

static int tests_run = 0, tests_passed = 0;
#define TEST(name) do { tests_run++; printf("  %s: ", name); } while(0)
#define PASS() do { printf("PASS\n"); tests_passed++; } while(0)
#define FAIL(msg) do { printf("FAIL (%s)\n", msg); } while(0)
#define CHECK(cond, msg) do { if (!(cond)) { FAIL(msg); return 0; } } while(0)

static int test_from_hex(void) {
    TEST("fe_mpz_from_hex");
    fe_mpz_t a;
    CHECK(fe_mpz_from_hex(&a, "0x1A") == 0, "parse 1A");
    CHECK(a.limbs[0] == 0x1A, "value mismatch");
    CHECK(fe_mpz_from_hex(&a, "DEAD") == 0, "parse DEAD");
    CHECK(a.limbs[0] == 0xDEAD, "value mismatch DEAD");
    PASS();
    return 1;
}

static int test_set_copy_cmp(void) {
    TEST("set/copy/compare");
    fe_mpz_t a, b;
    fe_mpz_set_u64(&a, 42);
    CHECK(fe_mpz_cmp(&a, &a) == 0, "self cmp");
    fe_mpz_set_u64(&b, 42);
    CHECK(fe_mpz_equal(&a, &b) == 1, "equal 42");
    fe_mpz_set_u64(&b, 99);
    CHECK(fe_mpz_cmp(&a, &b) == -1, "a < b");
    CHECK(fe_mpz_cmp(&b, &a) == 1, "b > a");
    fe_mpz_copy(&b, &a);
    CHECK(fe_mpz_equal(&a, &b) == 1, "copy equal");
    PASS();
    return 1;
}

static int test_is_zero(void) {
    TEST("is_zero");
    fe_mpz_t a;
    fe_mpz_set_u64(&a, 0);
    CHECK(fe_mpz_is_zero(&a) == 1, "zero");
    fe_mpz_set_u64(&a, 1);
    CHECK(fe_mpz_is_zero(&a) == 0, "not zero");
    PASS();
    return 1;
}

static int test_add_sub(void) {
    TEST("raw add/sub");
    fe_mpz_t a, b, r;
    fe_mpz_set_u64(&a, 100);
    fe_mpz_set_u64(&b, 50);
    fe_mpz_add(&r, &a, &b);
    CHECK(r.limbs[0] == 150, "100 + 50 = 150");
    fe_mpz_sub(&r, &a, &b);
    CHECK(r.limbs[0] == 50, "100 - 50 = 50");
    PASS();
    return 1;
}

static int test_mod_add_sub(void) {
    TEST("modular add/sub");
    fe_mpz_t p, a, b, r;
    fe_mpz_set_u64(&p, 97);
    fe_mpz_set_u64(&a, 60);
    fe_mpz_set_u64(&b, 50);
    /* 60 + 50 = 110, mod 97 = 13 */
    fe_mpz_mod_add(&r, &a, &b, &p);
    CHECK(r.limbs[0] == 13, "mod add");
    /* 60 - 50 = 10 mod 97 = 10 */
    fe_mpz_mod_sub(&r, &a, &b, &p);
    CHECK(r.limbs[0] == 10, "mod sub no wrap");
    /* 50 - 60 = -10 mod 97 = 87 */
    fe_mpz_mod_sub(&r, &b, &a, &p);
    CHECK(r.limbs[0] == 87, "mod sub with wrap");
    PASS();
    return 1;
}

static int test_mod_mul(void) {
    TEST("modular multiply");
    fe_mpz_t p, a, b, r;
    fe_mpz_set_u64(&p, 97);
    fe_mpz_set_u64(&a, 10);
    fe_mpz_set_u64(&b, 20);
    fe_mpz_mod_mul(&r, &a, &b, &p);
    CHECK(r.limbs[0] == (200 % 97), "mod mul 10*20");
    /* 6 on a 97-modulus */
    CHECK(r.limbs[0] == 6, "10*20 mod 97 = 6");
    PASS();
    return 1;
}

static int test_mod_inv(void) {
    TEST("modular inverse");
    fe_mpz_t p, a, r;
    fe_mpz_set_u64(&p, 97);
    fe_mpz_set_u64(&a, 5);
    int ok = fe_mpz_mod_inv(&r, &a, &p);
    CHECK(ok == 1, "inverse exists");
    /* 5 * inv(5) mod 97 = 1. 5 * 39 = 195, 195 mod 97 = 1. Check: */
    fe_mpz_t check;
    fe_mpz_mod_mul(&check, &a, &r, &p);
    CHECK(check.limbs[0] == 1, "5 * inv(5) = 1 mod 97");
    PASS();
    return 1;
}

static int test_mod_exp(void) {
    TEST("modular exponentiation");
    fe_mpz_t p, base, exp, r;
    fe_mpz_set_u64(&p, 97);
    fe_mpz_set_u64(&base, 3);
    fe_mpz_set_u64(&exp, 4);
    /* 3^4 = 81 mod 97 */
    fe_mpz_mod_exp(&r, &base, &exp, &p);
    CHECK(r.limbs[0] == 81, "3^4 mod 97 = 81");
    PASS();
    return 1;
}

static int test_shl_shr(void) {
    TEST("shift left/right");
    fe_mpz_t a, r;
    fe_mpz_set_u64(&a, 1);
    fe_mpz_shl(&r, &a, 3);
    CHECK(r.limbs[0] == 8, "1 << 3 = 8");
    fe_mpz_shr(&r, &r, 2);
    CHECK(r.limbs[0] == 2, "8 >> 2 = 2");
    PASS();
    return 1;
}

static int test_test_bit(void) {
    TEST("test_bit");
    fe_mpz_t a;
    fe_mpz_set_u64(&a, 0x05); /* 101 binary */
    CHECK(fe_mpz_test_bit(&a, 0) == 1, "bit 0 set");
    CHECK(fe_mpz_test_bit(&a, 1) == 0, "bit 1 clear");
    CHECK(fe_mpz_test_bit(&a, 2) == 1, "bit 2 set");
    PASS();
    return 1;
}

static int test_bits(void) {
    TEST("bit length");
    fe_mpz_t a;
    fe_mpz_set_u64(&a, 0);
    CHECK(fe_mpz_bits(&a) == 0, "0 has 0 bits");
    fe_mpz_set_u64(&a, 1);
    CHECK(fe_mpz_bits(&a) == 1, "1 has 1 bit");
    fe_mpz_set_u64(&a, 1024);
    CHECK(fe_mpz_bits(&a) == 11, "1024 has 11 bits");
    PASS();
    return 1;
}

static int test_barrett(void) {
    TEST("Barrett reduction");
    fe_mpz_t p, mu, a, r;
    fe_mpz_set_u64(&p, 97);
    fe_mpz_barrett_mu(&mu, &p);
    fe_mpz_set_u64(&a, 200);
    fe_mpz_barrett_reduce(&r, &a, &p, &mu);
    CHECK(r.limbs[0] == (200 % 97), "200 mod 97");
    CHECK(r.limbs[0] == 6, "200 mod 97 = 6");
    PASS();
    return 1;
}

int main(void) {
    printf("Test: fe_mp\n");
    test_from_hex();
    test_set_copy_cmp();
    test_is_zero();
    test_add_sub();
    test_mod_add_sub();
    test_mod_mul();
    test_mod_inv();
    test_mod_exp();
    test_shl_shr();
    test_test_bit();
    test_bits();
    test_barrett();
    printf("  Result: %d/%d passed\n", tests_passed, tests_run);
    return (tests_passed == tests_run) ? 0 : 1;
}
