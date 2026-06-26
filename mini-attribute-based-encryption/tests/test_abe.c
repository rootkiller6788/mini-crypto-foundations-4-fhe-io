/*
 * test_abe.c — Tests for ABE core structures and operations
 *
 * Covers:
 *   - Attribute set creation, add, containment, subset testing
 *   - Attribute universe management
 *   - Bilinear group creation and printing
 *   - Group element arithmetic: add, mul, pow, neg, equal
 *   - Modular arithmetic: add, sub, mul, pow, inv
 *   - Bilinear pairing: single and product
 *   - Hash-to-group and hash-to-Zp functions
 *   - PRNG seeding and reproducibility
 *   - Prime testing (Miller-Rabin)
 *   - ABE instance lifecycle
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <assert.h>
#include "abe_core.h"

static int g_tests_passed = 0;
static int g_tests_failed = 0;

#define TEST(name) do { printf("  TEST: %s ... ", name); } while(0)
#define PASS() do { printf("PASS\n"); g_tests_passed++; } while(0)
#define FAIL(msg) do { printf("FAIL: %s\n", msg); g_tests_failed++; } while(0)
#define CHECK(cond, msg) do { if (!(cond)) { FAIL(msg); return; } } while(0)
#define CHECK_EQ(a, b, msg) do { if ((a) != (b)) { \
    printf("FAIL: %s (got %lld, expected %lld)\n", msg, (long long)(a), (long long)(b)); \
    g_tests_failed++; return; } } while(0)

/* === Attribute Set Tests === */

static void test_attrset_create(void) {
    TEST("attrset_create");
    AttributeSet* s = attrset_create(8);
    CHECK(s != NULL, "null set");
    CHECK(s->n_attrs == 0, "non-empty new set");
    CHECK(s->capacity >= 8, "capacity too small");
    attrset_free(s);
    PASS();
}

static void test_attrset_add_and_contains(void) {
    TEST("attrset_add_and_contains");
    AttributeSet* s = attrset_create(4);
    attrset_add(s, 10);
    attrset_add(s, 5);
    attrset_add(s, 15);
    CHECK(attrset_contains(s, 10), "should contain 10");
    CHECK(attrset_contains(s, 5), "should contain 5");
    CHECK(attrset_contains(s, 15), "should contain 15");
    CHECK(!attrset_contains(s, 7), "should not contain 7");
    CHECK(s->n_attrs == 3, "wrong count");
    attrset_add(s, 10); /* duplicate should be ignored */
    CHECK(s->n_attrs == 3, "duplicate increased count");
    attrset_free(s);
    PASS();
}

static void test_attrset_subset(void) {
    TEST("attrset_subset");
    AttributeSet* sub = attrset_create(4);
    AttributeSet* sup = attrset_create(8);
    attrset_add(sup, 1); attrset_add(sup, 2); attrset_add(sup, 3);
    attrset_add(sub, 1); attrset_add(sub, 3);
    CHECK(attrset_is_subset(sub, sup), "sub should be subset");
    attrset_add(sub, 4);
    CHECK(!attrset_is_subset(sub, sup), "sub should not be subset");
    attrset_free(sub);
    attrset_free(sup);
    PASS();
}

static void test_attrset_clone(void) {
    TEST("attrset_clone");
    AttributeSet* s = attrset_create(4);
    attrset_add(s, 1); attrset_add(s, 2); attrset_add(s, 3);
    AttributeSet* c = attrset_clone(s);
    CHECK(c->n_attrs == s->n_attrs, "clone count mismatch");
    for (int i = 0; i < s->n_attrs; i++) {
        CHECK(attrset_contains(c, s->attr_ids[i]), "clone missing attr");
    }
    attrset_free(s);
    attrset_free(c);
    PASS();
}

/* === Attribute Universe Tests === */

static void test_universe_create(void) {
    TEST("universe_create");
    AttributeUniverse* u = universe_create(16);
    CHECK(u != NULL, "null universe");
    CHECK(u->n_attrs == 0, "non-empty new universe");
    universe_free(u);
    PASS();
}

static void test_universe_add_and_lookup(void) {
    TEST("universe_add_and_lookup");
    AttributeUniverse* u = universe_create(8);
    int id0 = universe_add_attribute(u, "role:admin");
    int id1 = universe_add_attribute(u, "role:user");
    int id2 = universe_add_attribute(u, "dept:finance");
    CHECK(id0 == 0, "wrong first id");
    CHECK(id1 == 1, "wrong second id");
    CHECK(id2 == 2, "wrong third id");
    CHECK(universe_get_id(u, "role:admin") == 0, "id lookup failed");
    CHECK(universe_get_id(u, "dept:finance") == 2, "id lookup failed");
    CHECK(universe_get_id(u, "nonexistent") == -1, "nonexistent found");
    const char* name = universe_get_name(u, 1);
    CHECK(name != NULL && strcmp(name, "role:user") == 0, "name lookup failed");
    CHECK(universe_contains(u, 0), "should contain 0");
    CHECK(!universe_contains(u, 99), "should not contain 99");
    universe_free(u);
    PASS();
}

static void test_universe_prebuilt(void) {
    TEST("universe_prebuilt");
    AttributeUniverse* h = universe_create_healthcare();
    CHECK(h->n_attrs > 10, "healthcare too small");
    CHECK(universe_get_id(h, "role:doctor") >= 0, "missing doctor attr");
    universe_free(h);

    AttributeUniverse* m = universe_create_military();
    CHECK(m->n_attrs > 10, "military too small");
    CHECK(universe_get_id(m, "clearance:top-secret") >= 0, "missing clearance");
    universe_free(m);

    AttributeUniverse* c = universe_create_corporate();
    CHECK(c->n_attrs > 10, "corporate too small");
    CHECK(universe_get_id(c, "role:ceo") >= 0, "missing ceo attr");
    universe_free(c);
    PASS();
}

/* === Modular Arithmetic Tests === */

static void test_mod_add(void) {
    TEST("mod_add");
    long long m = 17;
    CHECK_EQ(mod_add(5, 7, m), 12, "5+7 mod 17");
    CHECK_EQ(mod_add(10, 10, m), 3, "10+10 mod 17");
    CHECK_EQ(mod_add(-3, 5, m), 2, "-3+5 mod 17");
    CHECK_EQ(mod_add(0, 0, m), 0, "0+0");
    PASS();
}

static void test_mod_mul(void) {
    TEST("mod_mul");
    long long m = 17;
    CHECK_EQ(mod_mul(3, 5, m), 15, "3*5 mod 17");
    CHECK_EQ(mod_mul(6, 3, m), 1, "6*3=18 mod 17");
    CHECK_EQ(mod_mul(0, 5, m), 0, "0*5");
    CHECK_EQ(mod_mul(1, 1, m), 1, "1*1");
    PASS();
}

static void test_mod_pow(void) {
    TEST("mod_pow");
    long long m = 17;
    CHECK_EQ(mod_pow(2, 4, m), 16, "2^4=16 mod 17");
    CHECK_EQ(mod_pow(3, 3, m), 10, "3^3=27=10 mod 17");
    CHECK_EQ(mod_pow(2, 0, m), 1, "2^0=1");
    CHECK_EQ(mod_pow(1, 100, m), 1, "1^100=1");
    PASS();
}

static void test_mod_inv(void) {
    TEST("mod_inv");
    long long m = 17;
    CHECK_EQ(mod_inv(3, m), 6, "inv(3) mod 17"); /* 3*6=18=1 mod 17 */
    CHECK_EQ(mod_inv(1, m), 1, "inv(1)=1");
    CHECK_EQ(mod_mul(5, mod_inv(5, m), m), 1, "5 * inv(5) = 1");
    PASS();
}

static void test_is_prime(void) {
    TEST("is_prime");
    CHECK(is_prime(2), "2 is prime");
    CHECK(is_prime(3), "3 is prime");
    CHECK(is_prime(17), "17 is prime");
    CHECK(is_prime(65521), "65521 is prime");
    CHECK(!is_prime(1), "1 not prime");
    CHECK(!is_prime(4), "4 not prime");
    CHECK(!is_prime(100), "100 not prime");
    PASS();
}

/* === PRNG Tests === */

static void test_prng_reproducibility(void) {
    TEST("prng_reproducibility");
    abe_seed_prng(42);
    long long a1 = abe_rand_mod_p(1000);
    long long a2 = abe_rand_mod_p(1000);
    abe_seed_prng(42);
    long long b1 = abe_rand_mod_p(1000);
    long long b2 = abe_rand_mod_p(1000);
    CHECK_EQ(a1, b1, "first value reproducible");
    CHECK_EQ(a2, b2, "second value reproducible");
    PASS();
}

/* === Hash Tests === */

static void test_hash_string_to_zp(void) {
    TEST("hash_string_to_zp");
    long long p = 65521;
    long long h1 = hash_string_to_zp("hello", p);
    long long h2 = hash_string_to_zp("hello", p);
    CHECK_EQ(h1, h2, "same string different hash");
    long long h3 = hash_string_to_zp("world", p);
    CHECK(h1 != h3, "different strings same hash");
    CHECK(h1 >= 0 && h1 < p, "hash out of range");
    PASS();
}

static void test_hash_attribute_to_group(void) {
    TEST("hash_attribute_to_group");
    BilinearGroup* bg = bilinear_group_create_small();
    long long h1 = hash_attribute_to_group("attr:test", bg);
    long long h2 = hash_attribute_to_group("attr:test", bg);
    CHECK_EQ(h1, h2, "deterministic hash");
    CHECK(h1 > 0 && h1 < bg->p, "hash out of group");
    bilinear_group_free(bg);
    PASS();
}

/* === Bilinear Group Tests === */

static void test_bilinear_group(void) {
    TEST("bilinear_group_create");
    BilinearGroup* bg16 = bilinear_group_create(16);
    CHECK(is_prime(bg16->p), "16-bit group not prime");
    CHECK(bg16->g > 0 && bg16->g < bg16->p, "invalid generator");
    bilinear_group_free(bg16);

    BilinearGroup* bg32 = bilinear_group_create(32);
    CHECK(is_prime(bg32->p), "32-bit group not prime");
    bilinear_group_free(bg32);

    BilinearGroup* bg = bilinear_group_create_small();
    CHECK(bg != NULL, "null small group");
    bilinear_group_free(bg);
    PASS();
}

static void test_bilinear_pairing(void) {
    TEST("bilinear_pairing");
    BilinearGroup* bg = bilinear_group_create_small();
    long long p = bg->p;
    /* e(g^a, g^b) = g_target^{a*b} */
    long long a = 3, b = 5;
    long long pairing = bilinear_pairing(a, b, bg);
    long long expected = mod_pow(bg->g_target, mod_mul(a, b, p), p);
    CHECK_EQ(pairing, expected, "pairing correctness");
    bilinear_group_free(bg);
    PASS();
}

static void test_bilinear_product_pairing(void) {
    TEST("bilinear_product_pairing");
    BilinearGroup* bg = bilinear_group_create_small();
    long long p = bg->p;
    long long a[] = {2, 3};
    long long b[] = {5, 7};
    long long prod = bilinear_product_pairing(a, b, 2, bg);
    long long expected = mod_pow(bg->g_target,
        mod_add(mod_mul(2,5,p), mod_mul(3,7,p), p), p);
    CHECK_EQ(prod, expected, "product pairing correctness");
    bilinear_group_free(bg);
    PASS();
}

/* === Group Element Tests === */

static void test_group_element_ops(void) {
    TEST("group_element_ops");
    BilinearGroup* bg = bilinear_group_create_small();
    GroupElement* g1 = ge_create(3, bg->p);
    GroupElement* g2 = ge_create(5, bg->p);
    GroupElement* sum = ge_add(g1, g2);
    CHECK_EQ(sum->value, mod_add(3, 5, bg->p), "ge_add");
    ge_free(sum);
    GroupElement* prod = ge_mul(g1, g2);
    CHECK_EQ(prod->value, mod_mul(3, 5, bg->p), "ge_mul");
    ge_free(prod);
    GroupElement* pow_val = ge_pow(g1, 3);
    CHECK_EQ(pow_val->value, mod_pow(3, 3, bg->p), "ge_pow");
    ge_free(pow_val);
    GroupElement* neg = ge_neg(g1);
    CHECK_EQ(neg->value, (bg->p - 3) % bg->p, "ge_neg");
    ge_free(neg);
    GroupElement* clone = ge_clone(g1);
    CHECK(ge_equal(g1, clone), "ge_equal");
    ge_free(clone);
    ge_free(g1);
    ge_free(g2);
    bilinear_group_free(bg);
    PASS();
}

/* === ABE Instance Tests === */

static void test_abe_instance(void) {
    TEST("abe_instance");
    BilinearGroup* bg = bilinear_group_create_small();
    AttributeUniverse* u = universe_create(8);
    universe_add_attribute(u, "test:attr");
    ABEInstance* abe = abe_instance_create(ABE_SCHEME_CPABE, bg, u);
    CHECK(abe != NULL, "null instance");
    CHECK(abe->scheme_type == ABE_SCHEME_CPABE, "wrong scheme type");
    abe_instance_setup(abe);
    CHECK(abe->alpha != 0, "alpha not set");
    CHECK(abe->beta != 0, "beta not set");
    CHECK(abe->g_alpha != 0, "g_alpha not set");
    abe_instance_free(abe);
    bilinear_group_free(bg);
    universe_free(u);
    PASS();
}

int main(void) {
    printf("=== ABE Core Tests ===\n\n");

    abe_seed_prng(12345);

    test_attrset_create();
    test_attrset_add_and_contains();
    test_attrset_subset();
    test_attrset_clone();

    test_universe_create();
    test_universe_add_and_lookup();
    test_universe_prebuilt();

    test_mod_add();
    test_mod_mul();
    test_mod_pow();
    test_mod_inv();
    test_is_prime();

    test_prng_reproducibility();
    test_hash_string_to_zp();
    test_hash_attribute_to_group();

    test_bilinear_group();
    test_bilinear_pairing();
    test_bilinear_product_pairing();
    test_group_element_ops();
    test_abe_instance();

    printf("\n=== Results: %d passed, %d failed ===\n",
           g_tests_passed, g_tests_failed);
    return g_tests_failed > 0 ? 1 : 0;
}
