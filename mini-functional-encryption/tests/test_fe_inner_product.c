
#include "fe_inner_product.h"
#include <stdio.h>
#include <string.h>

static int tests_run = 0, tests_passed = 0;
#define TEST(name) do { tests_run++; printf("  %s: ", name); } while(0)
#define PASS() do { printf("PASS\n"); tests_passed++; } while(0)
#define FAIL(msg) do { printf("FAIL (%s)\n", msg); } while(0)
#define CHECK(cond, msg) do { if (!(cond)) { FAIL(msg); return 0; } } while(0)

static int test_ipe_setup(void) {
    TEST("IPE setup");
    fe_ipe_params_t params;
    fe_status_t rc = fe_ipe_setup(128, 4, &params);
    CHECK(rc == FE_OK, "setup");
    CHECK(params.vector_dim == 4, "dimension");
    CHECK(!fe_mpz_is_zero(&params.p), "prime non-zero");
    PASS();
    return 1;
}

static int test_ipe_keygen(void) {
    TEST("IPE keygen");
    fe_ipe_params_t params;
    fe_ipe_setup(128, 3, &params);

    fe_ipe_vector_t v;
    memset(&v, 0, sizeof(v));
    v.dim = 3;
    fe_mpz_set_u64(&v.entries[0], 1);
    fe_mpz_set_u64(&v.entries[1], 2);
    fe_mpz_set_u64(&v.entries[2], 3);

    fe_sk_t sk;
    fe_status_t rc = fe_ipe_keygen(&params, &v, &sk);
    CHECK(rc == FE_OK, "keygen");
    CHECK(sk.key_len > 0, "key non-empty");
    PASS();
    return 1;
}

static int test_ipe_encrypt(void) {
    TEST("IPE encrypt");
    fe_ipe_params_t params;
    fe_ipe_setup(128, 2, &params);

    fe_ipe_vector_t x;
    memset(&x, 0, sizeof(x));
    x.dim = 2;
    fe_mpz_set_u64(&x.entries[0], 5);
    fe_mpz_set_u64(&x.entries[1], 7);

    fe_ct_t ct;
    fe_status_t rc = fe_ipe_encrypt(&params, &x, &ct);
    CHECK(rc == FE_OK, "encrypt");
    CHECK(ct.ct_len > 0, "ct non-empty");
    CHECK(ct.aux_len > 0, "aux non-empty");
    PASS();
    return 1;
}

static int test_ipe_rerandomize(void) {
    TEST("IPE key re-randomization");
    fe_ipe_params_t params;
    fe_ipe_setup(128, 2, &params);

    fe_ipe_vector_t v;
    memset(&v, 0, sizeof(v));
    v.dim = 2;
    fe_mpz_set_u64(&v.entries[0], 1);
    fe_mpz_set_u64(&v.entries[1], 1);

    fe_sk_t sk, sk2;
    fe_ipe_keygen(&params, &v, &sk);
    fe_ipe_rerandomize_key(&params, &sk, &sk2);
    CHECK(sk2.key_len > 0, "rerandomized key non-empty");
    PASS();
    return 1;
}

int main(void) {
    printf("Test: fe_inner_product\n");
    test_ipe_setup();
    test_ipe_keygen();
    test_ipe_encrypt();
    test_ipe_rerandomize();
    printf("  Result: %d/%d passed\n", tests_passed, tests_run);
    return (tests_passed == tests_run) ? 0 : 1;
}
