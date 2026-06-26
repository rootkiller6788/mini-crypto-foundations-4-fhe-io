
#include "fe_pairing.h"
#include <stdio.h>
#include <string.h>

static int tests_run = 0, tests_passed = 0;
#define TEST(name) do { tests_run++; printf("  %s: ", name); } while(0)
#define PASS() do { printf("PASS\n"); tests_passed++; } while(0)
#define FAIL(msg) do { printf("FAIL (%s)\n", msg); } while(0)
#define CHECK(cond, msg) do { if (!(cond)) { FAIL(msg); return 0; } } while(0)

static int test_educational_curve(void) {
    TEST("educational curve init");
    fe_pairing_params_t params;
    fe_pairing_educational_curve(&params);
    CHECK(params.curve.p.limbs[0] == 97, "p = 97");
    CHECK(params.curve.a.limbs[0] == 3, "a = 3");
    CHECK(params.r.limbs[0] == 5, "r = 5");
    CHECK(params.P.infinity == 0, "P not infinity");
    PASS();
    return 1;
}

static int test_point_on_curve(void) {
    TEST("point on curve check");
    fe_pairing_params_t params;
    fe_pairing_educational_curve(&params);
    CHECK(fe_ec_on_curve(&params.curve, &params.P) == 1, "P on curve");
    CHECK(fe_ec_on_curve(&params.curve, &params.Q) == 1, "Q on curve");

    /* point at infinity is always on curve */
    fe_ec_point_t O;
    memset(&O, 0, sizeof(O));
    O.infinity = 1;
    CHECK(fe_ec_on_curve(&params.curve, &O) == 1, "O on curve");
    PASS();
    return 1;
}

static int test_ec_add_dbl(void) {
    TEST("EC add and double");
    fe_pairing_params_t params;
    fe_pairing_educational_curve(&params);

    fe_ec_point_t R;
    fe_ec_add(&params.curve, &params.P, &params.Q, &R);
    CHECK(R.infinity == 0, "P+Q not infinity");
    CHECK(fe_ec_on_curve(&params.curve, &R) == 1, "P+Q on curve");

    fe_ec_point_t D;
    fe_ec_dbl(&params.curve, &params.P, &D);
    CHECK(D.infinity == 0, "2P not infinity");
    CHECK(fe_ec_on_curve(&params.curve, &D) == 1, "2P on curve");
    PASS();
    return 1;
}

static int test_ec_mul(void) {
    TEST("EC scalar multiply");
    fe_pairing_params_t params;
    fe_pairing_educational_curve(&params);

    fe_mpz_t k;
    fe_mpz_set_u64(&k, 3);
    fe_ec_point_t R;
    fe_ec_mul(&params.curve, &k, &params.P, &R);
    CHECK(fe_ec_on_curve(&params.curve, &R) == 1, "3P on curve");
    PASS();
    return 1;
}

static int test_pairing_weil(void) {
    TEST("Weil pairing");
    fe_pairing_params_t params;
    fe_pairing_educational_curve(&params);

    fe_mpz_t result;
    fe_status_t rc = fe_pairing_weil(&params, &params.P, &params.Q, &result);
    CHECK(rc == FE_OK, "Weil pairing computed");
    CHECK(!fe_mpz_is_zero(&result), "non-zero result");
    PASS();
    return 1;
}

static int test_tripartite_dh(void) {
    TEST("Joux tripartite DH");
    fe_pairing_params_t params;
    fe_pairing_educational_curve(&params);

    fe_mpz_t a, b, c, k1, k2;
    fe_mpz_set_u64(&a, 2);
    fe_mpz_set_u64(&b, 3);
    fe_mpz_set_u64(&c, 7);

    /* Each party computes the same key */
    fe_pairing_tripartite_dh(&params, &a, &b, &c, &k1);
    fe_pairing_tripartite_dh(&params, &b, &c, &a, &k2);
    CHECK(fe_mpz_equal(&k1, &k2) == 1, "keys match");
    PASS();
    return 1;
}

int main(void) {
    printf("Test: fe_pairing\n");
    test_educational_curve();
    test_point_on_curve();
    test_ec_add_dbl();
    test_ec_mul();
    test_pairing_weil();
    test_tripartite_dh();
    printf("  Result: %d/%d passed\n", tests_passed, tests_run);
    return (tests_passed == tests_run) ? 0 : 1;
}
