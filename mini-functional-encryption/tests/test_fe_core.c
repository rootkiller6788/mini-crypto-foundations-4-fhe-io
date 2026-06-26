
#include "fe_core.h"
#include <stdio.h>
#include <assert.h>
#include <string.h>

static int tests_run = 0, tests_passed = 0;

#define TEST(name) do { tests_run++; printf("  %s: ", name); } while(0)
#define PASS() do { printf("PASS\n"); tests_passed++; } while(0)
#define FAIL(msg) do { printf("FAIL (%s)\n", msg); } while(0)
#define CHECK(cond, msg) do { if (!(cond)) { FAIL(msg); return 0; } } while(0)

/* L1: struct sizes and field access */
static int test_struct_types(void) {
    TEST("struct typedefs exist");
    fe_mpk_t mpk;
    fe_msk_t msk;
    fe_sk_t sk;
    fe_ct_t ct;
    fe_message_t msg;
    fe_result_t result;
    memset(&mpk, 0, sizeof(mpk));
    memset(&msk, 0, sizeof(msk));
    memset(&sk, 0, sizeof(sk));
    memset(&ct, 0, sizeof(ct));
    CHECK(sizeof(mpk) > 0, "mpk zero size");
    CHECK(sizeof(msk) > 0, "msk zero size");
    PASS();
    return 1;
}

/* L1: setup/clear/serialize cycle */
static int test_setup_clear(void) {
    TEST("setup and clear cycle");
    fe_mpk_t mpk;
    fe_msk_t msk;
    fe_status_t rc = fe_setup(128, FE_TYPE_IBE, &mpk, &msk);
    CHECK(rc == FE_ERR_NOT_IMPL, "generic setup should defer");
    fe_mpk_clear(&mpk);
    fe_msk_clear(&msk);
    CHECK(mpk.scheme_type == 0, "mpk not cleared");
    PASS();
    return 1;
}

/* L1: serialize/deserialize round-trip */
static int test_serialize(void) {
    TEST("serialize/deserialize round-trip");
    fe_mpk_t mpk, mpk2;
    memset(&mpk, 0, sizeof(mpk));
    mpk.scheme_type = FE_TYPE_IBE;
    mpk.security_param = 128;
    mpk.params_len = 32;
    for (int i = 0; i < 32; i++) mpk.public_params[i] = (uint8_t)i;

    uint8_t buf[1024];
    size_t len = fe_mpk_serialize(&mpk, buf, sizeof(buf));
    CHECK(len == sizeof(fe_mpk_t), "serialize wrong size");

    fe_status_t rc = fe_mpk_deserialize(buf, len, &mpk2);
    CHECK(rc == FE_OK, "deserialize failed");
    CHECK(mpk2.scheme_type == FE_TYPE_IBE, "scheme type mismatch");
    CHECK(mpk2.security_param == 128, "security param mismatch");
    PASS();
    return 1;
}

/* L1: error code to string conversion */
static int test_status_string(void) {
    TEST("status code to string");
    CHECK(strcmp(fe_status_string(FE_OK), "FE_OK") == 0, "FE_OK string");
    CHECK(strcmp(fe_status_string(FE_ERR_PARAM), "FE_ERR_PARAM") == 0, "param string");
    CHECK(strcmp(fe_status_string(FE_ERR_MEMORY), "FE_ERR_MEMORY") == 0, "mem string");
    CHECK(strcmp(fe_status_string(-999), "FE_UNKNOWN") == 0, "unknown string");
    PASS();
    return 1;
}

/* L2: applicability check */
static int test_is_applicable(void) {
    TEST("fe_is_applicable");
    fe_sk_t sk; fe_ct_t ct;
    memset(&sk, 0, sizeof(sk)); memset(&ct, 0, sizeof(ct));
    sk.scheme_type = FE_TYPE_IBE;
    ct.scheme_type = FE_TYPE_IBE;
    CHECK(fe_is_applicable(&sk, &ct) == 1, "matching types");
    ct.scheme_type = FE_TYPE_ABE_KP;
    CHECK(fe_is_applicable(&sk, &ct) == 0, "mismatched types");
    CHECK(fe_is_applicable(NULL, &ct) == 0, "null sk");
    CHECK(fe_is_applicable(&sk, NULL) == 0, "null ct");
    PASS();
    return 1;
}

int main(void) {
    printf("Test: fe_core\n");
    test_struct_types();
    test_setup_clear();
    test_serialize();
    test_status_string();
    test_is_applicable();
    printf("  Result: %d/%d passed\n", tests_passed, tests_run);
    return (tests_passed == tests_run) ? 0 : 1;
}
