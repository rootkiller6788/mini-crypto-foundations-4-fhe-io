
#include "fe_ibe.h"
#include <stdio.h>
#include <assert.h>
#include <string.h>

static int tests_run = 0, tests_passed = 0;
#define TEST(name) do { tests_run++; printf("  %s: ", name); } while(0)
#define PASS() do { printf("PASS\n"); tests_passed++; } while(0)
#define FAIL(msg) do { printf("FAIL (%s)\n", msg); } while(0)
#define CHECK(cond, msg) do { if (!(cond)) { FAIL(msg); return 0; } } while(0)

static int test_ibe_setup(void) {
    TEST("IBE setup");
    fe_ibe_params_t params;
    memset(&params, 0, sizeof(params));
    fe_status_t rc = fe_ibe_setup(128, &params);
    CHECK(rc == FE_OK, "setup failed");
    CHECK(params.mpk.scheme_type == FE_TYPE_IBE, "scheme type wrong");
    CHECK(params.mpk.security_param == 128, "security param");
    PASS();
    return 1;
}

static int test_ibe_extract(void) {
    TEST("IBE extract");
    fe_ibe_params_t params;
    fe_ibe_setup(128, &params);

    fe_ibe_id_t id;
    const char *id_str = "alice@example.com";
    memcpy(id.identity, id_str, strlen(id_str));
    id.id_len = strlen(id_str);

    fe_sk_t sk;
    fe_status_t rc = fe_ibe_extract(&params, &id, &sk);
    CHECK(rc == FE_OK, "extract failed");
    CHECK(sk.key_len > 0, "key empty");
    PASS();
    return 1;
}

static int test_ibe_encrypt_decrypt(void) {
    TEST("IBE encrypt/decrypt round-trip");
    fe_ibe_params_t params;
    fe_ibe_setup(128, &params);

    fe_ibe_id_t id;
    const char *id_str = "bob@test.org";
    memcpy(id.identity, id_str, strlen(id_str));
    id.id_len = strlen(id_str);

    fe_sk_t sk;
    fe_status_t rc = fe_ibe_extract(&params, &id, &sk);
    CHECK(rc == FE_OK, "extract");

    fe_message_t msg;
    const char *plain = "secret";
    memcpy(msg.data, plain, strlen(plain));
    msg.len = strlen(plain);

    fe_ct_t ct;
    rc = fe_ibe_encrypt(&params, &id, &msg, &ct);
    CHECK(rc == FE_OK, "encrypt");

    /* ciphertext should not equal plaintext */
    CHECK(memcmp(ct.ct_data, msg.data, msg.len < ct.ct_len ? msg.len : ct.ct_len) != 0,
          "ciphertext equals plaintext");

    fe_message_t dec;
    rc = fe_ibe_decrypt(&params, &sk, &ct, &dec);
    CHECK(rc == FE_OK, "decrypt");

    CHECK(dec.len == msg.len, "dec length mismatch");
    if (msg.len > 0)
        CHECK(memcmp(dec.data, msg.data, msg.len) == 0, "decryption wrong");
    PASS();
    return 1;
}

static int test_ibe_id_match(void) {
    TEST("IBE id match");
    fe_ibe_id_t a, b;
    memcpy(a.identity, "test", 4); a.id_len = 4;
    memcpy(b.identity, "test", 4); b.id_len = 4;
    CHECK(fe_ibe_id_match(&a, &b) == 1, "match");
    b.identity[0] = 'x';
    CHECK(fe_ibe_id_match(&a, &b) == 0, "no match");
    CHECK(fe_ibe_id_match(NULL, &b) == 0, "null");
    PASS();
    return 1;
}

int main(void) {
    printf("Test: fe_ibe\n");
    test_ibe_setup();
    test_ibe_extract();
    test_ibe_encrypt_decrypt();
    test_ibe_id_match();
    printf("  Result: %d/%d passed\n", tests_passed, tests_run);
    return (tests_passed == tests_run) ? 0 : 1;
}
