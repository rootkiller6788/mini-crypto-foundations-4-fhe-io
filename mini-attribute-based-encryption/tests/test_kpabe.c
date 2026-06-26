/*
 * test_kpabe.c — KP-ABE integration tests
 */
#include <stdio.h>
#include <stdlib.h>
#include <assert.h>
#include "abe_core.h"
#include "abe_policy.h"
#include "abe_secret_sharing.h"
#include "abe_kpabe.h"

static int passed = 0, failed = 0;
#define T(n) printf("  TEST: %s ... ", n)
#define P() do { printf("PASS\n"); passed++; } while(0)
#define FM(m) do { printf("FAIL: %s\n", m); failed++; } while(0)
#define CK(c,m) if(!(c)){FM(m);return;}

static void test_setup(void) {
    T("kpabe_setup");
    BilinearGroup* bg = bilinear_group_create_small();
    AttributeUniverse* u = universe_create(4);
    universe_add_attribute(u, "a0"); universe_add_attribute(u, "a1");
    ABEInstance* abe = abe_instance_create(ABE_SCHEME_KPABE, bg, u);
    KPABE_MPK* mpk = NULL; KPABE_MSK* msk = NULL;
    int r = kpabe_setup(abe, &mpk, &msk);
    CK(r == 0, "setup failed");
    CK(mpk && msk, "null keys");
    CK(kpabe_verify_setup(mpk, msk, bg), "verify failed");
    kpabe_mpk_free(mpk); kpabe_msk_free(msk);
    abe_instance_free(abe); bilinear_group_free(bg); universe_free(u);
    P();
}

static void test_keygen(void) {
    T("kpabe_keygen");
    BilinearGroup* bg = bilinear_group_create_small();
    AttributeUniverse* u = universe_create(4);
    universe_add_attribute(u, "a0"); universe_add_attribute(u, "a1");
    ABEInstance* abe = abe_instance_create(ABE_SCHEME_KPABE, bg, u);
    KPABE_MPK* mpk = NULL; KPABE_MSK* msk = NULL;
    kpabe_setup(abe, &mpk, &msk);
    int aids[] = {0, 1};
    AccessPolicy* pol = policy_create_and_gate(aids, 2);
    KPABE_SK* sk = kpabe_keygen(msk, mpk, pol);
    CK(sk && sk->n_components == 2, "keygen wrong count");
    CK(sk->D[0] != 0, "D zero");
    kpabe_sk_free(sk); policy_free(pol);
    kpabe_mpk_free(mpk); kpabe_msk_free(msk);
    abe_instance_free(abe); bilinear_group_free(bg); universe_free(u);
    P();
}

static void test_encrypt(void) {
    T("kpabe_encrypt");
    BilinearGroup* bg = bilinear_group_create_small();
    AttributeUniverse* u = universe_create(4);
    universe_add_attribute(u, "a0"); universe_add_attribute(u, "a1");
    ABEInstance* abe = abe_instance_create(ABE_SCHEME_KPABE, bg, u);
    KPABE_MPK* mpk = NULL; KPABE_MSK* msk = NULL;
    kpabe_setup(abe, &mpk, &msk);
    AttributeSet* s = attrset_create(2);
    attrset_add(s, 0); attrset_add(s, 1);
    KPABE_CT* ct = kpabe_encrypt(mpk, 42, s);
    CK(ct && ct->C_prime != 0, "encrypt failed");
    kpabe_ct_free(ct); attrset_free(s);
    kpabe_mpk_free(mpk); kpabe_msk_free(msk);
    abe_instance_free(abe); bilinear_group_free(bg); universe_free(u);
    P();
}

static void test_encrypt_string(void) {
    T("kpabe_encrypt_string");
    BilinearGroup* bg = bilinear_group_create_small();
    AttributeUniverse* u = universe_create(4);
    universe_add_attribute(u, "a0"); universe_add_attribute(u, "a1");
    ABEInstance* abe = abe_instance_create(ABE_SCHEME_KPABE, bg, u);
    KPABE_MPK* mpk = NULL; KPABE_MSK* msk = NULL;
    kpabe_setup(abe, &mpk, &msk);
    AttributeSet* s = attrset_create(2);
    attrset_add(s, 0); attrset_add(s, 1);
    KPABE_CT* ct = kpabe_encrypt_string(mpk, "hello", s);
    CK(ct != NULL, "string encrypt failed");
    kpabe_ct_free(ct); attrset_free(s);
    kpabe_mpk_free(mpk); kpabe_msk_free(msk);
    abe_instance_free(abe); bilinear_group_free(bg); universe_free(u);
    P();
}

static void test_self(void) {
    T("kpabe_self_test");
    BilinearGroup* bg = bilinear_group_create_small();
    AttributeUniverse* u = universe_create(4);
    universe_add_attribute(u, "a0"); universe_add_attribute(u, "a1");
    ABEInstance* abe = abe_instance_create(ABE_SCHEME_KPABE, bg, u);
    int r = kpabe_self_test(abe);
    CK(r >= 0, "self test error");
    abe_instance_free(abe); bilinear_group_free(bg); universe_free(u);
    P();
}

int main(void) {
    printf("=== KP-ABE Tests ===\n\n");
    abe_seed_prng(55555);
    test_setup(); test_keygen(); test_encrypt();
    test_encrypt_string(); test_self();
    printf("\n=== %d passed, %d failed ===\n", passed, failed);
    return failed > 0 ? 1 : 0;
}
