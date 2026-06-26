/*
 * test_cpabe.c — CP-ABE integration tests
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <assert.h>
#include "abe_core.h"
#include "abe_policy.h"
#include "abe_secret_sharing.h"
#include "abe_cpabe.h"

static int passed = 0, failed = 0;
#define T(n) printf("  TEST: %s ... ", n)
#define P() do { printf("PASS\n"); passed++; } while(0)
#define FM(m) do { printf("FAIL: %s\n", m); failed++; } while(0)
#define CK(c,m) if(!(c)){FM(m);return;}

static void test_setup(void) {
    T("cpabe_setup");
    BilinearGroup* bg = bilinear_group_create_small();
    AttributeUniverse* u = universe_create(8);
    universe_add_attribute(u, "attr0");
    universe_add_attribute(u, "attr1");
    ABEInstance* abe = abe_instance_create(ABE_SCHEME_CPABE, bg, u);
    CPABE_MPK* mpk = NULL;
    CPABE_MSK* msk = NULL;
    int r = cpabe_setup(abe, &mpk, &msk);
    CK(r == 0, "setup failed");
    CK(mpk && msk, "null keys");
    CK(cpabe_verify_setup(mpk, msk, bg), "verify failed");
    cpabe_mpk_free(mpk); cpabe_msk_free(msk);
    abe_instance_free(abe); bilinear_group_free(bg); universe_free(u);
    P();
}

static void test_keygen(void) {
    T("cpabe_keygen");
    BilinearGroup* bg = bilinear_group_create_small();
    AttributeUniverse* u = universe_create(8);
    universe_add_attribute(u, "a0"); universe_add_attribute(u, "a1");
    ABEInstance* abe = abe_instance_create(ABE_SCHEME_CPABE, bg, u);
    CPABE_MPK* mpk = NULL; CPABE_MSK* msk = NULL;
    cpabe_setup(abe, &mpk, &msk);
    AttributeSet* s = attrset_create(2);
    attrset_add(s, 0); attrset_add(s, 1);
    CPABE_SK* sk = cpabe_keygen(msk, mpk, s, bg);
    CK(sk && sk->n_attrs == 2, "keygen failed");
    CK(sk->D != 0, "D zero");
    cpabe_sk_free(sk); attrset_free(s);
    cpabe_mpk_free(mpk); cpabe_msk_free(msk);
    abe_instance_free(abe); bilinear_group_free(bg); universe_free(u);
    P();
}

static void test_encrypt(void) {
    T("cpabe_encrypt");
    BilinearGroup* bg = bilinear_group_create_small();
    AttributeUniverse* u = universe_create(4);
    universe_add_attribute(u, "a0"); universe_add_attribute(u, "a1");
    ABEInstance* abe = abe_instance_create(ABE_SCHEME_CPABE, bg, u);
    CPABE_MPK* mpk = NULL; CPABE_MSK* msk = NULL;
    cpabe_setup(abe, &mpk, &msk);
    int aids[] = {0, 1};
    AccessPolicy* pol = policy_create_and_gate(aids, 2);
    CPABE_CT* ct = cpabe_encrypt(mpk, 100, pol, bg);
    CK(ct && ct->C_tilde != 0, "encrypt failed");
    cpabe_ct_free(ct); policy_free(pol);
    cpabe_mpk_free(mpk); cpabe_msk_free(msk);
    abe_instance_free(abe); bilinear_group_free(bg); universe_free(u);
    P();
}

static void test_self(void) {
    T("cpabe_self_test");
    BilinearGroup* bg = bilinear_group_create_small();
    AttributeUniverse* u = universe_create(4);
    universe_add_attribute(u, "a0"); universe_add_attribute(u, "a1");
    ABEInstance* abe = abe_instance_create(ABE_SCHEME_CPABE, bg, u);
    int r = cpabe_self_test(abe);
    CK(r >= 0, "self test error");
    abe_instance_free(abe); bilinear_group_free(bg); universe_free(u);
    P();
}

static void test_compare(void) {
    T("compare_schemes");
    char* c = abe_compare_schemes();
    CK(c && strlen(c) > 100, "compare too short");
    free(c);
    ABESchemeType t = abe_recommend_scheme(1, 0);
    CK(t == ABE_SCHEME_CPABE, "wrong recommendation");
    P();
}

int main(void) {
    printf("=== CP-ABE Tests ===\n\n");
    abe_seed_prng(77777);
    test_setup(); test_keygen(); test_encrypt();
    test_self(); test_compare();
    printf("\n=== %d passed, %d failed ===\n", passed, failed);
    return failed > 0 ? 1 : 0;
}
