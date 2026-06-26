/*
 * example_corporate.c — KP-ABE for Corporate Document Access
 *
 * L6/L7: KP-ABE where keys embed access policies and documents are
 * tagged with attribute sets. Suitable for content distribution
 * where the key issuer defines who can access what.
 */
#include <stdio.h>
#include <stdlib.h>
#include "abe_core.h"
#include "abe_policy.h"
#include "abe_secret_sharing.h"
#include "abe_kpabe.h"

int main(void) {
    printf("========================================\n");
    printf("  KP-ABE Corporate Documents Demo\n");
    printf("========================================\n\n");
    abe_seed_prng(0xC0FFEE);

    AttributeUniverse* u = universe_create_corporate();
    BilinearGroup* bg = bilinear_group_create(32);
    ABEInstance* abe = abe_instance_create(ABE_SCHEME_KPABE, bg, u);

    KPABE_MPK* mpk = NULL; KPABE_MSK* msk = NULL;
    kpabe_setup(abe, &mpk, &msk);

    /* Policy: (department:engineering AND role:manager) OR role:vp */
    int eng = universe_get_id(u, "department:engineering");
    int mgr = universe_get_id(u, "role:manager");
    int vp  = universe_get_id(u, "role:vp");
    int ceo = universe_get_id(u, "role:ceo");
    int fin = universe_get_id(u, "department:finance");
    int sales = universe_get_id(u, "department:sales");

    AccessPolicy* eng_mgr_pol = policy_create_and_gate((int[]){eng, mgr}, 2);
    AccessPolicy* vp_pol = policy_create_and_gate((int[]){vp}, 1);
    AccessPolicy* access_policy = policy_create_kofn(1,
        (AccessPolicy*[]){eng_mgr_pol, vp_pol}, 2);

    printf("Access Policy: (eng AND mgr) OR vp\n");
    policy_print(access_policy, u);
    printf("\n");

    /* KeyGen for the policy */
    KPABE_SK* sk = kpabe_keygen(msk, mpk, access_policy);

    /* Encrypt doc with attributes: eng, sales */
    printf("=== Encrypting quarterly report ===\n");
    AttributeSet* report_attrs = attrset_create(4);
    attrset_add(report_attrs, eng);
    attrset_add(report_attrs, sales);
    KPABE_CT* ct = kpabe_encrypt(mpk, 0xABE2024, report_attrs);

    if (policy_evaluate_root(access_policy, report_attrs)) {
        printf("ACCESS GRANTED for (eng, sales) document\n");
    } else {
        printf("ACCESS DENIED\n");
    }

    /* Encrypt doc with attributes: finance */
    printf("\n=== Encrypting salary data ===\n");
    AttributeSet* salary_attrs = attrset_create(4);
    attrset_add(salary_attrs, fin);
    KPABE_CT* ct2 = kpabe_encrypt(mpk, 0x5A1A2FAB, salary_attrs);

    if (policy_evaluate_root(access_policy, salary_attrs)) {
        printf("ACCESS GRANTED\n");
    } else {
        printf("ACCESS DENIED for finance-only doc\n");
    }

    kpabe_ct_free(ct); kpabe_ct_free(ct2);
    attrset_free(report_attrs); attrset_free(salary_attrs);
    kpabe_sk_free(sk);
    policy_free(access_policy);
    policy_free(eng_mgr_pol); policy_free(vp_pol);
    kpabe_mpk_free(mpk); kpabe_msk_free(msk);
    abe_instance_free(abe); bilinear_group_free(bg); universe_free(u);
    printf("\n=== Corporate Demo Complete ===\n");
    return 0;
}
