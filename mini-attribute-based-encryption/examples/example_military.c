/*
 * example_military.c — CP-ABE for Classified Document Access Control
 *
 * L6/L7: Military document classification with compartment-based access.
 * Uses the "classified-doc" policy template.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "abe_core.h"
#include "abe_policy.h"
#include "abe_secret_sharing.h"
#include "abe_cpabe.h"

int main(void) {
    printf("========================================\n");
    printf("  CP-ABE Classified Document Demo\n");
    printf("========================================\n\n");
    abe_seed_prng(0xDEADBEEF);

    AttributeUniverse* u = universe_create_military();
    BilinearGroup* bg = bilinear_group_create(32);
    ABEInstance* abe = abe_instance_create(ABE_SCHEME_CPABE, bg, u);

    int ts = universe_get_id(u, "clearance:top-secret");
    int army = universe_get_id(u, "branch:army");
    int navy = universe_get_id(u, "branch:navy");
    int alpha = universe_get_id(u, "compartment:sigint");
    int marines = universe_get_id(u, "branch:marines");

    AccessPolicy* policy = policy_create_classified_doc(ts, army, navy, alpha);
    printf("Policy: top-secret AND (army OR navy) AND sigint\n");
    policy_print(policy, u);

    CPABE_MPK* mpk = NULL; CPABE_MSK* msk = NULL;
    cpabe_setup(abe, &mpk, &msk);

    /* Army officer with top-secret and sigint */
    AttributeSet* army_officer = attrset_create(6);
    attrset_add(army_officer, ts);
    attrset_add(army_officer, army);
    attrset_add(army_officer, alpha);
    CPABE_SK* sk_army = cpabe_keygen(msk, mpk, army_officer, bg);

    /* Marine officer with top-secret but no sigint */
    AttributeSet* marine_officer = attrset_create(6);
    attrset_add(marine_officer, ts);
    attrset_add(marine_officer, marines);
    CPABE_SK* sk_marine = cpabe_keygen(msk, mpk, marine_officer, bg);

    long long secret_msg = 0xC1A551F13D;
    CPABE_CT* ct = cpabe_encrypt(mpk, secret_msg, policy, bg);
    printf("Encrypted classified document.\n\n");

    printf("Army officer (TS, army, sigint):\n");
    if (policy_evaluate_root(policy, army_officer)) {
        printf("  ACCESS GRANTED — policy satisfied\n");
        long long m = cpabe_decrypt(sk_army, ct, bg);
        printf("  Decrypted: %lld\n", m);
    }

    printf("\nMarine officer (TS, marines, no sigint):\n");
    if (policy_evaluate_root(policy, marine_officer)) {
        printf("  ACCESS GRANTED (unexpected)\n");
    } else {
        printf("  ACCESS DENIED — missing sigint compartment\n");
    }

    cpabe_sk_free(sk_army); cpabe_sk_free(sk_marine);
    attrset_free(army_officer); attrset_free(marine_officer);
    cpabe_ct_free(ct); cpabe_mpk_free(mpk); cpabe_msk_free(msk);
    policy_free(policy); abe_instance_free(abe);
    bilinear_group_free(bg); universe_free(u);
    printf("\n=== Military Demo Complete ===\n");
    return 0;
}
