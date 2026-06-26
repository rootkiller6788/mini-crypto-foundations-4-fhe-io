/*
 * demo_policy_tree.c — Visual demonstration of access policy trees
 *
 * Demonstrates the construction, evaluation, and LSSS conversion
 * of various access policy tree topologies.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "abe_core.h"
#include "abe_policy.h"
#include "abe_secret_sharing.h"

int main(void) {
    printf("========================================\n");
    printf("  Access Policy Tree Demo\n");
    printf("========================================\n\n");
    abe_seed_prng(0xBEEF);

    AttributeUniverse* u = universe_create(8);
    for (int i = 0; i < 8; i++) {
        char name[32];
        snprintf(name, sizeof(name), "attr_%d", i);
        universe_add_attribute(u, name);
    }

    printf("--- Simple AND Gate ---\n");
    AccessPolicy* p_and = policy_create_and_gate((int[]){0,1,2}, 3);
    policy_print(p_and, u);
    printf("Leaves: %d, Depth: %d\n\n",
           policy_count_leaves(p_and), policy_max_depth(p_and));

    printf("--- Simple OR Gate ---\n");
    AccessPolicy* p_or = policy_create_or_gate((int[]){3,4,5}, 3);
    policy_print(p_or, u);
    printf("Leaves: %d, Depth: %d\n\n",
           policy_count_leaves(p_or), policy_max_depth(p_or));

    printf("--- 2-of-4 Threshold ---\n");
    AccessPolicy* p_thresh = policy_create_threshold(2, (int[]){0,1,2,3}, 4);
    policy_print(p_thresh, u);
    printf("Leaves: %d, Depth: %d\n\n",
           policy_count_leaves(p_thresh), policy_max_depth(p_thresh));

    printf("--- Complex: (a0 AND a1) OR (a2 AND a3) ---\n");
    AccessPolicy* left = policy_create_and_gate((int[]){0,1}, 2);
    AccessPolicy* right = policy_create_and_gate((int[]){2,3}, 2);
    AccessPolicy* complex = policy_create_kofn(1,
        (AccessPolicy*[]){left, right}, 2);
    policy_print(complex, u);
    printf("Leaves: %d, Depth: %d, Thresholds: %d\n\n",
           policy_count_leaves(complex), policy_max_depth(complex),
           policy_count_thresholds(complex));

    /* LSSS conversion */
    printf("--- LSSS Conversion for Complex Policy ---\n");
    long long prime = 65521;
    LSSS* lsss = policy_to_lsss(complex, prime);
    lsss_print(lsss, u);
    printf("\n");

    /* Authorization check */
    AttributeSet* s1 = attrset_create(4);
    attrset_add(s1, 0); attrset_add(s1, 1);
    printf("Set {a0,a1} authorized: %s\n",
           lsss_is_authorized(lsss, s1, prime) ? "YES" : "NO");
    attrset_free(s1);

    AttributeSet* s2 = attrset_create(4);
    attrset_add(s2, 0); attrset_add(s2, 2);
    printf("Set {a0,a2} authorized: %s\n",
           lsss_is_authorized(lsss, s2, prime) ? "YES" : "NO");
    attrset_free(s2);

    AttributeSet* s3 = attrset_create(4);
    attrset_add(s3, 2); attrset_add(s3, 3);
    printf("Set {a2,a3} authorized: %s\n",
           lsss_is_authorized(lsss, s3, prime) ? "YES" : "NO");
    attrset_free(s3);

    AttributeSet* s4 = attrset_create(4);
    attrset_add(s4, 5);
    printf("Set {a5} authorized: %s\n",
           lsss_is_authorized(lsss, s4, prime) ? "YES" : "NO");
    attrset_free(s4);

    /* DNF conversion */
    printf("\n--- DNF of Complex Policy ---\n");
    PolicyDNF* dnf = policy_to_dnf(complex, u);
    policy_dnf_print(dnf, u);

    /* Cleanup */
    policy_dnf_free(dnf);
    lsss_free(lsss);
    policy_free(complex);
    policy_free(left); policy_free(right);
    policy_free(p_and); policy_free(p_or); policy_free(p_thresh);
    universe_free(u);
    printf("\n=== Policy Tree Demo Complete ===\n");
    return 0;
}
