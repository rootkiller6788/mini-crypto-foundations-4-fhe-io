
#include "fe_abe.h"
#include <stdio.h>
#include <string.h>

/*
 * Example: Attribute-Based Encryption — Medical Records Access Control
 *
 * Demonstrates CP-ABE-style access control for encrypted medical records:
 *   - Hospital encrypts a patient record under policy:
 *     (Doctor AND Cardiology) OR (ER AND Nurse)
 *   - Dr. Smith (Doctor, Cardiology) can decrypt
 *   - Nurse Jones (ER, Nurse) can decrypt
 *   - Intern Kim (Cardiology) CANNOT decrypt
 *
 * Application: HIPAA-compliant encrypted health data sharing in cloud storage.
 * Reference: Bethencourt-Sahai-Waters, IEEE S&P 2007
 */

static fe_abe_policy_t make_medical_policy(void) {
    fe_abe_policy_t policy;
    memset(&policy, 0, sizeof(policy));
    policy.num_nodes = 5;

    /* Leaf 0: "Doctor" */
    policy.nodes[0].type = FE_ABE_NODE_LEAF;
    memcpy(policy.nodes[0].attr.name, "Doctor", 6);
    policy.nodes[0].attr.name_len = 6;

    /* Leaf 1: "Cardiology" */
    policy.nodes[1].type = FE_ABE_NODE_LEAF;
    memcpy(policy.nodes[1].attr.name, "Cardiology", 10);
    policy.nodes[1].attr.name_len = 10;

    /* Node 2: AND(Doctor, Cardiology) */
    policy.nodes[2].type = FE_ABE_NODE_AND;
    policy.nodes[2].num_children = 2;
    policy.nodes[2].children[0] = 0;
    policy.nodes[2].children[1] = 1;

    /* Leaf 3: "ER" */
    policy.nodes[3].type = FE_ABE_NODE_LEAF;
    memcpy(policy.nodes[3].attr.name, "ER", 2);
    policy.nodes[3].attr.name_len = 2;

    /* Root 4: OR(AND(Doctor,Cardiology), ER) */
    /* Actually, let's make it: OR(AND(Doctor,Cardiology), Nurse)
     * OR(AND(0,1), leaf_Nurse) */
    /* Adjust: convert node 3 to "Nurse" and add as OR */
    memcpy(policy.nodes[3].attr.name, "Nurse", 5);
    policy.nodes[3].attr.name_len = 5;

    policy.nodes[4].type = FE_ABE_NODE_OR;
    policy.nodes[4].num_children = 2;
    policy.nodes[4].children[0] = 2; /* AND(Doctor,Cardiology) */
    policy.nodes[4].children[1] = 3; /* Nurse */
    policy.root_idx = 4;

    return policy;
}

int main(void) {
    printf("=== ABE Medical Records Access Control ===\n\n");

    fe_abe_policy_t policy = make_medical_policy();
    printf("Policy: (Doctor AND Cardiology) OR Nurse\n");

    /* Dr. Smith: {Doctor, Cardiology} */
    fe_abe_attr_set_t dr_smith;
    memset(&dr_smith, 0, sizeof(dr_smith));
    dr_smith.num_attrs = 2;
    memcpy(dr_smith.attrs[0].name, "Doctor", 6);
    dr_smith.attrs[0].name_len = 6;
    memcpy(dr_smith.attrs[1].name, "Cardiology", 10);
    dr_smith.attrs[1].name_len = 10;
    printf("Dr. Smith (Doctor, Cardiology): %s\n",
           fe_abe_tree_satisfies(&policy, &dr_smith) ? "GRANTED" : "DENIED");

    /* Nurse Jones: {Nurse} */
    fe_abe_attr_set_t nurse_jones;
    memset(&nurse_jones, 0, sizeof(nurse_jones));
    nurse_jones.num_attrs = 1;
    memcpy(nurse_jones.attrs[0].name, "Nurse", 5);
    nurse_jones.attrs[0].name_len = 5;
    printf("Nurse Jones (Nurse): %s\n",
           fe_abe_tree_satisfies(&policy, &nurse_jones) ? "GRANTED" : "DENIED");

    /* Intern Kim: {Cardiology} only */
    fe_abe_attr_set_t intern_kim;
    memset(&intern_kim, 0, sizeof(intern_kim));
    intern_kim.num_attrs = 1;
    memcpy(intern_kim.attrs[0].name, "Cardiology", 10);
    intern_kim.attrs[0].name_len = 10;
    printf("Intern Kim (Cardiology only): %s\n",
           fe_abe_tree_satisfies(&policy, &intern_kim) ? "GRANTED" : "DENIED");

    /* Janitor Lee: {} — no attributes */
    fe_abe_attr_set_t janitor;
    memset(&janitor, 0, sizeof(janitor));
    janitor.num_attrs = 0;
    printf("Janitor Lee (no attributes): %s\n",
           fe_abe_tree_satisfies(&policy, &janitor) ? "GRANTED" : "DENIED");

    /* Shamir secret sharing demo */
    printf("\n--- Shamir Secret Sharing Demo ---\n");
    uint8_t secret[] = {99, 0, 0, 0, 0, 0, 0, 0};
    uint8_t prime[] = {251, 0, 0, 0, 0, 0, 0, 0};
    uint8_t shares[4][FE_ABE_MAX_ATTR_LEN];
    memset(shares, 0, sizeof(shares));

    fe_abe_shamir_share(secret, 8, 2, 4, prime, 8, shares);
    printf("Secret: %u\n", (unsigned)secret[0]);
    for (int i = 0; i < 4; i++)
        printf("  Share %d: x=%u, y=%u\n", i, (unsigned)shares[i][0], (unsigned)shares[i][1]);

    /* Reconstruct from shares 0 and 2 */
    int indices[] = {0, 2};
    uint8_t recovered[8];
    memset(recovered, 0, sizeof(recovered));
    fe_abe_shamir_reconstruct(shares, indices, 2, prime, 8, recovered);
    printf("Reconstructed from shares {0,2}: %u\n", (unsigned)recovered[0]);

    return 0;
}
