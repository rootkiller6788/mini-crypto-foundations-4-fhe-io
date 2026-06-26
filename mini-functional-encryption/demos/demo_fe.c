
#include "fe_core.h"
#include "fe_ibe.h"
#include "fe_abe.h"
#include "fe_inner_product.h"
#include "fe_pairing.h"
#include "fe_security.h"
#include <stdio.h>
#include <string.h>

/*
 * Demo: Comprehensive Functional Encryption Showcase
 *
 * Walks through multiple FE schemes demonstrating:
 *   1. IBE for encrypted email
 *   2. ABE for attribute-based access control
 *   3. IPE for private statistics
 *   4. Pairing math foundations
 *   5. Security parameter selection
 */

int main(void) {
    printf("==================================================\n");
    printf("  Functional Encryption — Comprehensive Demo\n");
    printf("==================================================\n\n");

    /* ---- Section 1: Setup and Scheme Types ---- */
    printf("--- 1. FE Scheme Type Overview ---\n");
    printf("Supported types:\n");
    printf("  FE_TYPE_PUBLIC_KEY  = %d (public-key FE)\n", FE_TYPE_PUBLIC_KEY);
    printf("  FE_TYPE_IBE         = %d (identity-based)\n", FE_TYPE_IBE);
    printf("  FE_TYPE_ABE_KP      = %d (key-policy ABE)\n", FE_TYPE_ABE_KP);
    printf("  FE_TYPE_ABE_CP      = %d (ciphertext-policy ABE)\n", FE_TYPE_ABE_CP);
    printf("  FE_TYPE_IPE         = %d (inner product)\n", FE_TYPE_IPE);
    printf("  FE_TYPE_LWE         = %d (lattice-based)\n", FE_TYPE_LWE);

    /* ---- Section 2: IBE Quick Demo ---- */
    printf("\n--- 2. Identity-Based Encryption Quick Demo ---\n");
    fe_ibe_params_t ibe_params;
    fe_status_t rc = fe_ibe_setup(128, &ibe_params);
    printf("IBE Setup: %s\n", fe_status_string(rc));

    fe_ibe_id_t id;
    const char *email = "demo@functional.encryption";
    memcpy(id.identity, email, strlen(email));
    id.id_len = strlen(email);

    fe_sk_t sk;
    rc = fe_ibe_extract(&ibe_params, &id, &sk);
    printf("Extract for '%s': %s\n", email, fe_status_string(rc));

    /* ---- Section 3: ABE Policy Demo ---- */
    printf("\n--- 3. Attribute-Based Encryption Policy Demo ---\n");
    fe_abe_policy_t policy;
    memset(&policy, 0, sizeof(policy));
    policy.num_nodes = 3;
    policy.root_idx = 2;
    policy.nodes[0].type = FE_ABE_NODE_LEAF;
    memcpy(policy.nodes[0].attr.name, "Manager", 7);
    policy.nodes[0].attr.name_len = 7;
    policy.nodes[1].type = FE_ABE_NODE_LEAF;
    memcpy(policy.nodes[1].attr.name, "Finance", 7);
    policy.nodes[1].attr.name_len = 7;
    policy.nodes[2].type = FE_ABE_NODE_AND;
    policy.nodes[2].num_children = 2;
    policy.nodes[2].children[0] = 0;
    policy.nodes[2].children[1] = 1;

    fe_abe_attr_set_t attrs;
    memset(&attrs, 0, sizeof(attrs));
    attrs.num_attrs = 2;
    memcpy(attrs.attrs[0].name, "Manager", 7);
    attrs.attrs[0].name_len = 7;
    memcpy(attrs.attrs[1].name, "Finance", 7);
    attrs.attrs[1].name_len = 7;
    printf("Policy 'Manager AND Finance' satisfied: %s\n",
           fe_abe_tree_satisfies(&policy, &attrs) ? "YES" : "NO");

    /* ---- Section 4: Pairing Demo ---- */
    printf("\n--- 4. Bilinear Pairing Demo ---\n");
    fe_pairing_params_t prm;
    fe_pairing_educational_curve(&prm);
    printf("Curve: y^2 = x^3 + ax + b over GF(p)\n");
    printf("  p = ");
    {
        char buf[64];
        fe_mpz_to_hex(&prm.curve.p, buf, sizeof(buf));
        printf("%s\n", buf);
    }
    printf("  Generator P on curve: %s\n",
           fe_ec_on_curve(&prm.curve, &prm.P) ? "YES" : "NO");

    /* Tripartite Diffie-Hellman */
    fe_mpz_t a, b, c, key;
    fe_mpz_set_u64(&a, 2);
    fe_mpz_set_u64(&b, 3);
    fe_mpz_set_u64(&c, 5);
    fe_pairing_tripartite_dh(&prm, &a, &b, &c, &key);
    printf("Tripartite DH shared key computed.\n");

    /* ---- Section 5: Security Level Selection ---- */
    printf("\n--- 5. Security Level Recommendations ---\n");
    fe_sec_key_sizes_t sizes;
    fe_sec_recommended_sizes(FE_SEC_LEVEL_128, &sizes);
    printf("128-bit security recommendations:\n");
    printf("  RSA modulus:    %d bits\n", sizes.rsa_modulus_bits);
    printf("  ECC curve:      %d bits\n", sizes.ecc_curve_bits);
    printf("  Pairing G1:     %d bits\n", sizes.pairing_g1_bits);
    printf("  LWE dimension:  %d\n", sizes.lwe_dimension);

    fe_sec_recommended_sizes(FE_SEC_LEVEL_256, &sizes);
    printf("256-bit (post-quantum) recommendations:\n");
    printf("  RSA modulus:    %d bits\n", sizes.rsa_modulus_bits);
    printf("  LWE dimension:  %d\n", sizes.lwe_dimension);

    printf("\n==================================================\n");
    printf("  Demo Complete\n");
    printf("==================================================\n");
    return 0;
}
