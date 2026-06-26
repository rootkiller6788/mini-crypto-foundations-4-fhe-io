/*
 * example_healthcare.c — CP-ABE for Healthcare Record Access Control
 *
 * Scenario: A hospital uses CP-ABE to encrypt patient records such that
 * only doctors from cardiology or neurology departments can decrypt.
 *
 * L6: Encrypted file sharing with complex access policies (Healthcare)
 * L7: Application — healthcare data protection under HIPAA-like requirements
 *
 * This example demonstrates:
 *   1. Creating a healthcare-specific attribute universe
 *   2. Setting up CP-ABE
 *   3. Generating keys for a doctor in cardiology
 *   4. Encrypting a patient record under "doctor AND (cardiology OR neurology)"
 *   5. Verifying that authorized users can decrypt
 *   6. Verifying that unauthorized users cannot decrypt
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <assert.h>
#include "abe_core.h"
#include "abe_policy.h"
#include "abe_secret_sharing.h"
#include "abe_cpabe.h"

int main(void) {
    printf("========================================\n");
    printf("  CP-ABE Healthcare Records Demo\n");
    printf("========================================\n\n");

    abe_seed_prng(0xCAFEBABE);

    /* Step 1: Create healthcare attribute universe */
    printf("[1] Creating healthcare universe...\n");
    AttributeUniverse* u = universe_create_healthcare();
    universe_print(u);

    int doctor_id  = universe_get_id(u, "role:doctor");
    int nurse_id   = universe_get_id(u, "role:nurse");
    int cardiology = universe_get_id(u, "department:cardiology");
    int neurology  = universe_get_id(u, "department:neurology");
    int oncology   = universe_get_id(u, "department:oncology");

    printf("Doctor ID=%d, Cardiology ID=%d, Neurology ID=%d\n\n",
           doctor_id, cardiology, neurology);

    /* Step 2: Setup CP-ABE */
    printf("[2] Setting up CP-ABE...\n");
    BilinearGroup* bg = bilinear_group_create(32);
    printf("Group: p=%lld (bits=%d)\n", bg->p, bg->prime_bits);

    ABEInstance* abe = abe_instance_create(ABE_SCHEME_CPABE, bg, u);
    CPABE_MPK* mpk = NULL;
    CPABE_MSK* msk = NULL;
    cpabe_setup(abe, &mpk, &msk);
    printf("MPK and MSK generated.\n");
    cpabe_mpk_print(mpk);
    printf("\n");

    /* Step 3: Create access policy: doctor AND (cardiology OR neurology) */
    printf("[3] Creating access policy...\n");
    AccessPolicy* policy = policy_create_medical_record(doctor_id,
        cardiology, neurology);
    printf("Policy: ");
    policy_print(policy, u);
    printf("\n");

    /* Step 4: Generate key for Dr. Smith (cardiology) */
    printf("[4] KeyGen for Dr. Smith (cardiology)...\n");
    AttributeSet* dr_smith_attrs = attrset_create(4);
    attrset_add(dr_smith_attrs, doctor_id);
    attrset_add(dr_smith_attrs, cardiology);
    CPABE_SK* sk_smith = cpabe_keygen(msk, mpk, dr_smith_attrs, bg);
    printf("Dr. Smith's key generated (|S|=%d attributes).\n\n",
           sk_smith->n_attrs);

    /* Step 5: Generate key for Nurse Jones (oncology) */
    printf("[5] KeyGen for Nurse Jones (oncology)...\n");
    AttributeSet* nurse_jones_attrs = attrset_create(4);
    attrset_add(nurse_jones_attrs, nurse_id);
    attrset_add(nurse_jones_attrs, oncology);
    CPABE_SK* sk_jones = cpabe_keygen(msk, mpk, nurse_jones_attrs, bg);
    printf("Nurse Jones's key generated (|S|=%d attributes).\n\n",
           sk_jones->n_attrs);

    /* Step 6: Encrypt a patient record */
    printf("[6] Encrypting patient record...\n");
    long long message = 0xB00B1E5F; /* mock record identifier */
    printf("Plaintext message: %lld (0x%llX)\n", message, message);
    CPABE_CT* ct = cpabe_encrypt(mpk, message, policy, bg);
    printf("Ciphertext generated under policy.\n");
    cpabe_ct_print(ct);
    printf("\n");

    /* Step 7: Dr. Smith attempts decryption */
    printf("[7] Dr. Smith attempting decryption...\n");
    if (policy_evaluate_root(policy, dr_smith_attrs)) {
        printf("  Policy SATISFIED for Dr. Smith (doctor in cardiology).\n");
        long long recovered = cpabe_decrypt(sk_smith, ct, bg);
        printf("  Decrypted message: %lld\n", recovered);
        printf("  Match: %s\n", (recovered == message) ? "YES" : "NO");
    } else {
        printf("  Policy NOT satisfied (unexpected).\n");
    }
    printf("\n");

    /* Step 8: Nurse Jones attempts decryption */
    printf("[8] Nurse Jones attempting decryption...\n");
    if (policy_evaluate_root(policy, nurse_jones_attrs)) {
        printf("  Policy SATISFIED (unexpected — nurse not doctor).\n");
    } else {
        printf("  Policy DENIED for Nurse Jones (nurse in oncology).\n");
        printf("  Nurse Jones cannot access the record.\n");
        long long recovered = cpabe_decrypt(sk_jones, ct, bg);
        printf("  Decryption returned: %lld (expected -1 for failure)\n",
               recovered);
    }
    printf("\n");

    /* Step 9: Alternative authorized user */
    printf("[9] Dr. Patel (neurology) gets a key...\n");
    AttributeSet* dr_patel_attrs = attrset_create(4);
    attrset_add(dr_patel_attrs, doctor_id);
    attrset_add(dr_patel_attrs, neurology);
    CPABE_SK* sk_patel = cpabe_keygen(msk, mpk, dr_patel_attrs, bg);
    if (policy_evaluate_root(policy, dr_patel_attrs)) {
        printf("  Policy SATISFIED for Dr. Patel (doctor in neurology).\n");
        long long recovered = cpabe_decrypt(sk_patel, ct, bg);
        printf("  Decrypted message: %lld\n", recovered);
    }
    printf("\n");

    /* Cleanup */
    cpabe_sk_free(sk_smith);
    cpabe_sk_free(sk_jones);
    cpabe_sk_free(sk_patel);
    attrset_free(dr_smith_attrs);
    attrset_free(nurse_jones_attrs);
    attrset_free(dr_patel_attrs);
    cpabe_ct_free(ct);
    cpabe_mpk_free(mpk);
    cpabe_msk_free(msk);
    policy_free(policy);
    abe_instance_free(abe);
    bilinear_group_free(bg);
    universe_free(u);

    printf("========================================\n");
    printf("  Healthcare Records Demo Complete\n");
    printf("========================================\n");
    return 0;
}
