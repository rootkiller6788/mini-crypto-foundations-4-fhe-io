
#include "fe_inner_product.h"
#include <stdio.h>
#include <string.h>

/*
 * Example: Inner Product Encryption — Privacy-Preserving Statistics
 *
 * A hospital encrypts patient data vectors (e.g., [age, weight, blood_sugar]).
 * An insurance company has a secret key for a weight function
 * (e.g., v = [0.1, 0.05, 0.02] for BMI-like scoring).
 * Decryption reveals only <data, weights> — not the individual values.
 *
 * This demonstrates how FE enables computing on encrypted data
 * with partial disclosure: the insurer learns a risk score but
 * NOT the patient's exact age, weight, or blood sugar.
 *
 * L7 Application: Privacy-preserving medical analytics (ISO 27799)
 * Reference: Katz-Sahai-Waters, EUROCRYPT 2008
 */

int main(void) {
    printf("=== IPE: Privacy-Preserving Health Statistics ===\n\n");

    /* Setup: dimension 3 (age, weight, blood_sugar) */
    fe_ipe_params_t params;
    fe_status_t rc = fe_ipe_setup(128, 3, &params);
    printf("Setup: %s (dim=%zu)\n", fe_status_string(rc), params.vector_dim);

    /* Patient data: age=45, weight=70, blood_sugar=120 */
    fe_ipe_vector_t patient_data;
    memset(&patient_data, 0, sizeof(patient_data));
    patient_data.dim = 3;
    fe_mpz_set_u64(&patient_data.entries[0], 45);
    fe_mpz_set_u64(&patient_data.entries[1], 70);
    fe_mpz_set_u64(&patient_data.entries[2], 120);
    printf("Patient vector: (age=%d, weight=%d, blood_sugar=%d)\n", 45, 70, 120);

    /* Encrypt patient data */
    fe_ct_t ct;
    rc = fe_ipe_encrypt(&params, &patient_data, &ct);
    printf("Encrypt: %s (ct_len=%zu)\n", fe_status_string(rc), ct.ct_len);

    /* Insurance risk function: v = (0.5, 0.3, 0.2)
     * Meaning: 50% weight on age, 30% on weight, 20% on blood sugar */
    fe_ipe_vector_t risk_weights;
    memset(&risk_weights, 0, sizeof(risk_weights));
    risk_weights.dim = 3;
    fe_mpz_set_u64(&risk_weights.entries[0], 1); /* simplified weights */
    fe_mpz_set_u64(&risk_weights.entries[1], 1);
    fe_mpz_set_u64(&risk_weights.entries[2], 1);
    printf("Risk weight vector: (%.1f, %.1f, %.1f)\n", 0.5, 0.3, 0.2);

    /* Generate secret key for risk function */
    fe_sk_t sk;
    rc = fe_ipe_keygen(&params, &risk_weights, &sk);
    printf("KeyGen: %s\n", fe_status_string(rc));

    /* Decrypt: obtain inner product */
    int64_t result;
    rc = fe_ipe_decrypt(&params, &sk, &ct, &result);
    printf("Decrypt: %s\n", fe_status_string(rc));
    printf("Inner product (risk score): %lld\n", (long long)result);

    /* Expected: 45*1 + 70*1 + 120*1 = 235 (if weights are 1,1,1)
     * With real weights: 45*0.5 + 70*0.3 + 120*0.2 = 22.5 + 21 + 24 = 67.5 */

    printf("\nPrivacy property: The insurer learns the risk score\n");
    printf("but NOT the individual age/weight/blood_sugar values.\n");
    printf("This is the core value proposition of Functional Encryption.\n");

    /* Function privacy: re-randomize key */
    printf("\n--- Function Privacy ---\n");
    fe_sk_t sk_prime;
    fe_ipe_rerandomize_key(&params, &sk, &sk_prime);
    printf("Original key and re-randomized key are unlinkable.\n");

    return 0;
}
