/**
 * fe_security.h — Security Definitions and Models for Functional Encryption
 *
 * Functional encryption has several security notions of varying strength:
 *
 * 1. IND-CPA (Indistinguishability under Chosen-Plaintext Attack):
 *    The standard definition: ciphertexts of m0 and m1 are indistinguishable
 *    for any adversary with access to key-generation oracle, as long as
 *    f(m0) = f(m1) for all queried f.
 *
 * 2. Simulation-Based (SIM) Security:
 *    Requires existence of a simulator that can produce a view indistinguishable
 *    from the real world given only mpk and {f_i, f_i(x)}. This is strictly
 *    stronger than IND and impossible for certain function families in the
 *    standard model (Boneh-Sahai-Waters 2011).
 *
 * 3. Adaptive vs. Selective Security:
 *    - Selective: The adversary commits to the challenge message/function
 *      before seeing mpk (weaker, easier to achieve).
 *    - Adaptive: The adversary chooses adaptively after seeing mpk and
 *      querying keys (stronger, standard model).
 *
 * 4. Function Privacy:
 *    The secret key sk_f hides the function f in addition to hiding x.
 *    Useful when the function itself is sensitive (e.g., proprietary ML model).
 *
 * 5. Collusion Resistance:
 *    Security holds even when the adversary obtains keys for arbitrarily
 *    many functions f_1, ..., f_k, as long as f_i(m0) = f_i(m1) for all i.
 *
 * Reference:
 *   Boneh, Sahai, Waters (TCC 2011) "Functional Encryption: Definitions and Challenges"
 *   O'Neill (ePrint 2010) "Definitional Issues in Functional Encryption"
 *   De Caro et al. (CRYPTO 2010) "Fully Secure Functional Encryption"
 *
 * Knowledge Mapping:
 *   L1: IND-based security for FE
 *   L2: Simulation-based vs indistinguishability-based security
 *   L3: Security game formalization (challenger-adversary model)
 *   L4: Impossibility results: SIM-security impossible for certain classes
 *   L5: Hybrid argument technique for security proofs
 *   L7: Real-world security level selection
 */

#ifndef FE_SECURITY_H
#define FE_SECURITY_H

#include "fe_core.h"

#define FE_SEC_MAX_QUERIES     64
#define FE_SEC_MAX_CHAL_LEN   128

/**
 * L2: Security level enumeration.
 *
 * Bits-of-security mapping:
 *   80 bits — deprecated (log₂ cost of best attack)
 *   112 bits — acceptable until 2030
 *   128 bits — AES-128 equivalent (standard)
 *   192 bits — AES-192
 *   256 bits — AES-256 / post-quantum
 */
typedef enum {
    FE_SEC_LEVEL_80 = 0,
    FE_SEC_LEVEL_112 = 1,
    FE_SEC_LEVEL_128 = 2,
    FE_SEC_LEVEL_192 = 3,
    FE_SEC_LEVEL_256 = 4,
} fe_sec_level_t;

/**
 * L2: Attack model for FE security.
 */
typedef enum {
    FE_SEC_IND_CPA = 0,
    FE_SEC_IND_CCA1 = 1,
    FE_SEC_IND_CCA2 = 2,
    FE_SEC_SIM_BASED = 3,
} fe_sec_model_t;

/**
 * L1: IND-CPA security game state.
 *
 * Game IND-CPA_{FE,A}(lambda):
 *  1. Setup(1^lambda) -> (mpk, msk). Give mpk to A.
 *  2. A queries KeyGen(msk, f_i) adaptively.
 *  3. A chooses (m0, m1) such that f_i(m0) = f_i(m1) for all i.
 *  4. Challenger chooses b in {0,1}, ct = Enc(mpk, mb). Give ct to A.
 *  5. A continues querying KeyGen(msk, f_i) with same constraint.
 *  6. A outputs b' in {0,1}. Win if b' = b.
 *
 * Advantage: Adv = |Pr[b' = b] - 1/2|
 * Π is IND-CPA secure if for all PPT A, Adv is negligible in lambda.
 */
typedef struct fe_security_game {
    fe_sec_level_t sec_level;
    fe_sec_model_t model;
    fe_scheme_type_t scheme_type;

    /* State tracking */
    int phase;          /* 0=setup, 1=key queries, 2=challenge, 3=guess */
    int num_queries;
    fe_message_t queried_funcs[FE_SEC_MAX_QUERIES];

    /* Challenge */
    fe_message_t m0;
    fe_message_t m1;
    int challenge_bit;  /* b in the game */
    fe_ct_t challenge_ct;

    /* Adversary tracking */
    int adv_guess;
    double advantage;
} fe_security_game_t;

/**
 * L3: Initialize a fresh IND-CPA security game.
 */
void fe_sec_game_init(fe_security_game_t *game,
                       fe_sec_level_t level,
                       fe_sec_model_t model,
                       fe_scheme_type_t scheme);

/**
 * L3: Process a key-generation query.
 * Returns FE_OK if query is allowed, FE_ERR_SECURITY if constraint violated.
 *
 * Constraint: The adversary may not query a key that distinguishes
 * the challenge messages (i.e., f(m0) = f(m1) must hold for all queried f).
 */
fe_status_t fe_sec_game_key_query(fe_security_game_t *game,
                                    const fe_message_t *func_desc);

/**
 * L3: Submit challenge messages and receive ciphertext.
 * Encrypts either m0 or m1 based on the hidden bit b.
 * Must only be called once.
 */
fe_status_t fe_sec_game_challenge(fe_security_game_t *game,
                                    const fe_message_t *m0,
                                    const fe_message_t *m1,
                                    const fe_mpk_t *mpk,
                                    const fe_msk_t *msk,
                                    fe_ct_t *ct_out);

/**
 * L3: Submit adversary's guess b' in {0,1}.
 * Computes advantage = |1[guess==bit] - 1/2|.
 */
void fe_sec_game_guess(fe_security_game_t *game, int guess);

/**
 * L2: Check the non-triviality condition for FE security.
 *
 * For any queried function f, verifies f(m0) = f(m1).
 * If this condition is violated for any query, the adversary has
 * a trivial win (and the security definition is vacuously unsatisfied).
 *
 * Returns 1 if condition holds (valid query), 0 otherwise.
 */
int fe_sec_check_nontrivial(const fe_security_game_t *game,
                              const fe_message_t *m0,
                              const fe_message_t *m1);

/**
 * L4: Estimate bit-security from advantage.
 *
 * Given advantage eps after q queries, estimate the number of bits
 * of security: λ_eff ≈ -log₂(eps/q).
 *
 * This implements the concrete security analysis approach
 * (Bellare-Rogaway 2005, "Code-Based Game-Playing Proofs").
 */
int fe_sec_estimate_bits(const fe_security_game_t *game);

/**
 * L7: Map security parameter to recommended key sizes.
 *
 * For RSA/factoring-based:
 *   128-bit security -> 3072-bit modulus
 * For ECC:
 *   128-bit security -> 256-bit curve
 * For pairing-based (BN curves):
 *   128-bit security -> 256-bit G1, 3072-bit GT (embedding degree 12)
 * For lattice-based (LWE):
 *   128-bit security -> dimension ~512, modulus ~2^32 (classical)
 */
typedef struct fe_sec_key_sizes {
    int rsa_modulus_bits;
    int ecc_curve_bits;
    int pairing_g1_bits;
    int pairing_gt_bits;
    int lwe_dimension;
    int lwe_modulus_bits;
} fe_sec_key_sizes_t;

void fe_sec_recommended_sizes(fe_sec_level_t level, fe_sec_key_sizes_t *sizes);

#endif /* FE_SECURITY_H */
