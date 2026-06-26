/**
 * fe_ibe.h — Identity-Based Encryption (IBE)
 *
 * IBE allows a sender to encrypt a message using the recipient's identity string
 * (e.g., "alice@example.com") as the public key. A trusted Private Key Generator (PKG)
 * holds a master secret and issues secret keys for verified identities.
 *
 * Formal definition (Boneh-Franklin, 2001):
 *   Pi_IBE = (Setup, Extract, Encrypt, Decrypt) with identities ID in {0,1}*
 *
 * Correctness: for_all lambda, ID, m:
 *   Decrypt(Extract(msk, ID), Encrypt(mpk, ID, m)) = m
 *
 * Security (IND-ID-CPA): Adversary chooses challenge identity ID* after seeing mpk.
 * The IBE is secure if the BDH (Bilinear Diffie-Hellman) assumption holds.
 *
 * Reference:
 *   Boneh & Franklin (2001) "Identity-Based Encryption from the Weil Pairing"
 *   SIAM J. Computing 2003; Crypto 2001
 *
 * Knowledge Mapping:
 *   L1: IBE definition, PKG, identity space
 *   L2: IND-ID-CPA security model, adaptive vs selective ID security
 *   L3: Bilinear pairing e: G1 x G1 -> GT
 *   L4: Boneh-Franklin security reduction to BDH
 *   L5: Extract algorithm, MapToPoint hash
 *   L6: Identity-based key management problem
 *   L7: Encrypted email without PKI (Boneh & Franklin section 6)
 */

#ifndef FE_IBE_H
#define FE_IBE_H

#include "fe_core.h"

#define FE_IBE_MAX_ID_LEN      256
#define FE_IBE_MAX_SHARED_LEN   64

/** IBE identity string. */
typedef struct fe_ibe_id {
    uint8_t identity[FE_IBE_MAX_ID_LEN];
    size_t id_len;
} fe_ibe_id_t;

/**
 * L1: IBE scheme parameters for the Boneh-Franklin construction.
 *
 * Uses a bilinear group (G1, GT, e) of prime order q.
 * Let P be a generator of G1.
 * mpk = (q, G1, GT, e, n, P, P_pub = s * P, H1, H2)
 * msk = s in Z_q*
 */
typedef struct fe_ibe_params {
    fe_mpk_t mpk;
    fe_msk_t msk;
    uint8_t group_prime[FE_MAX_KEY_LEN];
    size_t prime_len;
    uint8_t pairing_desc[FE_MAX_FUNC_DESC_LEN];
    size_t pairing_len;
} fe_ibe_params_t;

/**
 * L1: IBE Setup algorithm.
 *
 * Setup(1^lambda) -> (mpk, msk)
 *
 * Generates a bilinear group of order q, picks random generator P in G1,
 * chooses random s in Z_q*, and sets P_pub = s * P.
 * Outputs mpk = (..., P, P_pub) and msk = s.
 */
fe_status_t fe_ibe_setup(uint32_t lambda, fe_ibe_params_t *params);

/**
 * L1: IBE Key Extraction.
 *
 * Extract(msk, ID) -> d_ID
 *
 * For identity ID, computes Q_ID = H1(ID) in G1* and
 * private key d_ID = s * Q_ID in G1.
 *
 * H1: {0,1}* -> G1* is the MapToPoint hash (random oracle in security proof).
 * d_ID is an element of G1, representing a scalar multiplication.
 *
 * L3 note: d_ID in G1 is serialized as a point on the elliptic curve,
 * containing (x, y) coordinates over the base field GF(q).
 */
fe_status_t fe_ibe_extract(const fe_ibe_params_t *params,
                            const fe_ibe_id_t *id,
                            fe_sk_t *sk);

/**
 * L1: IBE Encryption.
 *
 * Encrypt(mpk, ID, m) -> C
 *
 * Chooses random r in Z_q*, computes:
 *   Q_ID = H1(ID)
 *   g_ID = e(Q_ID, P_pub) in GT  (the "pairing with the master key")
 *   C = (U = r * P, V = m XOR H2(g_ID^r))
 *
 * L3 note: The ciphertext C = (U, V) where U in G1 and V is the masked message.
 * H2: GT -> {0,1}^n is a hash from the target group to bitstrings.
 */
fe_status_t fe_ibe_encrypt(const fe_ibe_params_t *params,
                            const fe_ibe_id_t *id,
                            const fe_message_t *msg,
                            fe_ct_t *ct);

/**
 * L1: IBE Decryption.
 *
 * Decrypt(d_ID, C) -> m
 *
 * Given C = (U, V) and d_ID:
 *   m = V XOR H2(e(d_ID, U))
 *
 * Correctness: e(d_ID, U) = e(s*Q_ID, r*P) = e(Q_ID, P)^{s*r} = e(Q_ID, P_pub)^r
 * Therefore H2(e(d_ID, U)) = H2(g_ID^r), so XOR recovers m.
 */
fe_status_t fe_ibe_decrypt(const fe_ibe_params_t *params,
                            const fe_sk_t *sk,
                            const fe_ct_t *ct,
                            fe_message_t *msg);

/**
 * L5: Deterministic MapToPoint (simplified for educational groups).
 *
 * In the Boneh-Franklin paper, MapToPoint is a random oracle H1: {0,1}* -> G1*.
 * For educational implementation, we hash the identity string to a scalar
 * and multiply the generator: Q_ID = H(ID) * P.
 */
void fe_ibe_map_to_point(const fe_ibe_id_t *id,
                          uint8_t *point_out, size_t *point_len,
                          const fe_ibe_params_t *params);

/**
 * L5: Fujisaki-Okamoto transform for chosen-ciphertext security.
 *
 * Boneh-Franklin BasicIdent is only IND-ID-CPA secure (chosen-plaintext).
 * The Fujisaki-Okamoto transform (PKC 1999) converts to IND-ID-CCA:
 *   Encrypt'(m) = Encrypt(sigma, H3(sigma, m)), where sigma is random.
 *   The ciphertext includes Encrypt(sigma, H3(sigma, m)) plus verification.
 *
 * This function implements the post-processing step.
 */
void fe_ibe_fujisaki_okamoto(const fe_message_t *msg,
                              uint8_t *sigma_out, size_t sigma_len,
                              uint8_t *h_out, size_t h_len);

/**
 * L2: Test whether a given identity matches the key's identity.
 * Used in adaptive security games where the adversary queries
 * Extract on any ID != ID*.
 */
int fe_ibe_id_match(const fe_ibe_id_t *a, const fe_ibe_id_t *b);

/** Clear and free IBE parameters. */
void fe_ibe_params_clear(fe_ibe_params_t *params);

#endif /* FE_IBE_H */
