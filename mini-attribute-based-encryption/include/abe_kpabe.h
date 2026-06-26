/*
 * abe_kpabe.h — Key-Policy Attribute-Based Encryption (KP-ABE)
 *
 * L1 Definitions:
 *   KP-ABE (Goyal et al., 2006): In Key-Policy ABE:
 *     - Ciphertexts are associated with a set of descriptive attributes S
 *     - Secret keys are associated with an access policy P
 *     - Decryption succeeds iff S satisfies P (i.e., S ∈ P)
 *
 *   Analogy:
 *     - Ciphertext: "Encrypted for attributes: {role:doctor, dept:cardiology}"
 *     - Secret key: "Can decrypt if: (role:doctor AND dept:cardiology) OR
 *       role:admin"
 *
 * L2 Core Concepts:
 *   - KP-ABE is the dual of CP-ABE: the policy is on the key, not the ciphertext
 *   - Setup: generates a master key (MSK) and public parameters (MPK)
 *   - KeyGen(MSK, P): generates a secret key SK_P for access policy P
 *   - Encrypt(MPK, m, S): encrypts message m under attribute set S
 *   - Decrypt(SK_P, CT): decrypts ciphertext CT iff S satisfies P
 *
 * L3 Mathematical Structures:
 *   The Goyal et al. (2006) construction:
 *   - Bilinear groups G₁, G_T of prime order p
 *   - Master secret: y ∈ Z_p (random)
 *   - For each attribute i ∈ U: t_i ∈ Z_p (random)
 *   - MPK: (g, Y = e(g,g)^y, {T_i = g^{t_i}}_{i∈U})
 *   - MSK: (y, {t_i}_{i∈U})
 *   - KeyGen: For policy tree T, share y at root using threshold SSS
 *     For each leaf attr i with share q_i(0): D_i = g^{q_i(0)/t_i}
 *   - Encrypt: For attribute set S, random s ∈ Z_p
 *     CT = (S, C' = m · Y^s, {E_i = T_i^s}_{i∈S})
 *   - Decrypt: For each leaf i ∈ S covered by policy:
 *     e(D_i, E_i) = e(g, g)^{s·q_i(0)}
 *     Reconstruct e(g,g)^{s·y} via Lagrange, recover m = C' / e(g,g)^{s·y}
 *
 * L4 Fundamental Laws:
 *   - Correctness: If S satisfies P, then Decrypt(Encrypt(m, S), SK_P) = m.
 *   - Security: IND-CPA under the Decisional Bilinear Diffie-Hellman (DBDH)
 *     assumption in the selective-set model.
 *
 * L5 Algorithms:
 *   - kpabe_setup(): generate MPK and MSK
 *   - kpabe_keygen(): generate secret key for a policy
 *   - kpabe_encrypt(): encrypt a message under an attribute set
 *   - kpabe_decrypt(): decrypt a ciphertext using a policy-based key
 *
 * L6 Canonical Problem:
 *   - KP-ABE for fine-grained access control on encrypted data
 *   - Policy evaluation over encrypted data
 *
 * Reference: Goyal, Pandey, Sahai, Waters (ACM CCS 2006)
 *            "Attribute-Based Encryption for Fine-Grained Access Control
 *             of Encrypted Data"
 * Courses: MIT 6.875, Stanford CS355, Berkeley CS276
 */

#ifndef ABE_KPABE_H
#define ABE_KPABE_H

#include "abe_core.h"
#include "abe_policy.h"
#include "abe_secret_sharing.h"

/* ── KP-ABE Master Public Key ───────────────────────────────────── */

typedef struct {
    ABEInstance*        abe;           /* underlying ABE instance */
    /* Public parameters */
    long long           g;             /* generator */
    long long           Y;             /* e(g, g)^y  (in GT) */
    long long*          T;             /* T[i] = g^{t_i} for each attribute i */
    int                 n_attrs;       /* number of attributes in universe */
} KPABE_MPK;

/* ── KP-ABE Master Secret Key ───────────────────────────────────── */

typedef struct {
    long long           y;             /* master secret exponent */
    long long*          t;             /* t[i]: attribute-specific secret exponents */
    int                 n_attrs;       /* number of attributes */
} KPABE_MSK;

/* ── KP-ABE Secret Key (for a policy) ────────────────────────────── */

/*
 * A secret key SK_P associated with access policy P.
 * For each leaf node attr i in policy P, the key contains
 * the component D_i = g^{q_i(0) / t_i} where q_i(0) is the
 * secret share at leaf i.
 */
typedef struct {
    AccessPolicy*       policy;        /* the access policy this key can satisfy */
    int                 n_components;  /* number of leaf components */
    long long*          component_attrs; /* attribute IDs for each component */
    long long*          D;             /* D[i] = g^{share_i / t_{attr_i}} */
} KPABE_SK;

/* ── KP-ABE Ciphertext ───────────────────────────────────────────── */

/*
 * A ciphertext encrypted under attribute set S.
 * CT = (S, C', {E_i}_{i∈S})
 *   C' = m · Y^s = m · e(g,g)^{y·s}
 *   E_i = T_i^s = g^{t_i · s}
 */
typedef struct {
    AttributeSet*       attr_set;      /* S: the attribute set */
    long long           C_prime;       /* C': encrypted message component */
    long long*          E;             /* E[i]: attribute-specific ciphertext components */
    int                 n_components;  /* |S| */
} KPABE_CT;

/* ── KP-ABE Scheme API ───────────────────────────────────────────── */

/*
 * Setup(λ, U) → (MPK, MSK)
 *
 * Generates the master public key and master secret key for KP-ABE.
 *
 * Steps:
 *   1. Choose bilinear group G of order p with generator g
 *   2. Choose random y ∈ Z_p
 *   3. For each attribute i ∈ U: choose random t_i ∈ Z_p
 *   4. Compute Y = e(g, g)^y
 *   5. Compute T_i = g^{t_i} for each i
 *
 * Returns (MPK, MSK) pair. Caller is responsible for freeing both.
 *
 * Complexity: O(|U|) group operations.
 */
int kpabe_setup(ABEInstance* abe, KPABE_MPK** mpk_out, KPABE_MSK** msk_out);

/* ── Key Generation ──────────────────────────────────────────────── */

/*
 * KeyGen(MSK, MPK, P) → SK_P
 *
 * Generates a secret key SK_P for access policy P.
 *
 * Steps:
 *   1. Share master secret y at the root of the policy tree P
 *      using (k,n)-threshold secret sharing recursively
 *   2. For each leaf node with attribute i:
 *      Let q_i(0) be the share at that leaf
 *      Compute D_i = g^{q_i(0) / t_i}
 *   3. Return SK_P = (P, {D_i}_{i ∈ leaves(P)})
 *
 * Complexity: O(|P| · poly(λ)) group operations.
 */
KPABE_SK* kpabe_keygen(const KPABE_MSK* msk, const KPABE_MPK* mpk,
                        const AccessPolicy* policy);

/*
 * Free a KP-ABE secret key.
 */
void kpabe_sk_free(KPABE_SK* sk);

/* ── Encryption ─────────────────────────────────────────────────── */

/*
 * Encrypt(MPK, m, S) → CT
 *
 * Encrypts message m under attribute set S.
 *
 * Steps:
 *   1. Choose random s ∈ Z_p
 *   2. Compute C' = m · Y^s = m · e(g, g)^{y·s}
 *   3. For each attribute i ∈ S: compute E_i = T_i^s = g^{t_i · s}
 *   4. Return CT = (S, C', {E_i}_{i∈S})
 *
 * Message m is represented as an integer modulo p.
 *
 * Complexity: O(|S|) group operations.
 */
KPABE_CT* kpabe_encrypt(const KPABE_MPK* mpk, long long message,
                          const AttributeSet* attr_set);

/*
 * Encrypt a string message (encoded as an integer).
 * Uses simple encoding: each character as a digit in base-256.
 */
KPABE_CT* kpabe_encrypt_string(const KPABE_MPK* mpk, const char* message,
                                 const AttributeSet* attr_set);

/* ── Decryption ─────────────────────────────────────────────────── */

/*
 * Decrypt(SK_P, CT) → m
 *
 * Decrypts ciphertext CT using secret key SK_P.
 * Returns the message m if S satisfies P, or -1 on failure.
 *
 * Steps:
 *   1. If the attribute set S in CT does not satisfy the policy P in SK,
 *      return failure.
 *   2. For each attribute i ∈ S ∩ leaves(P):
 *      Compute pairing: e(D_i, E_i) = e(g^{q_i(0)/t_i}, g^{t_i·s})
 *                                   = e(g, g)^{s · q_i(0)}
 *   3. Using Lagrange interpolation at the root:
 *      Reconstruct e(g, g)^{s · q_root(0)} = e(g, g)^{s · y}
 *   4. Recover m = C' / e(g, g)^{s · y}
 *
 * Complexity: O(|S ∩ leaves(P)|) pairing operations.
 */
long long kpabe_decrypt(const KPABE_SK* sk, const KPABE_CT* ct,
                         const BilinearGroup* bg);

/*
 * Decrypt a ciphertext that contains a string message.
 * Returns the decoded string (caller must free), or NULL on failure.
 */
char* kpabe_decrypt_string(const KPABE_SK* sk, const KPABE_CT* ct,
                            const BilinearGroup* bg);

/* ── Free Functions ─────────────────────────────────────────────── */

void kpabe_mpk_free(KPABE_MPK* mpk);
void kpabe_msk_free(KPABE_MSK* msk);
void kpabe_ct_free(KPABE_CT* ct);

/* ── KP-ABE Utility Functions ───────────────────────────────────── */

/* Print the master public key */
void kpabe_mpk_print(const KPABE_MPK* mpk);

/* Print a secret key (for debugging; does not reveal exponents!) */
void kpabe_sk_print(const KPABE_SK* sk);

/* Print a ciphertext */
void kpabe_ct_print(const KPABE_CT* ct);

/*
 * Verify that a KP-ABE scheme instance is well-formed:
 *   - All T[i] are in the correct group
 *   - Y = e(g, g)^y
 *   - t[i] values match T[i] values
 *
 * Returns 1 if valid, 0 otherwise.
 */
int kpabe_verify_setup(const KPABE_MPK* mpk, const KPABE_MSK* msk,
                         const BilinearGroup* bg);

/*
 * Test the self-consistency of KP-ABE:
 *   Encrypt then Decrypt with a matching key/policy pair
 *   Should return the original message.
 */
int kpabe_self_test(const ABEInstance* abe);

#endif /* ABE_KPABE_H */
