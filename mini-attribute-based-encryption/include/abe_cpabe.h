/*
 * abe_cpabe.h — Ciphertext-Policy Attribute-Based Encryption (CP-ABE)
 *
 * L1 Definitions:
 *   CP-ABE (Bethencourt, Sahai, Waters, 2007): In Ciphertext-Policy ABE:
 *     - Ciphertexts are associated with an access policy P over attributes
 *     - Secret keys are associated with a set of attributes S
 *     - Decryption succeeds iff S satisfies P (i.e., S ∈ P)
 *
 *   Analogy:
 *     - Ciphertext: "Decryptable by: (role:doctor AND dept:cardiology)"
 *     - Secret key: "Holder has attributes: {role:doctor, dept:cardiology}"
 *
 *   CP-ABE is conceptually similar to traditional RBAC but
 *   cryptographically enforced: the encryptor chooses who can decrypt.
 *
 * L2 Core Concepts:
 *   - CP-ABE is the dual of KP-ABE: the policy is on the ciphertext
 *   - Setup: generates MSK and MPK
 *   - KeyGen(MSK, S): generates a secret key SK_S for attribute set S
 *   - Encrypt(MPK, m, P): encrypts message m under access policy P
 *   - Decrypt(SK_S, CT): decrypts iff S satisfies P
 *
 * L3 Mathematical Structures:
 *   The Bethencourt-Sahai-Waters (BSW) construction:
 *   - Bilinear groups G₁, G_T of prime order p
 *   - Master secret: β ∈ Z_p, α ∈ Z_p
 *   - MPK: (g, h = g^β, f = g^{1/β}, e(g,g)^α)
 *   - MSK: (β, g^α)
 *   - KeyGen: For attribute set S, random r, r_j ∈ Z_p:
 *     SK = (D = g^{(α+r)/β}, ∀j∈S: D_j = g^r · H(j)^{r_j}, D'_j = g^{r_j})
 *   - Encrypt: For policy tree T, share secret s at root:
 *     CT = (T, C' = m · e(g,g)^{α·s}, C = h^s,
 *           ∀ leaf y with attr j: C_y = g^{q_y(0)}, C'_y = H(j)^{q_y(0)})
 *   - Decrypt: Recursive: for leaf j ∈ S:
 *     e(D_j, C_y) / e(D'_j, C'_y) = e(g,g)^{r·q_y(0)}
 *     Reconstruct e(g,g)^{r·s}, then m = C' / (e(C,D) / e(g,g)^{r·s})
 *
 * L4 Fundamental Laws:
 *   - Correctness: If attributes S satisfy the ciphertext's policy P,
 *     then Decrypt(Encrypt(m, P), SK_S) = m.
 *   - Security: IND-CPA under the Decisional Bilinear Diffie-Hellman (DBDH)
 *     assumption in the generic group model (BSW) or selective model (Waters).
 *
 * L5 Algorithms:
 *   - cpabe_setup(): generate MPK and MSK
 *   - cpabe_keygen(): generate secret key for an attribute set
 *   - cpabe_encrypt(): encrypt a message under an access policy
 *   - cpabe_decrypt(): decrypt using a key with a set of attributes
 *
 * L6 Canonical Problems:
 *   - Encrypted file sharing with complex access policies
 *   - Cloud data access control
 *   - Audit log encryption with role-based access
 *
 * Reference: Bethencourt, Sahai, Waters (IEEE S&P 2007)
 *            "Ciphertext-Policy Attribute-Based Encryption"
 *            Waters (ACM CCS 2011) "CP-ABE from LSSS"
 * Courses: MIT 6.875, Stanford CS355, Berkeley CS276, CMU 15-859
 */

#ifndef ABE_CPABE_H
#define ABE_CPABE_H

#include "abe_core.h"
#include "abe_policy.h"
#include "abe_secret_sharing.h"

/* ── CP-ABE Master Public Key ───────────────────────────────────── */

typedef struct {
    ABEInstance*    abe;
    long long       g;             /* generator of G₁ */
    long long       h;             /* h = g^β */
    long long       f;             /* f = g^{1/β} */
    long long       egg_alpha;     /* e(g, g)^α  (in G_T) */
    long long       beta;          /* public β value (not secret in BSW!) */
} CPABE_MPK;

/* ── CP-ABE Master Secret Key ───────────────────────────────────── */

typedef struct {
    long long       beta;          /* β exponent */
    long long       g_alpha;       /* g^α (secret in BSW construction) */
    long long       alpha;         /* α exponent */
} CPABE_MSK;

/* ── CP-ABE Secret Key (for an attribute set) ────────────────────── */

/*
 * A secret key SK_S associated with attribute set S.
 * BSW construction:
 *   D  = g^{(α + r) / β}
 *   For each attribute j ∈ S:
 *     D_j  = g^r · H(j)^{r_j}
 *     D'_j = g^{r_j}
 */
typedef struct {
    AttributeSet*   attr_set;      /* the attribute set S */
    long long       D;             /* main key component */
    int             n_attrs;       /* number of attributes in S */
    int*            attrs;         /* attribute IDs */
    long long*      D_j;           /* D_j for each attribute j */
    long long*      D_j_prime;     /* D'_j for each attribute j */
} CPABE_SK;

/* ── CP-ABE Ciphertext (under a policy) ──────────────────────────── */

/*
 * A ciphertext encrypted under access policy P.
 * BSW construction:
 *   C_tilde = m · e(g, g)^{α · s}
 *   C       = h^s = g^{β·s}
 *   For each leaf y in policy P with attribute j = att(y):
 *     C_y   = g^{q_y(0)}
 *     C'_y  = H(j)^{q_y(0)}
 */
typedef struct {
    AccessPolicy*   policy;        /* the access policy P */
    long long       C_tilde;       /* C̃: masked message */
    long long       C;             /* C: h^s */
    int             n_leaves;      /* number of leaf ciphertext components */
    int*            leaf_attr_ids; /* attribute IDs for leaf components */
    long long*      C_y;           /* C_y for each leaf */
    long long*      C_y_prime;     /* C'_y for each leaf */
} CPABE_CT;

/* ── CP-ABE Scheme API ───────────────────────────────────────────── */

/*
 * Setup(λ) → (MPK, MSK)
 *
 * Generates the master public key and master secret key for CP-ABE.
 *
 * Steps:
 *   1. Choose bilinear group G of prime order p with generator g
 *   2. Choose random α, β ∈ Z_p
 *   3. Compute h = g^β, f = g^{1/β}
 *   4. Compute e(g, g)^α
 */
int cpabe_setup(ABEInstance* abe, CPABE_MPK** mpk_out, CPABE_MSK** msk_out);

/* ── Key Generation ──────────────────────────────────────────────── */

/*
 * KeyGen(MSK, MPK, S) → SK_S
 *
 * Generates a secret key SK_S for attribute set S.
 *
 * Steps:
 *   1. Choose random r ∈ Z_p
 *   2. Set D = g^{(α + r) / β}
 *   3. For each attribute j ∈ S:
 *      Choose random r_j ∈ Z_p
 *      Compute D_j = g^r · H(j)^{r_j}
 *      Compute D'_j = g^{r_j}
 */
CPABE_SK* cpabe_keygen(const CPABE_MSK* msk, const CPABE_MPK* mpk,
                        const AttributeSet* attr_set,
                        const BilinearGroup* bg);

void cpabe_sk_free(CPABE_SK* sk);

/* ── Encryption ─────────────────────────────────────────────────── */

/*
 * Encrypt(MPK, m, P) → CT
 *
 * Encrypts message m under access policy P.
 *
 * Steps:
 *   1. Share secret s at root of policy tree P:
 *      root.share = s, recursively share using (k,n)-Shamir
 *   2. Compute C_tilde = m · e(g, g)^{α · s}
 *   3. Compute C = h^s
 *   4. For each leaf y in P with attribute j:
 *      Compute C_y = g^{q_y(0)}
 *      Compute C'_y = H(j)^{q_y(0)}
 */
CPABE_CT* cpabe_encrypt(const CPABE_MPK* mpk, long long message,
                          const AccessPolicy* policy,
                          const BilinearGroup* bg);

CPABE_CT* cpabe_encrypt_string(const CPABE_MPK* mpk, const char* message,
                                 const AccessPolicy* policy,
                                 const BilinearGroup* bg);

/* ── Decryption ─────────────────────────────────────────────────── */

/*
 * Decrypt(SK_S, CT) → m
 *
 * Decrypts ciphertext CT using secret key SK_S.
 * Returns the message m if S satisfies P, or -1 on failure.
 *
 * Steps:
 *   1. If |S ∩ leaves(P)| < threshold for some gate, return failure
 *   2. For leaves j ∈ S ∩ leaves(P):
 *      Compute pairing ratio:
 *        e(D_j, C_y) / e(D'_j, C'_y) = e(g^r·H(j)^{r_j}, g^{q_y(0)}) /
 *                                      e(g^{r_j}, H(j)^{q_y(0)})
 *                                    = e(g, g)^{r · q_y(0)}
 *   3. Reconstruct e(g, g)^{r · s} via Lagrange interpolation at root
 *   4. Compute m = C_tilde · e(g, g)^{r·s} / e(C, D)
 *         = m · e(g,g)^{αs} · e(g,g)^{rs} / e(g^{βs}, g^{(α+r)/β})
 *         = m · e(g,g)^{αs+rs} / e(g,g)^{s(α+r)}
 *         = m
 */
long long cpabe_decrypt(const CPABE_SK* sk, const CPABE_CT* ct,
                          const BilinearGroup* bg);

char* cpabe_decrypt_string(const CPABE_SK* sk, const CPABE_CT* ct,
                             const BilinearGroup* bg);

/* ── Free Functions ─────────────────────────────────────────────── */

void cpabe_mpk_free(CPABE_MPK* mpk);
void cpabe_msk_free(CPABE_MSK* msk);
void cpabe_ct_free(CPABE_CT* ct);

/* ── CP-ABE Utility Functions ───────────────────────────────────── */

void cpabe_mpk_print(const CPABE_MPK* mpk);
void cpabe_sk_print(const CPABE_SK* sk);
void cpabe_ct_print(const CPABE_CT* ct);

/*
 * Verify CP-ABE structural integrity.
 */
int cpabe_verify_setup(const CPABE_MPK* mpk, const CPABE_MSK* msk,
                         const BilinearGroup* bg);

int cpabe_self_test(const ABEInstance* abe);

/* ── KP-ABE vs CP-ABE Comparison ─────────────────────────────────── */

/*
 * Convert a KP-ABE encryption (attribute set = "descriptive labels")
 * to CP-ABE thinking and vice versa.
 *
 * KP-ABE: "I encrypt under attributes, you have policy key"
 * CP-ABE: "I encrypt under policy, you have attribute key"
 *
 * This function allocates a comparative result string.
 */
char* abe_compare_schemes(void);

/*
 * Determine which ABE scheme type better fits a given use case
 * based on who defines the access policy.
 *
 * Returns: ABE_SCHEME_KPABE or ABE_SCHEME_CPABE
 */
ABESchemeType abe_recommend_scheme(
    int encryptor_controls_policy,   /* 1 if encryptor chooses who can decrypt */
    int keys_are_distributed_offline /* 1 if keys are given out before encryption */
);

#endif /* ABE_CPABE_H */
