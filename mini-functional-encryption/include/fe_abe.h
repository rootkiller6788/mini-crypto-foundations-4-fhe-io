/**
 * fe_abe.h — Attribute-Based Encryption (ABE)
 *
 * ABE generalizes IBE: decryption is possible if the key's attributes
 * satisfy the ciphertext's policy (Ciphertext-Policy ABE) or vice versa
 * (Key-Policy ABE).
 *
 * Sahai-Waters (2005) "Fuzzy Identity-Based Encryption" introduced the concept.
 * Goyal-Pandey-Sahai-Waters (2006) "Attribute-Based Encryption for Fine-Grained
 * Access Control of Encrypted Data" formalized KP-ABE.
 * Bethencourt-Sahai-Waters (2007) "Ciphertext-Policy Attribute-Based Encryption"
 * introduced CP-ABE.
 *
 * Formal definition:
 *   Pi_ABE = (Setup, KeyGen, Encrypt, Decrypt)
 *   - Setup(1^lambda, U) -> (mpk, msk) where U is the attribute universe
 *   - KeyGen(msk, S) -> sk_S  where S is a set of attributes
 *   - Encrypt(mpk, A, m) -> ct where A is an access structure
 *   - Decrypt(sk_S, ct) -> m if S satisfies A, else bot
 *
 * Access Structure (L3):
 *   - Monotone Boolean formula over attributes
 *   - Linear Secret Sharing Scheme (LSSS) matrix representation
 *   - Tree-based policy (AND/OR gates, threshold gates)
 *
 * Knowledge Mapping:
 *   L1: ABE definition, KP-ABE vs CP-ABE, access structure
 *   L2: Selective vs adaptive security, monotone access structures
 *   L3: LSSS matrices, Shamir secret sharing, bilinear groups
 *   L4: Security reduction to Decisional Bilinear Diffie-Hellman (DBDH)
 *   L5: Sahai-Waters threshold ABE, GPSW KP-ABE, BSW CP-ABE
 *   L6: Access control on encrypted data
 *   L7: Encrypted cloud storage (medical records, financial data)
 *   L8: Multi-authority ABE, revocation mechanisms
 */

#ifndef FE_ABE_H
#define FE_ABE_H

#include "fe_core.h"

#define FE_ABE_MAX_ATTRS       32
#define FE_ABE_MAX_ATTR_LEN    64
#define FE_ABE_MAX_POLICY_LEN 512
#define FE_ABE_MAX_SHARES      64

/** A single attribute (string). */
typedef struct fe_abe_attr {
    uint8_t name[FE_ABE_MAX_ATTR_LEN];
    size_t name_len;
} fe_abe_attr_t;

/** A set of attributes (e.g., for a user's key). */
typedef struct fe_abe_attr_set {
    fe_abe_attr_t attrs[FE_ABE_MAX_ATTRS];
    size_t num_attrs;
} fe_abe_attr_set_t;

/**
 * L3: Access tree node for policy representation.
 *
 * An access tree T over attributes is a rooted tree where:
 *   - Each leaf node is labeled with an attribute
 *   - Each interior node is a threshold gate (k-of-n)
 *   - For AND gates: k = n (all children must be satisfied)
 *   - For OR gates: k = 1 (any child satisfies)
 */
typedef enum {
    FE_ABE_NODE_LEAF = 0,
    FE_ABE_NODE_AND = 1,
    FE_ABE_NODE_OR  = 2,
    FE_ABE_NODE_THRESHOLD = 3,
} fe_abe_node_type_t;

typedef struct fe_abe_node {
    fe_abe_node_type_t type;
    fe_abe_attr_t attr;           /* for leaf nodes */
    int threshold;                /* for threshold nodes: k */
    int num_children;             /* number of children */
    int children[FE_ABE_MAX_ATTRS]; /* indices into tree nodes array */
} fe_abe_node_t;

typedef struct fe_abe_policy {
    fe_abe_node_t nodes[FE_ABE_MAX_ATTRS * 2];
    size_t num_nodes;
    int root_idx;
} fe_abe_policy_t;

/**
 * L3: Linear Secret Sharing Scheme (LSSS) representation.
 *
 * An LSSS Pi over Z_p is defined by a share-generating matrix M of size
 * l x n and a row-labeling function rho: [l] -> attributes.
 *
 * For a secret s, choose random r2,...,rn and compute
 *   shares = M * (s, r2, ..., rn)^T
 * Share i goes to attribute rho(i).
 *
 * A set S satisfies the access structure iff
 *   (1, 0, ..., 0) is in the span of rows M_i for which rho(i) in S.
 */
typedef struct fe_abe_lsss {
    uint8_t share_matrix[FE_ABE_MAX_SHARES][FE_ABE_MAX_SHARES];
    size_t num_rows;
    size_t num_cols;
    fe_abe_attr_t row_labels[FE_ABE_MAX_SHARES];
    size_t prime_len;
    uint8_t prime[FE_MAX_KEY_LEN];
} fe_abe_lsss_t;

/**
 * L5: Convert access tree to LSSS matrix.
 *
 * From Lewko-Waters (2010) "Decentralizing Attribute-Based Encryption",
 * any monotone access tree can be represented as an LSSS.
 *
 * Algorithm: recursive label then generate shares.
 * Returns 0 on success.
 */
int fe_abe_tree_to_lsss(const fe_abe_policy_t *policy, fe_abe_lsss_t *lsss);

/**
 * L5: Check if attribute set satisfies LSSS access structure.
 *
 * Finds coefficients w_i such that sum_i w_i * M_i = (1, 0, ..., 0)
 * for rows where rho(i) in attrs. Returns 1 if satisfiable, 0 otherwise.
 */
int fe_abe_lsss_satisfies(const fe_abe_lsss_t *lsss,
                           const fe_abe_attr_set_t *attrs,
                           uint8_t *coeffs, size_t *num_coeffs);

/**
 * L2: Check if attribute set satisfies access tree.
 * Recursive evaluation from leaves to root.
 */
int fe_abe_tree_satisfies(const fe_abe_policy_t *policy,
                           const fe_abe_attr_set_t *attrs);

/**
 * L5: Shamir secret sharing over prime field for threshold ABE.
 *
 * Split secret s into n shares such that any k shares can reconstruct s
 * but k-1 shares reveal nothing. Uses a random polynomial of degree k-1.
 *
 * share(s, k, n) -> [s_1, ..., s_n]
 * reconstruct([s_{i_1}, ..., s_{i_k}]) -> s
 */
void fe_abe_shamir_share(const uint8_t *secret, size_t secret_len,
                          int k, int n,
                          const uint8_t *prime, size_t prime_len,
                          uint8_t shares[][FE_ABE_MAX_ATTR_LEN]);

void fe_abe_shamir_reconstruct(const uint8_t shares[][FE_ABE_MAX_ATTR_LEN],
                                const int indices[], int k,
                                const uint8_t *prime, size_t prime_len,
                                uint8_t *secret_out);

#endif /* FE_ABE_H */
