/*
 * abe_policy.h — Access Policies: Trees, LSSS, and Evaluation
 *
 * L1 Definitions:
 *   - Access Policy: A boolean function over attribute sets, often
 *     represented as an access tree with threshold gates.
 *   - Access Tree: A rooted tree where:
 *       * Each leaf node has an attribute from the universe
 *       * Each internal node has a (k-of-n) threshold gate
 *       * k ∈ [1, n] where n = number of children
 *   - AND gate: k = n (all children must be satisfied)
 *   - OR gate: k = 1 (at least one child must be satisfied)
 *   - Monotonicity: Adding attributes cannot change "satisfied" to "not satisfied"
 *
 * L2 Core Concepts:
 *   - Policy evaluation: Traverse the tree bottom-up from leaves to root
 *   - Threshold satisfaction: Node is satisfied if ≥ k children are satisfied
 *   - LSSS (Linear Secret Sharing Scheme): Matrix-based representation of
 *     monotone access structures. Every LSSS defines a secret-sharing scheme.
 *   - M ⨯ v = shares: Each row of M represents a share, ρ maps rows to attributes
 *
 * L3 Mathematical Structures:
 *   - Access Tree as DAG with threshold semantics
 *   - LSSS matrix M ∈ Z_p^{ℓ × n} with labeling function ρ: [ℓ] → U
 *   - Target vector: (1, 0, ..., 0) for secret reconstruction
 *
 * L4 Fundamental Laws:
 *   - Theorem (Beimel): Every monotone access structure has an LSSS representation
 *   - Theorem (Secret Reconstruction): For any authorized set S,
 *     ∃ constants {ω_i} s.t. Σ ω_i · (row_i · v) = s (the secret)
 *     These constants can be found via Gaussian elimination.
 *
 * L5 Algorithms:
 *   - Access tree → LSSS conversion
 *   - Policy evaluation (recursive threshold check)
 *   - Secret reconstruction vector computation
 *   - Policy satisfiability checking
 *
 * Reference: Lewko-Waters (2010) "Decentralizing ABE";
 *            Waters (2011) "CP-ABE from LSSS";
 *            Beimel (1996) "Secure Schemes for Secret Sharing and Key Distribution"
 * Courses: MIT 6.875, Stanford CS355, Berkeley CS276
 */

#ifndef ABE_POLICY_H
#define ABE_POLICY_H

#include "abe_core.h"

/* ── Access Tree Node ──────────────────────────────────────────── */

typedef struct PolicyNode {
    int       node_id;          /* unique node identifier (0 = root) */
    NodeType  type;             /* LEAF, AND, OR, THRESHOLD */
    int       threshold;        /* k for (k,n)-threshold gate */
    int       num_children;     /* n = number of children */
    int*      children;         /* array of child node IDs */
    int       attr_id;          /* attribute ID (for leaf nodes) */
    char      attr_name[ABE_MAX_ATTR_NAME_LEN]; /* attribute name (for leaf nodes) */
    /* For LSSS: the vector v assigned to this node during secret distribution */
    long long share;             /* the share value for this node */
} PolicyNode;

/* ── Access Policy (Tree) ────────────────────────────────────────── */

typedef struct _AccessPolicy {
    PolicyNode* nodes;          /* array of all nodes */
    int         num_nodes;      /* total number of nodes */
    int         capacity;       /* allocated capacity */
    int         root_id;        /* root node ID (always 0) */
} AccessPolicy;

/* ── Policy Construction ─────────────────────────────────────────── */

/* Create an empty policy */
AccessPolicy* policy_create(int capacity);

/* Get a free node index */
int policy_new_node(AccessPolicy* policy);

/* Add a leaf node (attribute gate) */
int policy_add_leaf(AccessPolicy* policy, int attr_id,
                     const char* attr_name);

/* Add an AND gate: n children, all must be satisfied */
int policy_add_and_gate(AccessPolicy* policy, int num_children,
                         const int* child_ids);

/* Add an OR gate: n children, at least 1 must be satisfied */
int policy_add_or_gate(AccessPolicy* policy, int num_children,
                        const int* child_ids);

/* Add a (k,n)-threshold gate: at least k of n children */
int policy_add_threshold_gate(AccessPolicy* policy, int k,
                               int num_children, const int* child_ids);

/* Set the root node of the policy */
void policy_set_root(AccessPolicy* policy, int node_id);

/* Copy policy */
AccessPolicy* policy_clone(const AccessPolicy* policy);
void          policy_free(AccessPolicy* policy);
void          policy_print(const AccessPolicy* policy,
                           const AttributeUniverse* universe);

/* ── Policy Evaluation ───────────────────────────────────────────── */

/*
 * Evaluate whether an attribute set satisfies the policy.
 * Returns 1 if satisfied, 0 otherwise.
 *
 * Algorithm: Post-order traversal. For each leaf, check if the attribute
 * is in the set. For each internal node, check if enough children are
 * satisfied.
 *
 * L5 Algorithm: Recursive threshold satisfaction check.
 * Complexity: O(|nodes| · log |S|) for attribute lookups.
 */
int policy_evaluate(const AccessPolicy* policy, int node_id,
                     const AttributeSet* attr_set);

/* Evaluate the entire policy (from root) */
int policy_evaluate_root(const AccessPolicy* policy,
                          const AttributeSet* attr_set);

/* ── Pre-built Policies ──────────────────────────────────────────── */

/*
 * Standard access policy templates for common scenarios:
 *
 * "and-gate": (A1 AND A2 AND ... AND An)
 *   All specified attributes must be present.
 *
 * "or-gate": (A1 OR A2 OR ... OR An)
 *   At least one specified attribute must be present.
 *
 * "threshold": k-of-n threshold over specified attributes.
 *
 * "medical-record": (role:doctor AND (department:cardiology OR
 *                    department:neurology))
 *   Doctor from cardiology or neurology department.
 *
 * "classified-doc": (clearance:top-secret AND (branch:army OR branch:navy)
 *                    AND compartment:alpha)
 *   Top-secret clearance in army or navy with alpha compartment.
 */
AccessPolicy* policy_create_and_gate(const int* attr_ids, int n_attrs);
AccessPolicy* policy_create_or_gate(const int* attr_ids, int n_attrs);
AccessPolicy* policy_create_threshold(int k, const int* attr_ids, int n_attrs);
AccessPolicy* policy_create_medical_record(int doctor_attr,
               int cardiology_attr, int neurology_attr);
AccessPolicy* policy_create_classified_doc(int topsecret_attr,
               int army_attr, int navy_attr, int alpha_attr);

/*
 * "k-of-n threshold over arbitrary children" where children are already
 * created policy subtrees rooted at child_ids.
 */
AccessPolicy* policy_create_kofn(int k, AccessPolicy* child_policies[],
                                  int n_children);

/* ── LSSS (Linear Secret Sharing Scheme) ─────────────────────────── */

/*
 * LSSS Matrix representation of a monotone access structure:
 *   M ∈ Z_p^{ℓ × n}: share-generating matrix
 *   ρ: [ℓ] → U: row labeling function (maps rows to attributes)
 *
 * For a secret s ∈ Z_p, choose random r₂, ..., r_n ∈ Z_p, form
 * v = (s, r₂, ..., r_n)^T, and compute shares λ_i = M_i · v.
 *
 * Reconstruction: For any authorized set S, there exist constants
 * ω_i ∈ Z_p such that Σ_{i:ρ(i)∈S} ω_i · λ_i = s.
 */
typedef struct {
    long long* matrix;         /* flattened ℓ × n matrix, row-major */
    int        num_rows;       /* ℓ */
    int        num_cols;       /* n */
    int*       row_attr;       /* ρ(i): attribute ID for each row */
    int        capacity_rows;  /* allocated rows */
    int        capacity_cols;  /* allocated columns */
} LSSS;

LSSS* lsss_create(int capacity_rows, int capacity_cols);
void  lsss_set_cell(LSSS* lsss, int row, int col, long long val);
long long lsss_get_cell(const LSSS* lsss, int row, int col);
void  lsss_set_row_attr(LSSS* lsss, int row, int attr_id);
void  lsss_add_row(LSSS* lsss, const long long* row_values, int n_cols,
                    int attr_id);
LSSS* lsss_clone(const LSSS* lsss);
void  lsss_free(LSSS* lsss);
void  lsss_print(const LSSS* lsss, const AttributeUniverse* universe);

/*
 * Convert an access tree policy to an LSSS matrix.
 *
 * Algorithm (recursive):
 *   1. For a leaf node: add a single row [1] labeled with attr(leaf)
 *   2. For an AND gate (n children): concatenate children's LSSS matrices
 *      vertically, using appropriate vector padding for secret sharing.
 *   3. For an OR gate (n children): use (1,n)-threshold conversion
 *   4. For (k,n)-threshold: convert using the standard LSSS for
 *      threshold gates (Vandermonde matrix construction).
 *
 * Complexity: O(|nodes|) time and O(|nodes|) rows in output matrix.
 * Reference: Beimel (1996), Lewko-Waters (2010) Appendix G
 */
LSSS* policy_to_lsss(const AccessPolicy* policy, long long prime);

/*
 * Compute reconstruction coefficients ω_i for an authorized set S.
 *
 * Given LSSS (M, ρ) and an authorized set S (represented as attribute IDs),
 * find coefficients ω_i such that Σ_{i:ρ(i)∈S} ω_i · M_i = (1, 0, ..., 0).
 *
 * Algorithm: Solve linear system via Gaussian elimination over Z_p.
 * Returns the vector ω (length = num_rows), with ω_i = 0 for rows i
 * where ρ(i) ∉ S.
 *
 * Complexity: O(ℓ · n²) for Gaussian elimination.
 */
long long* lsss_reconstruct_coeffs(const LSSS* lsss, const AttributeSet* s,
                                   long long p);

/*
 * Given reconstruction coefficients and shares λ_i, recover the secret s.
 *   s = Σ_{i:ρ(i)∈S} ω_i · λ_i  (mod p)
 */
long long lsss_reconstruct_secret(const LSSS* lsss, const long long* shares,
                                   const long long* omega,
                                   const AttributeSet* s, long long p);

/*
 * Check if an attribute set S is authorized for a given LSSS.
 * This involves checking if the target vector (1,0,...,0) is in the span
 * of the rows {M_i : ρ(i) ∈ S}.
 *
 * Algorithm: Attempt Gaussian elimination on the restricted submatrix.
 * Returns 1 if authorized, 0 if not.
 */
int lsss_is_authorized(const LSSS* lsss, const AttributeSet* s, long long p);

/*
 * Generate a random LSSS share vector v = (s, r₂, ..., r_n) for a secret s.
 * The first component is the secret; remaining are random in Z_p.
 */
long long* lsss_generate_share_vector(long long secret, int n,
                                        long long p);

/*
 * Compute individual shares λ_i = M_i · v (mod p) for each row.
 */
long long* lsss_compute_shares(const LSSS* lsss, const long long* v,
                                long long p);

/* ── Policy Statistics ──────────────────────────────────────────── */

int policy_count_leaves(const AccessPolicy* policy);
int policy_count_thresholds(const AccessPolicy* policy);
int policy_max_depth(const AccessPolicy* policy);
int policy_min_authorized_size(const AccessPolicy* policy);

/* ── Policy Simplification ──────────────────────────────────────── */

/*
 * Simplify a policy by flattening nested AND/OR gates:
 *   AND(AND(A,B), C) → AND(A,B,C)
 *   OR(OR(A,B), C) → OR(A,B,C)
 * Returns a new simplified policy (caller must free the original).
 */
AccessPolicy* policy_simplify(const AccessPolicy* policy);

/*
 * Convert a policy to DNF (Disjunctive Normal Form).
 * Returns a list of conjunctive terms, each term represented as
 * an attribute set. Useful for checking policy equivalence.
 */
typedef struct {
    AttributeSet* terms;     /* array of attribute sets (AND-connected) */
    int           n_terms;   /* number of OR-connected terms */
    int           capacity;
} PolicyDNF;

PolicyDNF* policy_to_dnf(const AccessPolicy* policy,
                          const AttributeUniverse* universe);
void       policy_dnf_free(PolicyDNF* dnf);
int        policy_dnf_evaluate(const PolicyDNF* dnf, const AttributeSet* s);
void       policy_dnf_print(const PolicyDNF* dnf,
                             const AttributeUniverse* universe);

/* ── Policy Comparison ──────────────────────────────────────────── */

/*
 * Check if policy A is strictly more restrictive than policy B.
 * A is more restrictive than B if every set satisfying A also satisfies B.
 * That is, A ⇒ B (implication).
 *
 * Algorithm: Convert both to DNF and check term-wise inclusion.
 * This is coNP-complete in general, but feasible for small policies.
 */
int policy_is_more_restrictive(const AccessPolicy* A,
                                const AccessPolicy* B,
                                const AttributeUniverse* universe);

#endif /* ABE_POLICY_H */
