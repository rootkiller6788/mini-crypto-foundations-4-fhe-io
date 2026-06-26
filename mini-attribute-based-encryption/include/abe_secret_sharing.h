/*
 * abe_secret_sharing.h — Shamir Secret Sharing, Lagrange Interpolation
 *
 * L1 Definitions:
 *   - Secret Sharing: A method to distribute a secret s among n parties
 *     such that any authorized subset can reconstruct s.
 *   - (k,n)-Threshold Secret Sharing: Any k or more shares can reconstruct
 *     the secret, but any k-1 or fewer shares reveal nothing about s.
 *   - Shamir Secret Sharing: A (k,n)-threshold scheme based on polynomial
 *     interpolation over a finite field Z_p.
 *
 * L2 Core Concepts:
 *   - Polynomial evaluation: f(x) = a₀ + a₁x + a₂x² + ... + a_{k-1}x^{k-1}
 *     where a₀ = secret and a₁,...,a_{k-1} are random
 *   - Lagrange Interpolation: Reconstruct polynomial f(x) from k known points
 *     f(x) = Σ_{j∈S} y_j · L_j(x) where L_j are Lagrange basis polynomials
 *   - Lagrange coefficients: Δ_{i,S}(x) = Π_{j∈S,j≠i} (x - x_j) / (x_i - x_j)
 *   - Secret reconstruction: s = f(0) = Σ_{j∈S} y_j · L_j(0)
 *
 * L3 Mathematical Structures:
 *   - Finite field Z_p with prime p
 *   - Polynomial ring Z_p[x] of degree < k
 *   - Lagrange basis {L_i(x)}_{i∈S} for an authorized set S
 *
 * L4 Fundamental Laws:
 *   - Theorem (Shamir, 1979): Shamir's scheme is information-theoretically
 *     secure: any k-1 shares give zero information about the secret.
 *   - Theorem (Lagrange): Any k distinct points determine a unique polynomial
 *     of degree ≤ k-1.
 *
 * L5 Algorithms:
 *   - Shamir share generation: evaluate random polynomial at n points
 *   - Lagrange interpolation reconstruction: compute weighted sum of shares
 *   - Batch Lagrange: precompute coefficients for repeated reconstruction
 *
 * Reference: Shamir (1979) "How to Share a Secret", Comm. ACM 22(11)
 * Courses: MIT 6.875, Stanford CS355, Berkeley CS276, CMU 15-859
 */

#ifndef ABE_SECRET_SHARING_H
#define ABE_SECRET_SHARING_H

#include "abe_core.h"

/* Forward declaration of AccessPolicy (defined in abe_policy.h as struct _AccessPolicy).
 * We avoid circular includes since abe_policy.h already includes us. */
struct _AccessPolicy;
typedef struct _AccessPolicy AccessPolicy;

/* ── Shamir Share ───────────────────────────────────────────────── */

/*
 * A single share: (x-coordinate, y-coordinate) = (party_id, share_value).
 * In ABE context, x-coordinates correspond to attribute identifiers
 * or leaf node indices in the access tree.
 */
typedef struct {
    long long x;   /* evaluation point (party ID / attribute ID) */
    long long y;   /* share value: f(x) mod p */
} Share;

/* ── Shamir Secret Sharing ──────────────────────────────────────── */

/*
 * Generate n shares of a secret s using a (k,n)-threshold Shamir scheme.
 *
 * Steps:
 *   1. Choose random a₁, ..., a_{k-1} ∈ Z_p
 *   2. Form polynomial: f(x) = s + a₁x + a₂x² + ... + a_{k-1}x^{k-1} mod p
 *   3. Evaluate at x = 1, 2, ..., n to produce shares
 *
 * The x-coordinates are 1..n (standard approach).
 * For ABE, we instead use attribute-specific x-coordinates.
 *
 * Returns array of n Share structs.
 * Caller must free() the returned array.
 *
 * Complexity: O(k·n) field operations.
 */
Share* shamir_generate_shares(long long secret, int k, int n, long long p);

/*
 * Generate shares with custom x-coordinates (used in ABE for
 * attribute-specific evaluation points).
 *
 * x_coords[i] gives the evaluation point for share i.
 */
Share* shamir_generate_shares_custom(long long secret, int k,
                                      const long long* x_coords, int n,
                                      long long p);

/*
 * Reconstruct the secret from a set of shares using Lagrange interpolation.
 * Requires at least k shares.
 *
 * Steps:
 *   1. Take any k of the shares (or all of them)
 *   2. Compute Lagrange basis polynomials evaluated at 0: L_i(0)
 *   3. Compute s = Σ y_i · L_i(0) mod p
 *
 * Returns the reconstructed secret.
 *
 * Complexity: O(k²) field operations.
 */
long long shamir_reconstruct(const Share* shares, int n_shares,
                              long long p);

/*
 * Reconstruct the secret using pre-computed Lagrange coefficients.
 * When the same x-coordinates are used repeatedly (as in ABE decryption),
 * precomputing ω_i = L_i(0) saves repeated computation.
 *
 * s = Σ ω_i · shares[i].y  mod p
 */
long long shamir_reconstruct_with_coeffs(const Share* shares, int n_shares,
                                           const long long* omega,
                                           long long p);

/* ── Lagrange Interpolation ─────────────────────────────────────── */

/*
 * Compute the Lagrange basis polynomial L_i evaluated at x.
 *
 * L_i(x) = Π_{j∈S, j≠i} (x - x_j) / (x_i - x_j)  mod p
 *
 * Where S = {x_0, x_1, ..., x_{m-1}} and i indexes into S.
 *
 * Complexity: O(m) field operations per evaluation.
 */
long long lagrange_basis(long long x, int i,
                          const long long* x_points, int m,
                          long long p);

/*
 * Compute all Lagrange coefficients at x=0 for a given set of x-coordinates.
 *
 * ω_i = L_i(0) = Π_{j≠i} (-x_j) / (x_i - x_j)  mod p
 *
 * These coefficients can be reused across multiple reconstructions
 * with the same set of parties.
 *
 * Returns array of m coefficients.
 * Caller must free() the returned array.
 */
long long* lagrange_coefficients_zero(const long long* x_points, int m,
                                        long long p);

/*
 * Compute Lagrange coefficients at an arbitrary evaluation point x.
 *
 * Returns array of m coefficients ω_i such that
 *   Σ ω_i · f(x_i) ≡ f(x) (mod p)
 * for any polynomial f of degree ≤ m-1.
 */
long long* lagrange_coefficients_at(long long x,
                                      const long long* x_points, int m,
                                      long long p);

/*
 * Interpolate a polynomial of degree ≤ m-1 from m points.
 *
 * Returns array of m coefficients [a₀, a₁, ..., a_{m-1}] representing
 * f(x) = a₀ + a₁x + ... + a_{m-1}x^{m-1} mod p.
 *
 * The caller must free() the returned array.
 *
 * Complexity: O(m³) using Gaussian elimination, or O(m²) using
 * Lagrange interpolation coefficient computation.
 */
long long* lagrange_interpolate_polynomial(const Share* points, int m,
                                              long long p);

/*
 * Evaluate a polynomial f(x) = a₀ + a₁x + ... + a_{d-1}x^{d-1}
 * at a given point x using Horner's method.
 *
 * Complexity: O(d) field operations, no modular exponentiation.
 */
long long polynomial_evaluate(const long long* coeffs, int degree,
                                long long x, long long p);

/* ── Access Tree Secret Sharing ─────────────────────────────────── */

/*
 * Distribute a secret s across an access tree using threshold secret sharing.
 *
 * Algorithm (top-down recursive):
 *   1. Root gets the secret s
 *   2. For a (k,n)-threshold internal node with value v:
 *      Generate n shares of v using (k,n)-Shamir, distribute to children
 *   3. For a leaf node: the share becomes the final attribute share
 *
 * This is the core mechanism used in ABE key generation (KP-ABE)
 * and encryption (CP-ABE) to embed access policies.
 *
 * The function sets node.share for every node in the policy tree.
 *
 * Complexity: O(|nodes| · k_max) where k_max is the maximum threshold.
 * Reference: Goyal et al. (2006) §4.1
 */
int policy_distribute_secret(AccessPolicy* policy, int node_id,
                               long long secret, long long p);

/*
 * Collect all leaf shares from an access tree after secret distribution.
 *
 * Returns an array of (leaf_attribute_id, share_value) pairs.
 * This represents the "attribute-key components" in ABE.
 *
 * n_leaves_out: set to the number of leaves found.
 * Caller must free() both the returned array and n_leaves_out.
 */
typedef struct {
    int       attr_id;    /* attribute ID of this leaf */
    long long share;      /* the share value assigned to this leaf */
} LeafShare;

LeafShare* policy_collect_leaf_shares(const AccessPolicy* policy,
                                        int* n_leaves_out);

/*
 * Reconstruct the secret at a node from its children's shares,
 * assuming the attribute set provides shares for enough children.
 *
 * For a (k,n)-threshold gate: collect at least k children's shares,
 * use Shamir reconstruction to recover the parent's share.
 */
long long policy_reconstruct_node(const AccessPolicy* policy,
                                    int node_id,
                                    const LeafShare* leaf_shares,
                                    int n_leaf_shares,
                                    long long p);

/* ── Field Arithmetic Utilities ─────────────────────────────────── */

/*
 * Extended Euclidean Algorithm: find gcd(a, b) and compute
 * Bézout coefficients x, y such that ax + by = gcd(a, b).
 *
 * Used internally for modular inverse computation.
 */
long long extended_gcd(long long a, long long b,
                        long long* x, long long* y);

/*
 * Fast modular inverse using Fermat's Little Theorem:
 * a^{-1} ≡ a^{p-2} (mod p) for prime p.
 *
 * Used as the default modular inverse when p is prime.
 * For non-prime moduli, fall back to extended_gcd.
 */
long long mod_inverse_fermat(long long a, long long p);

#endif /* ABE_SECRET_SHARING_H */
