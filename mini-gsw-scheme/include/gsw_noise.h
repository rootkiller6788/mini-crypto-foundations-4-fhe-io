/**
 * gsw_noise.h — Noise Growth Analysis for GSW
 *
 * Tracks and analyzes noise accumulation in GSW ciphertexts through
 * homomorphic operations. Noise management is central to FHE:
 * too much noise breaks correctness; bootstrapping resets it.
 *
 * Reference: Gentry-Sahai-Waters §3.6 (CRYPTO 2013)
 *            Brakerski & Vaikuntanathan — Noise growth analysis
 *
 * Knowledge Coverage:
 *   L2: Noise budget concept
 *   L3: Infinity-norm bounds on error vectors
 *   L4: Noise growth theorems for homomorphic operations
 *   L5: Noise estimation algorithms
 */

#ifndef GSW_NOISE_H
#define GSW_NOISE_H

#include "gsw_core.h"
#include "gsw_lwe.h"
#include "gsw_homomorphic.h"
#include <stdint.h>

/* =========================================================================
 * L2: Noise Budget Concept
 *
 * A fresh GSW ciphertext has noise magnitude <= B_0 = m * sigma * tail_bound.
 * Each homomorphic operation consumes part of the "noise budget."
 * When noise >= q/4, decryption fails.
 *
 * The noise budget is: budget = floor(log_{(N+1)}(q / (4 * B_0))).
 * This gives the maximum multiplicative depth without bootstrapping.
 * ========================================================================= */

/**
 * Compute the initial noise budget (maximum multiplicative depth).
 *
 * @return Maximum number of consecutive AND/NAND gates before decryption fails
 */
int gsw_noise_budget_initial(void);

/**
 * Compute the remaining noise budget for a ciphertext.
 *
 * Estimates how many more multiplicative operations can be performed.
 *
 * @param ct Ciphertext
 * @param sk Secret key
 * @return Remaining multiplicative depth (0 = needs bootstrapping)
 */
int gsw_noise_budget_remaining(const gsw_ciphertext_t *ct,
                                const gsw_secret_key_t *sk);

/**
 * Estimate the noise in a ciphertext as a scalar value.
 *
 * Noise = || s' · C - mu · s' · G ||_inf
 *
 * This is the core metric for tracking noise throughout homomorphic
 * computation. Lower is better.
 *
 * @param ct Ciphertext
 * @param sk Secret key
 * @return Estimated infinity-norm of the noise
 */
int64_t gsw_noise_estimate(const gsw_ciphertext_t *ct,
                            const gsw_secret_key_t *sk);

/* =========================================================================
 * L3/L4: Noise Growth Formulas
 *
 * The following functions implement the theoretical noise growth
 * bounds from the GSW security analysis.
 * ========================================================================= */

/**
 * Noise after XOR:
 *   n_out = n_1 + n_2   (additive)
 *
 * @param noise_a First ciphertext noise
 * @param noise_b Second ciphertext noise
 * @return Expected noise after XOR
 */
double gsw_noise_after_xor(double noise_a, double noise_b);

/**
 * Noise after AND (matrix multiplication):
 *   n_out <= (N+1)(n_1 + n_2) + N * n_1 * n_2 / q
 *
 * For small noise (n << q), this is approximately (N+1)(n_1 + n_2).
 *
 * @param noise_a First ciphertext noise
 * @param noise_b Second ciphertext noise
 * @param N       Flattened dimension N = (n+1)*ell
 * @return Expected noise bound after AND
 */
double gsw_noise_after_and(double noise_a, double noise_b, size_t N);

/**
 * Noise after NAND:
 *   Same as AND since NOT adds no noise.
 *
 * @param noise_a First ciphertext noise
 * @param noise_b Second ciphertext noise
 * @param N       Flattened dimension
 * @return Expected noise bound after NAND
 */
double gsw_noise_after_nand(double noise_a, double noise_b, size_t N);

/**
 * Noise after d levels of multiplication:
 *   n_d <= (N+1)^d * n_0   (first-order approximation)
 *
 * More precise: n_d <= (N+1)^d * n_0 + O(n_0^2 / q).
 *
 * @param initial_noise Fresh ciphertext noise
 * @param depth         Multiplicative depth
 * @param N             Flattened dimension
 * @return Noise bound after d multiplications
 */
double gsw_noise_after_depth(double initial_noise, int depth, size_t N);

/**
 * Maximum supportable multiplicative depth given parameters.
 *
 * Solves (N+1)^d * B_0 < q/4 for d:
 *   d_max = floor(log(q/4B_0) / log(N+1))
 *
 * @return Maximum multiplicative depth
 */
int gsw_noise_max_depth(void);

/* =========================================================================
 * L4/L5: Noise Tracking Data Structures
 * ========================================================================= */

/**
 * Noise tracker — maintains the noise state of ciphertexts during
 * circuit evaluation for real-time budget monitoring.
 */
typedef struct {
    double *node_noise;      /* Estimated noise per circuit node */
    size_t  node_count;      /* Number of tracked nodes */
    double  threshold;       /* q/4: decryption failure threshold */
    double  warn_threshold;  /* q/8: bootstrapping recommended */
} gsw_noise_tracker_t;

/**
 * Initialize a noise tracker for a circuit of given size.
 *
 * @param num_nodes Number of circuit nodes
 * @return Initialized tracker, or NULL on failure
 */
gsw_noise_tracker_t *gsw_noise_tracker_init(size_t num_nodes);

/**
 * Free a noise tracker.
 */
void gsw_noise_tracker_free(gsw_noise_tracker_t *tracker);

/**
 * Record the noise level at a circuit node.
 *
 * @param tracker Noise tracker
 * @param node_id Circuit node ID
 * @param noise   Estimated noise
 */
void gsw_noise_tracker_set(gsw_noise_tracker_t *tracker,
                            int node_id, double noise);

/**
 * Get the noise level at a circuit node.
 *
 * @return Estimated noise, or -1 if node_id is invalid
 */
double gsw_noise_tracker_get(const gsw_noise_tracker_t *tracker, int node_id);

/**
 * Check if any node in the circuit exceeds the noise threshold.
 *
 * @param tracker Noise tracker
 * @return Node ID of first node exceeding threshold, or -1 if all OK
 */
int gsw_noise_tracker_check_threshold(const gsw_noise_tracker_t *tracker);

/**
 * Print a noise report showing noise at each circuit node.
 */
void gsw_noise_tracker_report(const gsw_noise_tracker_t *tracker);

/**
 * Simulate noise growth through a circuit without actually evaluating it.
 *
 * Walks the circuit topologically, computing expected noise at each node
 * using the analytical noise growth formulas. Useful for offline analysis
 * of whether a given circuit can be evaluated within the noise budget.
 *
 * @param circuit     Circuit to analyze
 * @param input_noise Noise level of input ciphertexts
 * @return Noise tracker with estimated noise at each node, or NULL on error
 */
gsw_noise_tracker_t *gsw_noise_simulate_circuit(const gsw_circuit_t *circuit,
                                                  double input_noise);

/**
 * L7 Application: Optimize gate ordering to minimize peak noise.
 *
 * Given a set of gates to evaluate, this heuristic reorders
 * them to delay high-noise gates, maximizing the effective
 * noise budget. Useful for practical FHE deployments.
 *
 * @param circuit Circuit to optimize (modified in-place)
 * @return 0 on success, -1 on error
 */
int gsw_noise_optimize_gate_order(gsw_circuit_t *circuit);

#endif /* GSW_NOISE_H */