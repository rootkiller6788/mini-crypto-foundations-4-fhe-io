/**
 * gsw_homomorphic.h — GSW Homomorphic Operations
 *
 * Implements homomorphic addition (XOR) and multiplication (AND/NAND)
 * on GSW ciphertexts. NAND is functionally complete, enabling evaluation
 * of arbitrary Boolean circuits on encrypted data.
 *
 * Reference: Gentry-Sahai-Waters §3.5 (CRYPTO 2013)
 *
 * Knowledge Coverage:
 *   L1: Homomorphic NAND definition for GSW
 *   L2: Circuit privacy, compactness
 *   L3: Matrix operations for homomorphic evaluation
 *   L4: Asymmetric noise growth: multiplicative depth -> noise
 *   L5: Arbitrary Boolean circuit evaluation algorithm
 *   L6: NAND-gate universal circuit evaluation
 */

#ifndef GSW_HOMOMORPHIC_H
#define GSW_HOMOMORPHIC_H

#include "gsw_core.h"
#include "gsw_lwe.h"
#include <stdint.h>

/* =========================================================================
 * L1: Homomorphic Gate Operations
 *
 * 1. Homomorphic Addition (XOR):
 *    C_XOR = Flatten(C_1 + C_2) — adds matrices element-wise.
 *
 * 2. Homomorphic Multiplication (AND):
 *    C_AND = Flatten(C_1 · C_2) — matrix multiplication mod q.
 *
 * 3. Homomorphic NAND (functionally complete):
 *    C_NAND = Flatten(I_N - C_1 · C_2)
 *
 * Key insight: Flatten() keeps ciphertext entries in {0,1}, ensuring
 * multiplicative noise grows additively rather than quadratically.
 *
 * Theorem (Noise growth):
 *   Fresh ciphertext noise:      n0 <= B
 *   After d-NAND evaluations:    nd <= (N+1)^d * B
 *   Correct if: nd < q/4
 * ========================================================================= */

/**
 * Homomorphic XOR: C_out encrypts mu1 XOR mu2.
 * Computes C_out = Flatten(C_1 + C_2 mod q).
 * Noise approximately doubles: n_out ~ n1 + n2.
 */
gsw_ciphertext_t *gsw_homomorphic_xor(const gsw_ciphertext_t *ct1,
                                       const gsw_ciphertext_t *ct2);

/**
 * Homomorphic XOR in-place: ct1 = ct1 XOR ct2.
 * Avoids allocation overhead for deep circuit evaluation.
 */
int gsw_homomorphic_xor_inplace(gsw_ciphertext_t *ct1,
                                 const gsw_ciphertext_t *ct2);

/**
 * Homomorphic AND: C_out encrypts mu1 AND mu2.
 * Computes C_out = Flatten(C_1 · C_2 mod q).
 * Noise growth: n_out <= (N+1)*(n1+n2) + N*(n1*n2/q).
 */
gsw_ciphertext_t *gsw_homomorphic_and(const gsw_ciphertext_t *ct1,
                                       const gsw_ciphertext_t *ct2);

/**
 * Homomorphic NAND: C_out encrypts NOT(mu1 AND mu2).
 * Computes C_out = Flatten(I_N - C_1 · C_2 mod q).
 * NAND is functionally complete for arbitrary Boolean circuits.
 */
gsw_ciphertext_t *gsw_homomorphic_nand(const gsw_ciphertext_t *ct1,
                                        const gsw_ciphertext_t *ct2);

/**
 * Homomorphic NOT: C_out encrypts NOT mu.
 * Computes C_out = Flatten(I_N - C mod q).
 */
gsw_ciphertext_t *gsw_homomorphic_not(const gsw_ciphertext_t *ct);

/**
 * Homomorphic OR: C_out encrypts mu1 OR mu2.
 * Implemented via De Morgan: A OR B = NOT(NOT(A) AND NOT(B)).
 */
gsw_ciphertext_t *gsw_homomorphic_or(const gsw_ciphertext_t *ct1,
                                      const gsw_ciphertext_t *ct2);

/* =========================================================================
 * L2/L5: Circuit Evaluation
 * ========================================================================= */

typedef enum {
    GSW_GATE_INPUT,
    GSW_GATE_NAND,
    GSW_GATE_AND,
    GSW_GATE_OR,
    GSW_GATE_XOR,
    GSW_GATE_NOT,
    GSW_GATE_OUTPUT
} gsw_gate_type_t;

typedef struct gsw_circuit_node_t {
    gsw_gate_type_t type;
    int             input_a;
    int             input_b;
    int             input_ct_idx;
    int             id;
} gsw_circuit_node_t;

typedef struct {
    gsw_circuit_node_t *nodes;
    size_t              num_nodes;
    size_t              num_inputs;
    size_t              num_outputs;
    int                *output_ids;
} gsw_circuit_t;

gsw_circuit_t *gsw_circuit_create(gsw_circuit_node_t *nodes,
                                   size_t num_nodes, size_t num_inputs);
void gsw_circuit_free(gsw_circuit_t *circuit);

/**
 * Evaluate a Boolean circuit homomorphically on encrypted inputs.
 * Walks the circuit DAG in topological order. Output is ciphertexts
 * encrypting the circuit outputs.
 * Complexity: O(|circuit| * N^2).
 */
gsw_ciphertext_t **gsw_homomorphic_evaluate(const gsw_circuit_t *circuit,
                                              gsw_ciphertext_t **inputs,
                                              size_t *num_outputs);

/**
 * Compute the multiplicative depth of a circuit.
 * Depth = max AND/NAND gates on any input-to-output path.
 */
int gsw_circuit_multiplicative_depth(const gsw_circuit_t *circuit);

/**
 * Estimate noise after d levels of homomorphic multiplication.
 * Formula: nd <= (N+1)^d * n0.
 */
double gsw_estimate_noise_after_depth(int depth);

/**
 * Build a half-adder circuit (XOR + AND).
 * sum = a XOR b, carry = a AND b.
 * 2 inputs, 2 outputs.
 */
gsw_circuit_t *gsw_circuit_half_adder(void);

/**
 * Build a full-adder circuit (a + b + carry_in).
 * sum = a XOR b XOR carry_in, carry_out = (a AND b) OR (carry_in AND (a XOR b)).
 * 3 inputs, 2 outputs.
 */
gsw_circuit_t *gsw_circuit_full_adder(void);

/**
 * Build an n-bit ripple-carry adder circuit.
 * Chains n full-adders. 2n inputs, n+1 outputs.
 */
gsw_circuit_t *gsw_circuit_ripple_carry_adder(int bits);

#endif /* GSW_HOMOMORPHIC_H */