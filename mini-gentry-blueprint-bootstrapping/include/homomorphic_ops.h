/*
 * homomorphic_ops.h — Homomorphic Operations on RLWE Ciphertexts
 *
 * Implements the core homomorphic evaluation primitives:
 * addition, multiplication, relinearization, key switching,
 * and modulus switching for RLWE-based SHE schemes.
 *
 * Key insight: Ciphertexts encode messages in the parity (mod 2)
 * of the decryption result. Operations on ciphertexts correspond
 * to operations on the underlying plaintexts, at the cost of
 * increased noise.
 *
 * Additive Homomorphism:
 *   ct_add = (c0_a + c0_b, c1_a + c1_b)
 *   Dec(ct_add) = (m_a + m_b) mod 2   [XOR for bits]
 *   Noise: η_add ≤ η_a + η_b
 *
 * Multiplicative Homomorphism:
 *   ct_mul = (c0_a·c0_b, c0_a·c1_b + c1_a·c0_b, c1_a·c1_b)
 *   This produces a 3-component ciphertext (quadratic in secret key).
 *   Relinearization reduces back to 2 components.
 *   Noise: η_mul ≤ η_a·η_b·poly(n) + fresh_noise
 *
 * Knowledge coverage:
 *   L1: Homomorphic addition, multiplication, relinearization
 *   L2: Noise growth, multiplicative depth, ciphertext expansion
 *   L3: Tensor product of ciphertexts, key switching matrix
 *   L4: Correctness under noise bounds
 *   L5: Modulus switching for noise management, key switching
 *   L8: BGV modulus chain, GSW flattening
 *
 * Reference:
 *   Brakerski, Gentry, Vaikuntanathan (ITCS 2012) — BGV modulus switching
 *   Gentry, Sahai, Waters (CRYPTO 2013) — GSW approximate eigenvector method
 *   Brakerski (CRYPTO 2012) — Scale-invariant FHE
 *
 * Courses: MIT 6.875, Stanford CS355
 */

#ifndef HOMOMORPHIC_OPS_H
#define HOMOMORPHIC_OPS_H

#include "she_scheme.h"

/* ================================================================
 * L1: Homomorphic Addition  (ADD gate)
 * ================================================================ */

/*
 * ct_out = ct_a + ct_b component-wise.
 *
 * Enc(m_a) + Enc(m_b) = Enc(m_a ⊕ m_b)  (XOR for binary)
 * Noise is additive: η_out ≤ η_a + η_b.
 *
 * This operation is essentially free in RLWE-based schemes:
 * it requires only 2n additions modulo q.
 */
int hom_add(SHECiphertext* ct_out,
              const SHECiphertext* ct_a,
              const SHECiphertext* ct_b,
              const SHEScheme* scheme);

/*
 * Homomorphic NOT: ct_out = (1 - c0, -c1).
 * Enc(m) → Enc(1-m).
 * Noise unchanged (up to small constant).
 */
int hom_not(SHECiphertext* ct_out,
              const SHECiphertext* ct_a,
              const SHEScheme* scheme);

/* ================================================================
 * L1: Homomorphic Multiplication  (MULT gate)
 * ================================================================ */

/*
 * hom_mul_tensor: Compute the tensor (quadratic) product.
 *
 * For RLWE ciphertexts (c0, c1):
 *   d0 = c0_a · c0_b  (mod q, mod x^n+1)
 *   d1 = c0_a · c1_b + c1_a · c0_b  (mod q, mod x^n+1)
 *   d2 = c1_a · c1_b  (mod q, mod x^n+1)
 *
 * Decryption: d0 + d1·s + d2·s² = m_a·m_b + noise_new
 *
 * The result has 3 components and is encrypted under s².
 * Must be followed by relinearization.
 *
 * Noise grows multiplicatively:
 *   η_new ≤ η_a·η_b·(2n·B²) + η_relinearize
 */
int hom_mul_tensor(SHECiphertext* ct_out,
                     const SHECiphertext* ct_a,
                     const SHECiphertext* ct_b,
                     const SHEScheme* scheme);

/*
 * hom_mul: Full multiplication with automatic relinearization.
 *
 * Steps:
 *   1. Compute tensor product (3 components)
 *   2. Relinearize back to 2 components using key switching key
 *   3. Update noise estimate
 *
 * This is the primary user-facing multiplication.
 */
int hom_mul(SHECiphertext* ct_out,
              const SHECiphertext* ct_a,
              const SHECiphertext* ct_b,
              const SHEScheme* scheme,
              const SHEKeyPair* key_pair);

/* ================================================================
 * L5: Relinearization (Key Switching)
 * ================================================================ */

/*
 * Relinearization: Reduce a 3-component (quadratic) ciphertext
 * to a standard 2-component ciphertext.
 *
 * Given ct = (d0, d1, d2) encrypting under (1, s, s²):
 *   Use the relinearization key (encryptions of s² under s) to
 *   transform d2·s² into equivalent terms involving only s.
 *
 * The relinearization key (key switching key) consists of RLWE
 * samples encoding s² under s:
 *   ksk[i] = (a_i, b_i = a_i·s + 2e_i + s²·2^i)
 *
 * This is the most expensive single operation in BGV/BFV schemes
 * besides bootstrapping itself. Complexity: O(n·log q) ring ops.
 */
typedef struct {
    int               base;         /* Decomposition base (typically 2) */
    int               num_terms;    /* ⌈log_base(q)⌉ */
    RLWEInstance**    samples;      /* Key switching key material */
    PolyRingElement** powers;       /* Precomputed s·base^i (for verification) */
} RelinearizationKey;

/* Generate relinearization key from a key pair */
RelinearizationKey* relin_key_gen(const SHEScheme* scheme,
                                    const SHEKeyPair* kp);

/* Apply relinearization: reduce 3-component to 2-component ct */
int relin_apply(SHECiphertext* ct_out,
                  const SHECiphertext* ct_tensor,
                  const RelinearizationKey* relin_key,
                  const SHEScheme* scheme);

/* Free relinearization key */
void relin_key_free(RelinearizationKey* rk);

/* ================================================================
 * L5: Key Switching (General)
 * ================================================================ */

/*
 * General key switching: Transform ct encrypting under sk₁
 * to ct' encrypting under sk₂.
 *
 * Uses a "key switching key": encryptions of sk₁ under sk₂.
 * This is the fundamental operation used in bootstrapping
 * to switch between key pairs.
 */
typedef struct {
    int               base;
    int               num_terms;
    RLWEInstance**    samples;       /* Encryptions of sk1 bits under sk2 */
    int               from_n;
    int               to_n;
} KeySwitchingKey;

/* Generate key switching key from sk1 (source) to sk2 (target) */
KeySwitchingKey* keyswitch_key_gen(const SHEScheme* scheme,
                                     const SHESecretKey* sk1,
                                     const SHEPublicKey* pk2);

/* Apply key switching */
int keyswitch_apply(SHECiphertext* ct_out,
                      const SHECiphertext* ct_in,
                      const KeySwitchingKey* ksk,
                      const SHEScheme* scheme);

/* Free key switching key */
void keyswitch_key_free(KeySwitchingKey* ksk);

/* ================================================================
 * L8: Modulus Switching (BGV-style)
 * ================================================================ */

/*
 * Modulus switching: Scale ciphertext from modulus q to q'.
 *
 * For ct = (c0, c1) mod q, produce ct' = round((q'/q)·ct) mod q'.
 *
 * Effect: Reduces noise by factor q'/q.
 *   η_new ≈ (q'/q)·η_old + small_rounding_error
 *
 * This is the key technique in BGV for "leveled" FHE:
 * each level has its own modulus, and switching down reduces
 * noise growth rate from exponential to (approximately) linear.
 *
 * BGV modulus chain: q_L > q_{L-1} > ... > q_0
 * Each level adds log(q_i/q_{i-1}) bits of security.
 */
int modswitch_execute(SHECiphertext* ct_out,
                        const SHECiphertext* ct_in,
                        int64_t new_modulus,
                        const SHEScheme* scheme);

/* ================================================================
 * L8: GSW-style Flattening
 * ================================================================ */

/*
 * GSW flattening: Decompose ciphertext into binary representation
 * and re-randomize to control error growth.
 *
 * In the GSW scheme, ciphertexts are matrices C such that
 * s·C ≈ m·s·G for a gadget matrix G. Flattening keeps entries
 * small so error grows only additively (not multiplicatively).
 *
 * This is a simplified version for RLWE-based GSW.
 */
typedef struct {
    PolyRingElement** rows;
    int               num_rows;
    int               num_cols;
} GSWCiphertext;

GSWCiphertext* gsw_encrypt(const SHEScheme* scheme,
                             const SHEPublicKey* pk,
                             int message);

int gsw_decrypt(const SHEScheme* scheme,
                  const SHESecretKey* sk,
                  const GSWCiphertext* ct);

int gsw_hom_nand(GSWCiphertext* ct_out,
                   const GSWCiphertext* ct_a,
                   const GSWCiphertext* ct_b,
                   const SHEScheme* scheme);

void gsw_ct_free(GSWCiphertext* ct);

/* Flatten GSW ciphertext to maintain small entries */
int gsw_flatten(GSWCiphertext* ct);

/* ================================================================
 * L5: Homomorphic Circuit Evaluation
 * ================================================================ */

/*
 * Evaluate a complete circuit homomorphically.
 *
 * Walks the gate list in topological order, applying homomorphic
 * operations. Bootstrapping gates trigger noise refresh.
 *
 * Returns 0 on success, -1 if any operation fails (e.g., noise overflow).
 */
int hom_eval_circuit(SHECiphertext** wire_values,
                       const SHECircuit* circuit,
                       const SHEScheme* scheme,
                       const SHEKeyPair* key_pair,
                       const RelinearizationKey* relin_key,
                       NoiseBudget* budget);

/*
 * Evaluate a single gate homomorphically.
 */
int hom_eval_gate(SHECiphertext** wire_values,
                    const SHEGate* gate,
                    const SHEScheme* scheme,
                    const SHEKeyPair* key_pair,
                    const RelinearizationKey* relin_key,
                    NoiseBudget* budget);

/* ================================================================
 * Debug / Analysis
 * ================================================================ */

void hom_op_print(const char* op_name,
                    const SHECiphertext* a,
                    const SHECiphertext* b,
                    const SHECiphertext* result);

#endif /* HOMOMORPHIC_OPS_H */
