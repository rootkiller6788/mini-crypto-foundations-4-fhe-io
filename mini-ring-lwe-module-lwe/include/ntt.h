/**
 * ntt.h - Number Theoretic Transform for Cyclotomic Rings
 *
 * Implements the forward and inverse NTT over Z_q[x]/(x^n+1).
 * NTT provides an O(n log n) polynomial multiplication algorithm
 * via the Chinese Remainder Theorem isomorphism:
 *   Z_q[x]/(x^n+1) ≅ Z_q[x]/(x-ψ) × ... × Z_q[x]/(x-ψ^{2n-1})
 * where ψ is a primitive 2n-th root of unity mod q.
 *
 * Algorithm: Cooley-Tukey (DIT) for forward, Gentleman-Sande (DIF) for inverse.
 *
 * Reference: J.M. Pollard, "The Fast Fourier Transform in a Finite Field" (1971)
 *            Longa & Naehrig, "Speeding up NTT for lattice-based crypto" (2016)
 *
 * Knowledge coverage:
 *   L1 - NTT as evaluation isomorphism
 *   L3 - CRT decomposition of Z_q[x]/(x^n+1)
 *   L5 - DIT/DIF NTT algorithms, bit-reversal permutation
 */

#ifndef NTT_H
#define NTT_H

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include "polynomial.h"

/**
 * NTT precondition tables. Precomputed roots of unity and inverses
 * for a given modulus q and ring degree n.
 * These are constant for a fixed parameter set (n, q).
 */
typedef struct {
    uint64_t *psi_powers;        /* psi^i for i = 0..n-1 (forward twiddle factors) */
    uint64_t *psi_inv_powers;    /* psi^{-i} for i = 0..n-1 (inverse twiddle factors) */
    uint64_t *inv_n_powers;      /* powers of n^{-1} mod q for scaling */
    uint64_t  n_inv;             /* n^{-1} mod q */
    uint64_t  modulus;           /* coefficient modulus q */
    size_t    degree;            /* ring degree n (power of 2) */
    uint64_t  psi;               /* primitive 2n-th root of unity mod q */
    bool      initialized;
} NTTPrecomp;

/**
 * Number Theoretic Transform precomputation key.
 * Stores the precomputed tables shared across multiple transforms
 * for the same (n,q) pair.
 */
typedef struct {
    NTTPrecomp *forward;          /* forward NTT twiddle factors */
    NTTPrecomp *inverse;          /* inverse NTT twiddle factors */
    uint64_t    modulus;
    size_t      degree;
} NTTContext;

/* =================================================================
 * NTT Context lifecycle (L1)
 * ================================================================= */

/**
 * Create NTT context for given parameters.
 * Precomputes forward and inverse twiddle tables.
 * @degree:  power-of-2 ring degree n
 * @modulus: prime q ≡ 1 (mod 2n)
 * @returns: NTT context or NULL if q not NTT-friendly. O(n). */
NTTContext* ntt_context_create(size_t degree, uint64_t modulus);

/**
 * Create NTT context with explicit primitive root.
 * @degree:     power-of-2 ring degree n
 * @modulus:    prime q
 * @primitive_root: a primitive 2n-th root of unity mod q
 * @returns:    NTT context or NULL on error. O(n). */
NTTContext* ntt_context_create_with_root(size_t degree, uint64_t modulus,
                                         uint64_t primitive_root);

/** Free NTT context and all precomputed tables. O(1). */
void ntt_context_free(NTTContext *ctx);

/* =================================================================
 * NTT / INTT transforms (L5)
 * ================================================================= */

/**
 * Forward NTT: transform polynomial a(x) to NTT domain.
 * Input:  coefficient representation a = (a_0, ..., a_{n-1})
 * Output: NTT(a) = (a(ψ^1), a(ψ^3), ..., a(ψ^{2n-1})) mod q
 * Uses Cooley-Tukey decimation-in-time (DIT).
 * @ctx: NTT context with precomputed twiddle factors
 * @ntt_out: pre-allocated NTT polynomial (output)
 * @poly_in: coefficient polynomial (input)
 * @returns: 0 on success, -1 on error. O(n log n). */
int ntt_forward(const NTTContext *ctx, PolynomialNTT *ntt_out,
                const Polynomial *poly_in);

/**
 * Inverse NTT: transform NTT representation back to coefficient form.
 * Input:  NTT representation (evaluations at odd powers of ψ)
 * Output: coefficient polynomial a(x) mod (q, x^n+1)
 * Uses Gentleman-Sande decimation-in-frequency (DIF).
 * @ctx: NTT context with precomputed inverse twiddle factors
 * @poly_out: pre-allocated polynomial (output)
 * @ntt_in: NTT polynomial (input)
 * @returns: 0 on success, -1 on error. O(n log n). */
int ntt_inverse(const NTTContext *ctx, Polynomial *poly_out,
                const PolynomialNTT *ntt_in);

/**
 * Point-wise multiplication of two NTT-domain polynomials.
 * c[i] = a[i] * b[i] mod q for all i.
 * @returns: 0 on success, -1 on error. O(n). */
int ntt_multiply(NTTContext *ctx, PolynomialNTT *c,
                 const PolynomialNTT *a, const PolynomialNTT *b);

/* =================================================================
 * NTT precomputation utilities (L3)
 * ================================================================= */

/**
 * Check if modulus q supports NTT of degree n.
 * Condition: q ≡ 1 (mod 2n), i.e., 2n divides q-1.
 * @returns: true if NTT-friendly modulus. O(1). */
bool ntt_q_is_friendly(uint64_t modulus, size_t degree);

/**
 * Find a primitive 2n-th root of unity mod q.
 * Uses trial-and-error: find ψ such that ψ^(n) ≡ -1 mod q.
 * @returns: primitive root, or 0 if not found. O(q^(1/4) log q) probabilistic. */
uint64_t ntt_find_primitive_root(uint64_t modulus, size_t degree);

/**
 * Generate bit-reversal permutation for degree n.
 * br[i] = bit-reverse of i over log2(n) bits.
 * @buf: output buffer of length degree
 * @returns: 0 on success. O(n). */
int ntt_bit_reversal(size_t *buf, size_t degree);

/* =================================================================
 * Modular arithmetic helpers (L3)
 * ================================================================= */

/**
 * Montgomery modular multiplication: (a * b) mod M.
 * @a, b: inputs, each < M
 * @M:    modulus
 * @M_inv: precomputed -M^{-1} mod 2^64 (Montgomery inverse)
 * @returns: a * b * R^{-1} mod M, where R = 2^64. O(1).
 *
 * Used to speed up modular multiplications inside NTT butterflies
 * without needing expensive division operations.
 */
uint64_t ntt_mont_mul(uint64_t a, uint64_t b, uint64_t M, uint64_t M_inv);

/**
 * Compute -M^{-1} mod 2^64 for Montgomery multiplication.
 * @M: odd modulus
 * @returns: value such that M * M_inv ≡ -1 (mod 2^64). O(1).
 */
uint64_t ntt_mont_inv(uint64_t M);

/**
 * Modular reduction: a mod M.
 * @returns: a reduced to [0, M-1]. O(1).
 */
uint64_t ntt_mod_reduce_u64(uint64_t a, uint64_t M);

/**
 * Barrett reduction approximation: a mod M using precomputed constant.
 * @a:      input (< M^2 recommended)
 * @M:      modulus
 * @mu:     precomputed floor(2^k / M) for suitable k
 * @returns: a mod M (in [0, 2*M), needs final conditional subtraction). O(1).
 */
uint64_t ntt_barrett_reduce(uint64_t a, uint64_t M, uint64_t mu);

/**
 * Compute Barrett reduction constant μ = floor(2^128 / M).
 * For 64-bit inputs a < M^2, 128-bit approximation suffices.
 * @M: modulus (< 2^62 for safety)
 * @returns: μ value. O(1).
 */
uint64_t ntt_barrett_mu(uint64_t M);

/**
 * Modular addition: (a + b) mod M.
 * Assumes a, b < M. O(1).
 */
uint64_t ntt_mod_add(uint64_t a, uint64_t b, uint64_t M);

/**
 * Modular subtraction: (a - b + M) mod M.
 * Assumes a, b < M. O(1).
 */
uint64_t ntt_mod_sub(uint64_t a, uint64_t b, uint64_t M);

/**
 * Modular exponentiation: a^e mod M (square-and-multiply).
 * @returns: a^e mod M. O(log e).
 */
uint64_t ntt_mod_exp(uint64_t a, uint64_t e, uint64_t M);

/**
 * Extended Euclidean algorithm for modular inverse.
 * @a: value
 * @M: modulus (prime)
 * @returns: a^{-1} mod M, or 0 if not invertible. O(log M).
 */
uint64_t ntt_mod_inv(uint64_t a, uint64_t M);

#endif /* NTT_H */
