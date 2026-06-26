/**
 * fhe_math.h — FHE Mathematical Primitives
 *
 * NTT-based polynomial multiplication, Gaussian sampling, modular arithmetic.
 *
 * Knowledge Coverage:
 *   L3: Number Theoretic Transform (NTT) over Z_q, primitive roots of unity
 *   L5: Discrete Gaussian sampler (Karney's algorithm, CDT sampling)
 *   L3: Chinese Remainder Theorem for RNS representation
 *   L3: Base decomposition / digit extraction for key switching
 *
 * References:
 *   Longa & Naehrig (2016). "Speeding up NTT." LATINCRYPT.
 *   Ducas & Micciancio (2015). "FHEW: Bootstrapping in < 1 second." EUROCRYPT.
 *   Lyubashevsky, Peikert, Regev (2013). "A Toolkit for Ring-LWE." EUROCRYPT.
 *
 * Curriculum Mapping:
 *   MIT 6.876 — Lattice-based crypto primitives
 *   Stanford CS355 — Ring-LWE instantiations
 *   CMU 15-859 — Lattices in cryptography
 */

#ifndef FHE_MATH_H
#define FHE_MATH_H

#include <stdint.h>
#include <stddef.h>
#include "fhe_core.h"

/* ---------------------------------------------------------------------------
 * L3: Modular Arithmetic Utilities
 * --------------------------------------------------------------------------- */

/** Modular addition: (a + b) % m, safe for uint64_t */
uint64_t fhe_mod_add(uint64_t a, uint64_t b, uint64_t m);

/** Modular subtraction: (a - b + m) % m */
uint64_t fhe_mod_sub(uint64_t a, uint64_t b, uint64_t m);

/** Center-lift: map a in [0, q) to [-q/2, q/2), return absolute value */
uint64_t fhe_mod_center(uint64_t a, uint64_t q);

/** Modular multiplication: (a * b) % m, using 128-bit intermediate */
uint64_t fhe_mod_mul(uint64_t a, uint64_t b, uint64_t m);

/** Modular exponentiation: base^exp mod m (square-and-multiply) */
uint64_t fhe_mod_exp(uint64_t base, uint64_t exp, uint64_t m);

/** Modular inverse: a^{-1} mod m (extended Euclidean algorithm) */
uint64_t fhe_mod_inv(uint64_t a, uint64_t m);

/** Check if n is prime (Miller-Rabin deterministic for 64-bit) */
int fhe_is_prime(uint64_t n);

/** Find a primitive N-th root of unity modulo q */
uint64_t fhe_primitive_root(size_t N, uint64_t q);

/** Bit-reversal permutation for array of length n (power of two) */
void fhe_bit_reverse(uint64_t *a, size_t n);

/* ---------------------------------------------------------------------------
 * L3: Number Theoretic Transform (NTT)
 * ---------------------------------------------------------------------------
 * NTT is the finite-field analog of DFT.
 * Forward:  A_k = Σ_{j=0}^{N-1} a_j · ω^{jk}  (mod q)
 * Inverse:  a_j = N^{-1} · Σ_{k=0}^{N-1} A_k · ω^{-jk}  (mod q)
 *
 * NTT enables O(N log N) polynomial multiplication in R_q
 * when q ≡ 1 (mod 2N), i.e., a primitive 2N-th root exists.
 * This requires negacyclic convolution: pre/post-multiply by powers of ψ.
 */

/** Forward NTT in-place: a ← NTT(a), using precomputed root powers */
void fhe_ntt_forward(uint64_t *a, size_t N, uint64_t q,
                     uint64_t psi, const uint64_t *psi_powers);

/** Inverse NTT in-place: a ← INTT(a) */
void fhe_ntt_inverse(uint64_t *a, size_t N, uint64_t q,
                     uint64_t psi_inv, const uint64_t *psi_inv_powers);

/** Polynomial multiplication via NTT: c = a * b mod (q, x^N+1) */
int fhe_poly_mul_ntt(fhe_poly_t *c, const fhe_poly_t *a, const fhe_poly_t *b);

/** Precompute powers of psi^k for NTT (call once per (N, q, psi)) */
uint64_t* fhe_ntt_precompute_powers(size_t N, uint64_t q, uint64_t psi);

/* ---------------------------------------------------------------------------
 * L5: Discrete Gaussian Sampling over Integers
 * ---------------------------------------------------------------------------
 * Sample from D_{Z, σ}: discrete Gaussian with std dev σ.
 * Used for error and secret key generation.
 *
 * Methods implemented:
 *   - CDT (Cumulative Distribution Table): fast table-based sampling
 *   - Karney's algorithm: rejection sampling with base representation
 */

/** Initialize CDT table for given σ and tail bound τ */
void fhe_gaussian_cdt_init(double sigma, size_t tail_bound,
                           uint64_t **cdt, size_t *cdt_len);

/** Free CDT table */
void fhe_gaussian_cdt_free(uint64_t *cdt);

/** Sample from D_Z,σ using CDT */
int64_t fhe_gaussian_sample_cdt(const uint64_t *cdt, size_t cdt_len,
                                double sigma);

/** Sample a polynomial with discrete Gaussian coefficients */
void fhe_poly_sample_gaussian(fhe_poly_t *p, double sigma);

/** Sample a uniform random polynomial mod q (for public key a) */
void fhe_poly_sample_uniform(fhe_poly_t *p);

/** Sample a ternary polynomial: coefficients ∈ {0, 1} or {-1, 0, 1} */
void fhe_poly_sample_ternary(fhe_poly_t *p, int balanced);

/** Sample from the Hamming Weight h distribution (sparse ternary) */
void fhe_poly_sample_hwt(fhe_poly_t *p, size_t h);

/* ---------------------------------------------------------------------------
 * L3: Chinese Remainder Theorem (RNS) Decomposition
 * ---------------------------------------------------------------------------
 * For large q, decompose into coprime factors q = Π q_i.
 * Operations in each RNS limb avoid multi-precision arithmetic.
 */

/** RNS basis: list of small primes whose product exceeds q */
typedef struct {
    uint64_t *primes;
    size_t    num_primes;
    uint64_t  q;  /* full modulus = product of primes */
} fhe_rns_basis_t;

/** Initialize RNS basis for given modulus */
fhe_rns_basis_t* fhe_rns_basis_init(uint64_t q);
void             fhe_rns_basis_free(fhe_rns_basis_t *basis);

/** Convert polynomial to RNS representation */
void fhe_poly_to_rns(uint64_t **rns_out, const fhe_poly_t *p,
                     const fhe_rns_basis_t *basis);

/** Convert RNS representation back to single polynomial */
void fhe_poly_from_rns(fhe_poly_t *p, uint64_t **rns_in,
                       const fhe_rns_basis_t *basis);

/* ---------------------------------------------------------------------------
 * L5: Base Decomposition (Digit Extraction)
 * ---------------------------------------------------------------------------
 * For key-switching: decompose each coefficient c into base-B digits:
 *   c = Σ d_i · B^i,  where d_i ∈ [0, B)
 * This controls noise growth: larger B → fewer digits → more noise.
 */

/** Decompose a value in base B, returning num_digits */
size_t fhe_base_decompose(uint64_t value, uint64_t B,
                          uint64_t *digits, size_t max_digits);

/** Digit-decompose a polynomial for key-switching */
void fhe_poly_decompose(fhe_poly_t **digits, const fhe_poly_t *p,
                        uint64_t base, size_t num_digits);

/** Reconstruct from digit decomposition */
void fhe_poly_recompose(fhe_poly_t *out, fhe_poly_t **digits,
                        uint64_t base, size_t num_digits);

#endif /* FHE_MATH_H */
