/**
 * polynomial.h - Polynomial Arithmetic in Cyclotomic Rings
 *
 * Defines arithmetic over R_q = Z_q[x] / (x^n + 1), the cyclotomic
 * polynomial ring used in Ring-LWE, BFV, BGV, and CKKS schemes.
 *
 * Reference: Lyubashevsky, Peikert, Regev (2010, 2013)
 *            "A Toolkit for Ring-LWE Cryptography"
 *
 * Knowledge coverage:
 *   L1 - Definitions:  polynomial ring R_q, modulus q, ring degree n
 *   L3 - Math Structures:  Z_q[x]/(x^n+1) as free Z_q-module of rank n
 *   L5 - Algorithms:  schoolbook mul, reduction mod (x^n+1), NTT mul
 */

#ifndef POLYNOMIAL_H
#define POLYNOMIAL_H

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

/** Maximum supported polynomial degree (power of 2) */
#define POLY_MAX_DEGREE 8192

/** Polynomial in R_q = Z_q[x] / (x^n + 1).
 *  Coefficients stored in standard representation:
 *  coeffs[i] corresponds to the coefficient of x^i.
 */
typedef struct {
    uint64_t *coeffs;    /* coefficient array of length degree */
    uint64_t  modulus;   /* coefficient modulus q (prime recommended) */
    size_t    degree;    /* ring degree n (power of 2, e.g. 1024) */
    bool      owns_memory; /* whether this struct owns the coeffs memory */
} Polynomial;

/** NTT representation (evaluation form) of a polynomial.
 *  coeffs[i] = a(psi_i) mod q, where psi_i are the roots of x^n+1 mod q.
 *  Used for fast multiplication: multiply point-wise in NTT domain, then INTT.
 */
typedef struct {
    uint64_t *coeffs;    /* evaluation at n NTT roots */
    uint64_t  modulus;
    size_t    degree;
    bool      owns_memory;
} PolynomialNTT;

/** CRT decomposition for multi-modulus representation (BGV/CKKS).
 *  Decompose large modulus Q into smaller moduli q_i: Q = product_i q_i.
 *  Each component is a polynomial modulo q_i.
 */
typedef struct {
    Polynomial *components; /* array of length num_moduli */
    uint64_t   *moduli;     /* array of length num_moduli */
    size_t      num_moduli;
    size_t      degree;
} PolyCRT;

/* =================================================================
 * Allocation and lifecycle (L1)
 * ================================================================= */

/** Allocate a zero polynomial in R_q.
 *  @degree:  ring degree n (must be power of 2, <= POLY_MAX_DEGREE)
 *  @modulus: coefficient modulus q
 *  @returns: zero polynomial a(x)=0 in R_q, or NULL on error. O(n). */
Polynomial* poly_alloc(size_t degree, uint64_t modulus);

/** Deep-copy a polynomial.
 *  @src:     polynomial to copy
 *  @returns: independent copy, or NULL on error. O(n). */
Polynomial* poly_clone(const Polynomial *src);

/** Free polynomial memory. Safe to pass NULL. O(1). */
void poly_free(Polynomial *p);

/** Allocate a zero polynomial in NTT form. */
PolynomialNTT* poly_ntt_alloc(size_t degree, uint64_t modulus);

/** Free NTT polynomial memory. */
void poly_ntt_free(PolynomialNTT *p);

/** Allocate CRT polynomial with given moduli.
 *  @degree:     ring degree
 *  @moduli:     array of moduli
 *  @num_moduli: number of CRT components
 *  @returns:    CRT polynomial, or NULL on error */
PolyCRT* poly_crt_alloc(size_t degree, const uint64_t *moduli, size_t num_moduli);

/** Free CRT polynomial memory. */
void poly_crt_free(PolyCRT *p);

/* =================================================================
 * Coefficient access (L1/L3)
 * ================================================================= */

/** Get coefficient at given index. O(1). */
uint64_t poly_get_coeff(const Polynomial *p, size_t index);

/** Set coefficient at given index (value reduced mod q). O(1). */
void poly_set_coeff(Polynomial *p, size_t index, uint64_t value);

/* =================================================================
 * Modular reduction (L3)
 * ================================================================= */

/** Reduce all coefficients modulo q into [0, q-1]. O(n). */
void poly_mod_reduce(Polynomial *p);

/** Reduce coefficients to centered representation [-q/2, q/2).
 *  Used for noise management: centered representation minimizes inf-norm.
 *  O(n). */
void poly_centered_reduce(Polynomial *p);

/* =================================================================
 * Arithmetic operations (L5)
 * ================================================================= */

/** Polynomial addition: c = a + b (coeff-wise mod q).
 *  All three polynomials must have same degree and modulus.
 *  @returns: 0 on success, -1 on parameter mismatch. O(n). */
int poly_add(Polynomial *c, const Polynomial *a, const Polynomial *b);

/** Polynomial subtraction: c = a - b (coeff-wise mod q).
 *  @returns: 0 on success, -1 on parameter mismatch. O(n). */
int poly_sub(Polynomial *c, const Polynomial *a, const Polynomial *b);

/** Polynomial negation: c = -a (coeff-wise mod q).
 *  @returns: 0 on success, -1 on parameter mismatch. O(n). */
int poly_neg(Polynomial *c, const Polynomial *a);

/** Polynomial multiplication via O(n^2) schoolbook algorithm.
 *  Computes raw product in Z_q[x], then reduces modulo x^n+1
 *  using x^n = -1.
 *  @returns: 0 on success, -1 on error. O(n^2).
 *  Theorem: Cyclotomic reduction x^n == -1 (mod x^n+1). */
int poly_mul_schoolbook(Polynomial *c, const Polynomial *a, const Polynomial *b);

/** Fast polynomial multiplication via NTT.
 *  Requires NTT-friendly q (q == 1 mod 2n).
 *  Falls back to schoolbook if preconditions not met.
 *  @returns: 0 on success, -1 on error. O(n log n).
 *  Reference: NTT-based poly mul (Lyubashevsky et al., 2013). */
int poly_mul_ntt(Polynomial *c, const Polynomial *a, const Polynomial *b);

/** Scalar multiplication: c = k * a (coeff-wise mod q).
 *  @returns: 0 on success, -1 on parameter mismatch. O(n). */
int poly_scale(Polynomial *c, const Polynomial *a, uint64_t k);

/* =================================================================
 * Reduction modulo (x^n + 1) (L3)
 * ================================================================= */

/** Reduce length-2n coefficient array to length-n via x^n = -1.
 *  @result: output polynomial (degree n, pre-allocated)
 *  @prod:   raw product coefficients (length up to 2n-1)
 *  @length: raw product length. O(n). */
void poly_reduce_mod_xn_plus_1(Polynomial *result, const uint64_t *prod, size_t length);

/* =================================================================
 * Norms and comparison (L3/L4)
 * ================================================================= */

/** Compute inf-norm: ||a||_inf = max_i |a_i| (centered). O(n).
 *  Used in noise analysis: decryption succeeds iff ||noise||_inf < q/2. */
uint64_t poly_inf_norm(const Polynomial *p);

/** Compute squared L2-norm: ||a||^2 = sum a_i^2. O(n).
 *  Coefficients interpreted in centered representation. */
uint64_t poly_l2_norm_sq(const Polynomial *p);

/** Check if polynomial is identically zero mod q. O(n). */
bool poly_is_zero(const Polynomial *p);

/** Check coefficient-wise equality of two polynomials. O(n). */
bool poly_equal(const Polynomial *a, const Polynomial *b);

/* =================================================================
 * I/O and serialization (L3)
 * ================================================================= */

/** Serialize polynomial to byte array (little-endian).
 *  Each coefficient packed in ceil(log2(q)/8) bytes.
 *  @returns: bytes written, or -1 on error. O(n). */
int poly_to_bytes(const Polynomial *p, uint8_t *buf, size_t buflen);

/** Deserialize polynomial from byte array.
 *  @returns: 0 on success, -1 on error. O(n). */
int poly_from_bytes(Polynomial *p, const uint8_t *buf, size_t buflen);

/** Compute bytes needed for serialization of this polynomial. */
size_t poly_bytes_len(const Polynomial *p);

/** Print polynomial with a label (for debugging). */
void poly_print(const Polynomial *p, const char *label);

/* =================================================================
 * Random sampling (L5)
 * ================================================================= */

/** Sample polynomial with uniformly random coefficients in Z_q.
 *  Application: generate random polynomial 'a' in RLWE sample (a, a*s+e).
 *  @returns: 0 on success, -1 on error. O(n). */
int poly_uniform(Polynomial *p);

/** Sample polynomial with coefficients in {-1,0,1}, Hamming weight h.
 *  Exactly h non-zero coefficients (half +1, half -1).
 *  Application: sparse secret keys in RLWE for small norm.
 *  @returns: 0 on success, -1 on error. O(n). */
int poly_ternary(Polynomial *p, size_t weight);

/* =================================================================
 * Validation (L3)
 * ================================================================= */

/** Check polynomial invariants: non-NULL coeffs, degree power of 2,
 *  degree <= POLY_MAX_DEGREE, modulus > 0. O(1). */
bool poly_validate(const Polynomial *p);

#endif /* POLYNOMIAL_H */