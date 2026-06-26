/**
 * fhe_core.h — Fully Homomorphic Encryption: Core Definitions
 *
 * Defines the fundamental types and invariants of FHE schemes.
 *
 * Knowledge Coverage:
 *   L1: Ciphertext, SecretKey, PublicKey, EvaluationKey, Plaintext types
 *   L2: Noise growth budget, IND-CPA security, ciphertext compactness
 *   L3: Polynomial ring R_q = Z_q[x]/(x^N + 1), power-of-two cyclotomic
 *   L4: Correctness: Dec(Enc(m)) = m (mod p), noise invariant
 *
 * References:
 *   Gentry (2009). "Fully Homomorphic Encryption Using Ideal Lattices." STOC.
 *   Gentry, Sahai, Waters (2013). "Homomorphic Encryption from LWE." CRYPTO.
 *   Brakerski, Vaikuntanathan (2014). "Efficient FHE from (Standard) LWE." SICOMP.
 *   Arora & Barak (2009), Chapter 9.
 *
 * Curriculum Mapping:
 *   MIT 6.876/18.426 — Advanced Cryptography (FHE)
 *   Stanford CS355 — Topics in Cryptography
 *   Berkeley CS294 — Advanced Cryptography (Lattice-based crypto)
 */

#ifndef FHE_CORE_H
#define FHE_CORE_H

#include <stdint.h>
#include <stddef.h>

/* ---------------------------------------------------------------------------
 * L1: Core Type Definitions
 * ---------------------------------------------------------------------------
 * Polynomial ring: R_q = Z_q[x] / (x^N + 1), N a power of two.
 * Ciphertext: pair (c0, c1) ∈ R_q^2 or matrix (GSW-style).
 * Secret key s ∈ R_q: small-norm element (ternary).
 */

#define FHE_DEFAULT_N        1024
#define FHE_DEFAULT_Q_BITS   54
#define FHE_DEFAULT_LOG_Q    54
#define FHE_DEFAULT_P        2
#define FHE_DEFAULT_SIGMA    3.2
#define FHE_MAX_N            16384
#define FHE_COEFF_BITS       64

/**
 * fhe_poly_t — Polynomial in Z_q[x]/(x^N + 1)
 * Stored as coefficient vector: a(x) = Σ a_i x^i, a_i ∈ [0, q).
 * Arithmetic modulo x^N + 1 means x^N ≡ -1, so x^{N+k} ≡ -x^k.
 */
typedef struct {
    uint64_t *coeffs;
    size_t    N;
    uint64_t  q;
} fhe_poly_t;

/**
 * fhe_ciphertext_t — LWE-style ciphertext (c0, c1) ∈ R_q^2
 * Invariant: c0 + c1·s ≡ Δ·m + e (mod q), with small noise e.
 * Level ℓ tracks remaining multiplicative depth.
 */
typedef struct {
    fhe_poly_t c0;
    fhe_poly_t c1;
    int        level;
    uint64_t   Q;
    double     noise_estimate;
} fhe_ciphertext_t;

/**
 * fhe_gsw_ct_t — GSW matrix ciphertext
 * C = Flatten(μ·I_N + BitDecomp(R)), entries bounded by small B.
 */
typedef struct {
    fhe_poly_t **rows;
    size_t       dim;
    uint64_t     Q;
} fhe_gsw_ct_t;

/**
 * fhe_secret_key_t — Secret key s ∈ R_q with small coefficients
 */
typedef struct {
    fhe_poly_t s;
    size_t     N;
} fhe_secret_key_t;

/**
 * fhe_public_key_t — Public key (a, b = -a·s + p·e mod q)
 * An LWE sample encoding the secret with small error e.
 */
typedef struct {
    fhe_poly_t a;
    fhe_poly_t b;
    size_t     N;
    uint64_t   q;
    uint64_t   p;
} fhe_public_key_t;

/**
 * fhe_eval_key_t — Evaluation key for relinearization
 * Provides "encryptions of s² under s" enabling multiplication.
 */
typedef struct {
    fhe_poly_t *ksk0;
    fhe_poly_t *ksk1;
    size_t      num_ksk;
    size_t      N;
    uint64_t    q;
    uint64_t    p;
} fhe_eval_key_t;

/**
 * fhe_plaintext_t — Plaintext message in R_p
 */
typedef struct {
    fhe_poly_t mx;
    double     scale;
    int        is_complex;
} fhe_plaintext_t;

/**
 * fhe_params_t — Aggregate FHE parameters
 * λ → N (ring dim), q (ciphertext modulus), p (plaintext modulus)
 */
typedef struct {
    size_t   N;
    uint64_t q;
    uint64_t p;
    double   sigma;
    size_t   L;
    size_t   lambda;
    size_t   ell;
} fhe_params_t;

/* ---------------------------------------------------------------------------
 * L2: Security Notions
 * IND-CPA under LWE: Adv(λ) = |Pr[A(Enc(pk,m0))=1] - Pr[A(Enc(pk,m1))=1]| ≤ negl(λ)
 * Compactness: |ct| = poly(λ) independent of circuit size.
 */

typedef enum {
    FHE_SEC_LAMBDA_80  = 80,
    FHE_SEC_LAMBDA_128 = 128,
    FHE_SEC_LAMBDA_192 = 192,
    FHE_SEC_LAMBDA_256 = 256,
} fhe_sec_level_t;

/**
 * fhe_noise_budget_t — Tracks remaining homomorphic capacity
 * Addition: additive noise growth ~√2×.
 * Multiplication: multiplicative noise growth.
 * Threshold: noise > q/(4p) ⇒ decryption fails.
 */
typedef struct {
    double total_budget;
    double remaining_budget;
    double growth_add;
    double growth_mul;
    int    ops_add_count;
    int    ops_mul_count;
} fhe_noise_budget_t;

/* ---------------------------------------------------------------------------
 * L3: Ring Operations — R_q = Z_q[x] / (x^N + 1)
 * All operations are coefficient-wise mod q with degree reduction.
 */

fhe_poly_t*  fhe_poly_alloc(size_t N, uint64_t q);
void         fhe_poly_free(fhe_poly_t *p);
void         fhe_poly_zero(fhe_poly_t *p);
int          fhe_poly_copy(fhe_poly_t *dst, const fhe_poly_t *src);
void         fhe_poly_set_coeff(fhe_poly_t *p, size_t idx, uint64_t value);
uint64_t     fhe_poly_get_coeff(const fhe_poly_t *p, size_t idx);
int          fhe_poly_add(fhe_poly_t *c, const fhe_poly_t *a, const fhe_poly_t *b);
int          fhe_poly_sub(fhe_poly_t *c, const fhe_poly_t *a, const fhe_poly_t *b);
int          fhe_poly_mul(fhe_poly_t *c, const fhe_poly_t *a, const fhe_poly_t *b);
void         fhe_poly_add_scalar(fhe_poly_t *c, const fhe_poly_t *a, uint64_t scalar);
void         fhe_poly_mul_scalar(fhe_poly_t *c, const fhe_poly_t *a, uint64_t scalar);
uint64_t     fhe_poly_norm_inf(const fhe_poly_t *a);
double       fhe_poly_norm_l2(const fhe_poly_t *a);
double       fhe_poly_canonical_norm(const fhe_poly_t *a);

/* ---------------------------------------------------------------------------
 * L4: Fundamental Correctness
 * Theorem: Dec(sk, Enc(pk, m)) = m, if ||noise||_∞ < q/(2p).
 * Homomorphic: Dec(sk, Eval(ek, C, ct1,...,ctk)) = C(m1,...,mk).
 */

fhe_ciphertext_t* fhe_ct_alloc(size_t N, uint64_t q);
void              fhe_ct_free(fhe_ciphertext_t *ct);
fhe_secret_key_t* fhe_sk_alloc(size_t N, uint64_t q);
void              fhe_sk_free(fhe_secret_key_t *sk);
fhe_public_key_t* fhe_pk_alloc(size_t N, uint64_t q);
void              fhe_pk_free(fhe_public_key_t *pk);
fhe_eval_key_t*   fhe_ek_alloc(size_t N, uint64_t q, size_t num_ksk);
void              fhe_ek_free(fhe_eval_key_t *ek);
fhe_params_t      fhe_params_init(size_t lambda, size_t L);

/* ---------------------------------------------------------------------------
 * L5: Core Crypto Operations
 */
int    fhe_keygen(fhe_public_key_t *pk, fhe_secret_key_t *sk,
                  fhe_eval_key_t *ek, const fhe_params_t *params);
int    fhe_encrypt(fhe_ciphertext_t *ct, const fhe_plaintext_t *m,
                   const fhe_public_key_t *pk, const fhe_params_t *params);
int    fhe_decrypt(fhe_plaintext_t *m, const fhe_ciphertext_t *ct,
                   const fhe_secret_key_t *sk, const fhe_params_t *params);
double fhe_estimate_noise(const fhe_ciphertext_t *ct,
                          const fhe_secret_key_t *sk);
int    fhe_can_decrypt(const fhe_ciphertext_t *ct);
fhe_noise_budget_t fhe_noise_budget_init(const fhe_params_t *params);
void   fhe_noise_budget_update_add(fhe_noise_budget_t *budget);
void   fhe_noise_budget_update_mul(fhe_noise_budget_t *budget);

#endif /* FHE_CORE_H */
