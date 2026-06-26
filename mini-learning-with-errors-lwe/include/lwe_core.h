/**
 * lwe_core.h — Core LWE Definitions and Data Structures
 *
 * Covers L1 (Definitions), L2 (Core Concepts), L3 (Mathematical Structures)
 *
 * The Learning With Errors (LWE) problem was introduced by Oded Regev (2005).
 * It is the foundational hardness assumption for post-quantum cryptography
 * and forms the basis of Fully Homomorphic Encryption (FHE) schemes.
 *
 * LWE Instance: Given a matrix A ∈ Z_q^{m×n} and vector b = A·s + e (mod q),
 * where s ∈ Z_q^n is secret and e ∈ Z_q^m is a "small" error vector,
 * the goal is to recover s (Search-LWE) or distinguish (A,b) from uniform (Decision-LWE).
 *
 * Reference: Regev, O. "On lattices, learning with errors, random linear codes,
 *            and cryptography." STOC 2005.
 */

#ifndef LWE_CORE_H
#define LWE_CORE_H

#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>

/* Modulus type. Typical values: 2^12 to 2^64 for security. */
typedef uint64_t lwe_mod_t;

/* Coefficient/variable type in Z_q */
typedef int64_t  lwe_coeff_t;

/**
 * LWE_Params — The five fundamental parameters of an LWE instance.
 *
 *  n     : dimension (security parameter, typically 256-1024)
 *  q     : modulus (must be > n, typically 2^12 to 2^64)
 *  m     : number of samples (typically m ≥ n·log q for sufficient entropy)
 *  alpha : error rate (standard deviation of Gaussian error / q)
 *  B     : error bound (maximum absolute error, B = alpha·q for correctness)
 */
typedef struct {
    size_t      n;
    lwe_mod_t   q;
    size_t      m;
    double      alpha;
    double      B;
} LWE_Params;

/**
 * LWE_SecretKey — The secret vector s ∈ Z_q^n.
 *
 * In standard LWE, s is sampled uniformly from Z_q^n.
 * In "normal-form" LWE, s is sampled from the error distribution χ^n.
 */
typedef struct {
    lwe_coeff_t  *s;
    size_t        n;
    lwe_mod_t     q;
} LWE_SecretKey;

/**
 * LWE_Matrix — Matrix over Z_q of dimension rows × cols.
 * Stored in row-major order: A[i*cols + j] = entry at row i, column j.
 */
typedef struct {
    lwe_coeff_t *data;
    size_t       rows;
    size_t       cols;
    lwe_mod_t    q;
} LWE_Matrix;

/**
 * LWE_Vector — Vector over Z_q of length dim.
 */
typedef struct {
    lwe_coeff_t *v;
    size_t       dim;
    lwe_mod_t    q;
} LWE_Vector;

/**
 * LWE_Instance — A concrete LWE sample (A, b = A·s + e).
 *
 * This is the "public" data that an adversary sees.
 * Search-LWE: recover s from (A, b).
 * Decision-LWE: distinguish (A, b) from (A, u) where u is uniform.
 */
typedef struct {
    LWE_Matrix   A;
    LWE_Vector   b;
    LWE_Params   params;
} LWE_Instance;

/**
 * LWE_Ciphertext — Encryption of a single bit under LWE.
 *
 * Based on Regev's encryption scheme:
 *   Enc(μ): c1 = r^T·A,  c2 = r^T·b + μ·⌊q/2⌋
 * where r ∈ {0,1}^m is random and μ ∈ {0,1} is the plaintext bit.
 *
 * c1 ∈ Z_q^n, c2 ∈ Z_q.
 */
typedef struct {
    lwe_coeff_t *c1;
    lwe_coeff_t  c2;
    size_t       n;
    lwe_mod_t    q;
} LWE_Ciphertext;

/**
 * LWE_PublicKey — (A, b) pair used for encryption.
 *
 * In Regev's PKE: PK = (A, b = A·s + e), where s is the secret key.
 */
typedef struct {
    LWE_Matrix  A;
    LWE_Vector  b;
    LWE_Params params;
} LWE_PublicKey;

/* ── Core API ───────────────────────────────────────────────────────── */

LWE_Params lwe_params_create(size_t n, lwe_mod_t q, size_t m, double alpha, double B);

int lwe_params_validate(const LWE_Params *p);

double lwe_estimate_security_bits(const LWE_Params *p);

/* Modular arithmetic operations in Z_q */
lwe_coeff_t lwe_mod_reduce(lwe_coeff_t x, lwe_mod_t q);
lwe_coeff_t lwe_mod_add(lwe_coeff_t a, lwe_coeff_t b, lwe_mod_t q);
lwe_coeff_t lwe_mod_mul(lwe_coeff_t a, lwe_coeff_t b, lwe_mod_t q);
lwe_coeff_t lwe_mod_sub(lwe_coeff_t a, lwe_coeff_t b, lwe_mod_t q);
lwe_coeff_t lwe_mod_inv(lwe_coeff_t a, lwe_mod_t q);
lwe_coeff_t lwe_mod_center(lwe_coeff_t x, lwe_mod_t q);

/* Memory management */
LWE_Vector   lwe_vector_alloc(size_t dim, lwe_mod_t q);
void         lwe_vector_free(LWE_Vector *v);
void         lwe_vector_set_zero(LWE_Vector *v);
int          lwe_vector_copy(LWE_Vector *dst, const LWE_Vector *src);

LWE_Matrix   lwe_matrix_alloc(size_t rows, size_t cols, lwe_mod_t q);
void         lwe_matrix_free(LWE_Matrix *M);
void         lwe_matrix_set_zero(LWE_Matrix *M);
lwe_coeff_t  lwe_matrix_get(const LWE_Matrix *M, size_t i, size_t j);
void         lwe_matrix_set(LWE_Matrix *M, size_t i, size_t j, lwe_coeff_t val);

LWE_Instance lwe_instance_alloc(const LWE_Params *p);
void         lwe_instance_free(LWE_Instance *inst);

LWE_SecretKey lwe_secretkey_alloc(size_t n, lwe_mod_t q);
void          lwe_secretkey_free(LWE_SecretKey *sk);

LWE_Ciphertext lwe_ciphertext_alloc(size_t n, lwe_mod_t q);
void           lwe_ciphertext_free(LWE_Ciphertext *ct);

/* Linear algebra over Z_q */
int lwe_matvec_mul(LWE_Vector *y, const LWE_Matrix *A, const LWE_Vector *x);
int lwe_vecmat_mul(LWE_Vector *w, const LWE_Vector *v, const LWE_Matrix *A);
lwe_coeff_t lwe_dot_product(const LWE_Vector *x, const LWE_Vector *y);
int lwe_vector_add(LWE_Vector *z, const LWE_Vector *x, const LWE_Vector *y);
int lwe_vector_scale(LWE_Vector *y, lwe_coeff_t c, const LWE_Vector *x);
int lwe_matmul(LWE_Matrix *C, const LWE_Matrix *A, const LWE_Matrix *B);

/* Noise analysis */
double lwe_noise_bound_fresh(const LWE_Params *p);
double lwe_noise_bound_add(double B1, double B2);
size_t lwe_max_add_depth(const LWE_Params *p);

#endif /* LWE_CORE_H */
