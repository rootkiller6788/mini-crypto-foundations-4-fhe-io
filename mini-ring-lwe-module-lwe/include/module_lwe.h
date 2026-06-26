/**
 * module_lwe.h - Module Learning With Errors (Module-LWE)
 *
 * Implements Module-LWE, generalizing Ring-LWE from a single ring element
 * to a module of rank k over R_q. Each module element is a vector of k
 * ring polynomials in R_q = Z_q[x]/(x^n+1).
 *
 * Module-LWE problem (MLWE_{n,k,q,chi}):
 *   Given A <- R_q^{k x k} uniform, s <- chi^k (secret vector)
 *   Distinguish (A, A*s + e) from (A, u) where u <- R_q^k uniform.
 *
 * Key motivation: Module-LWE interpolates between:
 *   - LWE    (n=1,   k large): large keys, strong security reduction
 *   - Ring-LWE (k=1,   n large): compact keys, ring structure assumption
 *   - Module-LWE (k>1, n moderate): balanced design (Kyber uses k=2,3,4)
 *
 * Reference: Langlois & Stehle (2015) "Worst-case to average-case
 *            reductions for module lattices"
 *
 * Knowledge coverage:
 *   L1 - Module over cyclotomic ring, module rank k
 *   L2 - MLWE assumption, interpolating LWE and RLWE
 *   L3 - Module elements as vectors of polynomials, matrix-vector product
 *   L4 - Correctness and security reduction for MLWE
 *   L5 - MLWE keygen, encrypt, decrypt
 *   L6 - MLWE search/decision problem
 */

#ifndef MODULE_LWE_H
#define MODULE_LWE_H

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include "polynomial.h"
#include "rlwe.h"

#define MLWE_MAX_RANK 8

/**
 * Module element: vector of k polynomials in R_q.
 * Each component a[i] in R_q = Z_q[x]/(x^n+1) for i = 0..k-1.
 */
typedef struct {
    Polynomial **entries;
    size_t       k;
    size_t       n;
    uint64_t     q;
} ModuleElement;

/**
 * Module-LWE parameter set.
 * Extends RLWE parameter dimension with module rank k.
 */
typedef struct {
    size_t         k;
    size_t         n;
    uint64_t       q;
    double         sigma;
    size_t         eta;
    RLWE_ErrorDist error_dist;
    RLWE_SecLevel  sec_level;
    double         noise_bound;
} MLWEParams;

/** Module-LWE secret key: vector s in R_q^k with small coefficients. */
typedef struct {
    ModuleElement *s;
    MLWEParams     params;
} MLWE_SecretKey;

/** Module-LWE public key: (A, t = A*s + e) where A is k x k matrix. */
typedef struct {
    ModuleElement **A;
    ModuleElement  *t;
    size_t          k;
    MLWEParams      params;
} MLWE_PublicKey;

/** Module-LWE ciphertext: u = A^T*r + e1, v = t^T*r + e2 + encode(m). */
typedef struct {
    ModuleElement  *u;
    Polynomial     *v;
    size_t          k;
    size_t          message_bits;
    MLWEParams      params;
} MLWE_Ciphertext;

/* Module element operations (L3) */
ModuleElement* mlwe_elem_alloc(size_t k, size_t n, uint64_t q);
ModuleElement* mlwe_elem_clone(const ModuleElement *src);
void mlwe_elem_free(ModuleElement *elem);
int mlwe_dot_product(Polynomial *result, const ModuleElement *a,
                     const ModuleElement *b);
int mlwe_mat_vec_mul(ModuleElement *y, ModuleElement **M,
                     const ModuleElement *x, size_t k);
int mlwe_vec_add(ModuleElement *c, const ModuleElement *a,
                 const ModuleElement *b);
int mlwe_vec_sub(ModuleElement *c, const ModuleElement *a,
                 const ModuleElement *b);
int mlwe_vec_scale(ModuleElement *c, const Polynomial *s,
                   const ModuleElement *v);
bool mlwe_elem_is_small(const ModuleElement *elem, uint64_t bound);

/* Key Generation (L5) */
int mlwe_keygen(MLWE_SecretKey *sk, MLWE_PublicKey *pk,
                const MLWEParams *params);
void mlwe_sk_free(MLWE_SecretKey *sk);
void mlwe_pk_free(MLWE_PublicKey *pk);
void mlwe_ct_free(MLWE_Ciphertext *ct);

/* Encryption/Decryption (L5) */
int mlwe_encrypt(MLWE_Ciphertext *ct, const MLWE_PublicKey *pk,
                 const uint8_t *message, size_t msg_bits);
int mlwe_decrypt(uint8_t *message, const MLWE_SecretKey *sk,
                 const MLWE_Ciphertext *ct);

/* Noise analysis (L4/L8) */
uint64_t mlwe_noise_estimate(const MLWE_Ciphertext *ct, const MLWE_SecretKey *sk);
size_t mlwe_additive_capacity(const MLWEParams *params);

/* Parameter management (L6) */
const MLWEParams* mlwe_params_kyber(RLWE_SecLevel level);
int mlwe_estimate_security(const MLWEParams *params);

#endif /* MODULE_LWE_H */
