/**
 * gsw_core.h — GSW Scheme Core Types and Parameters
 *
 * Implements foundational types and matrix operations for the
 * Gentry-Sahai-Waters (GSW) fully homomorphic encryption scheme.
 *
 * Reference: Gentry, Sahai, Waters — "Homomorphic Encryption from
 * Learning with Errors: Conceptually-Simpler, Asymptotically-Faster,
 * Attribute-Based" (CRYPTO 2013)
 *
 * Knowledge Coverage:
 *   L1: GSW ciphertext as matrix, gadget matrix G, modulus q
 *   L2: Homomorphic encryption concept, leveled FHE
 *   L3: Ring Z_q, matrices over Z_q, binary decomposition
 */

#ifndef GSW_CORE_H
#define GSW_CORE_H

#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

/* --------------------------------------------------------------------------
 * L1 Definitions: Core Parameters
 *
 * The GSW scheme operates over Z_q where q is a modulus. The security
 * parameter lambda determines lattice dimension n. ell = ceil(log2(q))
 * is the bit-length of q. N = (n+1)*ell is flattened ciphertext dimension.
 *
 * Pedagogical parameters: real-world schemes use n >= 1024, q >= 2^64.
 * We use smaller values preserving the mathematical structure.
 * -------------------------------------------------------------------------- */

#define GSW_LAMBDA      16
#define GSW_N           16
#define GSW_LOGQ        17
#define GSW_Q           131072
#define GSW_ELL         GSW_LOGQ
#define GSW_M           (GSW_N * GSW_ELL)
#define GSW_NN          ((GSW_N + 1) * GSW_ELL)
#define GSW_SIGMA       3.2
#define GSW_BOUND       24
#define GSW_PK_COLS     GSW_M
#define GSW_MSG_HALF    (GSW_Q / 2)

typedef uint64_t gsw_zq_t;

/**
 * L1 Definition: Matrix over Z_q — fundamental type for all GSW operations
 */
typedef struct {
    gsw_zq_t *data;
    size_t    rows;
    size_t    cols;
} gsw_matrix_t;

/**
 * L1 Definition: Secret key s in Z_q^n
 */
typedef struct {
    gsw_zq_t *coeffs;
    size_t    dim;
} gsw_secret_key_t;

/**
 * L1/L3 Definition: Gadget matrix G = I_{n+1} (x) g^T
 * where g = (1, 2, 4, ..., 2^{ell-1})^T.
 * Property: For any v in Z_q^{n+1}, G · BitDecomp(v) = v.
 */
typedef struct {
    gsw_matrix_t *G;
    size_t        rows;
    size_t        cols;
    gsw_zq_t     *gvec;
} gsw_gadget_t;

/**
 * L1 Definition: GSW ciphertext — (n+1)×N matrix over Z_q
 */
typedef struct {
    gsw_matrix_t *C;
    size_t        rows;
    size_t        cols;
    int           is_flattened;
} gsw_ciphertext_t;

/**
 * L3 Definition: LWE public key
 * M = [A; b^T] in Z_q^{(n+1)×m} where b = t^T A + e^T
 */
typedef struct {
    gsw_matrix_t *A;
    gsw_zq_t     *b;
    size_t        rows;
    size_t        cols;
} gsw_public_key_t;

/**
 * L8 Definition: Bootstrapping key — encrypted secret key bits
 */
typedef struct {
    gsw_ciphertext_t **encrypted_key_bits;
    size_t             num_bits;
} gsw_bootstrapping_key_t;

/* =========================================================================
 * L2 Core Operations: Modular Arithmetic
 * ========================================================================= */

/**
 * Modular addition: (a + b) mod q. Complexity: O(1).
 */
gsw_zq_t gsw_add(gsw_zq_t a, gsw_zq_t b);

/**
 * Modular subtraction: (a - b) mod q. Complexity: O(1).
 */
gsw_zq_t gsw_sub(gsw_zq_t a, gsw_zq_t b);

/**
 * Modular multiplication: (a * b) mod q. Uses uint64_t intermediate.
 * Complexity: O(1).
 */
gsw_zq_t gsw_mul(gsw_zq_t a, gsw_zq_t b);

/**
 * Modular negation: (-a) mod q. Complexity: O(1).
 */
gsw_zq_t gsw_neg(gsw_zq_t a);

/**
 * Modular exponentiation: a^exp mod q using square-and-multiply.
 * Complexity: O(log exp).
 */
gsw_zq_t gsw_pow(gsw_zq_t a, uint64_t exp);

/**
 * Modular inverse: a^{-1} mod q via extended Euclidean algorithm.
 * Bezout's theorem: ax + qy = gcd(a,q). Returns 0 if no inverse.
 * Complexity: O(log min(a,q)).
 */
gsw_zq_t gsw_inv(gsw_zq_t a);

/**
 * Check if a is in [0, q-1]. Returns 1 if valid, 0 otherwise.
 */
int gsw_zq_is_valid(gsw_zq_t a);

/**
 * Convert integer to Z_q element with modular reduction.
 */
gsw_zq_t gsw_zq_from_int(int64_t val);

/* =========================================================================
 * L3: Matrix Algebra over Z_q
 * ========================================================================= */

gsw_matrix_t *gsw_matrix_alloc(size_t rows, size_t cols);
void gsw_matrix_free(gsw_matrix_t *mat);
void gsw_matrix_set(gsw_matrix_t *mat, size_t row, size_t col, gsw_zq_t val);
gsw_zq_t gsw_matrix_get(const gsw_matrix_t *mat, size_t row, size_t col);
void gsw_matrix_copy(gsw_matrix_t *dest, const gsw_matrix_t *src);
void gsw_matrix_add(gsw_matrix_t *C, const gsw_matrix_t *A, const gsw_matrix_t *B);
void gsw_matrix_sub(gsw_matrix_t *C, const gsw_matrix_t *A, const gsw_matrix_t *B);
void gsw_matrix_scalar_mul(gsw_matrix_t *C, gsw_zq_t scalar, const gsw_matrix_t *A);
void gsw_matrix_mul(gsw_matrix_t *C, const gsw_matrix_t *A, const gsw_matrix_t *B);
void gsw_matrix_identity(gsw_matrix_t *mat);
void gsw_matrix_transpose(gsw_matrix_t *C, const gsw_matrix_t *A);
int  gsw_matrix_is_binary(const gsw_matrix_t *mat);
void gsw_matrix_print(const char *name, const gsw_matrix_t *mat);
void gsw_matrix_fill_random(gsw_matrix_t *mat);
int  gsw_matrix_equal(const gsw_matrix_t *A, const gsw_matrix_t *B);

/**
 * Matrix trace: sum of diagonal entries mod q.
 * Complexity: O(min(rows, cols)).
 */
gsw_zq_t gsw_matrix_trace(const gsw_matrix_t *mat);

/**
 * Hadamard (element-wise) product: C = A (o) B (mod q).
 * Complexity: O(rows * cols).
 */
void gsw_matrix_hadamard(gsw_matrix_t *C, const gsw_matrix_t *A, const gsw_matrix_t *B);

/* =========================================================================
 * L3: Gadget Matrix G Construction
 * ========================================================================= */

gsw_zq_t *gsw_powers_of_two(void);
gsw_gadget_t *gsw_gadget_construct(void);
void gsw_gadget_free(gsw_gadget_t *g);

/* =========================================================================
 * L3: BitDecomp, BitDecomp^{-1}, and Flatten
 * ========================================================================= */

/**
 * BitDecomp: Decompose vector v in Z_q^k into k*ell bits.
 *
 * Each coordinate v_i = sum_{j=0}^{ell-1} b_{i,j}·2^j, b_{i,j} in {0,1}.
 * Output: (b_{0,0},...,b_{0,ell-1}, b_{1,0},...,b_{k-1,ell-1}).
 *
 * Complexity: O(k * ell).
 */
void gsw_bitdecomp(const gsw_zq_t *v, size_t k, gsw_zq_t *out);

/**
 * BitDecompInverse: Reconstruct v in Z_q^k from k*ell bits.
 *
 * v_i = sum_{j=0}^{ell-1} b_{i·ell+j} · 2^j.
 * Equivalently: BitDecomp^{-1}(b) = G · b for the gadget matrix G.
 *
 * Complexity: O(k * ell).
 */
void gsw_bitdecomp_inverse(const gsw_zq_t *b, size_t k, gsw_zq_t *out);

/**
 * Flatten: Ensure ciphertext entries are in {0,1} to bound noise growth.
 *
 * Flatten(C) = BitDecomp(BitDecomp^{-1}(C)) applied row-wise.
 *
 * Theorem: For any C, Flatten(C) is binary and s'·Flatten(C)=s'·C.
 *
 * Complexity: O(rows * cols * log q).
 */
void gsw_flatten(gsw_matrix_t *C);

void gsw_bitdecomp_scalar(gsw_zq_t val, gsw_zq_t *bits_out);
gsw_zq_t gsw_bitdecomp_inverse_scalar(const gsw_zq_t *bits);

#endif /* GSW_CORE_H */
