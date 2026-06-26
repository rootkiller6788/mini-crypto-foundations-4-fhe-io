/**
 * gsw_core.c — GSW Core Implementation
 *
 * Implements modular arithmetic over Z_q, matrix algebra, gadget matrix
 * construction, and the BitDecomp/Flatten operations central to GSW.
 *
 * Reference: Gentry-Sahai-Waters (CRYPTO 2013)
 */

#include "gsw_core.h"
#include <stdio.h>
#include <assert.h>
#include <math.h>

/* =========================================================================
 * Pseudorandom number generator (simple LCG for pedagogy)
 * ========================================================================= */

/* Park-Miller minimal standard LCG parameters */
#define GSW_RAND_A 48271
#define GSW_RAND_M 2147483647
#define GSW_RAND_Q (GSW_RAND_M / GSW_RAND_A)
#define GSW_RAND_R (GSW_RAND_M % GSW_RAND_A)

static uint64_t gsw_rand_state = 123456789;

void gsw_srand(uint64_t seed) {
    gsw_rand_state = seed ? seed : 1;
}

static uint64_t gsw_rand_next(void) {
    uint64_t lo = GSW_RAND_A * (gsw_rand_state % GSW_RAND_Q);
    uint64_t hi = GSW_RAND_R * (gsw_rand_state / GSW_RAND_Q);
    int64_t result = (int64_t)lo - (int64_t)hi;
    if (result <= 0) result += GSW_RAND_M;
    gsw_rand_state = (uint64_t)result;
    return gsw_rand_state;
}

uint64_t gsw_rand_uniform_u64(void) {
    uint64_t hi = gsw_rand_next();
    uint64_t lo = gsw_rand_next();
    return (hi << 31) | (lo & 0x7FFFFFFF);
}

gsw_zq_t gsw_rand_zq(void) {
    return gsw_rand_uniform_u64() % GSW_Q;
}

int gsw_rand_bit(void) {
    return (int)(gsw_rand_next() & 1);
}

double gsw_rand_uniform_double(void) {
    return (double)gsw_rand_next() / (double)GSW_RAND_M;
}

/* =========================================================================
 * L2: Modular Arithmetic over Z_q
 *
 * All operations ensure results are in [0, q-1].
 * The modulus q = 2^17 is a power of 2, enabling fast reduction
 * via bitwise AND in multiplication.
 * ========================================================================= */

gsw_zq_t gsw_add(gsw_zq_t a, gsw_zq_t b) {
    /* (a + b) mod q. Since a,b < q, the sum < 2q, so at most one subtraction. */
    uint64_t sum = a + b;
    if (sum >= GSW_Q) sum -= GSW_Q;
    return sum;
}

gsw_zq_t gsw_sub(gsw_zq_t a, gsw_zq_t b) {
    /* (a - b) mod q. Handle wraparound: if a < b, add q. */
    if (a >= b) return a - b;
    return GSW_Q - (b - a);
}

gsw_zq_t gsw_mul(gsw_zq_t a, gsw_zq_t b) {
    /* (a * b) mod q. Since q = 2^17, we use uint64_t. */
    uint64_t product = (uint64_t)a * (uint64_t)b;
    return (gsw_zq_t)(product % GSW_Q);
}

gsw_zq_t gsw_neg(gsw_zq_t a) {
    if (a == 0) return 0;
    return GSW_Q - a;
}

gsw_zq_t gsw_pow(gsw_zq_t a, uint64_t exp) {
    /* Square-and-multiply exponentiation mod q.
     * Theorem: Modular exponentiation by squaring runs in O(log exp). */
    gsw_zq_t result = 1;
    gsw_zq_t base = a % GSW_Q;
    while (exp > 0) {
        if (exp & 1) result = gsw_mul(result, base);
        base = gsw_mul(base, base);
        exp >>= 1;
    }
    return result;
}

gsw_zq_t gsw_inv(gsw_zq_t a) {
    /* Extended Euclidean algorithm: find x such that a*x + q*y = gcd(a,q).
     * If gcd(a,q) = 1, x is the modular inverse.
     * Since q = 2^17, only odd a have inverses. */
    if (a == 0 || a % 2 == 0) return 0;
    int64_t q = GSW_Q;
    int64_t a_val = a;
    int64_t t = 0, newt = 1;
    int64_t r = q, newr = a_val;
    while (newr != 0) {
        int64_t quotient = r / newr;
        int64_t tmp = newt;
        newt = t - quotient * newt;
        t = tmp;
        tmp = newr;
        newr = r - quotient * newr;
        r = tmp;
    }
    if (r > 1) return 0;
    if (t < 0) t += q;
    return (gsw_zq_t)t;
}

int gsw_zq_is_valid(gsw_zq_t a) {
    return a < GSW_Q;
}

gsw_zq_t gsw_zq_from_int(int64_t val) {
    int64_t r = val % (int64_t)GSW_Q;
    if (r < 0) r += GSW_Q;
    return (gsw_zq_t)r;
}

/* =========================================================================
 * L3: Matrix Algebra over Z_q
 *
 * All matrices stored in row-major order. Operations are textbook
 * implementations with modular reduction after each arithmetic step.
 * ========================================================================= */

gsw_matrix_t *gsw_matrix_alloc(size_t rows, size_t cols) {
    if (rows == 0 || cols == 0) return NULL;
    gsw_matrix_t *mat = (gsw_matrix_t *)calloc(1, sizeof(gsw_matrix_t));
    if (!mat) return NULL;
    mat->data = (gsw_zq_t *)calloc(rows * cols, sizeof(gsw_zq_t));
    if (!mat->data) { free(mat); return NULL; }
    mat->rows = rows;
    mat->cols = cols;
    return mat;
}

void gsw_matrix_free(gsw_matrix_t *mat) {
    if (mat) {
        free(mat->data);
        free(mat);
    }
}

void gsw_matrix_set(gsw_matrix_t *mat, size_t row, size_t col, gsw_zq_t val) {
    assert(mat && row < mat->rows && col < mat->cols);
    mat->data[row * mat->cols + col] = val % GSW_Q;
}

gsw_zq_t gsw_matrix_get(const gsw_matrix_t *mat, size_t row, size_t col) {
    assert(mat && row < mat->rows && col < mat->cols);
    return mat->data[row * mat->cols + col];
}

void gsw_matrix_copy(gsw_matrix_t *dest, const gsw_matrix_t *src) {
    assert(dest && src);
    assert(dest->rows == src->rows && dest->cols == src->cols);
    memcpy(dest->data, src->data, src->rows * src->cols * sizeof(gsw_zq_t));
}

void gsw_matrix_add(gsw_matrix_t *C, const gsw_matrix_t *A, const gsw_matrix_t *B) {
    assert(C && A && B);
    assert(A->rows == B->rows && A->cols == B->cols);
    assert(C->rows == A->rows && C->cols == A->cols);
    size_t n = A->rows * A->cols;
    for (size_t i = 0; i < n; i++) {
        C->data[i] = gsw_add(A->data[i], B->data[i]);
    }
}

void gsw_matrix_sub(gsw_matrix_t *C, const gsw_matrix_t *A, const gsw_matrix_t *B) {
    assert(C && A && B);
    assert(A->rows == B->rows && A->cols == B->cols);
    assert(C->rows == A->rows && C->cols == A->cols);
    size_t n = A->rows * A->cols;
    for (size_t i = 0; i < n; i++) {
        C->data[i] = gsw_sub(A->data[i], B->data[i]);
    }
}

void gsw_matrix_scalar_mul(gsw_matrix_t *C, gsw_zq_t scalar,
                            const gsw_matrix_t *A) {
    assert(C && A);
    assert(C->rows == A->rows && C->cols == A->cols);
    size_t n = A->rows * A->cols;
    for (size_t i = 0; i < n; i++) {
        C->data[i] = gsw_mul(scalar, A->data[i]);
    }
}

void gsw_matrix_mul(gsw_matrix_t *C, const gsw_matrix_t *A,
                     const gsw_matrix_t *B) {
    assert(C && A && B);
    assert(A->cols == B->rows);
    assert(C->rows == A->rows && C->cols == B->cols);

    size_t m = A->rows;
    size_t n = A->cols;
    size_t p = B->cols;

    /* Standard O(m*n*p) matrix multiplication with modular reduction.
     * This is the algorithmic core of homomorphic AND in GSW. */
    for (size_t i = 0; i < m; i++) {
        for (size_t j = 0; j < p; j++) {
            uint64_t sum = 0;
            for (size_t k = 0; k < n; k++) {
                uint64_t aik = A->data[i * A->cols + k];
                uint64_t bkj = B->data[k * B->cols + j];
                sum += aik * bkj;
                /* Periodic reduction to prevent uint64_t overflow */
                if (k % 16 == 15) sum %= GSW_Q;
            }
            C->data[i * C->cols + j] = (gsw_zq_t)(sum % GSW_Q);
        }
    }
}

void gsw_matrix_identity(gsw_matrix_t *mat) {
    assert(mat && mat->rows == mat->cols);
    memset(mat->data, 0, mat->rows * mat->cols * sizeof(gsw_zq_t));
    for (size_t i = 0; i < mat->rows; i++) {
        mat->data[i * mat->cols + i] = 1;
    }
}

void gsw_matrix_transpose(gsw_matrix_t *C, const gsw_matrix_t *A) {
    assert(C && A);
    assert(C->rows == A->cols && C->cols == A->rows);
    for (size_t i = 0; i < A->rows; i++) {
        for (size_t j = 0; j < A->cols; j++) {
            C->data[j * C->cols + i] = A->data[i * A->cols + j];
        }
    }
}

int gsw_matrix_is_binary(const gsw_matrix_t *mat) {
    assert(mat);
    size_t n = mat->rows * mat->cols;
    for (size_t i = 0; i < n; i++) {
        if (mat->data[i] != 0 && mat->data[i] != 1) return 0;
    }
    return 1;
}

void gsw_matrix_print(const char *name, const gsw_matrix_t *mat) {
    assert(mat);
    printf("Matrix %s (%zu x %zu):\n", name, mat->rows, mat->cols);
    for (size_t i = 0; i < mat->rows; i++) {
        printf("  [");
        for (size_t j = 0; j < mat->cols; j++) {
            printf("%5llu", (unsigned long long)mat->data[i * mat->cols + j]);
            if (j + 1 < mat->cols) printf(" ");
        }
        printf("]\n");
    }
}

void gsw_matrix_fill_random(gsw_matrix_t *mat) {
    assert(mat);
    size_t n = mat->rows * mat->cols;
    for (size_t i = 0; i < n; i++) {
        mat->data[i] = gsw_rand_zq();
    }
}

int gsw_matrix_equal(const gsw_matrix_t *A, const gsw_matrix_t *B) {
    if (!A || !B) return 0;
    if (A->rows != B->rows || A->cols != B->cols) return 0;
    size_t n = A->rows * A->cols;
    for (size_t i = 0; i < n; i++) {
        if (A->data[i] != B->data[i]) return 0;
    }
    return 1;
}

gsw_zq_t gsw_matrix_trace(const gsw_matrix_t *mat) {
    assert(mat);
    size_t lim = (mat->rows < mat->cols) ? mat->rows : mat->cols;
    uint64_t trace = 0;
    for (size_t i = 0; i < lim; i++) {
        trace = (trace + mat->data[i * mat->cols + i]) % GSW_Q;
    }
    return (gsw_zq_t)trace;
}

void gsw_matrix_hadamard(gsw_matrix_t *C, const gsw_matrix_t *A,
                          const gsw_matrix_t *B) {
    assert(C && A && B);
    assert(A->rows == B->rows && A->cols == B->cols);
    assert(C->rows == A->rows && C->cols == A->cols);
    size_t n = A->rows * A->cols;
    for (size_t i = 0; i < n; i++) {
        C->data[i] = gsw_mul(A->data[i], B->data[i]);
    }
}

/* =========================================================================
 * L3: Gadget Matrix Construction
 *
 * G = I_{n+1} (x) g^T where g = (1, 2, 4, ..., 2^{ell-1})^T.
 *
 * For a block-diagonal matrix with (n+1) blocks each of size 1×ell,
 * the full matrix is (n+1) × ((n+1)*ell).
 *
 * Explicitly:
 *   G[i][i*ell + j] = 2^j  for i = 0..n, j = 0..ell-1
 *   G[i][k] = 0 for all other k
 *
 * Property: For any v ∈ Z_q^{n+1}, G · BitDecomp(v) = v.
 * ========================================================================= */

gsw_zq_t *gsw_powers_of_two(void) {
    gsw_zq_t *g = (gsw_zq_t *)calloc(GSW_ELL, sizeof(gsw_zq_t));
    if (!g) return NULL;
    gsw_zq_t pow = 1;
    for (size_t i = 0; i < GSW_ELL; i++) {
        g[i] = pow;
        pow = gsw_mul(pow, 2);
    }
    return g;
}

gsw_gadget_t *gsw_gadget_construct(void) {
    gsw_gadget_t *gadget = (gsw_gadget_t *)calloc(1, sizeof(gsw_gadget_t));
    if (!gadget) return NULL;

    gadget->rows = GSW_N + 1;
    gadget->cols = GSW_NN;
    gadget->gvec = gsw_powers_of_two();
    if (!gadget->gvec) { free(gadget); return NULL; }

    gadget->G = gsw_matrix_alloc(gadget->rows, gadget->cols);
    if (!gadget->G) { free(gadget->gvec); free(gadget); return NULL; }

    /* Set block-diagonal entries: G[i][i*ell + j] = 2^j */
    for (size_t i = 0; i < gadget->rows; i++) {
        for (size_t j = 0; j < GSW_ELL; j++) {
            gsw_matrix_set(gadget->G, i, i * GSW_ELL + j, gadget->gvec[j]);
        }
    }
    return gadget;
}

void gsw_gadget_free(gsw_gadget_t *g) {
    if (g) {
        gsw_matrix_free(g->G);
        free(g->gvec);
        free(g);
    }
}

/* =========================================================================
 * L3: BitDecomp, BitDecomp^{-1}, and Flatten
 *
 * These three operations are the heart of GSW's noise management.
 *
 * BitDecomp(x): For each Z_q coordinate, output its binary expansion.
 *   Each Z_q value produces ell bits (LSB first).
 *
 * BitDecomp^{-1}(b): Reconstruct Z_q values from binary expansion.
 *   This is the linear map G·b (gadget matrix multiplication).
 *
 * Flatten(C) = BitDecomp(BitDecomp^{-1}(C))
 *   Ensures ciphertext entries are in {0,1}, bounding noise growth.
 * ========================================================================= */

void gsw_bitdecomp(const gsw_zq_t *v, size_t k, gsw_zq_t *out) {
    /* For each of k Z_q elements, decompose into ell bits.
     * out[i*ell + j] = (v[i] >> j) & 1  (j-th bit, LSB first) */
    for (size_t i = 0; i < k; i++) {
        gsw_zq_t val = v[i];
        for (size_t j = 0; j < GSW_ELL; j++) {
            out[i * GSW_ELL + j] = val & 1;
            val >>= 1;
        }
    }
}

void gsw_bitdecomp_inverse(const gsw_zq_t *b, size_t k, gsw_zq_t *out) {
    /* Reconstruct each Z_q element from ell bits.
     * out[i] = sum_{j=0}^{ell-1} b[i*ell + j] * 2^j */
    for (size_t i = 0; i < k; i++) {
        gsw_zq_t val = 0;
        gsw_zq_t pow = 1;
        for (size_t j = 0; j < GSW_ELL; j++) {
            if (b[i * GSW_ELL + j]) {
                val = gsw_add(val, pow);
            }
            pow = gsw_mul(pow, 2);
        }
        out[i] = val;
    }
}

void gsw_flatten(gsw_matrix_t *C) {
    /* Flatten each row of C independently.
     * For each row (length N = cols): decompose to bits, reconstruct.
     * The row length must be a multiple of ell. */
    assert(C && C->cols % GSW_ELL == 0);
    size_t k = C->cols / GSW_ELL;  /* Number of Z_q blocks per row */

    gsw_zq_t *bits  = (gsw_zq_t *)calloc(C->cols, sizeof(gsw_zq_t));
    gsw_zq_t *block = (gsw_zq_t *)calloc(k, sizeof(gsw_zq_t));
    if (!bits || !block) { free(bits); free(block); return; }

    for (size_t r = 0; r < C->rows; r++) {
        /* Extract this row */
        gsw_zq_t *row = &C->data[r * C->cols];
        /* BitDecomp: row[i] -> bits[i*ell ... i*ell+ell-1] */
        gsw_bitdecomp(row, k, bits);
        /* BitDecomp^{-1}: reconstruct back (should be same as row) */
        gsw_bitdecomp_inverse(bits, k, block);
        /* But Flatten = BitDecomp(BitDecomp^{-1}(row)) means:
         * first reconstruct, then decompose again. This ensures
         * the result is binary while preserving the linear relationship.
         * Actually, Flatten(C) = BitDecomp(BitDecomp^{-1}(C)).
         * We have block = BitDecomp^{-1}(row). Now decompose block. */
        gsw_bitdecomp(block, k, row);
    }
    free(bits);
    free(block);
}

void gsw_bitdecomp_scalar(gsw_zq_t val, gsw_zq_t *bits_out) {
    for (size_t j = 0; j < GSW_ELL; j++) {
        bits_out[j] = val & 1;
        val >>= 1;
    }
}

gsw_zq_t gsw_bitdecomp_inverse_scalar(const gsw_zq_t *bits) {
    gsw_zq_t val = 0;
    gsw_zq_t pow = 1;
    for (size_t j = 0; j < GSW_ELL; j++) {
        if (bits[j]) val = gsw_add(val, pow);
        pow = gsw_mul(pow, 2);
    }
    return val;
}