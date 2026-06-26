/**
 * lwe_core.c ? Core LWE: modular arithmetic, linear algebra, noise analysis
 *
 * Implements all operations declared in lwe_core.h.
 * Every function maps to a concrete knowledge point:
 *   L1: Z_q arithmetic, LWE structures
 *   L2: noise growth, dimension trade-off
 *   L3: modular arithmetic in Z_q, vector/matrix operations over Z_q
 *   L4: correctness of LWE decryption (noise budget theorem)
 *   L5: matrix-vector multiplication over Z_q
 *
 * Reference: Regev, O. "On lattices, learning with errors." STOC 2005.
 *            Peikert, C. "A decade of lattice cryptography." 2016.
 */

#include "lwe_core.h"
#include <string.h>
#include <math.h>
#include <stdio.h>

LWE_Params lwe_params_create(size_t n, lwe_mod_t q, size_t m,
                              double alpha, double B)
{
    LWE_Params p;
    p.n = n;
    p.q = q;
    p.m = m;
    p.alpha = alpha;
    p.B = B;
    return p;
}

int lwe_params_validate(const LWE_Params *p)
{
    if (!p) return -1;
    if (p->n == 0) return -2;
    if (p->q < 2) return -3;
    if (p->q <= (lwe_mod_t)p->n) return -4;
    if (p->m < p->n) return -5;
    if (p->alpha <= 0.0) return -6;
    if (p->B >= (double)p->q / 4.0) return -7;
    if (p->B > p->alpha * (double)p->q * 2.0 ||
        p->B < p->alpha * (double)p->q * 0.1) return -8;
    return 0;
}

double lwe_estimate_security_bits(const LWE_Params *p)
{
    if (!p || p->n == 0 || p->q == 0) return 0.0;
    double log_q = log2((double)p->q);
    double alpha = p->alpha;
    double beta = (double)p->n * (log_q - log2(alpha)) / (log_q * log_q);
    if (beta < 1.0) beta = 1.0;
    double classical_bits = 0.292 * beta;
    double quantum_bits   = 0.265 * beta;
    double dual_beta = (double)p->n * log2(alpha) / log_q;
    if (dual_beta < 2.0) dual_beta = 2.0;
    double dual_classical = 0.292 * dual_beta;
    if (dual_classical < classical_bits) classical_bits = dual_classical;
    (void)quantum_bits;
    return classical_bits < 1.0 ? 1.0 : classical_bits;
}

lwe_coeff_t lwe_mod_reduce(lwe_coeff_t x, lwe_mod_t q)
{
    if (q == 0) return 0;
    lwe_coeff_t r = x % (lwe_coeff_t)q;
    if (r < 0) r += (lwe_coeff_t)q;
    return r;
}

lwe_coeff_t lwe_mod_add(lwe_coeff_t a, lwe_coeff_t b, lwe_mod_t q)
{
    if (q == 0) return 0;
    lwe_coeff_t r = lwe_mod_reduce(a, q) + lwe_mod_reduce(b, q);
    if (r >= (lwe_coeff_t)q) r -= (lwe_coeff_t)q;
    if (r < 0) r += (lwe_coeff_t)q;
    return r;
}

lwe_coeff_t lwe_mod_mul(lwe_coeff_t a, lwe_coeff_t b, lwe_mod_t q)
{
    if (q == 0) return 0;
    long long prod = (long long)lwe_mod_reduce(a, q) * (long long)lwe_mod_reduce(b, q);
    long long qq = (long long)q;
    lwe_coeff_t r = (lwe_coeff_t)(prod % qq);
    if (r < 0) r += (lwe_coeff_t)q;
    return r;
}

lwe_coeff_t lwe_mod_sub(lwe_coeff_t a, lwe_coeff_t b, lwe_mod_t q)
{
    if (q == 0) return 0;
    lwe_coeff_t r = lwe_mod_reduce(a, q) - lwe_mod_reduce(b, q);
    if (r < 0) r += (lwe_coeff_t)q;
    if (r >= (lwe_coeff_t)q) r -= (lwe_coeff_t)q;
    return r;
}

lwe_coeff_t lwe_mod_inv(lwe_coeff_t a, lwe_mod_t q)
{
    if (q <= 1) return 0;
    a = lwe_mod_reduce(a, q);
    if (a == 0) return 0;
    long long t = 0, newt = 1;
    long long r = (long long)q, newr = (long long)a;
    while (newr != 0) {
        long long quotient = r / newr;
        long long tmp;
        tmp = t - quotient * newt;
        t = newt;
        newt = tmp;
        tmp = r - quotient * newr;
        r = newr;
        newr = tmp;
    }
    if (r > 1) return 0;
    if (t < 0) t += (long long)q;
    return (lwe_coeff_t)t;
}

lwe_coeff_t lwe_mod_center(lwe_coeff_t x, lwe_mod_t q)
{
    if (q == 0) return 0;
    lwe_coeff_t r = lwe_mod_reduce(x, q);
    long long half = (long long)q / 2;
    if (r >= (lwe_coeff_t)half) {
        r -= (lwe_coeff_t)q;
    }
    return r;
}

LWE_Vector lwe_vector_alloc(size_t dim, lwe_mod_t q)
{
    LWE_Vector v;
    v.dim = dim;
    v.q   = q;
    if (dim == 0) {
        v.v = NULL;
    } else {
        v.v = (lwe_coeff_t *)calloc(dim, sizeof(lwe_coeff_t));
        if (!v.v) v.dim = 0;
    }
    return v;
}

void lwe_vector_free(LWE_Vector *v)
{
    if (v && v->v) { free(v->v); v->v = NULL; }
    if (v) v->dim = 0;
}

void lwe_vector_set_zero(LWE_Vector *v)
{
    if (v && v->v && v->dim > 0)
        memset(v->v, 0, v->dim * sizeof(lwe_coeff_t));
}

int lwe_vector_copy(LWE_Vector *dst, const LWE_Vector *src)
{
    if (!dst || !src) return -1;
    if (dst->dim != src->dim) return -2;
    if (dst->q != src->q) return -3;
    if (dst->dim > 0 && dst->v && src->v)
        memcpy(dst->v, src->v, src->dim * sizeof(lwe_coeff_t));
    return 0;
}

LWE_Matrix lwe_matrix_alloc(size_t rows, size_t cols, lwe_mod_t q)
{
    LWE_Matrix M;
    M.rows = rows;
    M.cols = cols;
    M.q    = q;
    if (rows == 0 || cols == 0) {
        M.data = NULL;
    } else {
        M.data = (lwe_coeff_t *)calloc(rows * cols, sizeof(lwe_coeff_t));
        if (!M.data) { M.rows = 0; M.cols = 0; }
    }
    return M;
}

void lwe_matrix_free(LWE_Matrix *M)
{
    if (M && M->data) { free(M->data); M->data = NULL; }
    if (M) { M->rows = 0; M->cols = 0; }
}

void lwe_matrix_set_zero(LWE_Matrix *M)
{
    if (M && M->data && M->rows > 0 && M->cols > 0)
        memset(M->data, 0, M->rows * M->cols * sizeof(lwe_coeff_t));
}

lwe_coeff_t lwe_matrix_get(const LWE_Matrix *M, size_t i, size_t j)
{
    if (!M || !M->data || i >= M->rows || j >= M->cols) return 0;
    return M->data[i * M->cols + j];
}

void lwe_matrix_set(LWE_Matrix *M, size_t i, size_t j, lwe_coeff_t val)
{
    if (!M || !M->data || i >= M->rows || j >= M->cols) return;
    M->data[i * M->cols + j] = lwe_mod_reduce(val, M->q);
}

LWE_Instance lwe_instance_alloc(const LWE_Params *p)
{
    LWE_Instance inst;
    memset(&inst, 0, sizeof(inst));
    if (!p) return inst;
    inst.params = *p;
    inst.A = lwe_matrix_alloc(p->m, p->n, p->q);
    inst.b = lwe_vector_alloc(p->m, p->q);
    return inst;
}

void lwe_instance_free(LWE_Instance *inst)
{
    if (!inst) return;
    lwe_matrix_free(&inst->A);
    lwe_vector_free(&inst->b);
}

LWE_SecretKey lwe_secretkey_alloc(size_t n, lwe_mod_t q)
{
    LWE_SecretKey sk;
    sk.n = n;
    sk.q = q;
    sk.s = (lwe_coeff_t *)calloc(n, sizeof(lwe_coeff_t));
    if (!sk.s) sk.n = 0;
    return sk;
}

void lwe_secretkey_free(LWE_SecretKey *sk)
{
    if (sk && sk->s) { free(sk->s); sk->s = NULL; }
    if (sk) sk->n = 0;
}

LWE_Ciphertext lwe_ciphertext_alloc(size_t n, lwe_mod_t q)
{
    LWE_Ciphertext ct;
    ct.n  = n;
    ct.q  = q;
    ct.c2 = 0;
    if (n > 0) {
        ct.c1 = (lwe_coeff_t *)calloc(n, sizeof(lwe_coeff_t));
        if (!ct.c1) ct.n = 0;
    } else {
        ct.c1 = NULL;
    }
    return ct;
}

void lwe_ciphertext_free(LWE_Ciphertext *ct)
{
    if (ct && ct->c1) { free(ct->c1); ct->c1 = NULL; }
    if (ct) ct->n = 0;
}

int lwe_matvec_mul(LWE_Vector *y, const LWE_Matrix *A, const LWE_Vector *x)
{
    if (!y || !A || !x) return -1;
    if (A->cols != x->dim) return -2;
    if (A->rows != y->dim) return -3;
    if (A->q != x->q || A->q != y->q) return -4;
    if (!y->v || !A->data || !x->v) return -5;
    size_t rows = A->rows, cols = A->cols;
    lwe_mod_t q = A->q;
    for (size_t i = 0; i < rows; i++) {
        long long sum = 0;
        lwe_coeff_t *row = &A->data[i * cols];
        for (size_t j = 0; j < cols; j++) {
            sum += (long long)row[j] * (long long)x->v[j];
        }
        y->v[i] = (lwe_coeff_t)(sum % (long long)q);
        if (y->v[i] < 0) y->v[i] += (lwe_coeff_t)q;
    }
    return 0;
}

int lwe_vecmat_mul(LWE_Vector *w, const LWE_Vector *v, const LWE_Matrix *A)
{
    if (!w || !v || !A) return -1;
    if (A->rows != v->dim) return -2;
    if (A->cols != w->dim) return -3;
    if (A->q != v->q || A->q != w->q) return -4;
    if (!w->v || !A->data || !v->v) return -5;
    size_t rows = A->rows, cols = A->cols;
    lwe_mod_t q = A->q;
    for (size_t j = 0; j < cols; j++) {
        long long sum = 0;
        for (size_t i = 0; i < rows; i++) {
            sum += (long long)v->v[i] * (long long)A->data[i * cols + j];
        }
        w->v[j] = (lwe_coeff_t)(sum % (long long)q);
        if (w->v[j] < 0) w->v[j] += (lwe_coeff_t)q;
    }
    return 0;
}

lwe_coeff_t lwe_dot_product(const LWE_Vector *x, const LWE_Vector *y)
{
    if (!x || !y || x->dim != y->dim || !x->v || !y->v) return 0;
    if (x->q != y->q) return 0;
    long long sum = 0;
    lwe_mod_t q = x->q;
    for (size_t i = 0; i < x->dim; i++) {
        sum += (long long)x->v[i] * (long long)y->v[i];
    }
    lwe_coeff_t result = (lwe_coeff_t)(sum % (long long)q);
    if (result < 0) result += (lwe_coeff_t)q;
    return result;
}

int lwe_vector_add(LWE_Vector *z, const LWE_Vector *x, const LWE_Vector *y)
{
    if (!z || !x || !y) return -1;
    if (x->dim != y->dim || x->dim != z->dim) return -2;
    if (x->q != y->q || x->q != z->q) return -3;
    if (!z->v || !x->v || !y->v) return -4;
    lwe_mod_t q = x->q;
    for (size_t i = 0; i < x->dim; i++) {
        long long sum = (long long)x->v[i] + (long long)y->v[i];
        z->v[i] = (lwe_coeff_t)(sum % (long long)q);
        if (z->v[i] < 0) z->v[i] += (lwe_coeff_t)q;
    }
    return 0;
}

int lwe_vector_scale(LWE_Vector *y, lwe_coeff_t c, const LWE_Vector *x)
{
    if (!y || !x) return -1;
    if (y->dim != x->dim) return -2;
    if (y->q != x->q) return -3;
    if (!y->v || !x->v) return -4;
    lwe_mod_t q = y->q;
    lwe_coeff_t cc = lwe_mod_reduce(c, q);
    for (size_t i = 0; i < y->dim; i++) {
        long long prod = (long long)cc * (long long)x->v[i];
        y->v[i] = (lwe_coeff_t)(prod % (long long)q);
        if (y->v[i] < 0) y->v[i] += (lwe_coeff_t)q;
    }
    return 0;
}

int lwe_matmul(LWE_Matrix *C, const LWE_Matrix *A, const LWE_Matrix *B)
{
    if (!C || !A || !B) return -1;
    if (A->cols != B->rows) return -2;
    if (C->rows != A->rows || C->cols != B->cols) return -3;
    if (A->q != B->q || A->q != C->q) return -4;
    if (!C->data || !A->data || !B->data) return -5;
    size_t r1 = A->rows, c1 = A->cols, c2 = B->cols;
    lwe_mod_t q = A->q;
    for (size_t i = 0; i < r1; i++) {
        for (size_t k = 0; k < c2; k++) {
            long long sum = 0;
            for (size_t j = 0; j < c1; j++) {
                lwe_coeff_t a_ij = A->data[i * c1 + j];
                lwe_coeff_t b_jk = B->data[j * c2 + k];
                sum += (long long)a_ij * (long long)b_jk;
            }
            C->data[i * c2 + k] = (lwe_coeff_t)(sum % (long long)q);
            if (C->data[i * c2 + k] < 0) C->data[i * c2 + k] += (lwe_coeff_t)q;
        }
    }
    return 0;
}

double lwe_noise_bound_fresh(const LWE_Params *p)
{
    if (!p) return 0.0;
    return (double)p->m * p->B;
}

double lwe_noise_bound_add(double B1, double B2)
{
    return B1 + B2;
}

size_t lwe_max_add_depth(const LWE_Params *p)
{
    if (!p || p->B <= 0.0 || p->m == 0) return 0;
    double ceiling = (double)p->q / 4.0;
    double per_op  = lwe_noise_bound_fresh(p);
    if (per_op <= 0.0) return 0;
    double depth = floor(ceiling / per_op);
    return (depth > 0) ? (size_t)depth : 0;
}
