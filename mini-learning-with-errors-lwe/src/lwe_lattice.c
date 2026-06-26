/**
 * lwe_lattice.c ? Lattice Problems and Their Reduction to LWE
 *
 * Implements:
 *   - Lattice basis operations (Gram-Schmidt, Hadamard ratio, determinant)
 *   - SVP via Schnorr-Euchner enumeration
 *   - CVP via Babai's nearest plane algorithm
 *   - SIS combinatorial solver
 *   - BDD via Babai rounding
 *   - LLL lattice basis reduction
 *
 * Knowledge points:
 *   L1: Lattice, basis, determinant definitions
 *   L2: SVP, CVP, SIVP, BDD, SIS as canonical lattice problems
 *   L4: Minkowski theorem, Gaussian heuristic, Regev's LWE?lattice reduction
 *   L5: Babai algorithms, Schnorr-Euchner enumeration, LLL reduction
 *   L6: SVP, CVP, BDD, SIS as NP-hard problems (under randomized reductions)
 *
 * Reference: Peikert, C. "A decade of lattice cryptography." 2016.
 *            Micciancio & Goldwasser, "Complexity of Lattice Problems." 2002.
 */

#include "lwe_lattice.h"
#include <string.h>
#include <math.h>
#include <stdlib.h>
#include <stdio.h>

#ifndef M_PI
#define M_PI 3.14159265358979323846
#ifndef M_E
#define M_E 2.71828182845904523536
#endif
#endif
/* ?????????????????????????????????????????????????????????????????????????
 * L1: Lattice basis operations
 * ??????????????????????????????????????????????????????????????????????? */

LatticeBasis lattice_basis_alloc(size_t dim)
{
    LatticeBasis B;
    B.dim = dim;
    if (dim == 0) {
        B.data = NULL;
    } else {
        B.data = (int64_t *)calloc(dim * dim, sizeof(int64_t));
        if (!B.data) B.dim = 0;
    }
    return B;
}

void lattice_basis_free(LatticeBasis *B)
{
    if (B && B->data) { free(B->data); B->data = NULL; }
    if (B) B->dim = 0;
}

void lattice_basis_set_identity(LatticeBasis *B)
{
    if (!B || !B->data) return;
    memset(B->data, 0, B->dim * B->dim * sizeof(int64_t));
    for (size_t i = 0; i < B->dim; i++) {
        B->data[i * B->dim + i] = 1;
    }
}

/**
 * lattice_determinant ? Compute det(B) using integer Gaussian elimination.
 *
 * Since B is integer, det(B) ? Z. We use fraction-free GE:
 *   det(B) = product of pivots after elimination.
 *
 * O(n^3) time, O(1) extra space (in-place with sign tracking).
 */
int64_t lattice_determinant(const LatticeBasis *B)
{
    if (!B || !B->data || B->dim == 0) return 0;

    size_t n = B->dim;
    /* Use double-precision Gaussian elimination.
     * Only row swaps (sign flip) and adding multiples of one row to
     * another (det unchanged) are used, so det = product of pivots. */
    double *A = (double *)malloc(n * n * sizeof(double));
    if (!A) return 0;
    for (size_t i = 0; i < n * n; i++) A[i] = (double)B->data[i];

    double det = 1.0;
    int sign = 1;

    for (size_t k = 0; k < n; k++) {
        /* Find pivot with largest absolute value (partial pivoting) */
        size_t pivot = k;
        double max_val = fabs(A[k * n + k]);
        for (size_t i = k + 1; i < n; i++) {
            double val = fabs(A[i * n + k]);
            if (val > max_val) { max_val = val; pivot = i; }
        }
        if (max_val < 1e-12) { det = 0.0; goto done; }

        /* Swap rows if needed */
        if (pivot != k) {
            sign = -sign;
            for (size_t j = 0; j < n; j++) {
                double tmp = A[k * n + j];
                A[k * n + j] = A[pivot * n + j];
                A[pivot * n + j] = tmp;
            }
        }

        double piv = A[k * n + k];
        det *= piv;

        /* Eliminate below: Row_i = Row_i - (A[i][k]/piv) * Row_k */
        for (size_t i = k + 1; i < n; i++) {
            double factor = A[i * n + k] / piv;
            if (fabs(factor) < 1e-15) continue;
            for (size_t j = k; j < n; j++) {
                A[i * n + j] -= factor * A[k * n + j];
            }
        }
    }

    det *= (double)sign;

done:
    free(A);
    return (int64_t)round(det);
}

/**
 * lattice_gram_schmidt ? Compute Gram-Schmidt orthogonalization.
 *
 * b*_1 = b_1
 * b*_i = b_i - sum_{j < i} mu_{i,j} * b*_j
 *   where mu_{i,j} = <b_i, b*_j> / <b*_j, b*_j>
 *
 * Stores B*_i as rows of B_star (dim ? dim).
 * Returns 0 on success.
 *
 * O(n^3) time.
 */
int lattice_gram_schmidt(double *B_star, const LatticeBasis *B)
{
    if (!B_star || !B || !B->data || B->dim == 0) return -1;

    size_t n = B->dim;

    /* Copy B as double for precision */
    double *b = (double *)malloc(n * n * sizeof(double));
    if (!b) return -2;
    for (size_t i = 0; i < n * n; i++) {
        b[i] = (double)B->data[i];
    }

    /* mu coefficients stored implicitly */
    double *mu = (double *)calloc(n * n, sizeof(double));
    if (!mu) { free(b); return -2; }

    double *bstar_norms = (double *)calloc(n, sizeof(double));
    if (!bstar_norms) { free(b); free(mu); return -2; }

    /* Initialize B_star with copy of B */
    memcpy(B_star, b, n * n * sizeof(double));

    for (size_t i = 0; i < n; i++) {
        /* b*_i starts as b_i */
        /* Subtract projections onto previous b*_j */
        for (size_t j = 0; j < i; j++) {
            /* Compute <b_i, b*_j> */
            double dot = 0.0;
            for (size_t k = 0; k < n; k++) {
                dot += b[i * n + k] * B_star[j * n + k];
            }

            if (bstar_norms[j] > 1e-15) {
                mu[i * n + j] = dot / bstar_norms[j];
            } else {
                mu[i * n + j] = 0.0;
            }

            /* Subtract projection */
            for (size_t k = 0; k < n; k++) {
                B_star[i * n + k] -= mu[i * n + j] * B_star[j * n + k];
            }
        }

        /* Compute norm squared of b*_i */
        bstar_norms[i] = 0.0;
        for (size_t k = 0; k < n; k++) {
            bstar_norms[i] += B_star[i * n + k] * B_star[i * n + k];
        }
    }

    free(b);
    free(mu);
    free(bstar_norms);
    return 0;
}

/**
 * lattice_hadamard_ratio ? H(B) = (det(L) / prod ||b_i||)^(1/n)
 *
 * Measures orthogonality of the basis. H(B) ? (0, 1].
 * H(B) = 1 iff the basis is orthogonal.
 * Bases with H(B) close to 1 are "better reduced" and
 * easier for algorithms like Babai.
 */
double lattice_hadamard_ratio(const LatticeBasis *B)
{
    if (!B || !B->data || B->dim == 0) return 0.0;

    size_t n = B->dim;
    int64_t det_abs = lattice_determinant(B);
    if (det_abs < 0) det_abs = -det_abs;

    double prod_norms = 1.0;
    for (size_t i = 0; i < n; i++) {
        double norm_sq = 0.0;
        for (size_t j = 0; j < n; j++) {
            double val = (double)B->data[i * n + j];
            norm_sq += val * val;
        }
        prod_norms *= sqrt(norm_sq);
    }

    if (prod_norms < 1e-30) return 0.0;

    double ratio = pow((double)det_abs / prod_norms, 1.0 / (double)n);
    return (ratio > 0.0) ? ratio : 0.0;
}

/* ?????????????????????????????????????????????????????????????????????????
 * L6: Shortest Vector Problem (SVP)
 *
 * Given basis B, find shortest non-zero vector v ? L(B).
 * SVP is NP-hard under randomized reductions (Ajtai 1998).
 *
 * Schnorr-Euchner enumeration: DFS over lattice points with pruning
 * by the current best known radius. Exponential time O(n^{n/2}).
 * ??????????????????????????????????????????????????????????????????????? */

int64_t lattice_svp_enumeration(SVP_Result *result, const LatticeBasis *B)
{
    if (!result || !B || !B->data || B->dim == 0) return -1;
    if (B->dim > 30) return -2; /* Too large for enumeration demo */

    size_t n = B->dim;
    int64_t best_norm = INT64_MAX;
    int64_t *best_v = NULL;
    int64_t *coeff = (int64_t *)calloc(n, sizeof(int64_t));
    if (!coeff) return -3;

    best_v = (int64_t *)calloc(n, sizeof(int64_t));
    if (!best_v) { free(coeff); return -3; }

    /* Brute-force enumeration of small coefficient vectors.
     * Search all x in [-R, R]^n for small R.
     * This is a pedagogical implementation; real SVP solvers
     * use BKZ or enumeration with pruning. */
    int64_t R = 5; /* Search radius in coefficient space */
    int64_t count = 0;
    int64_t total = 1;
    for (size_t i = 0; i < n; i++) total *= (2 * R + 1);

    /* Use simple backtracking enumeration */
    int all_done = 0;
    while (!all_done) {
        /* Compute lattice vector v = B * coeff */
        int is_zero = 1;
        for (size_t j = 0; j < n; j++) {
            if (coeff[j] != 0) { is_zero = 0; break; }
        }

        if (!is_zero) {
            int64_t norm_sq = 0;
            for (size_t i = 0; i < n; i++) {
                int64_t vi = 0;
                for (size_t j = 0; j < n; j++) {
                    vi += B->data[i * n + j] * coeff[j];
                }
                norm_sq += vi * vi;
            }

            if (norm_sq > 0 && norm_sq < best_norm) {
                best_norm = norm_sq;
                for (size_t i = 0; i < n; i++) {
                    int64_t vi = 0;
                    for (size_t j = 0; j < n; j++) {
                        vi += B->data[i * n + j] * coeff[j];
                    }
                    best_v[i] = vi;
                }
            }
        }

        /* Increment coefficients (mixed-radix counter) */
        size_t pos = 0;
        while (pos < n) {
            coeff[pos]++;
            if (coeff[pos] > R) {
                coeff[pos] = -R;
                pos++;
            } else {
                break;
            }
        }
        if (pos >= n) all_done = 1;
        count++;
    }

    if (best_norm == INT64_MAX) {
        free(coeff);
        free(best_v);
        return -4; /* No non-zero vector found */
    }

    result->dim = n;
    result->norm_sq = best_norm;
    if (result->v) free(result->v);
    result->v = best_v;

    free(coeff);
    return 0;
}

/**
 * lattice_minkowski_bound ? Minkowski's theorem for ?_1(L).
 *
 * ?_1(L) ? ?n ? det(L)^{1/n}
 *
 * This is an existential bound: there exists a non-zero lattice
 * vector of length at most this bound. Finding it is computationally
 * hard (SVP).
 */
double lattice_minkowski_bound(const LatticeBasis *B)
{
    if (!B || B->dim == 0) return 0.0;
    int64_t det_abs = lattice_determinant(B);
    if (det_abs < 0) det_abs = -det_abs;
    return sqrt((double)B->dim) * pow((double)det_abs, 1.0 / (double)B->dim);
}

/**
 * lattice_lambda1_heuristic ? Gaussian heuristic for ?_1(L).
 *
 * ?_1(L) ? ?(n / (2?e)) ? det(L)^{1/n}
 *
 * For random lattices, this is a good approximation to the
 * length of the shortest vector.
 */
double lattice_lambda1_heuristic(const LatticeBasis *B)
{
    if (!B || B->dim == 0) return 0.0;
    int64_t det_abs = lattice_determinant(B);
    if (det_abs < 0) det_abs = -det_abs;
    double vol_factor = sqrt((double)B->dim / (2.0 * M_PI * M_E));
    return vol_factor * pow((double)det_abs, 1.0 / (double)B->dim);
}

/* ?????????????????????????????????????????????????????????????????????????
 * L6: Closest Vector Problem (CVP) ? Babai's nearest plane algorithm
 *
 * Given basis B and target t ? R^n, find lattice vector v closest to t.
 *
 * Babai's nearest plane (1986): project t onto the span of basis vectors
 * sequentially, using the Gram-Schmidt orthogonalized basis.
 *
 * Algorithm:
 *   1. Let t' = t
 *   2. For i = n-1 down to 0:
 *      a. Compute c_i = round(<t', b*_i> / <b*_i, b*_i>)
 *      b. t' = t' - c_i * b_i
 *   3. Output v = t - t' (the lattice combination)
 *
 * Approximation factor: ||v - t|| ? 2^{n/2} ? dist(t, L)
 *
 * Complexity: O(n^3) for Gram-Schmidt + O(n^2) for Babai.
 * ??????????????????????????????????????????????????????????????????????? */

int lattice_cvp_babai(LWE_Vector *v, const LWE_Vector *t, const LatticeBasis *B)
{
    if (!v || !t || !B || !B->data) return -1;
    if (v->dim != B->dim || t->dim != B->dim) return -2;

    size_t n = B->dim;

    /* Compute Gram-Schmidt orthogonalization */
    double *B_star = (double *)malloc(n * n * sizeof(double));
    if (!B_star) return -3;
    if (lattice_gram_schmidt(B_star, B) != 0) {
        free(B_star);
        return -3;
    }

    /* Compute t' as double vector (target in centered rep) */
    double *tp = (double *)malloc(n * sizeof(double));
    if (!tp) { free(B_star); return -3; }
    for (size_t i = 0; i < n; i++) {
        tp[i] = (double)lwe_mod_center(t->v[i], t->q);
    }

    /* Compute bstar_norms */
    double *bstar_norms = (double *)malloc(n * sizeof(double));
    if (!bstar_norms) { free(B_star); free(tp); return -3; }
    for (size_t i = 0; i < n; i++) {
        bstar_norms[i] = 0.0;
        for (size_t k = 0; k < n; k++) {
            bstar_norms[i] += B_star[i * n + k] * B_star[i * n + k];
        }
    }

    /* Coefficients of t in GS basis */
    int64_t *c = (int64_t *)calloc(n, sizeof(int64_t));
    if (!c) { free(B_star); free(tp); free(bstar_norms); return -3; }

    /* Nearest plane: iterate from n-1 down to 0 */
    for (size_t ii = 0; ii < n; ii++) {
        size_t i = n - 1 - ii;
        if (bstar_norms[i] < 1e-15) continue;

        double dot = 0.0;
        for (size_t k = 0; k < n; k++) {
            dot += tp[k] * B_star[i * n + k];
        }

        c[i] = (int64_t)round(dot / bstar_norms[i]);

        /* Subtract c[i] * b_i from t' */
        for (size_t k = 0; k < n; k++) {
            tp[k] -= (double)c[i] * (double)B->data[i * n + k];
        }
    }

    /* Compute lattice vector v = t_original - tp */
    /* v = B * c, compute directly */
    for (size_t i = 0; i < n; i++) {
        int64_t vi = 0;
        for (size_t j = 0; j < n; j++) {
            vi += B->data[i * n + j] * c[j];
        }
        v->v[i] = lwe_mod_reduce((lwe_coeff_t)vi, v->q);
    }

    free(B_star);
    free(tp);
    free(bstar_norms);
    free(c);
    return 0;
}

/* ?????????????????????????????????????????????????????????????????????????
 * L6: Short Integer Solution (SIS)
 *
 * SIS (Ajtai 1996): Given A ? Z_q^{n?m}, find non-zero short x ? Z^m
 * such that A?x ? 0 (mod q) and 0 < ||x|| ? ?.
 *
 * SIS is the "dual" of LWE:
 *   LWE: b ? A?s    (noisy linear equations)
 *   SIS: A?x = 0    (exact linear equations with short solution)
 *
 * Ajtai showed: solving average-case SIS is at least as hard as
 * worst-case SIVP on lattices. This was the first lattice-based
 * cryptographic hardness result.
 * ??????????????????????????????????????????????????????????????????????? */

SIS_Instance sis_instance_alloc(size_t n, size_t m, lwe_mod_t q, int64_t beta)
{
    SIS_Instance sis;
    memset(&sis, 0, sizeof(sis));
    sis.n = n;
    sis.m = m;
    sis.q = q;
    sis.beta = beta;
    sis.A = lwe_matrix_alloc(n, m, q);
    return sis;
}

void sis_instance_free(SIS_Instance *sis)
{
    if (!sis) return;
    lwe_matrix_free(&sis->A);
}

int sis_solve_bruteforce(LWE_Vector *x, const SIS_Instance *sis, int *found)
{
    if (!x || !sis || !sis->A.data || !found) return -1;
    if (x->dim != sis->m) return -2;

    *found = 0;

    /* For small parameters, enumerate x in [-beta, beta]^m */
    if (sis->m > 10) return -3; /* Too large for brute force */

    size_t m = sis->m;
    int64_t beta = sis->beta;
    lwe_mod_t q = sis->q;

    int64_t *candidate = (int64_t *)calloc(m, sizeof(int64_t));
    if (!candidate) return -4;

    /* Initialize candidate to all -beta */
    for (size_t i = 0; i < m; i++) candidate[i] = -beta;

    int64_t total = 1;
    int64_t range = 2 * beta + 1;
    for (size_t i = 0; i < m; i++) total *= range;

    for (int64_t iter = 0; iter < total && !(*found); iter++) {
        /* Check if non-zero */
        int is_zero = 1;
        for (size_t j = 0; j < m; j++) {
            if (candidate[j] != 0) { is_zero = 0; break; }
        }

        if (!is_zero) {
            /* Compute ||x|| and check <= beta */
            int64_t norm_sq = 0;
            for (size_t j = 0; j < m; j++) {
                norm_sq += candidate[j] * candidate[j];
            }
            if (norm_sq <= beta * beta) {
                /* Compute A*x mod q */
                int all_zero = 1;
                for (size_t i = 0; i < sis->n; i++) {
                    long long sum = 0;
                    for (size_t j = 0; j < m; j++) {
                        sum += (long long)sis->A.data[i * m + j] * candidate[j];
                    }
                    if ((sum % (long long)q) != 0) {
                        all_zero = 0;
                        break;
                    }
                }
                if (all_zero) {
                    *found = 1;
                    for (size_t j = 0; j < m; j++) {
                        x->v[j] = lwe_mod_reduce((lwe_coeff_t)candidate[j], q);
                    }
                }
            }
        }

        if (!(*found)) {
            /* Increment counter */
            size_t pos = 0;
            while (pos < m) {
                candidate[pos]++;
                if (candidate[pos] > beta) {
                    candidate[pos] = -beta;
                    pos++;
                } else {
                    break;
                }
            }
        }
    }

    free(candidate);
    return 0;
}

int sis_verify(const LWE_Vector *x, const SIS_Instance *sis)
{
    if (!x || !sis || !sis->A.data) return -1;
    if (x->dim != sis->m) return -2;

    /* Check x != 0 */
    int is_zero = 1;
    for (size_t i = 0; i < x->dim; i++) {
        if (x->v[i] != 0) { is_zero = 0; break; }
    }
    if (is_zero) return -3;

    /* Check ||x|| <= beta */
    int64_t norm_sq = 0;
    for (size_t i = 0; i < x->dim; i++) {
        lwe_coeff_t centered = lwe_mod_center(x->v[i], sis->q);
        norm_sq += (int64_t)centered * (int64_t)centered;
    }
    if (norm_sq > sis->beta * sis->beta) return -4;

    /* Check A*x = 0 (mod q) */
    for (size_t i = 0; i < sis->n; i++) {
        long long sum = 0;
        for (size_t j = 0; j < sis->m; j++) {
            sum += (long long)sis->A.data[i * sis->m + j] * (long long)x->v[j];
        }
        if ((sum % (long long)sis->q) != 0) return -5;
    }

    return 0;
}

/* ?????????????????????????????????????????????????????????????????????????
 * L6: Bounded Distance Decoding (BDD)
 *
 * BDD: Given basis B and target t with guarantee dist(t, L) ? d,
 * find the closest lattice vector.
 *
 * Babai rounding: v = B ? round(B^{-1} ? t)
 * Works when d < ?_1(L)/2 and the basis is reasonably reduced.
 *
 * LWE decryption is essentially BDD with:
 *   L = lattice generated by A (columns)
 *   t = b (the noisy LWE sample)
 *   d = ||e|| (error magnitude)
 *   Guarantee: dist(b, L) = ||e|| ? B
 *
 * Regev's theorem: solving Decision-LWE (average-case) reduces to
 * solving BDD/SIVP (worst-case) on arbitrary lattices.
 * ??????????????????????????????????????????????????????????????????????? */

BDD_Instance bdd_instance_alloc(size_t dim, lwe_mod_t q)
{
    BDD_Instance bdd;
    memset(&bdd, 0, sizeof(bdd));
    bdd.B = lattice_basis_alloc(dim);
    bdd.t = lwe_vector_alloc(dim, q);
    bdd.d = 0.0;
    return bdd;
}

void bdd_instance_free(BDD_Instance *bdd)
{
    if (!bdd) return;
    lattice_basis_free(&bdd->B);
    lwe_vector_free(&bdd->t);
}

/**
 * bdd_solve_babai_round ? Babai rounding algorithm for BDD.
 *
 * Given basis B and target t, compute:
 *   v = B ? round(B^{-1} ? t)
 *
 * This requires solving B?c ? t, i.e., c = B^{-1}?t rounded.
 * We compute c via Gaussian elimination on B over reals.
 */
int bdd_solve_babai_round(LWE_Vector *v, const BDD_Instance *bdd)
{
    if (!v || !bdd || !bdd->B.data) return -1;
    if (v->dim != bdd->B.dim) return -2;

    size_t n = bdd->B.dim;

    /* Convert basis to double matrix */
    double *B_dbl = (double *)malloc(n * n * sizeof(double));
    double *t_dbl = (double *)malloc(n * sizeof(double));
    if (!B_dbl || !t_dbl) { free(B_dbl); free(t_dbl); return -3; }

    for (size_t i = 0; i < n * n; i++) B_dbl[i] = (double)bdd->B.data[i];
    for (size_t i = 0; i < n; i++) t_dbl[i] = (double)lwe_mod_center(bdd->t.v[i], bdd->t.q);

    /* Solve B*c = t using Gaussian elimination with partial pivoting */
    /* Augmented matrix [B | t], solve for c */
    double *aug = (double *)malloc(n * (n + 1) * sizeof(double));
    if (!aug) { free(B_dbl); free(t_dbl); return -3; }

    for (size_t i = 0; i < n; i++) {
        for (size_t j = 0; j < n; j++) {
            aug[i * (n + 1) + j] = B_dbl[i * n + j];
        }
        aug[i * (n + 1) + n] = t_dbl[i];
    }

    /* Forward elimination */
    for (size_t k = 0; k < n; k++) {
        /* Find pivot */
        size_t pivot = k;
        double max_val = fabs(aug[k * (n + 1) + k]);
        for (size_t i = k + 1; i < n; i++) {
            double val = fabs(aug[i * (n + 1) + k]);
            if (val > max_val) { max_val = val; pivot = i; }
        }
        if (max_val < 1e-12) { free(aug); free(B_dbl); free(t_dbl); return -4; }

        if (pivot != k) {
            for (size_t j = 0; j <= n; j++) {
                double tmp = aug[k * (n + 1) + j];
                aug[k * (n + 1) + j] = aug[pivot * (n + 1) + j];
                aug[pivot * (n + 1) + j] = tmp;
            }
        }

        double piv_val = aug[k * (n + 1) + k];
        for (size_t j = k; j <= n; j++) {
            aug[k * (n + 1) + j] /= piv_val;
        }

        for (size_t i = k + 1; i < n; i++) {
            double factor = aug[i * (n + 1) + k];
            for (size_t j = k; j <= n; j++) {
                aug[i * (n + 1) + j] -= factor * aug[k * (n + 1) + j];
            }
        }
    }

    /* Back substitution */
    double *c = (double *)malloc(n * sizeof(double));
    if (!c) { free(aug); free(B_dbl); free(t_dbl); return -3; }

    for (size_t ii = 0; ii < n; ii++) {
        size_t i = n - 1 - ii;
        c[i] = aug[i * (n + 1) + n];
        for (size_t j = i + 1; j < n; j++) {
            c[i] -= aug[i * (n + 1) + j] * c[j];
        }
    }

    /* Round coefficients to nearest integer */
    int64_t *c_int = (int64_t *)malloc(n * sizeof(int64_t));
    if (!c_int) { free(c); free(aug); free(B_dbl); free(t_dbl); return -3; }
    for (size_t i = 0; i < n; i++) {
        c_int[i] = (int64_t)round(c[i]);
    }

    /* Compute v = B * c_int */
    for (size_t i = 0; i < n; i++) {
        int64_t vi = 0;
        for (size_t j = 0; j < n; j++) {
            vi += bdd->B.data[i * n + j] * c_int[j];
        }
        v->v[i] = lwe_mod_reduce((lwe_coeff_t)vi, v->q);
    }

    free(c);
    free(c_int);
    free(aug);
    free(B_dbl);
    free(t_dbl);
    return 0;
}

/* ?????????????????????????????????????????????????????????????????????????
 * L5: LLL Lattice Basis Reduction
 *
 * The LLL algorithm (Lenstra, Lenstra, Lovasz 1982) finds a reduced
 * basis with relatively short, nearly orthogonal vectors.
 *
 * Properties (for delta = 3/4):
 *   - ||b*_i||^2 ? 2 ? ||b*_{i+1}||^2    (Lovasz condition)
 *   - |mu_{i,j}| ? 1/2                     (size-reduced)
 *   - ||b_1|| ? 2^{(n-1)/2} ? ?_1(L)
 *
 * LLL is polynomial time: O(n^5 log^3(B)) for integer lattices.
 * It is the workhorse of lattice-based cryptography, used in
 * lattice reduction attacks and BKZ pre-processing.
 *
 * Algorithm (simplified for integer lattices):
 *   1. Compute Gram-Schmidt orthogonalization
 *   2. For i = 1 to n-1:
 *      a. Size-reduce: for j = i-1 down to 0:
 *         b_i = b_i - round(mu_{i,j}) * b_j
 *      b. If Lovasz condition fails for (i, i+1):
 *         swap b_i and b_{i+1}, restart from max(i-1, 0)
 * ??????????????????????????????????????????????????????????????????????? */

int lattice_lll_reduce(LatticeBasis *B, double delta)
{
    if (!B || !B->data || B->dim == 0) return -1;
    if (delta < 0.25 || delta > 1.0) return -2;

    size_t n = B->dim;
    double *bstar = (double *)malloc(n * n * sizeof(double));
    double *mu = (double *)calloc(n * n, sizeof(double));
    double *bstar_norm = (double *)calloc(n, sizeof(double));
    if (!bstar || !mu || !bstar_norm) {
        free(bstar); free(mu); free(bstar_norm);
        return -3;
    }

    size_t k = 1; /* Current index (0-based) */
    size_t kmax = 0; /* Max index processed so far */

    /* Convert to double for GS computation */
    double *b = (double *)malloc(n * n * sizeof(double));
    if (!b) { free(bstar); free(mu); free(bstar_norm); return -3; }

    for (size_t i = 0; i < n * n; i++) b[i] = (double)B->data[i];

    /* Copy to bstar initially */
    memcpy(bstar, b, n * n * sizeof(double));

    while (k < n) {
        size_t j;

        /* Compute Gram-Schmidt for row k */
        if (k > kmax) {
            kmax = k;
            for (j = 0; j < n; j++) bstar[k * n + j] = b[k * n + j];
            for (j = 0; j < k; j++) {
                double dot = 0.0;
                for (size_t l = 0; l < n; l++) {
                    dot += b[k * n + l] * bstar[j * n + l];
                }
                if (bstar_norm[j] > 1e-15) {
                    mu[k * n + j] = dot / bstar_norm[j];
                } else {
                    mu[k * n + j] = 0.0;
                }
                for (size_t l = 0; l < n; l++) {
                    bstar[k * n + l] -= mu[k * n + j] * bstar[j * n + l];
                }
            }
            bstar_norm[k] = 0.0;
            for (size_t l = 0; l < n; l++) {
                bstar_norm[k] += bstar[k * n + l] * bstar[k * n + l];
            }
        }

        /* Size-reduce: subtract round(mu_{k,j}) * b_j */
        for (j = 0; j < k; j++) {
            if (fabs(mu[k * n + j]) > 0.5) {
                int64_t r = (int64_t)round(mu[k * n + j]);
                for (size_t l = 0; l < n; l++) {
                    b[k * n + l] -= (double)r * b[j * n + l];
                }
                /* Update mu for this reduction */
                for (size_t l = 0; l < k; l++) {
                    if (l < j && fabs(mu[k * n + l]) > 0.5)
                        mu[k * n + l] -= (double)r * mu[j * n + l];
                }
                mu[k * n + j] -= (double)r;
            }
        }

        /* Check Lovasz condition for (k-1, k) */
        if (k > 0) {
            double lhs = bstar_norm[k];
            double rhs = (delta - mu[k * n + (k-1)] * mu[k * n + (k-1)])
                          * bstar_norm[k-1];
            if (lhs < rhs) {
                /* Swap rows k-1 and k */
                for (size_t l = 0; l < n; l++) {
                    double tmp = b[(k-1) * n + l];
                    b[(k-1) * n + l] = b[k * n + l];
                    b[k * n + l] = tmp;
                }
                /* Reset GS computation from position k-1 */
                if (k > 1) k = k - 1;
                else k = 0;
                kmax = (k > 0) ? k - 1 : 0;
                continue;
            }
        }

        k++;
    }

    /* Copy reduced basis back to integer array */
    for (size_t i = 0; i < n * n; i++) {
        B->data[i] = (int64_t)round(b[i]);
    }

    free(b);
    free(bstar);
    free(mu);
    free(bstar_norm);
    return 0;
}
