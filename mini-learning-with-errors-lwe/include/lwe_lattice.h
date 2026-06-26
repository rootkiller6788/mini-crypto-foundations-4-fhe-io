/**
 * lwe_lattice.h — Lattice Problems and Their Relation to LWE
 *
 * Covers L6 (Canonical Problems), L2 (Core Concepts)
 *
 * LWE hardness is based on the conjectured hardness of lattice problems.
 * Lattices are discrete additive subgroups of R^n:
 *
 *   L = { B*x : x in Z^n }  where B in R^{nxn} is a basis.
 *
 * The canonical hard lattice problems are:
 *   SVP  (Shortest Vector Problem): find shortest non-zero v in L
 *   CVP  (Closest Vector Problem): given t, find closest v in L to t
 *   SIVP (Shortest Independent Vectors Problem): find n shortest independent vectors
 *   BDD  (Bounded Distance Decoding): CVP with guarantee dist(t, L) <= d
 *   SIS  (Short Integer Solution): find short x != 0 s.t. A*x = 0 (mod q)
 *
 * Regev theorem (2005): Solving LWE (average-case) is at least as hard as
 * quantumly solving SIVP / BDD on arbitrary lattices (worst-case).
 *
 * Reference: Peikert, C. "A decade of lattice cryptography." 2016.
 */

#ifndef LWE_LATTICE_H
#define LWE_LATTICE_H

#include "lwe_core.h"
#include <stdint.h>

/* LatticeBasis — A basis B in Z^{nxn} defining a lattice L = {B*x : x in Z^n}. */
typedef struct {
    int64_t  *data;    /* Row-major flat array of size dim * dim       */
    size_t    dim;     /* Dimension of the lattice (and basis)         */
} LatticeBasis;

LatticeBasis lattice_basis_alloc(size_t dim);
void         lattice_basis_free(LatticeBasis *B);
void         lattice_basis_set_identity(LatticeBasis *B);

/* Compute the determinant of a lattice basis using integer Gaussian elimination. */
int64_t lattice_determinant(const LatticeBasis *B);

/* Compute the Gram-Schmidt orthogonalization of a basis.
 * B* has vectors b*_i where b*_1 = b_1 and
 *   b*_i = b_i - sum_{j<i} mu_{i,j} b*_j
 *   mu_{i,j} = <b_i, b*_j> / ||b*_j||^2
 * Used in LLL reduction and for estimating lambda_1(L). */
int lattice_gram_schmidt(double *B_star, const LatticeBasis *B);

/* Hadamard ratio: H(B) = (det(L) / prod ||b_i||)^(1/n).
 * Measures basis orthogonality. H(B) in (0, 1]. H(B)=1 iff orthogonal. */
double lattice_hadamard_ratio(const LatticeBasis *B);

/* ── Shortest Vector Problem (SVP) ──────────────────────────────────── */

typedef struct {
    int64_t *v;        /* Shortest non-zero vector found               */
    size_t   dim;      /* Dimension                                   */
    int64_t  norm_sq;  /* Squared Euclidean norm of v                 */
} SVP_Result;

/* Solve SVP by Schnorr-Euchner enumeration (exponential time).
 * Enumerates all lattice points within a sphere of radius R.
 * O(n^{n/2}) worst-case. Demonstration only for small dim (n <= 30). */
int64_t lattice_svp_enumeration(SVP_Result *result, const LatticeBasis *B);

/* Minkowski bound: lambda_1(L) <= sqrt(n) * det(L)^{1/n} */
double lattice_minkowski_bound(const LatticeBasis *B);

/* Gaussian heuristic for lambda_1:
 *   lambda_1(L) approx sqrt(n/(2*pi*e)) * det(L)^{1/n} */
double lattice_lambda1_heuristic(const LatticeBasis *B);

/* ── Closest Vector Problem (CVP) ───────────────────────────────────── */

/* Solve CVP using Babai nearest plane algorithm (1986).
 * Approximation factor: ||v - t|| <= 2^{n/2} * dist(t, L).
 * Complexity: O(n^3). */
int lattice_cvp_babai(LWE_Vector *v, const LWE_Vector *t, const LatticeBasis *B);

/* ── Small Integer Solution (SIS) ───────────────────────────────────── */

/* SIS: Given A in Z_q^{nxm}, find short non-zero x such that A*x = 0 (mod q).
 * SIS (Ajtai 1996) is the "dual" of LWE:
 *   LWE: b approx A*s
 *   SIS: A*x = 0, find short x */
typedef struct {
    LWE_Matrix A;
    size_t     n;
    size_t     m;
    lwe_mod_t  q;
    int64_t    beta;     /* Bound: require 0 < ||x|| <= beta             */
} SIS_Instance;

SIS_Instance sis_instance_alloc(size_t n, size_t m, lwe_mod_t q, int64_t beta);
void         sis_instance_free(SIS_Instance *sis);

/* Solve SIS by combinatorial brute force (exponential time).
 * For small params (m <= 20, small beta), enumerates x in [-beta, beta]^m. */
int sis_solve_bruteforce(LWE_Vector *x, const SIS_Instance *sis, int *found);

/* Verify SIS solution: check A*x = 0 (mod q) and 0 < ||x|| <= beta. */
int sis_verify(const LWE_Vector *x, const SIS_Instance *sis);

/* ── Bounded Distance Decoding (BDD) ────────────────────────────────── */

/* BDD: Given basis B and target t with guarantee dist(t, L) <= d,
 * find closest lattice vector v.
 * LWE decryption is essentially a BDD instance where d = error magnitude. */
typedef struct {
    LatticeBasis B;
    LWE_Vector   t;
    double       d;      /* Distance guarantee: dist(t, L) <= d         */
} BDD_Instance;

BDD_Instance bdd_instance_alloc(size_t dim, lwe_mod_t q);
void         bdd_instance_free(BDD_Instance *bdd);

/* Solve BDD using Babai rounding: v = B * round(B^{-1} * t).
 * Works when basis is sufficiently reduced. */
int bdd_solve_babai_round(LWE_Vector *v, const BDD_Instance *bdd);

/* ── Lattice Basis Reduction ────────────────────────────────────────── */

/* LLL (Lenstra-Lenstra-Lovasz) reduction.
 * Properties (delta = 3/4):
 *   - ||b*_i||^2 <= 2 * ||b*_{i+1}||^2  (Lovasz condition)
 *   - |mu_{i,j}| <= 1/2  (size-reduced)
 *   - ||b_1|| <= 2^{(n-1)/2} * lambda_1(L)
 * Complexity: O(n^5 log^3(max ||b_i||)). */
int lattice_lll_reduce(LatticeBasis *B, double delta);

#endif /* LWE_LATTICE_H */
