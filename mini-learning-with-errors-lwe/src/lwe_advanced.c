/**
 * lwe_advanced.c ? Advanced LWE Techniques
 *
 * Covers:
 *   L5: Modulus switching ? reduces noise by scaling to smaller modulus
 *   L5: Noise flooding ? statistical rerandomization for circuit privacy
 *   L7: LWE-based bit commitment scheme
 *   L8: Ring-LWE polynomial operations over Z_q[x]/(x^n+1)
 *
 * These are key building blocks for fully homomorphic encryption (FHE)
 * and advanced lattice-based cryptographic protocols.
 *
 * References:
 *   Brakerski, Gentry, Vaikuntanathan. "Fully Homomorphic Encryption
 *     without Bootstrapping." ITCS 2012.  (modulus switching)
 *   Lyubashevsky, Peikert, Regev. "On Ideal Lattices and Learning
 *     with Errors over Rings." EUROCRYPT 2010.  (Ring-LWE)
 *   Gentry, Peikert, Vaikuntanathan. "How to use a short basis:
 *     trapdoors for hard lattices." STOC 2008.  (noise flooding)
 */

#include "lwe_core.h"
#include "lwe_distributions.h"
#include "lwe_encryption.h"
#include <string.h>
#include <math.h>
#include <stdlib.h>

/* ?????????????????????????????????????????????????????????????????????????
 * L8: Ring-LWE Polynomial Structure
 *
 * Ring-LWE works over the quotient ring R_q = Z_q[x] / (x^n + 1),
 * where n is a power of 2 (typically 256, 512, or 1024).
 *
 * Elements of R_q are polynomials of degree < n with coefficients
 * in Z_q. Multiplication is standard polynomial multiplication
 * followed by reduction modulo x^n + 1.
 *
 * The reduction x^n ? -1 (mod x^n + 1) makes multiplication
 * efficiently computable via the Number Theoretic Transform (NTT)
 * when q ? 1 (mod 2n).
 *
 * Ring-LWE instance: given a ? R_q, b = a?s + e ? R_q,
 * find s ? R_q (or distinguish (a,b) from uniform).
 *
 * Advantage over standard LWE: m = n samples in one polynomial
 * multiplication, giving O(n) instead of O(n^2) key size.
 * ??????????????????????????????????????????????????????????????????????? */

/**
 * Rq_Poly ? An element of R_q = Z_q[x] / (x^n + 1).
 *
 * coeffs[i] is the coefficient of x^i, 0 ? i < n.
 */
typedef struct {
    lwe_coeff_t *coeffs;
    size_t       n;       /* Degree bound (must be power of 2)            */
    lwe_mod_t    q;       /* Modulus                                     */
} Rq_Poly;

/**
 * Allocate a zero polynomial in R_q (degree < n).
 */
Rq_Poly rq_poly_alloc(size_t n, lwe_mod_t q)
{
    Rq_Poly p;
    p.n = n;
    p.q = q;
    p.coeffs = (lwe_coeff_t *)calloc(n, sizeof(lwe_coeff_t));
    if (!p.coeffs) p.n = 0;
    return p;
}

void rq_poly_free(Rq_Poly *p)
{
    if (p && p->coeffs) { free(p->coeffs); p->coeffs = NULL; }
    if (p) p->n = 0;
}

/**
 * rq_poly_add ? Add two polynomials in R_q.
 *
 * (c_i) = (a_i + b_i) mod q
 *
 * Complexity: O(n).
 */
int rq_poly_add(Rq_Poly *c, const Rq_Poly *a, const Rq_Poly *b)
{
    if (!c || !a || !b) return -1;
    if (a->n != b->n || a->n != c->n) return -2;
    if (a->q != b->q || a->q != c->q) return -3;
    if (!c->coeffs || !a->coeffs || !b->coeffs) return -4;

    lwe_mod_t q = a->q;
    for (size_t i = 0; i < a->n; i++) {
        c->coeffs[i] = lwe_mod_add(a->coeffs[i], b->coeffs[i], q);
    }
    return 0;
}

/**
 * rq_poly_sub ? Subtract b from a in R_q.
 */
int rq_poly_sub(Rq_Poly *c, const Rq_Poly *a, const Rq_Poly *b)
{
    if (!c || !a || !b) return -1;
    if (a->n != b->n || a->n != c->n) return -2;
    if (a->q != b->q || a->q != c->q) return -3;
    if (!c->coeffs || !a->coeffs || !b->coeffs) return -4;

    lwe_mod_t q = a->q;
    for (size_t i = 0; i < a->n; i++) {
        c->coeffs[i] = lwe_mod_sub(a->coeffs[i], b->coeffs[i], q);
    }
    return 0;
}

/**
 * rq_poly_mul_schoolbook ? Multiply two polynomials in R_q using
 * schoolbook multiplication O(n^2).
 *
 * c_k = ?_{i+j=k} a_i * b_j  +  ?_{i+j=k+n} a_i * (-b_j)
 *
 * The second term handles the reduction modulo x^n + 1:
 * x^{i+j} ? -x^{(i+j) mod n} when i+j ? n.
 *
 * Complexity: O(n^2). For production use, NTT-based multiplication
 * achieves O(n log n).
 */
int rq_poly_mul_schoolbook(Rq_Poly *c, const Rq_Poly *a, const Rq_Poly *b)
{
    if (!c || !a || !b) return -1;
    if (a->n != b->n || a->n != c->n) return -2;
    if (a->q != b->q || a->q != c->q) return -3;
    if (!c->coeffs || !a->coeffs || !b->coeffs) return -4;

    size_t n = a->n;
    lwe_mod_t q = a->q;

    /* Temporary accumulation in wider type to avoid overflow */
    long long *temp = (long long *)calloc(2 * n, sizeof(long long));
    if (!temp) return -5;

    /* Schoolbook multiplication without modular reduction first */
    for (size_t i = 0; i < n; i++) {
        for (size_t j = 0; j < n; j++) {
            temp[i + j] += (long long)a->coeffs[i] * (long long)b->coeffs[j];
        }
    }

    /* Reduce modulo x^n + 1: for k >= n, x^k = -x^{k-n} */
    for (size_t k = 0; k < n; k++) {
        long long val = temp[k] - temp[k + n];  /* x^{k+n} = -x^k */
        c->coeffs[k] = (lwe_coeff_t)(val % (long long)q);
        if (c->coeffs[k] < 0) c->coeffs[k] += (lwe_coeff_t)q;
    }

    free(temp);
    return 0;
}

/**
 * rq_poly_eval ? Evaluate polynomial p at point x ? Z_q.
 *
 * p(x) = ?_{i=0}^{n-1} coeffs[i] ? x^i  (mod q)
 *
 * Uses Horner's method for O(n) evaluation.
 */
lwe_coeff_t rq_poly_eval(const Rq_Poly *p, lwe_coeff_t x)
{
    if (!p || !p->coeffs || p->n == 0) return 0;
    if (p->q == 0) return 0;

    lwe_mod_t q = p->q;
    lwe_coeff_t result = 0;

    /* Horner: ((a_{n-1}*x + a_{n-2})*x + ... )*x + a_0 */
    for (size_t ii = 0; ii < p->n; ii++) {
        size_t i = p->n - 1 - ii;
        result = lwe_mod_mul(result, x, q);
        result = lwe_mod_add(result, p->coeffs[i], q);
    }
    return result;
}

/**
 * rq_poly_sample_uniform ? Sample a uniformly random polynomial in R_q.
 */
void rq_poly_sample_uniform(Rq_Poly *p, LWE_PRNG *rng)
{
    if (!p || !p->coeffs || !rng) return;
    for (size_t i = 0; i < p->n; i++) {
        p->coeffs[i] = lwe_sample_uniform_zq(rng, p->q);
    }
}

/**
 * rq_poly_sample_gaussian ? Sample a polynomial with Gaussian coefficients.
 */
void rq_poly_sample_gaussian(Rq_Poly *p, LWE_PRNG *rng,
                              const DiscreteGaussianParams *dg)
{
    if (!p || !p->coeffs || !rng || !dg) return;
    for (size_t i = 0; i < p->n; i++) {
        lwe_coeff_t sample = lwe_sample_discrete_gaussian(rng, dg);
        p->coeffs[i] = lwe_mod_reduce(sample, p->q);
    }
}

/* ?????????????????????????????????????????????????????????????????????????
 * L8: Modulus Switching
 *
 * Given a ciphertext ct modulo Q, modulus switching produces a
 * ciphertext ct' modulo Q' < Q that encrypts the same message
 * but with proportionally smaller noise.
 *
 * Idea: scale all values by Q'/Q (with rounding) and use
 * a bit-decomposition to handle the LSBs.
 *
 * If ct = (c1, c2) encrypts ? under modulus Q with noise B,
 * then ct' = round((Q'/Q) * ct) encrypts ? under modulus Q' with
 * noise ? (Q'/Q) * B + O(1).
 *
 * This is the key enabler of leveled FHE: after each multiplication,
 * switch to a smaller modulus to keep noise under control.
 *
 * Reference: Brakerski, Gentry, Vaikuntanathan. ITCS 2012.
 * ??????????????????????????????????????????????????????????????????????? */

/**
 * lwe_modswitch ? Perform modulus switching on an LWE ciphertext.
 *
 * Given ct under modulus q_big, produce ct' under modulus q_small
 * (where q_small < q_big), encrypting the same plaintext bit.
 *
 * Algorithm:
 *   c1'_i = round((q_small / q_big) * c1_i)  mod q_small
 *   c2'   = round((q_small / q_big) * c2)    mod q_small
 *
 * This reduces noise by approximately the factor (q_small/q_big),
 * enabling more homomorphic operations at the cost of a smaller
 * modulus (which itself limits the noise ceiling).
 *
 * @param ct_small  Output ciphertext (allocated with mod q_small)
 * @param ct_big    Input ciphertext (with mod q_big)
 * @param q_big     Large modulus
 * @param q_small   Small modulus (must be < q_big)
 * @return 0 on success, -1 on error
 */
int lwe_modswitch(LWE_Ciphertext *ct_small, const LWE_Ciphertext *ct_big,
                  lwe_mod_t q_big, lwe_mod_t q_small)
{
    if (!ct_small || !ct_big) return -1;
    if (q_small >= q_big) return -2;
    if (!ct_small->c1 || !ct_big->c1) return -3;
    if (ct_small->n != ct_big->n) return -4;

    double scale = (double)q_small / (double)q_big;

    /* Scale c1 */
    for (size_t i = 0; i < ct_big->n; i++) {
        /* Center the coefficient for better rounding */
        lwe_coeff_t centered = lwe_mod_center(ct_big->c1[i], q_big);
        double scaled = (double)centered * scale;
        lwe_coeff_t rounded = (lwe_coeff_t)round(scaled);
        ct_small->c1[i] = lwe_mod_reduce(rounded, q_small);
    }

    /* Scale c2 */
    lwe_coeff_t c2_centered = lwe_mod_center(ct_big->c2, q_big);
    double scaled_c2 = (double)c2_centered * scale;
    ct_small->c2 = lwe_mod_reduce((lwe_coeff_t)round(scaled_c2), q_small);

    return 0;
}

/**
 * lwe_modswitch_noise_bound ? Compute the noise after modulus switching.
 *
 * B' = (q_small / q_big) * B + ||s||_1 + 1
 *
 * The extra term ||s||_1 + 1 accounts for rounding errors.
 * For binary secrets (s_i ? {0,1}), ||s||_1 ? n.
 */
double lwe_modswitch_noise_bound(double B_old, double q_big, double q_small,
                                  size_t n)
{
    double ratio = q_small / q_big;
    double rounding_error = (double)n + 1.0;
    return B_old * ratio + rounding_error;
}

/* ?????????????????????????????????????????????????????????????????????????
 * L5: Noise Flooding (Smudging)
 *
 * Noise flooding is a technique to achieve statistical circuit privacy
 * for homomorphic evaluation: after computing f on encrypted data,
 * add fresh noise to "flood" the accumulated noise, making the output
 * statistically independent of the input ciphertexts.
 *
 * Given a ciphertext with noise magnitude B, we add a fresh Gaussian
 * noise of magnitude B_flood >> B (e.g., B_flood = B * 2^{lambda}).
 * The output noise is dominated by the fresh noise, hiding the
 * computation-specific noise pattern.
 *
 * Security: achieving statistical distance 2^{-lambda} requires
 * B_flood ? B * 2^{lambda} (by the "smudging lemma").
 *
 * Reference: Gentry, Sahai, Waters. CRYPTO 2013.
 *            Ducas, Stehle. "Sanitization of FHE Ciphertexts." 2016.
 * ??????????????????????????????????????????????????????????????????????? */

/**
 * lwe_noise_flood ? Add noise flooding to a ciphertext.
 *
 * Adds fresh Gaussian noise to c2:  c2' = c2 + e_flood (mod q).
 * The c1 component is unchanged (the noise is added to the scalar part).
 *
 * This makes the output statistically rerandomized.
 *
 * @param ct      Ciphertext to flood
 * @param rng     PRNG state
 * @param dg      Gaussian parameters for the flooding noise
 * @return 0 on success
 */
int lwe_noise_flood(LWE_Ciphertext *ct, LWE_PRNG *rng,
                     const DiscreteGaussianParams *dg)
{
    if (!ct || !rng || !dg) return -1;
    if (!ct->c1) return -2;
    if (ct->q == 0) return -3;

    /* Sample flood noise */
    lwe_coeff_t flood = lwe_sample_discrete_gaussian(rng, dg);

    /* Add to c2 */
    ct->c2 = lwe_mod_add(ct->c2, flood, ct->q);

    return 0;
}

/* ?????????????????????????????????????????????????????????????????????????
 * L7: LWE-Based Bit Commitment Scheme
 *
 * A commitment scheme allows a sender to commit to a value m while
 * keeping it hidden (hiding), and later reveal it (binding).
 *
 * LWE-based commitment (Regev-style):
 *
 *   Commit(pk, m):  output ct = LWE.Enc(pk, m)
 *   Open(sk, ct):   output m' = LWE.Dec(sk, ct)
 *
 * Hiding: follows from IND-CPA security of LWE encryption.
 * Binding: follows from correctness of LWE decryption (if noise
 *   stays within bounds; otherwise equivocation is possible with
 *   carefully crafted noise).
 *
 * This demonstrates a fundamental cryptographic application of LWE.
 *
 * Two-message structure:
 *   - Commitment phase: Encrypt and send ciphertext
 *   - Opening phase: Reveal plaintext, receiver encrypts and verifies
 *
 * Note: This is a simple commitment based on PKE. For stronger
 * binding guarantees, use lattice trapdoor commitments (GPV08).
 *
 * Reference: Goldreich, "Foundations of Cryptography," Vol. 1.
 *            Regev 2005 (LWE encryption as commitment).
 * ??????????????????????????????????????????????????????????????????????? */

typedef struct {
    LWE_Ciphertext  ct;       /**< The commitment (ciphertext)           */
    LWE_PublicKey   pk;       /**< Public key used for committing        */
    int             message;  /**< The committed bit (0 or 1)            */
    LWE_PRNG        rng;      /**< PRNG state for reproducibility        */
    uint64_t        rng_seed; /**< Seed to reconstruct randomness        */
} LWE_Commitment;

/**
 * lwe_commit ? Commit to a single bit using LWE encryption.
 *
 * The ciphertext serves as the commitment.
 *
 * @param com   Output commitment structure
 * @param pk    Public key
 * @param m     Bit to commit to (0 or 1)
 * @param seed  PRNG seed (for verifiability)
 * @return 0 on success
 */
int lwe_commit(LWE_Commitment *com, const LWE_PublicKey *pk,
               int m, uint64_t seed)
{
    if (!com || !pk) return -1;
    if (m != 0 && m != 1) return -2;

    memset(com, 0, sizeof(*com));
    com->message = m;
    com->pk = *pk;
    com->rng_seed = seed;

    /* Initialize PRNG with seed */
    lwe_prng_seed(&com->rng, seed);

    com->ct = lwe_ciphertext_alloc(pk->A.cols, pk->A.q);
    if (!com->ct.c1) return -3;

    int ret = lwe_encrypt_bit(&com->ct, pk, m, &com->rng);
    if (ret != 0) {
        lwe_ciphertext_free(&com->ct);
        return -4;
    }

    return 0;
}

/**
 * lwe_open ? Open a commitment to verify the committed bit.
 *
 * Since our commitment is an LWE ciphertext, opening means decrypting.
 * In a real protocol, the sender would reveal m and the randomness r;
 * the receiver would re-encrypt and check equality.
 *
 * @param com  Commitment to open
 * @param sk   Secret key
 * @return The committed bit, or -1 on error
 */
int lwe_open(const LWE_Commitment *com, const LWE_SecretKey *sk)
{
    if (!com || !sk) return -1;
    if (!com->ct.c1) return -2;
    return lwe_decrypt_bit(&com->ct, sk);
}

/**
 * lwe_verify_opening ? Verify that a commitment opens to claimed value.
 *
 * Re-encrypts the claimed message with the same randomness and checks
 * that the result matches the commitment ciphertext.
 *
 * @param com     The original commitment
 * @param claimed The claimed message bit
 * @return 1 if verified, 0 if not
 */
int lwe_verify_opening(const LWE_Commitment *com, int claimed)
{
    if (!com) return 0;

    /* Re-encrypt with the same seed */
    LWE_PRNG rng;
    lwe_prng_seed(&rng, com->rng_seed);

    LWE_Ciphertext ct_check = lwe_ciphertext_alloc(com->ct.n, com->ct.q);
    if (!ct_check.c1) return 0;

    int ret = lwe_encrypt_bit(&ct_check, &com->pk, claimed, &rng);
    if (ret != 0) {
        lwe_ciphertext_free(&ct_check);
        return 0;
    }

    /* Compare c1 and c2 */
    int match = 1;
    for (size_t i = 0; i < com->ct.n; i++) {
        if (ct_check.c1[i] != com->ct.c1[i]) { match = 0; break; }
    }
    if (ct_check.c2 != com->ct.c2) match = 0;

    lwe_ciphertext_free(&ct_check);
    return match;
}

void lwe_commitment_free(LWE_Commitment *com)
{
    if (!com) return;
    lwe_ciphertext_free(&com->ct);
    memset(com, 0, sizeof(*com));
}

/* ?????????????????????????????????????????????????????????????????????????
 * L5: Sample-then-Extract Paradigm
 *
 * Many lattice-based protocols follow a "sample-then-extract" pattern:
 *   1. Sample a (pseudo)random matrix A with a trapdoor
 *   2. Use the trapdoor to extract a short preimage for LWE/SIS
 *      instances involving A
 *
 * Here we implement a simplified version: given an LWE sample
 * (A, b = A?s + e), extract the noise vector e as a measure
 * of correctness (this is possible only when we know s).
 * ??????????????????????????????????????????????????????????????????????? */

/**
 * lwe_extract_error ? Given an LWE instance and its secret key,
 * recover the error vector e = b - A?s (mod q, centered).
 *
 * This demonstrates that LWE is not a "true" one-way function
 * when the secret is known ? it is a trapdoor-like structure.
 *
 * @param e   Output error vector (allocated, dim = m)
 * @param inst LWE instance (A, b)
 * @param sk   Secret key s
 * @return 0 on success
 */
int lwe_extract_error(LWE_Vector *e, const LWE_Instance *inst,
                       const LWE_SecretKey *sk)
{
    if (!e || !inst || !sk) return -1;
    if (e->dim != inst->b.dim) return -2;
    if (inst->A.q != sk->q) return -3;
    if (!inst->A.data || !inst->b.v || !sk->s || !e->v) return -4;

    lwe_mod_t q = inst->A.q;

    /* Compute A?s */
    LWE_Vector As = lwe_vector_alloc(inst->A.rows, q);
    if (!As.v) return -5;

    /* Cast sk to LWE_Vector for matvec_mul */
    LWE_Vector sk_vec;
    sk_vec.v = sk->s;
    sk_vec.dim = sk->n;
    sk_vec.q = sk->q;

    int ret = lwe_matvec_mul(&As, &inst->A, &sk_vec);
    if (ret != 0) { lwe_vector_free(&As); return -6; }

    /* e = b - A?s (mod q, then center) */
    for (size_t i = 0; i < e->dim; i++) {
        e->v[i] = lwe_mod_sub(inst->b.v[i], As.v[i], q);
    }

    lwe_vector_free(&As);
    return 0;
}

