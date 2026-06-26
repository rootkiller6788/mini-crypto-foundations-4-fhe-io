
/**
 * rlwe.c - Ring Learning With Errors (Ring-LWE) Implementation
 *
 * Implements the LPR (Lyubashevsky-Peikert-Regev) public-key encryption
 * scheme over the ring R_q = Z_q[x]/(x^n+1).
 *
 * Scheme (LPR'13, Scheme 5.1 - IND-CPA secure):
 *
 *   KeyGen():
 *     a <- R_q uniform
 *     s, e <- chi (small distribution)
 *     b = a*s + e mod (q, x^n+1)
 *     pk = (a, b), sk = s
 *
 *   Encrypt(pk, m):
 *     r, e0, e1 <- chi
 *     c0 = a*r + e0
 *     c1 = b*r + e1 + (q/2)*m
 *     ct = (c0, c1)
 *
 *   Decrypt(sk, ct):
 *     v = c1 - c0*s
 *     m_i = 0 if |v_i| < q/4 else 1
 *
 * Theorem (Correctness, LPR'13 Lemma 5.2):
 *   v = (q/2)*m + r*e + e1 - s*e0
 *   Decryption succeeds if ||r*e + e1 - s*e0||_inf < q/4.
 *
 * Theorem (Security, LPR'13 Theorem 5.1):
 *   Under the Ring-LWE_{n,q,chi} assumption, the scheme is IND-CPA secure.
 *
 * Knowledge coverage:
 *   L1 - RLWE key types, ciphertext structure
 *   L2 - Ring-LWE computational assumption
 *   L4 - Correctness theorem (noise bound q/4)
 *        Security reduction from Ideal-SVP to RLWE
 *   L5 - KeyGen, Encrypt, Decrypt algorithms
 *   L7 - Additive homomorphic addition
 *   L8 - Noise growth analysis
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include "rlwe.h"
#include "polynomial.h"
#include <math.h>
#include <time.h>
#include "error_sampler.h"

/* =================================================================
 * Helper: encode message bits into polynomial
 * ================================================================= */

/**
 * Encode binary message into polynomial coefficients.
 * Bit b_i maps to coefficient: floor(q/2) * b_i mod q.
 * This creates a "far apart" encoding that survives additive noise.
 *
 * Theorem (Encoding distance):
 *   For b_i in {0,1}: |encode(0) - encode(1)| = floor(q/2) approx q/2.
 *   Decoding succeeds when noise < q/4 via nearest-neighbor rounding.
 */
static void encode_message(Polynomial *p, const uint8_t *msg, size_t msg_bits) {
    uint64_t q = p->modulus;
    uint64_t half_q = q / 2;

    /* Clear polynomial first */
    memset(p->coeffs, 0, p->degree * sizeof(uint64_t));

    for (size_t i = 0; i < msg_bits && i < p->degree; i++) {
        size_t byte_idx = i / 8;
        size_t bit_idx  = i % 8;
        uint8_t bit = (msg[byte_idx] >> bit_idx) & 1;
        if (bit) {
            p->coeffs[i] = half_q % q;
        }
    }
    /* Remaining coefficients stay 0 (encode 0) */
}

/**
 * Decode polynomial coefficients back into message bits.
 * Decision rule: coefficient closer to 0 -> bit 0, closer to q/2 -> bit 1.
 * Equivalent to: bit_i = round(2 * coeff_i / q) mod 2.
 *
 * Theorem (Decoding correctness):
 *   If |v_i - encode(b_i)|_centered < q/4, then decode(v_i) = b_i.
 */
static void decode_message(uint8_t *msg, size_t msg_bits,
                           const Polynomial *p) {
    uint64_t q = p->modulus;
    uint64_t half_q = q / 2;
    uint64_t quarter_q = q / 4;

    memset(msg, 0, (msg_bits + 7) / 8);

    for (size_t i = 0; i < msg_bits && i < p->degree; i++) {
        uint64_t v = p->coeffs[i] % q;

        /* Determine centered distance to 0 and q/2 */
        uint64_t dist_0, dist_half;

        if (v <= quarter_q) {
            dist_0 = v;
        } else if (v >= q - quarter_q) {
            dist_0 = q - v;
        } else {
            /* v in middle region */
            dist_0 = (v <= half_q) ? v : (q - v);
        }

        /* Distance to q/2 */
        uint64_t v_shift;
        if (v >= half_q) {
            v_shift = v - half_q;
        } else {
            v_shift = half_q - v;
        }
        if (v_shift <= quarter_q) {
            dist_half = v_shift;
        } else {
            dist_half = q - v_shift;
        }

        /* Closer to q/2 -> bit 1, closer to 0 -> bit 0 */
        if (dist_half < dist_0) {
            size_t byte_idx = i / 8;
            size_t bit_idx  = i % 8;
            msg[byte_idx] |= (uint8_t)(1 << bit_idx);
        }
    }
}

/* =================================================================
 * Key Generation (L5)
 * ================================================================= */

int rlwe_keygen(RLWE_SecretKey *sk, RLWE_PublicKey *pk,
                const RLWEParams *params) {
    if (!sk || !pk || !params) return -1;
    if (params->n == 0 || params->n > POLY_MAX_DEGREE) return -1;

    /* Allocate key material */
    sk->s = poly_alloc(params->n, params->q);
    pk->a = poly_alloc(params->n, params->q);
    pk->b = poly_alloc(params->n, params->q);

    if (!sk->s || !pk->a || !pk->b) {
        rlwe_sk_free(sk);
        rlwe_pk_free(pk);
        return -1;
    }

    sk->params = *params;
    pk->params = *params;

    /* Initialize PRNG (in production, use secure random source) */
    PRNGState prng;
    uint8_t seed[32] = {0};
    /* Use time and address-based seed for deterministic testing */
    uint64_t t = (uint64_t)time(NULL);
    memcpy(seed, &t, sizeof(t));
    prng_seed(&prng, seed);

    /* Sample a <- R_q uniformly */
    poly_uniform_random(pk->a, &prng);

    /* Sample s <- chi (small secret) */
    switch (params->secret_dist) {
        case RLWE_ERR_TERNARY:
            poly_ternary_weighted(sk->s, params->h, &prng);
            break;
        case RLWE_ERR_BINOMIAL:
            poly_binomial(sk->s, (size_t)params->k_binomial, &prng);
            break;
        case RLWE_ERR_FIXED_HW:
            poly_fixed_hw(sk->s, params->h, &prng);
            break;
        default:
            /* Default: ternary with small weight */
            poly_ternary_weighted(sk->s, params->n / 4, &prng);
            break;
    }

    /* Sample e <- chi (error) */
    Polynomial *e = poly_alloc(params->n, params->q);
    if (!e) { rlwe_sk_free(sk); rlwe_pk_free(pk); return -1; }
    switch (params->error_dist) {
        case RLWE_ERR_GAUSSIAN: {
            GaussianCDT *cdt = gaussian_cdt_create(params->sigma, 6);
            if (cdt) {
                poly_gaussian(e, cdt, &prng);
                gaussian_cdt_free(cdt);
            } else {
                poly_ternary_weighted(e, params->n / 8, &prng);
            }
            break;
        }
        case RLWE_ERR_BINOMIAL:
            poly_binomial(e, (size_t)params->k_binomial, &prng);
            break;
        default:
            poly_ternary_weighted(e, params->n / 8, &prng);
            break;
    }

    /* Compute b = a*s + e mod (q, x^n+1) */
    Polynomial *as = poly_alloc(params->n, params->q);
    if (!as) { poly_free(e); rlwe_sk_free(sk); rlwe_pk_free(pk); return -1; }

    poly_mul_schoolbook(as, pk->a, sk->s);
    poly_add(pk->b, as, e);

    poly_free(as);
    poly_free(e);

    return 0;
}

void rlwe_sk_free(RLWE_SecretKey *sk) {
    if (sk) {
        poly_free(sk->s);
        memset(sk, 0, sizeof(*sk));
    }
}

void rlwe_pk_free(RLWE_PublicKey *pk) {
    if (pk) {
        poly_free(pk->a);
        poly_free(pk->b);
        memset(pk, 0, sizeof(*pk));
    }
}

void rlwe_ct_free(RLWE_Ciphertext *ct) {
    if (ct) {
        poly_free(ct->c0);
        poly_free(ct->c1);
        memset(ct, 0, sizeof(*ct));
    }
}

/* =================================================================
 * Encryption (L5)
 * ================================================================= */

int rlwe_encrypt(RLWE_Ciphertext *ct, const RLWE_PublicKey *pk,
                 const uint8_t *message, size_t msg_bits) {
    if (!ct || !pk || !message || msg_bits == 0) return -1;
    if (!pk->a || !pk->b) return -1;
    if (msg_bits > pk->a->degree) return -1;

    size_t n = pk->params.n;
    uint64_t q = pk->params.q;

    /* Allocate ciphertext */
    ct->c0 = poly_alloc(n, q);
    ct->c1 = poly_alloc(n, q);
    if (!ct->c0 || !ct->c1) { rlwe_ct_free(ct); return -1; }

    ct->message_bits = msg_bits;
    ct->params = pk->params;

    /* Initialize PRNG */
    PRNGState prng;
    uint8_t seed[32];
    uint64_t t = (uint64_t)time(NULL) ^ ((uint64_t)ct << 32);
    memcpy(seed, &t, sizeof(t));
    prng_seed(&prng, seed);

    /* Sample r, e0, e1 <- chi */
    Polynomial *r  = poly_alloc(n, q);
    Polynomial *e0 = poly_alloc(n, q);
    Polynomial *e1 = poly_alloc(n, q);
    if (!r || !e0 || !e1) {
        poly_free(r); poly_free(e0); poly_free(e1);
        rlwe_ct_free(ct); return -1;
    }

    /* Sample r (small) */
    poly_ternary_weighted(r, pk->params.h / 2, &prng);
    /* Sample e0, e1 (error) */
    poly_ternary_weighted(e0, pk->params.h / 4, &prng);
    poly_ternary_weighted(e1, pk->params.h / 4, &prng);

    /* Encode message */
    Polynomial *m_encoded = poly_alloc(n, q);
    if (!m_encoded) {
        poly_free(r); poly_free(e0); poly_free(e1);
        rlwe_ct_free(ct); return -1;
    }
    encode_message(m_encoded, message, msg_bits);

    /* c0 = a*r + e0 */
    Polynomial *ar = poly_alloc(n, q);
    if (!ar) {
        poly_free(r); poly_free(e0); poly_free(e1);
        poly_free(m_encoded); rlwe_ct_free(ct); return -1;
    }
    poly_mul_schoolbook(ar, pk->a, r);
    poly_add(ct->c0, ar, e0);

    /* c1 = b*r + e1 + encode(m) */
    Polynomial *br = poly_alloc(n, q);
    if (!br) {
        poly_free(r); poly_free(e0); poly_free(e1);
        poly_free(m_encoded); poly_free(ar); rlwe_ct_free(ct); return -1;
    }
    poly_mul_schoolbook(br, pk->b, r);
    Polynomial *br_plus_e1 = poly_alloc(n, q);
    if (!br_plus_e1) {
        poly_free(r); poly_free(e0); poly_free(e1);
        poly_free(m_encoded); poly_free(ar); poly_free(br);
        rlwe_ct_free(ct); return -1;
    }
    poly_add(br_plus_e1, br, e1);
    poly_add(ct->c1, br_plus_e1, m_encoded);

    /* Cleanup */
    poly_free(r); poly_free(e0); poly_free(e1);
    poly_free(m_encoded); poly_free(ar); poly_free(br);
    poly_free(br_plus_e1);

    return 0;
}

/* =================================================================
 * Decryption (L5)
 * ================================================================= */

int rlwe_decrypt(uint8_t *message, const RLWE_SecretKey *sk,
                 const RLWE_Ciphertext *ct) {
    if (!message || !sk || !ct) return -1;
    if (!sk->s || !ct->c0 || !ct->c1) return -1;

    size_t n = ct->params.n;
    uint64_t q = ct->params.q;

    /* Compute v = c1 - c0*s mod (q, x^n+1) */
    Polynomial *c0s = poly_alloc(n, q);
    Polynomial *v   = poly_alloc(n, q);
    if (!c0s || !v) {
        poly_free(c0s); poly_free(v); return -1;
    }

    poly_mul_schoolbook(c0s, ct->c0, sk->s);
    poly_sub(v, ct->c1, c0s);

    /* Decode message from v */
    decode_message(message, ct->message_bits, v);

    poly_free(c0s);
    poly_free(v);
    return 0;
}

/* =================================================================
 * Homomorphic operations (L7)
 * ================================================================= */

int rlwe_hom_add(RLWE_Ciphertext *ct_sum, const RLWE_Ciphertext *ct_a,
                 const RLWE_Ciphertext *ct_b) {
    if (!ct_sum || !ct_a || !ct_b) return -1;
    if (!ct_a->c0 || !ct_a->c1 || !ct_b->c0 || !ct_b->c1) return -1;

    size_t n = ct_a->params.n;
    uint64_t q = ct_a->params.q;

    ct_sum->c0 = poly_alloc(n, q);
    ct_sum->c1 = poly_alloc(n, q);
    if (!ct_sum->c0 || !ct_sum->c1) {
        rlwe_ct_free(ct_sum); return -1;
    }

    ct_sum->message_bits = ct_a->message_bits;
    ct_sum->params = ct_a->params;

    /* Component-wise addition */
    poly_add(ct_sum->c0, ct_a->c0, ct_b->c0);
    poly_add(ct_sum->c1, ct_a->c1, ct_b->c1);

    return 0;
}

/* =================================================================
 * Noise analysis (L8)
 * ================================================================= */

uint64_t rlwe_noise_estimate(const RLWE_Ciphertext *ct,
                              const RLWE_SecretKey *sk) {
    if (!ct || !sk || !ct->c0 || !ct->c1 || !sk->s) return 0;

    size_t n = ct->params.n;
    uint64_t q = ct->params.q;

    Polynomial *c0s = poly_alloc(n, q);
    Polynomial *v   = poly_alloc(n, q);
    if (!c0s || !v) {
        poly_free(c0s); poly_free(v); return 0;
    }

    /* v = c1 - c0*s */
    poly_mul_schoolbook(c0s, ct->c0, sk->s);
    poly_sub(v, ct->c1, c0s);

    /* Remove message encoding bias: subtract nearest encoding point */
    uint64_t max_noise = 0;
    uint64_t half_q = q / 2;
    uint64_t quarter_q = q / 4;

    for (size_t i = 0; i < n; i++) {
        uint64_t coeff = v->coeffs[i] % q;
        /* Remove encoding: map to [-q/4, q/4] around 0 or q/2 */
        uint64_t dist_0   = (coeff <= half_q) ? coeff : (q - coeff);
        uint64_t dist_half;
        if (coeff >= half_q) {
            dist_half = coeff - half_q;
        } else {
            dist_half = (half_q - coeff <= quarter_q) ? (half_q - coeff) : q;
        }

        uint64_t noise = (dist_0 < dist_half) ? dist_0 : dist_half;
        if (noise > max_noise) max_noise = noise;
    }

    poly_free(c0s);
    poly_free(v);
    return max_noise;
}

bool rlwe_ct_at_limit(const RLWE_Ciphertext *ct, const RLWE_SecretKey *sk) {
    if (!ct || !sk) return true;
    uint64_t noise = rlwe_noise_estimate(ct, sk);
    uint64_t q = ct->params.q;
    /* Safety margin: allow noise up to q/4 */
    return noise > (q / 4);
}

/* =================================================================
 * Parameter management (L6)
 * ================================================================= */

const RLWEParams* rlwe_params_get_recommended(RLWE_SecLevel level) {
    static RLWEParams params_128 = {
        .n = 512, .q = 12289,
        .sigma = 3.19, .h = 64, .k_binomial = 3,
        .secret_dist = RLWE_ERR_TERNARY,
        .error_dist  = RLWE_ERR_BINOMIAL,
        .sec_level   = RLWE_SEC_128,
        .noise_bound = 20.0
    };
    static RLWEParams params_192 = {
        .n = 768, .q = 12289,
        .sigma = 3.19, .h = 64, .k_binomial = 3,
        .secret_dist = RLWE_ERR_TERNARY,
        .error_dist  = RLWE_ERR_BINOMIAL,
        .sec_level   = RLWE_SEC_192,
        .noise_bound = 20.0
    };
    static RLWEParams params_256 = {
        .n = 1024, .q = 12289,
        .sigma = 3.19, .h = 64, .k_binomial = 3,
        .secret_dist = RLWE_ERR_TERNARY,
        .error_dist  = RLWE_ERR_BINOMIAL,
        .sec_level   = RLWE_SEC_256,
        .noise_bound = 20.0
    };

    switch (level) {
        case RLWE_SEC_128: return &params_128;
        case RLWE_SEC_192: return &params_192;
        case RLWE_SEC_256: return &params_256;
        default: return &params_128;
    }
}

int rlwe_estimate_security(const RLWEParams *params) {
    if (!params || params->n == 0) return -1;

    /* Simplified BKZ core-SVP estimate.
     * Security approx = 0.292 * beta where beta is the BKZ blocksize
     * needed to solve the underlying lattice problem.
     *
     * For Ring-LWE dimension n, typical beta approx:
     *   beta = min(n, (1/log2(delta))^2 * 0.292)
     *   where delta = exp( (log(sigma/q) * log2(n)) / (2*n) )
     */
    double n = (double)params->n;
    double sigma = params->sigma;
    double q = (double)params->q;

    /* Root-Hermite factor delta from noise rate */
    double noise_rate = sigma / q;
    double log_delta = (log(noise_rate) * log2(n)) / (2.0 * n);
    double delta = exp(log_delta);

    /* BKZ blocksize estimate (simplified) */
    double beta = (1.0 / log2(delta)) * (1.0 / log2(delta)) * 0.292;
    if (beta > n) beta = n;
    if (beta < 2.0) beta = 2.0;

    /* Security bits = 0.292 * beta */
    int security = (int)(0.292 * beta);

    return security;
}

size_t rlwe_params_list_presets(RLWEParams *buf, size_t max_entries) {
    if (!buf || max_entries == 0) return 0;
    size_t count = 0;
    if (count < max_entries) {
        buf[count] = *rlwe_params_get_recommended(RLWE_SEC_128);
        count++;
    }
    if (count < max_entries) {
        buf[count] = *rlwe_params_get_recommended(RLWE_SEC_192);
        count++;
    }
    if (count < max_entries) {
        buf[count] = *rlwe_params_get_recommended(RLWE_SEC_256);
        count++;
    }
    return count;
}
