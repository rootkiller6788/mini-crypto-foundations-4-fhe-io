/*
 * she_scheme.c — Somewhat Homomorphic Encryption (SHE) scheme implementation
 *
 * Implements RLWE-based encryption with bounded-depth homomorphic capacity.
 * This is the "base scheme" for Gentry's bootstrapping blueprint.
 *
 * Scheme (simplified Brakerski-Vaikuntanathan / FV-style):
 *   KeyGen:  s ← χ^n;  a ← R_q;  e ← χ;  pk = (a, b = -(a·s + 2e))
 *   Enc:     r, e0, e1 ← χ;  c0 = b·r + 2e0 + m;  c1 = a·r + 2e1
 *   Dec:     m' = ((c0 + c1·s) mod q) mod 2
 *
 * Correctness: Dec succeeds iff ||c0 + c1·s||_∞ < q/4
 *
 * Reference:
 *   Brakerski, Vaikuntanathan (CRYPTO 2011) — "Fully Homomorphic Encryption from RLWE"
 *   Brakerski, Gentry, Vaikuntanathan (ITCS 2012) — "Leveled FHE without Bootstrapping"
 *   Fan, Vercauteren (2012) — "Somewhat Practical Fully Homomorphic Encryption" (FV)
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>
#include <assert.h>
#include "she_scheme.h"

/* ----------------------------------------------------------------------------
 * SHE Parameter Management  (L1)
 * ---------------------------------------------------------------------------- */

SHEScheme* she_init(const SHEParams* params) {
    if (!params) return NULL;
    SHEScheme* scheme = (SHEScheme*)calloc(1, sizeof(SHEScheme));
    if (!scheme) return NULL;

    memcpy(&scheme->params, params, sizeof(SHEParams));
    scheme->is_initialized = 0;

    /* Initialize NTT context for fast multiplication */
    scheme->ntt = ntt_init(params->n, params->q);
    if (scheme->ntt) {
        scheme->is_initialized = 1;
    } else {
        /* NTT init may fail for toy parameters; scheme still works with O(n²) mul */
        scheme->is_initialized = 1;
    }
    return scheme;
}

void she_free(SHEScheme* scheme) {
    if (!scheme) return;
    if (scheme->ntt) ntt_free(scheme->ntt);
    free(scheme);
}

int she_validate_params(const SHEParams* params, char* err_msg, int msg_len) {
    if (!params || !err_msg || msg_len <= 0) return -1;
    err_msg[0] = '\0';

    if (params->n < 2 || (params->n & (params->n - 1)) != 0) {
        snprintf(err_msg, msg_len, "n must be power of 2, got %d", params->n);
        return -2;
    }
    if (params->q <= 4) {
        snprintf(err_msg, msg_len, "q must be > 4, got %lld", (long long)params->q);
        return -3;
    }
    if (params->sigma <= 0.0) {
        snprintf(err_msg, msg_len, "sigma must be > 0, got %.3f", params->sigma);
        return -4;
    }
    if (params->B <= 0) {
        snprintf(err_msg, msg_len, "B must be > 0, got %d", params->B);
        return -5;
    }
    if (params->depth < 0) {
        snprintf(err_msg, msg_len, "depth must be >= 0, got %d", params->depth);
        return -6;
    }
    return 0;
}

/*
 * she_auto_tune_params: Select parameters for target security and depth.
 *
 * This is a simplified parameter selection heuristic.
 * Real FHE uses LWE Estimator (Albrecht et al., 2015) for concrete parameters.
 *
 * The core tradeoff:
 *   Larger n → more security but slower
 *   Larger q → more depth but larger ciphertexts
 *   Larger sigma → more noise → less depth
 */
int she_auto_tune_params(int sec_bits, int target_depth, SHEParams* out) {
    if (sec_bits < 1 || target_depth < 0 || !out) return -1;
    memset(out, 0, sizeof(SHEParams));

    /* Heuristic: n must be at least ~sec_bits/2 for RLWE */
    int n = 128;
    while (n < sec_bits * 2) n *= 2;

    /* q must be large enough to support target_depth multiplications.
     * Each multiplication roughly doubles noise: noise ~ B^(2^depth).
     * To support depth L, need log₂(q) > 2^L · log₂(B·n).
     * Simplified: log₂(q) ≥ max(20, 2^depth * 8) */
    int log_q = (target_depth <= 3) ? 28 : (8 * (1 << target_depth));
    if (log_q < 24) log_q = 24;
    if (log_q > 60) log_q = 60;
    int64_t q = 1LL << log_q;
    /* For NTT to work, q should be ≡ 1 mod 2n. Adjust upward. */
    while (q % (2 * n) != 1 && q < (1LL << 62)) q++;

    out->n = n;
    out->q = q;
    out->sigma = 3.2;
    out->B = 1;
    out->depth = target_depth;
    out->sec_bits = sec_bits;
    out->t = (double)q / 2.0;
    out->delta = (double)q / out->t;
    out->q_over_4 = q / 4;

    /* Fresh noise bound: roughly sigma·√n · B */
    out->noise_fresh = out->sigma * sqrt((double)n) * out->B * 2.0;
    /* Max noise for correct decryption */
    out->noise_max = (double)(q / 4);
    return 0;
}

/* ----------------------------------------------------------------------------
 * Key Generation  (L5)
 * ---------------------------------------------------------------------------- */

SHEKeyPair* she_keygen(const SHEScheme* scheme) {
    if (!scheme) return NULL;
    const SHEParams* p = &scheme->params;

    /* Sample secret key s ← χ^n */
    PolyRingElement* s = ring_create(p->n, p->q);
    if (!s) return NULL;
    ring_sample_bounded_uniform(s, p->B);

    /* Sample a ← R_q uniformly */
    PolyRingElement* a = ring_create(p->n, p->q);
    if (!a) { ring_free(s); return NULL; }
    ring_random_uniform(a);

    /* Sample error e ← χ */
    DiscreteGaussian* dg = dg_init(p->sigma, 6);
    if (!dg) { ring_free(a); ring_free(s); return NULL; }
    PolyRingElement* e = ring_create(p->n, p->q);
    if (!e) { dg_free(dg); ring_free(a); ring_free(s); return NULL; }
    ring_sample_gaussian(e, dg);

    /* b = -(a·s + 2e) mod q
     * The factor 2e is critical: it ensures the message bit (0/1)
     * is recoverable as parity, since the noise is even-multiple of e.
     */
    PolyRingElement* a_s = ring_create(p->n, p->q);
    if (!a_s) { ring_free(e); dg_free(dg); ring_free(a); ring_free(s); return NULL; }
    ring_mul(a_s, a, s);

    /* 2e */
    PolyRingElement* two_e = ring_create(p->n, p->q);
    if (!two_e) { ring_free(a_s); ring_free(e); dg_free(dg); ring_free(a); ring_free(s); return NULL; }
    ring_set(two_e, e);
    for (int i = 0; i < p->n; i++) {
        two_e->coeff[i] = (two_e->coeff[i] * 2) % p->q;
    }

    /* b = -(a·s + 2e) */
    PolyRingElement* b = ring_create(p->n, p->q);
    if (!b) { ring_free(two_e); ring_free(a_s); ring_free(e); dg_free(dg); ring_free(a); ring_free(s); return NULL; }
    ring_add(b, a_s, two_e);
    for (int i = 0; i < p->n; i++) {
        b->coeff[i] = (-b->coeff[i]) % p->q;
        if (b->coeff[i] >= p->q/2) b->coeff[i] -= p->q;
        else if (b->coeff[i] < -p->q/2) b->coeff[i] += p->q;
    }

    ring_free(two_e);
    ring_free(a_s);
    ring_free(e);
    dg_free(dg);

    /* Build key structures */
    SHESecretKey* sk = (SHESecretKey*)calloc(1, sizeof(SHESecretKey));
    sk->s = s;
    sk->n = p->n;

    SHEPublicKey* pk = (SHEPublicKey*)calloc(1, sizeof(SHEPublicKey));
    pk->a = a;
    pk->b = b;

    SHEKeyPair* kp = (SHEKeyPair*)calloc(1, sizeof(SHEKeyPair));
    kp->sk = sk;
    kp->pk = pk;
    kp->is_owned = 1;
    return kp;
}

/* ----------------------------------------------------------------------------
 * Encryption & Decryption  (L5)
 * ---------------------------------------------------------------------------- */

SHECiphertext* she_encrypt(const SHEScheme* scheme,
                           const SHEPublicKey* pk,
                           int message) {
    if (!scheme || !pk) return NULL;
    const SHEParams* p = &scheme->params;

    /* Sample randomness r ← χ, errors e0, e1 ← χ */
    DiscreteGaussian* dg = dg_init(p->sigma, 6);
    if (!dg) return NULL;

    PolyRingElement* r = ring_create(p->n, p->q);
    PolyRingElement* e0 = ring_create(p->n, p->q);
    PolyRingElement* e1 = ring_create(p->n, p->q);
    if (!r || !e0 || !e1) {
        ring_free(r); ring_free(e0); ring_free(e1); dg_free(dg);
        return NULL;
    }
    ring_sample_bounded_uniform(r, p->B);
    ring_sample_gaussian(e0, dg);
    ring_sample_gaussian(e1, dg);

    /* c0 = b·r + 2·e0 + m */
    PolyRingElement* b_r = ring_create(p->n, p->q);
    if (!b_r) { ring_free(r); ring_free(e0); ring_free(e1); dg_free(dg); return NULL; }
    ring_mul(b_r, pk->b, r);

    PolyRingElement* c0 = ring_create(p->n, p->q);
    if (!c0) { ring_free(b_r); ring_free(r); ring_free(e0); ring_free(e1); dg_free(dg); return NULL; }
    ring_set(c0, b_r);
    /* Add 2·e0 */
    for (int i = 0; i < p->n; i++) {
        int64_t val = (e0->coeff[i] * 2 + c0->coeff[i]) % p->q;
        if (val >= p->q/2) val -= p->q;
        else if (val < -p->q/2) val += p->q;
        c0->coeff[i] = val;
    }
    /* Add message: m ∈ {0,1} */
    c0->coeff[0] = (c0->coeff[0] + message) % p->q;

    /* c1 = a·r + 2·e1 */
    PolyRingElement* a_r = ring_create(p->n, p->q);
    if (!a_r) { ring_free(c0); ring_free(b_r); ring_free(r); ring_free(e0); ring_free(e1); dg_free(dg); return NULL; }
    ring_mul(a_r, pk->a, r);

    PolyRingElement* c1 = ring_create(p->n, p->q);
    if (!c1) { ring_free(a_r); ring_free(c0); ring_free(b_r); ring_free(r); ring_free(e0); ring_free(e1); dg_free(dg); return NULL; }
    ring_set(c1, a_r);
    for (int i = 0; i < p->n; i++) {
        int64_t val = (e1->coeff[i] * 2 + c1->coeff[i]) % p->q;
        if (val >= p->q/2) val -= p->q;
        else if (val < -p->q/2) val += p->q;
        c1->coeff[i] = val;
    }

    /* Estimate noise */
    double noise_est = p->noise_fresh;

    ring_free(b_r); ring_free(a_r);
    ring_free(r); ring_free(e0); ring_free(e1);
    dg_free(dg);

    SHECiphertext* ct = (SHECiphertext*)calloc(1, sizeof(SHECiphertext));
    if (!ct) { ring_free(c0); ring_free(c1); return NULL; }
    ct->c0 = c0;
    ct->c1 = c1;
    ct->noise = noise_est;
    ct->depth_left = p->depth;
    ct->modulus_bits = 0;
    /* Compute log₂(q) */
    int64_t q = p->q;
    while (q > 0) { ct->modulus_bits++; q >>= 1; }
    return ct;
}

SHECiphertext** she_encrypt_bits(const SHEScheme* scheme,
                                 const SHEPublicKey* pk,
                                 const int* messages, int count) {
    if (!scheme || !pk || !messages || count <= 0) return NULL;
    SHECiphertext** cts = (SHECiphertext**)calloc((size_t)count, sizeof(SHECiphertext*));
    if (!cts) return NULL;
    for (int i = 0; i < count; i++) {
        cts[i] = she_encrypt(scheme, pk, messages[i] ? 1 : 0);
        if (!cts[i]) {
            for (int j = 0; j < i; j++) she_ct_free(cts[j]);
            free(cts);
            return NULL;
        }
    }
    return cts;
}

int she_decrypt(const SHEScheme* scheme,
                const SHESecretKey* sk,
                const SHECiphertext* ct) {
    if (!scheme || !sk || !ct) return -1;

    /* m' = c0 + c1·s (mod q), then m = parity
     * The noise is small, so the centered value should be close to 0.
     * Use centered representation: if |val| < q/2, parity = val & 1 (works for negatives).
     * If val represents q-1 (i.e., -1 mod q), then parity should be 1. */
    PolyRingElement* c1s = ring_create(scheme->params.n, scheme->params.q);
    if (!c1s) return -2;

    ring_mul(c1s, ct->c1, sk->s);
    ring_add(c1s, c1s, ct->c0);

    int64_t val = c1s->coeff[0];
    int64_t q = scheme->params.q;
    /* Reduce to centered range [-q/2, q/2) */
    val = val % q;
    if (val >= q/2) val -= q;
    else if (val < -q/2) val += q;
    /* Parity: LSB of the signed value (works in two's complement) */
    int result = (int)(val & 1);
    /* Ensure non-negative result */
    if (result < 0) result = -result;

    ring_free(c1s);
    return result;
}

int* she_decrypt_bits(const SHEScheme* scheme,
                      const SHESecretKey* sk,
                      SHECiphertext* const* cts, int count) {
    if (!scheme || !sk || !cts || count <= 0) return NULL;
    int* results = (int*)calloc((size_t)count, sizeof(int));
    if (!results) return NULL;
    for (int i = 0; i < count; i++) {
        results[i] = she_decrypt(scheme, sk, cts[i]);
    }
    return results;
}

int she_is_decryptable(const SHEScheme* scheme,
                       const SHECiphertext* ct) {
    if (!scheme || !ct) return 0;
    return (ct->noise < scheme->params.noise_max) ? 1 : 0;
}

double she_noise(const SHECiphertext* ct) {
    if (!ct) return 0.0;
    return ct->noise;
}

/* ----------------------------------------------------------------------------
 * Memory Management
 * ---------------------------------------------------------------------------- */

SHECiphertext* she_ct_copy(const SHECiphertext* ct) {
    if (!ct) return NULL;
    SHECiphertext* copy = (SHECiphertext*)calloc(1, sizeof(SHECiphertext));
    if (!copy) return NULL;
    copy->c0 = ring_copy(ct->c0);
    copy->c1 = ring_copy(ct->c1);
    copy->noise = ct->noise;
    copy->depth_left = ct->depth_left;
    copy->modulus_bits = ct->modulus_bits;
    return copy;
}

void she_ct_free(SHECiphertext* ct) {
    if (!ct) return;
    ring_free(ct->c0);
    ring_free(ct->c1);
    free(ct);
}

void she_keypair_free(SHEKeyPair* kp) {
    if (!kp) return;
    if (kp->is_owned) {
        if (kp->sk) { ring_free(kp->sk->s); free(kp->sk); }
        if (kp->pk) { ring_free(kp->pk->a); ring_free(kp->pk->b); free(kp->pk); }
    }
    free(kp);
}

void she_circuit_free(SHECircuit* circuit) {
    if (!circuit) return;
    if (circuit->gates) {
        for (int i = 0; i < circuit->num_gates; i++) {
            free(circuit->gates[i].label);
        }
        free(circuit->gates);
    }
    free(circuit->input_indices);
    free(circuit->output_indices);
    free(circuit);
}

/* ----------------------------------------------------------------------------
 * Print / Debug
 * ---------------------------------------------------------------------------- */

void she_params_print(const SHEParams* params) {
    if (!params) { printf("SHEParams: (null)\n"); return; }
    printf("SHEParams: n=%d q=%lld σ=%.2f B=%d depth=%d\n"
           "           η_fresh=%.1f η_max=%.1f sec=%d bits\n",
           params->n, (long long)params->q, params->sigma, params->B,
           params->depth, params->noise_fresh, params->noise_max,
           params->sec_bits);
}

void she_ct_print(const SHECiphertext* ct, const char* label) {
    if (!ct) { printf("%s: (null)\n", label); return; }
    printf("%s: noise=%.2f depth_left=%d bits=%d\n",
           label, ct->noise, ct->depth_left, ct->modulus_bits);
}

void she_circuit_print(const SHECircuit* circuit) {
    if (!circuit) { printf("SHECircuit: (null)\n"); return; }
    printf("SHECircuit: gates=%d inputs=%d outputs=%d max_depth=%d\n",
           circuit->num_gates, circuit->num_inputs,
           circuit->num_outputs, circuit->max_depth);
    for (int i = 0; i < circuit->num_gates; i++) {
        SHEGate* g = &circuit->gates[i];
        printf("  gate[%d]: type=%d a=%d b=%d → out=%d %s\n",
               i, g->type, g->input_a, g->input_b, g->output,
               g->label ? g->label : "");
    }
}

/* ----------------------------------------------------------------------------
 * L6: Standard Parameters from Literature
 * ---------------------------------------------------------------------------- */

SHEParams she_params_toy(void) {
    SHEParams p;
    memset(&p, 0, sizeof(SHEParams));
    p.n = 16;
    p.q = 7681;           /* A prime ≡ 1 mod 2n = 32, supports NTT */
    p.sigma = 3.2;
    p.B = 1;
    p.depth = 2;
    p.t = (double)p.q / 2.0;
    p.delta = (double)p.q / p.t;
    p.q_over_4 = p.q / 4;
    p.noise_fresh = p.sigma * sqrt((double)p.n) * p.B * 2.0;
    p.noise_max = (double)p.q / 4.0;
    p.sec_bits = 40;
    return p;
}

SHEParams she_params_small(void) {
    SHEParams p;
    memset(&p, 0, sizeof(SHEParams));
    p.n = 256;
    p.q = 65537;          /* 2^16 + 1, Fermat prime, supports NTT for n=256 */
    p.sigma = 3.2;
    p.B = 1;
    p.depth = 4;
    p.t = (double)p.q / 2.0;
    p.delta = (double)p.q / p.t;
    p.q_over_4 = p.q / 4;
    p.noise_fresh = p.sigma * sqrt((double)p.n) * p.B * 2.0;
    p.noise_max = (double)p.q / 4.0;
    p.sec_bits = 64;
    return p;
}

SHEParams she_params_medium(void) {
    SHEParams p;
    memset(&p, 0, sizeof(SHEParams));
    p.n = 1024;
    p.q = 268435457;      /* ≈ 2^28, supports NTT */
    p.sigma = 3.2;
    p.B = 1;
    p.depth = 6;
    p.t = (double)p.q / 2.0;
    p.delta = (double)p.q / p.t;
    p.q_over_4 = p.q / 4;
    p.noise_fresh = p.sigma * sqrt((double)p.n) * p.B * 2.0;
    p.noise_max = (double)p.q / 4.0;
    p.sec_bits = 80;
    return p;
}
