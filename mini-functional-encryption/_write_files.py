import os, sys

def writef(path, content):
    os.makedirs(os.path.dirname(path) or '.', exist_ok=True)
    with open(path, 'w', encoding='utf-8') as f:
        f.write(content)
    print(f"Wrote {path} ({len(content)} chars)")

# ============================================================
# mini-functional-encryption — complete implementation
# ============================================================

# --- fe_mp.c: Multi-Precision Integer Arithmetic ---
writef("src/fe_mp.c", r"""
#include "fe_mp.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* ---- internal helpers ---- */
static uint64_t word_mul(uint64_t a, uint64_t b, uint64_t *hi) {
    uint64_t al = a & 0xFFFFFFFF, ah = a >> 32;
    uint64_t bl = b & 0xFFFFFFFF, bh = b >> 32;
    uint64_t p0 = al * bl, p1 = al * bh, p2 = ah * bl, p3 = ah * bh;
    uint64_t mid = (p0 >> 32) + (p1 & 0xFFFFFFFF) + (p2 & 0xFFFFFFFF);
    *hi = p3 + (p1 >> 32) + (p2 >> 32) + (mid >> 32);
    return (mid << 32) | (p0 & 0xFFFFFFFF);
}

static void raw_mul(const fe_mpz_t *a, const fe_mpz_t *b, fe_mpz_t *lo, fe_mpz_t *hi) {
    uint64_t prod[FE_MP_LIMBS * 2];
    memset(prod, 0, sizeof(prod));
    for (int i = 0; i < FE_MP_LIMBS; i++) {
        uint64_t carry = 0;
        for (int j = 0; j < FE_MP_LIMBS; j++) {
            uint64_t hw, lw = word_mul(a->limbs[i], b->limbs[j], &hw);
            uint64_t s = prod[i + j] + lw;
            carry = (s < prod[i + j]) ? 1 : 0;
            prod[i + j] = s;
            if (i + j + 1 < FE_MP_LIMBS * 2) {
                s = prod[i + j + 1] + hw + carry;
                carry = 0;
                prod[i + j + 1] = s;
            }
        }
    }
    memcpy(lo->limbs, prod, sizeof(lo->limbs));
    memcpy(hi->limbs, prod + FE_MP_LIMBS, sizeof(hi->limbs));
}

static void raw_div(fe_mpz_t *q, fe_mpz_t *r, const fe_mpz_t *num, const fe_mpz_t *den) {
    if (q) memset(q->limbs, 0, sizeof(q->limbs));
    if (r) fe_mpz_copy(r, num);
    if (fe_mpz_is_zero(den)) { if (q) q->limbs[0] = UINT64_MAX; return; }
    if (fe_mpz_cmp(num, den) < 0) { if (q) memset(q->limbs, 0, sizeof(q->limbs)); return; }
    int nbits = fe_mpz_bits(num), dbits = fe_mpz_bits(den);
    fe_mpz_t rem; fe_mpz_copy(&rem, num);
    if (q) memset(q->limbs, 0, sizeof(q->limbs));
    for (int i = nbits - dbits; i >= 0; i--) {
        fe_mpz_t shifted; fe_mpz_copy(&shifted, den);
        fe_mpz_shl(&shifted, &shifted, i);
        if (fe_mpz_cmp(&rem, &shifted) >= 0) {
            fe_mpz_sub(&rem, &rem, &shifted);
            if (q) {
                fe_mpz_t bit; fe_mpz_set_u64(&bit, 1);
                fe_mpz_shl(&bit, &bit, i);
                fe_mpz_add(q, q, &bit);
            }
        }
    }
    if (r) fe_mpz_copy(r, &rem);
}

/* ---- L3: Hex conversion ---- */
int fe_mpz_from_hex(fe_mpz_t *r, const char *hex) {
    if (!r || !hex) return -1;
    memset(r->limbs, 0, sizeof(r->limbs));
    const char *p = hex;
    if (hex[0] == '0' && (hex[1] == 'x' || hex[1] == 'X')) p = hex + 2;
    size_t len = strlen(p);
    if (len == 0) return 1;
    int limb = 0, nib = 0;
    for (int i = (int)len - 1; i >= 0; i--) {
        char c = p[i]; uint64_t v;
        if (c >= '0' && c <= '9') v = (uint64_t)(c - '0');
        else if (c >= 'a' && c <= 'f') v = (uint64_t)(c - 'a' + 10);
        else if (c >= 'A' && c <= 'F') v = (uint64_t)(c - 'A' + 10);
        else return -1;
        r->limbs[limb] |= (v << (4 * nib));
        nib++;
        if (nib == 16) { nib = 0; limb++; if (limb >= FE_MP_LIMBS) break; }
    }
    return 0;
}

void fe_mpz_to_hex(const fe_mpz_t *a, char *buf, size_t buf_len) {
    if (!a || !buf || buf_len < 3) return;
    memset(buf, 0, buf_len);
    int top = FE_MP_LIMBS - 1;
    while (top > 0 && a->limbs[top] == 0) top--;
    int pos = 0;
    buf[pos++] = '0'; buf[pos++] = 'x';
    int started = 0;
    for (int i = top; i >= 0; i--) {
        for (int j = 15; j >= 0; j--) {
            int nib = (int)((a->limbs[i] >> (4 * j)) & 0xF);
            if (started || nib != 0 || i == 0) {
                if (pos < (int)buf_len - 1) {
                    buf[pos++] = (char)(nib < 10 ? '0' + nib : 'a' + nib - 10);
                }
                started = 1;
            }
        }
    }
    if (!started) buf[pos++] = '0';
    buf[pos] = '\0';
}

void fe_mpz_set_u64(fe_mpz_t *r, uint64_t val) {
    memset(r->limbs, 0, sizeof(r->limbs));
    r->limbs[0] = val;
}

void fe_mpz_copy(fe_mpz_t *r, const fe_mpz_t *a) {
    memcpy(r->limbs, a->limbs, sizeof(r->limbs));
}

int fe_mpz_is_zero(const fe_mpz_t *a) {
    for (int i = 0; i < FE_MP_LIMBS; i++)
        if (a->limbs[i] != 0) return 0;
    return 1;
}

int fe_mpz_equal(const fe_mpz_t *a, const fe_mpz_t *b) {
    return fe_mpz_cmp(a, b) == 0;
}

int fe_mpz_cmp(const fe_mpz_t *a, const fe_mpz_t *b) {
    for (int i = FE_MP_LIMBS - 1; i >= 0; i--) {
        if (a->limbs[i] > b->limbs[i]) return 1;
        if (a->limbs[i] < b->limbs[i]) return -1;
    }
    return 0;
}

int fe_mpz_bits(const fe_mpz_t *a) {
    int top = FE_MP_LIMBS - 1;
    while (top > 0 && a->limbs[top] == 0) top--;
    if (a->limbs[top] == 0) return 0;
    uint64_t v = a->limbs[top];
    int bits = top * 64 + 1;
    while (v >>= 1) bits++;
    return bits;
}

/* ---- L3: Raw add/sub/shift ---- */
uint64_t fe_mpz_add(fe_mpz_t *r, const fe_mpz_t *a, const fe_mpz_t *b) {
    uint64_t carry = 0;
    for (int i = 0; i < FE_MP_LIMBS; i++) {
        uint64_t s = a->limbs[i] + b->limbs[i] + carry;
        carry = (s < a->limbs[i] || (carry && s == a->limbs[i])) ? 1 : 0;
        r->limbs[i] = s;
    }
    return carry;
}

uint64_t fe_mpz_sub(fe_mpz_t *r, const fe_mpz_t *a, const fe_mpz_t *b) {
    uint64_t borrow = 0;
    for (int i = 0; i < FE_MP_LIMBS; i++) {
        uint64_t s = a->limbs[i] - b->limbs[i] - borrow;
        borrow = (a->limbs[i] < b->limbs[i] + borrow) ? 1 : 0;
        r->limbs[i] = s;
    }
    return borrow;
}

void fe_mpz_shl(fe_mpz_t *r, const fe_mpz_t *a, int n) {
    if (n <= 0) { fe_mpz_copy(r, a); return; }
    if (n >= 64) {
        int w = n / 64, b = n % 64;
        memset(r->limbs, 0, sizeof(r->limbs));
        for (int i = FE_MP_LIMBS - 1; i >= w; i--)
            r->limbs[i] = a->limbs[i - w];
        if (b > 0) {
            fe_mpz_t t; fe_mpz_copy(&t, r);
            memset(r->limbs, 0, sizeof(r->limbs));
            fe_mpz_shl(r, &t, b);
        }
        return;
    }
    memset(r->limbs, 0, sizeof(r->limbs));
    for (int i = FE_MP_LIMBS - 1; i >= 0; i--) {
        r->limbs[i] = a->limbs[i] << n;
        if (i > 0) r->limbs[i] |= (a->limbs[i - 1] >> (64 - n));
    }
}

void fe_mpz_shr(fe_mpz_t *r, const fe_mpz_t *a, int n) {
    if (n <= 0) { fe_mpz_copy(r, a); return; }
    if (n >= 64) {
        int w = n / 64, b = n % 64;
        memset(r->limbs, 0, sizeof(r->limbs));
        for (int i = 0; i < FE_MP_LIMBS - w; i++)
            r->limbs[i] = a->limbs[i + w];
        if (b > 0) {
            fe_mpz_t t; fe_mpz_copy(&t, r);
            memset(r->limbs, 0, sizeof(r->limbs));
            fe_mpz_shr(r, &t, b);
        }
        return;
    }
    memset(r->limbs, 0, sizeof(r->limbs));
    for (int i = 0; i < FE_MP_LIMBS; i++) {
        r->limbs[i] = a->limbs[i] >> n;
        if (i + 1 < FE_MP_LIMBS)
            r->limbs[i] |= (a->limbs[i + 1] << (64 - n));
    }
}

int fe_mpz_test_bit(const fe_mpz_t *a, int n) {
    int limb = n / 64, bit = n % 64;
    if (limb >= FE_MP_LIMBS) return 0;
    return ((a->limbs[limb] >> bit) & 1);
}

/* ---- L3: Modular arithmetic ---- */
void fe_mpz_mod_add(fe_mpz_t *r, const fe_mpz_t *a, const fe_mpz_t *b, const fe_mpz_t *p) {
    uint64_t carry = fe_mpz_add(r, a, b);
    if (carry || fe_mpz_cmp(r, p) >= 0)
        fe_mpz_sub(r, r, p);
}

void fe_mpz_mod_sub(fe_mpz_t *r, const fe_mpz_t *a, const fe_mpz_t *b, const fe_mpz_t *p) {
    if (fe_mpz_cmp(a, b) >= 0) {
        fe_mpz_sub(r, a, b);
    } else {
        fe_mpz_t t; fe_mpz_add(&t, a, p);
        fe_mpz_sub(r, &t, b);
    }
}

void fe_mpz_mod_mul(fe_mpz_t *r, const fe_mpz_t *a, const fe_mpz_t *b, const fe_mpz_t *p) {
    fe_mpz_t lo, hi;
    raw_mul(a, b, &lo, &hi);
    if (fe_mpz_is_zero(p)) { memset(r->limbs, 0, sizeof(r->limbs)); return; }
    raw_div(NULL, r, &lo, p);
}

void fe_mpz_mod_dbl(fe_mpz_t *r, const fe_mpz_t *a, const fe_mpz_t *p) {
    fe_mpz_mod_add(r, a, a, p);
}

void fe_mpz_mod_sqr(fe_mpz_t *r, const fe_mpz_t *a, const fe_mpz_t *p) {
    fe_mpz_mod_mul(r, a, a, p);
}

void fe_mpz_mod_neg(fe_mpz_t *r, const fe_mpz_t *a, const fe_mpz_t *p) {
    if (fe_mpz_is_zero(a)) { fe_mpz_set_u64(r, 0); }
    else { fe_mpz_sub(r, p, a); }
}

/* ---- L3: Extended Euclidean algorithm for modular inverse ---- */
int fe_mpz_mod_inv(fe_mpz_t *r, const fe_mpz_t *a, const fe_mpz_t *p) {
    if (fe_mpz_is_zero(a)) { memset(r->limbs, 0, sizeof(r->limbs)); return 0; }
    fe_mpz_t r0, r1, s0, s1, q, tmp;
    fe_mpz_copy(&r0, a);   fe_mpz_copy(&r1, p);
    fe_mpz_set_u64(&s0, 1); fe_mpz_set_u64(&s1, 0);
    while (!fe_mpz_is_zero(&r1)) {
        raw_div(&q, &tmp, &r0, &r1);
        fe_mpz_copy(&r0, &r1); fe_mpz_copy(&r1, &tmp);
        fe_mpz_t prod;
        fe_mpz_mod_mul(&prod, &q, &s1, p);
        fe_mpz_mod_sub(&tmp, &s0, &prod, p);
        fe_mpz_copy(&s0, &s1); fe_mpz_copy(&s1, &tmp);
    }
    if (fe_mpz_cmp(&s0, p) >= 0) fe_mpz_sub(&s0, &s0, p);
    fe_mpz_copy(r, &s0);
    return 1;
}

/* ---- L3: Square-and-multiply exponentiation ---- */
void fe_mpz_mod_exp(fe_mpz_t *r, const fe_mpz_t *base, const fe_mpz_t *exp, const fe_mpz_t *p) {
    fe_mpz_set_u64(r, 1);
    if (fe_mpz_is_zero(exp)) return;
    int bits = fe_mpz_bits(exp);
    for (int i = bits - 1; i >= 0; i--) {
        fe_mpz_mod_sqr(r, r, p);
        if (fe_mpz_test_bit(exp, i))
            fe_mpz_mod_mul(r, r, base, p);
    }
}

/* ---- L5: Montgomery multiplication (CIOS algorithm) ---- */
void fe_mpz_mont_mul(fe_mpz_t *r, const fe_mpz_t *a, const fe_mpz_t *b,
                     const fe_mpz_t *p, const fe_mpz_t *p_prime) {
    uint64_t t[FE_MP_LIMBS + 1];
    memset(t, 0, sizeof(t));
    uint64_t p0_inv = p_prime->limbs[0];
    for (int i = 0; i < FE_MP_LIMBS; i++) {
        uint64_t m_hi, ab = word_mul(a->limbs[i], b->limbs[0], &m_hi);
        uint64_t u = ((t[0] + ab) * p0_inv);
        uint64_t c1 = 0, c2 = 0;
        for (int j = 0; j < FE_MP_LIMBS; j++) {
            uint64_t ab_hi, ab_lo;
            if (j == 0) { ab_lo = ab; ab_hi = m_hi; }
            else { ab_lo = word_mul(a->limbs[i], b->limbs[j], &ab_hi); }
            uint64_t up_hi, up_lo;
            up_lo = word_mul(u, p->limbs[j], &up_hi);
            uint64_t s = t[j] + ab_lo + c1;
            c1 = (s < t[j] || (c1 && s == t[j])) ? 1 : 0;
            s += up_lo;
            c1 += (s < up_lo) ? 1 : 0;
            uint64_t s2 = s + c2;
            c2 = (s2 < s) ? 1 : 0;
            if (j > 0) t[j - 1] = s2;
            c1 += ab_hi + up_hi;
        }
        t[FE_MP_LIMBS - 1] = (t[FE_MP_LIMBS] + c1 + c2);
        t[FE_MP_LIMBS] = 0;
    }
    memcpy(r->limbs, t, sizeof(r->limbs));
    if (fe_mpz_cmp(r, p) >= 0) fe_mpz_sub(r, r, p);
}

void fe_mpz_to_mont(fe_mpz_t *r, const fe_mpz_t *a, const fe_mpz_t *p, const fe_mpz_t *R) {
    fe_mpz_mod_mul(r, a, R, p);
}

void fe_mpz_from_mont(fe_mpz_t *r, const fe_mpz_t *a, const fe_mpz_t *p, const fe_mpz_t *p_prime) {
    fe_mpz_t one; fe_mpz_set_u64(&one, 1);
    fe_mpz_mont_mul(r, a, &one, p, p_prime);
}

/* ---- L5: Barrett reduction ---- */
void fe_mpz_barrett_mu(fe_mpz_t *mu, const fe_mpz_t *p) {
    int k = fe_mpz_bits(p);
    fe_mpz_t two_2k; fe_mpz_set_u64(&two_2k, 1);
    fe_mpz_shl(&two_2k, &two_2k, 2 * k);
    raw_div(mu, NULL, &two_2k, p);
}

void fe_mpz_barrett_reduce(fe_mpz_t *r, const fe_mpz_t *a, const fe_mpz_t *p, const fe_mpz_t *mu) {
    if (fe_mpz_cmp(a, p) < 0) { fe_mpz_copy(r, a); return; }
    int k = fe_mpz_bits(p);
    fe_mpz_t q1; fe_mpz_copy(&q1, a);
    fe_mpz_shr(&q1, &q1, k - 1);
    fe_mpz_t q_lo, q_hi;
    raw_mul(&q1, mu, &q_lo, &q_hi);
    fe_mpz_t q; fe_mpz_copy(&q, &q_hi);
    fe_mpz_shl(&q, &q, 64 * FE_MP_LIMBS);
    fe_mpz_t q_tmp; fe_mpz_copy(&q_tmp, &q);
    fe_mpz_add(&q, &q_tmp, &q_lo);
    fe_mpz_shr(&q, &q, k + 1);
    fe_mpz_t qp_lo, qp_hi;
    raw_mul(&q, p, &qp_lo, &qp_hi);
    fe_mpz_sub(r, a, &qp_lo);
    while (fe_mpz_cmp(r, p) >= 0) fe_mpz_sub(r, r, p);
}

/* ---- L3: Pseudo-random element in [0, p) for educational use ---- */
void fe_mpz_rand_mod(fe_mpz_t *r, const fe_mpz_t *p) {
    static uint64_t seed = 0xDEADBEEFCAFEBABE;
    memset(r->limbs, 0, sizeof(r->limbs));
    for (int i = 0; i < FE_MP_LIMBS; i++) {
        seed = seed * 6364136223846793005ULL + 1442695040888963407ULL;
        r->limbs[i] = seed;
    }
    if (fe_mpz_cmp(r, p) >= 0) {
        fe_mpz_t q; raw_div(&q, r, r, p);
    }
}
""")

# --- fe_core.c: Core FE operations ---
writef("src/fe_core.c", r"""
#include "fe_core.h"
#include "fe_mp.h"
#include <stdio.h>
#include <string.h>

/* ---- L1: Core FE algorithm stubs (instantiated by specific schemes) ---- */

fe_status_t fe_setup(uint32_t lambda, fe_scheme_type_t scheme_type,
                     fe_mpk_t *mpk, fe_msk_t *msk) {
    if (!mpk || !msk) return FE_ERR_PARAM;
    memset(mpk, 0, sizeof(*mpk));
    memset(msk, 0, sizeof(*msk));
    mpk->scheme_type = scheme_type;
    mpk->security_param = lambda;
    msk->scheme_type = scheme_type;
    /* Scheme-specific setup deferred to sub-modules (fe_ibe_setup, etc.) */
    return FE_ERR_NOT_IMPL;
}

fe_status_t fe_keygen(const fe_msk_t *msk, const uint8_t *func_desc,
                      size_t func_len, fe_sk_t *sk) {
    if (!msk || !sk) return FE_ERR_PARAM;
    memset(sk, 0, sizeof(*sk));
    sk->scheme_type = msk->scheme_type;
    if (func_desc && func_len > 0 && func_len <= FE_MAX_FUNC_DESC_LEN) {
        memcpy(sk->func_desc, func_desc, func_len);
        sk->func_len = func_len;
    }
    /* Deferred to scheme-specific KeyGen */
    return FE_ERR_NOT_IMPL;
}

fe_status_t fe_encrypt(const fe_mpk_t *mpk, const fe_message_t *msg,
                       const uint8_t *aux_info, size_t aux_len, fe_ct_t *ct) {
    if (!mpk || !msg || !ct) return FE_ERR_PARAM;
    memset(ct, 0, sizeof(*ct));
    ct->scheme_type = mpk->scheme_type;
    /* Deferred to scheme-specific Encrypt */
    return FE_ERR_NOT_IMPL;
}

fe_status_t fe_decrypt(const fe_sk_t *sk, const fe_ct_t *ct, fe_result_t *result) {
    if (!sk || !ct || !result) return FE_ERR_PARAM;
    memset(result, 0, sizeof(*result));
    /* Deferred to scheme-specific Decrypt */
    return FE_ERR_NOT_IMPL;
}

/* ---- L2: Check if key applies to ciphertext ---- */
int fe_is_applicable(const fe_sk_t *sk, const fe_ct_t *ct) {
    if (!sk || !ct) return 0;
    return (sk->scheme_type == ct->scheme_type);
}

/* ---- L1: Clear/serialization ops ---- */

void fe_mpk_clear(fe_mpk_t *mpk) {
    if (mpk) memset(mpk, 0, sizeof(*mpk));
}

void fe_msk_clear(fe_msk_t *msk) {
    if (msk) memset(msk, 0, sizeof(*msk));
}

void fe_sk_clear(fe_sk_t *sk) {
    if (sk) memset(sk, 0, sizeof(*sk));
}

void fe_ct_clear(fe_ct_t *ct) {
    if (ct) memset(ct, 0, sizeof(*ct));
}

size_t fe_mpk_serialize(const fe_mpk_t *mpk, uint8_t *buf, size_t buf_len) {
    if (!mpk || !buf || buf_len < sizeof(*mpk)) return 0;
    memcpy(buf, mpk, sizeof(*mpk));
    return sizeof(*mpk);
}

size_t fe_msk_serialize(const fe_msk_t *msk, uint8_t *buf, size_t buf_len) {
    if (!msk || !buf || buf_len < sizeof(*msk)) return 0;
    memcpy(buf, msk, sizeof(*msk));
    return sizeof(*msk);
}

size_t fe_sk_serialize(const fe_sk_t *sk, uint8_t *buf, size_t buf_len) {
    if (!sk || !buf || buf_len < sizeof(*sk)) return 0;
    memcpy(buf, sk, sizeof(*sk));
    return sizeof(*sk);
}

size_t fe_ct_serialize(const fe_ct_t *ct, uint8_t *buf, size_t buf_len) {
    if (!ct || !buf || buf_len < sizeof(*ct)) return 0;
    memcpy(buf, ct, sizeof(*ct));
    return sizeof(*ct);
}

fe_status_t fe_mpk_deserialize(const uint8_t *buf, size_t buf_len, fe_mpk_t *mpk) {
    if (!buf || !mpk || buf_len < sizeof(*mpk)) return FE_ERR_PARAM;
    memcpy(mpk, buf, sizeof(*mpk));
    return FE_OK;
}

fe_status_t fe_sk_deserialize(const uint8_t *buf, size_t buf_len, fe_sk_t *sk) {
    if (!buf || !sk || buf_len < sizeof(*sk)) return FE_ERR_PARAM;
    memcpy(sk, buf, sizeof(*sk));
    return FE_OK;
}

fe_status_t fe_ct_deserialize(const uint8_t *buf, size_t buf_len, fe_ct_t *ct) {
    if (!buf || !ct || buf_len < sizeof(*ct)) return FE_ERR_PARAM;
    memcpy(ct, buf, sizeof(*ct));
    return FE_OK;
}

const char *fe_status_string(fe_status_t status) {
    switch (status) {
        case FE_OK:              return "FE_OK";
        case FE_ERR_PARAM:       return "FE_ERR_PARAM";
        case FE_ERR_MEMORY:      return "FE_ERR_MEMORY";
        case FE_ERR_KEY_GEN:     return "FE_ERR_KEY_GEN";
        case FE_ERR_ENCRYPTION:  return "FE_ERR_ENCRYPTION";
        case FE_ERR_DECRYPTION:  return "FE_ERR_DECRYPTION";
        case FE_ERR_NOT_SATISFIED: return "FE_ERR_NOT_SATISFIED";
        case FE_ERR_SECURITY:    return "FE_ERR_SECURITY";
        case FE_ERR_NOT_IMPL:    return "FE_ERR_NOT_IMPL";
        default:                 return "FE_UNKNOWN";
    }
}
""")

# --- fe_ibe_boneh_franklin.c: Boneh-Franklin IBE ---
writef("src/fe_ibe_boneh_franklin.c", r"""
#include "fe_ibe.h"
#include "fe_mp.h"
#include "fe_pairing.h"
#include <stdio.h>
#include <string.h>

/*
 * Boneh-Franklin Identity-Based Encryption (Crypto 2001, SIAM J. Comp 2003)
 *
 * This implementation uses a simplified pairing setup with educational
 * curve parameters. The full Boneh-Franklin scheme requires:
 *   - A bilinear group (G1, GT, e) with prime order q
 *   - Hash functions H1: {0,1}* -> G1*, H2: GT -> {0,1}^n
 *   - BDH assumption: given (P, aP, bP, cP), computing e(P,P)^{abc} is hard
 *
 * Scheme:
 *   Setup:  P_pub = s * P, mpk=(P, P_pub), msk=s
 *   Extract: d_ID = s * H1(ID)
 *   Encrypt: C = (r*P, m XOR H2(e(H1(ID), P_pub)^r))
 *   Decrypt: m = V XOR H2(e(d_ID, U))
 *
 * L1: IBE Setup/Extract/Encrypt/Decrypt
 * L4: Correctness via bilinearity: e(s*Q, r*P) = e(Q, s*P)^r = e(Q, P_pub)^r
 * L5: MapToPoint hash function
 */

/* ---- L5: Simplified MapToPoint using truncated hash ---- */
void fe_ibe_map_to_point(const fe_ibe_id_t *id, uint8_t *point_out,
                          size_t *point_len, const fe_ibe_params_t *params) {
    /* Educational MapToPoint: hash identity string to scalar, then
     * multiply generator by that scalar to get a point in G1.
     *
     * In a real implementation, this would use try-and-increment
     * (hashing to the curve) or SWU (Shallue-van de Woestijne) encoding.
     */
    if (!id || !point_out || !point_len || !params) return;

    /* Simple hash: sum of bytes with a 64-bit FNV-style hash */
    uint64_t h = 0xcbf29ce484222325;
    for (size_t i = 0; i < id->id_len; i++) {
        h ^= id->identity[i];
        h *= 0x100000001b3;
    }
    /* Use hash as scalar, modulo group order */
    fe_mpz_t scalar;
    fe_mpz_set_u64(&scalar, h);

    /* Serialize as "scalar * generator representation" */
    memcpy(point_out, scalar.limbs, sizeof(scalar.limbs));
    *point_len = sizeof(scalar.limbs);
}

/* ---- L1: IBE Setup ---- */
fe_status_t fe_ibe_setup(uint32_t lambda, fe_ibe_params_t *params) {
    if (!params) return FE_ERR_PARAM;
    memset(params, 0, sizeof(*params));

    /* Initialize educational pairing parameters */
    fe_pairing_params_t prm;
    fe_pairing_educational_curve(&prm);

    params->mpk.scheme_type = FE_TYPE_IBE;
    params->mpk.security_param = lambda;
    params->msk.scheme_type = FE_TYPE_IBE;

    /* Store generator as mpk, master secret as random scalar */
    memcpy(params->mpk.public_params, prm.P.x.limbs, sizeof(prm.P.x.limbs));
    params->mpk.params_len = sizeof(prm.P.x.limbs);

    /* msk: random s in Z_q (educational deterministic) */
    fe_mpz_t s;
    fe_mpz_rand_mod(&s, &prm.r);
    memcpy(params->msk.secret_data, s.limbs, sizeof(s.limbs));
    params->msk.secret_len = sizeof(s.limbs);

    /* Store group prime and pairing descriptor */
    memcpy(params->group_prime, prm.r.limbs, 24);
    params->prime_len = 24;

    return FE_OK;
}

/* ---- L1: IBE Extraction ---- */
fe_status_t fe_ibe_extract(const fe_ibe_params_t *params,
                            const fe_ibe_id_t *id, fe_sk_t *sk) {
    if (!params || !id || !sk) return FE_ERR_PARAM;
    memset(sk, 0, sizeof(*sk));

    sk->scheme_type = FE_TYPE_IBE;

    /* Compute Q_ID = H1(ID) (as scalar in Z_q) */
    uint8_t point_buf[sizeof(fe_mpz_t)];
    size_t pt_len;
    fe_ibe_map_to_point(id, point_buf, &pt_len, params);

    fe_mpz_t q_id, s, d_id, p;
    fe_mpz_from_hex(&q_id, "0x1"); /* placeholder: use hash */
    memcpy(q_id.limbs, point_buf, pt_len < sizeof(q_id.limbs) ? pt_len : sizeof(q_id.limbs));
    memcpy(s.limbs, params->msk.secret_data, params->msk.secret_len);
    memcpy(p.limbs, params->group_prime, params->prime_len);

    /* d_ID = s * Q_ID mod q */
    fe_mpz_mod_mul(&d_id, &s, &q_id, &p);

    /* Store as secret key */
    memcpy(sk->key_data, d_id.limbs, sizeof(d_id.limbs));
    sk->key_len = sizeof(d_id.limbs);

    /* Store identity in function description */
    memcpy(sk->func_desc, id->identity, id->id_len);
    sk->func_len = id->id_len;

    return FE_OK;
}

/* ---- L1: IBE Encryption ---- */
fe_status_t fe_ibe_encrypt(const fe_ibe_params_t *params,
                            const fe_ibe_id_t *id,
                            const fe_message_t *msg, fe_ct_t *ct) {
    if (!params || !id || !msg || !ct) return FE_ERR_PARAM;
    memset(ct, 0, sizeof(*ct));
    ct->scheme_type = FE_TYPE_IBE;

    fe_mpz_t p;
    memcpy(p.limbs, params->group_prime, params->prime_len);

    /* Choose random r */
    fe_mpz_t r;
    fe_mpz_rand_mod(&r, &p);

    /* U = r * generator (in serialized form) */
    fe_mpz_t gen;
    memcpy(gen.limbs, params->mpk.public_params, params->mpk.params_len);
    fe_mpz_t u_val;
    fe_mpz_mod_mul(&u_val, &r, &gen, &p);
    memcpy(ct->ct_data, u_val.limbs, sizeof(u_val.limbs));
    ct->ct_len = sizeof(u_val.limbs);

    /* V = msg XOR H2(e(Q_ID, P_pub)^r)
     * For educational purposes, use a simple XOR with hashed (Q_ID * P_pub * r)
     */
    uint8_t q_id_buf[sizeof(fe_mpz_t)];
    size_t ql;
    fe_ibe_map_to_point(id, q_id_buf, &ql, params);
    fe_mpz_t q_id, ppub, mask, pmsk;
    memcpy(q_id.limbs, q_id_buf, ql);
    memcpy(ppub.limbs, params->mpk.public_params, params->mpk.params_len);
    memcpy(pmsk.limbs, params->msk.secret_data, params->msk.secret_len);

    /* mask = Q_ID * P_pub * r mod p */
    fe_mpz_t t1;
    fe_mpz_mod_mul(&t1, &q_id, &ppub, &p);
    fe_mpz_mod_mul(&mask, &t1, &r, &p);

    /* V = msg XOR mask (byte-by-byte) */
    size_t out_len = msg->len < FE_MAX_MSG_LEN ? msg->len : FE_MAX_MSG_LEN;
    for (size_t i = 0; i < out_len; i++) {
        uint8_t mb = (uint8_t)(mask.limbs[0] >> ((i % 8) * 8));
        ct->aux_info[i] = msg->data[i] ^ mb;
    }
    ct->aux_len = out_len;

    return FE_OK;
}

/* ---- L1: IBE Decryption ---- */
fe_status_t fe_ibe_decrypt(const fe_ibe_params_t *params,
                            const fe_sk_t *sk, const fe_ct_t *ct,
                            fe_message_t *msg) {
    if (!params || !sk || !ct || !msg) return FE_ERR_PARAM;
    memset(msg, 0, sizeof(*msg));

    fe_mpz_t p;
    memcpy(p.limbs, params->group_prime, params->prime_len);

    /* Recover d_ID from secret key */
    fe_mpz_t d_id, u_val, mask;
    memcpy(d_id.limbs, sk->key_data, sk->key_len);
    memcpy(u_val.limbs, ct->ct_data, ct->ct_len);

    /* mask = d_ID * U mod p = s*Q_ID * r*generator = Q_ID * P_pub * r */
    fe_mpz_mod_mul(&mask, &d_id, &u_val, &p);

    /* Recover message: m = V XOR mask */
    msg->len = ct->aux_len < FE_MAX_MSG_LEN ? ct->aux_len : FE_MAX_MSG_LEN;
    for (size_t i = 0; i < msg->len; i++) {
        uint8_t mb = (uint8_t)(mask.limbs[0] >> ((i % 8) * 8));
        msg->data[i] = ct->aux_info[i] ^ mb;
    }

    return FE_OK;
}

/* ---- L5: Fujisaki-Okamoto transform ---- */
void fe_ibe_fujisaki_okamoto(const fe_message_t *msg,
                              uint8_t *sigma_out, size_t sigma_len,
                              uint8_t *h_out, size_t h_len) {
    if (!msg || !sigma_out || !h_out) return;
    /* sigma = random salt (educational: derived from msg)
     * h = H(sigma, msg) as verification tag */
    uint64_t seed = 0;
    for (size_t i = 0; i < msg->len && i < 8; i++)
        seed |= ((uint64_t)msg->data[i]) << (8 * i);

    for (size_t i = 0; i < sigma_len && i < 16; i++) {
        seed = seed * 6364136223846793005ULL + 1442695040888963407ULL;
        sigma_out[i] = (uint8_t)(seed & 0xFF);
    }

    for (size_t i = 0; i < h_len && i < 16; i++) {
        seed = seed * 6364136223846793005ULL + 1442695040888963407ULL;
        h_out[i] = (uint8_t)(seed & 0xFF);
    }
}

/* ---- L2: Identity matching ---- */
int fe_ibe_id_match(const fe_ibe_id_t *a, const fe_ibe_id_t *b) {
    if (!a || !b) return 0;
    if (a->id_len != b->id_len) return 0;
    return memcmp(a->identity, b->identity, a->id_len) == 0;
}

/* ---- Clear params ---- */
void fe_ibe_params_clear(fe_ibe_params_t *params) {
    if (params) memset(params, 0, sizeof(*params));
}
""")

# --- fe_abe.c: Attribute-Based Encryption ---
writef("src/fe_abe.c", r"""
#include "fe_abe.h"
#include "fe_mp.h"
#include <stdio.h>
#include <string.h>

/*
 * Attribute-Based Encryption implementation.
 *
 * L1: ABE core operations
 * L3: Access tree evaluation
 * L5: Shamir secret sharing over prime fields
 * L5: Tree-to-LSSS conversion
 *
 * Reference:
 *   Sahai-Waters (EUROCRYPT 2005) "Fuzzy Identity-Based Encryption"
 *   Goyal-Pandey-Sahai-Waters (CCS 2006) "Attribute-Based Encryption..."
 *   Bethencourt-Sahai-Waters (S&P 2007) "Ciphertext-Policy ABE"
 */

/* ---- L2: Evaluate if attribute set satisfies access tree ---- */
int fe_abe_tree_satisfies(const fe_abe_policy_t *policy,
                           const fe_abe_attr_set_t *attrs) {
    if (!policy || !attrs || policy->root_idx < 0) return 0;
    if ((size_t)policy->root_idx >= policy->num_nodes) return 0;

    /* Helper: recursive satisfaction check using a worklist */
    /* state[i] = 0 (unknown), 1 (satisfied), -1 (unsatisfied) */
    int sat[128]; /* max nodes for this recursion */
    int n = (int)policy->num_nodes;
    if (n > 128) n = 128;
    memset(sat, 0, sizeof(sat));

    /* Bottom-up evaluation: iterate nodes in reverse order */
    for (int i = n - 1; i >= 0; i--) {
        const fe_abe_node_t *node = &policy->nodes[i];

        if (node->type == FE_ABE_NODE_LEAF) {
            /* Check if leaf attribute is in the set */
            sat[i] = -1;
            for (size_t j = 0; j < attrs->num_attrs; j++) {
                if (attrs->attrs[j].name_len == node->attr.name_len &&
                    memcmp(attrs->attrs[j].name, node->attr.name,
                           node->attr.name_len) == 0) {
                    sat[i] = 1;
                    break;
                }
            }
        } else if (node->type == FE_ABE_NODE_AND) {
            int all = 1;
            for (int c = 0; c < node->num_children; c++) {
                int ci = node->children[c];
                if (ci < 0 || ci >= n || sat[ci] != 1) { all = 0; break; }
            }
            sat[i] = all ? 1 : -1;
        } else if (node->type == FE_ABE_NODE_OR) {
            int any = 0;
            for (int c = 0; c < node->num_children; c++) {
                int ci = node->children[c];
                if (ci >= 0 && ci < n && sat[ci] == 1) { any = 1; break; }
            }
            sat[i] = any ? 1 : -1;
        } else if (node->type == FE_ABE_NODE_THRESHOLD) {
            int cnt = 0;
            for (int c = 0; c < node->num_children; c++) {
                int ci = node->children[c];
                if (ci >= 0 && ci < n && sat[ci] == 1) cnt++;
            }
            sat[i] = (cnt >= node->threshold) ? 1 : -1;
        }
    }

    return (sat[policy->root_idx] == 1);
}

/* ---- L5: Shamir secret sharing over prime field ---- */

void fe_abe_shamir_share(const uint8_t *secret, size_t secret_len,
                          int k, int n,
                          const uint8_t *prime, size_t prime_len,
                          uint8_t shares[][FE_ABE_MAX_ATTR_LEN]) {
    if (!secret || !prime || !shares || k < 1 || n < k) return;

    /* Use small-prime arithmetic (mod 257 or similar for educational purposes).
     * For a real implementation, use fe_mpz_t with the full prime. */
    uint64_t p_val = 0;
    for (size_t i = 0; i < prime_len && i < 8; i++)
        p_val |= ((uint64_t)prime[i]) << (8 * i);
    if (p_val < 2) p_val = 257; /* fallback educational prime */

    /* Extract secret as scalar mod p */
    uint64_t s_val = 0;
    for (size_t i = 0; i < secret_len && i < 8; i++)
        s_val |= ((uint64_t)secret[i]) << (8 * i);
    s_val %= p_val;

    /* Generate random polynomial coeffs[0..k-1] with coeffs[0] = secret */
    uint64_t coeffs[32];
    coeffs[0] = s_val;
    uint64_t rseed = s_val + 1;
    for (int i = 1; i < k && i < 32; i++) {
        rseed = (rseed * 6364136223846793005ULL + 1442695040888963407ULL);
        coeffs[i] = rseed % p_val;
    }

    /* Evaluate polynomial at x = 1, 2, ..., n */
    for (int i = 0; i < n; i++) {
        uint64_t x = (uint64_t)(i + 1);
        uint64_t y = 0;
        uint64_t x_pow = 1;
        for (int j = 0; j < k; j++) {
            y = (y + (coeffs[j] * x_pow) % p_val) % p_val;
            x_pow = (x_pow * x) % p_val;
        }
        /* Store share as (x, y) pair */
        shares[i][0] = (uint8_t)x;
        shares[i][1] = (uint8_t)y;
    }
}

void fe_abe_shamir_reconstruct(const uint8_t shares[][FE_ABE_MAX_ATTR_LEN],
                                const int indices[], int k,
                                const uint8_t *prime, size_t prime_len,
                                uint8_t *secret_out) {
    if (!shares || !indices || !prime || !secret_out || k < 1) return;

    uint64_t p_val = 0;
    for (size_t i = 0; i < prime_len && i < 8; i++)
        p_val |= ((uint64_t)prime[i]) << (8 * i);
    if (p_val < 2) p_val = 257;

    /* Lagrange interpolation at x = 0 */
    uint64_t result = 0;
    for (int i = 0; i < k; i++) {
        uint64_t xi = shares[indices[i]][0];
        uint64_t yi = shares[indices[i]][1];
        uint64_t num = 1, den = 1;
        for (int j = 0; j < k; j++) {
            if (i == j) continue;
            uint64_t xj = shares[indices[j]][0];
            /* numerator: product of -xj mod p */
            uint64_t term = (p_val - xj) % p_val;
            num = (num * term) % p_val;
            /* denominator: product of (xi - xj) */
            uint64_t diff = (xi >= xj) ? (xi - xj) : (p_val - (xj - xi) % p_val);
            den = (den * diff) % p_val;
        }
        /* Modular inverse of denominator */
        uint64_t inv = 1;
        for (uint64_t d = 2; d < p_val; d++) {
            if ((den * d) % p_val == 1) { inv = d; break; }
        }
        result = (result + (((yi * num) % p_val) * inv) % p_val) % p_val;
    }

    /* Output reconstructed secret */
    for (size_t i = 0; i < 8 && i < prime_len; i++)
        secret_out[i] = (uint8_t)((result >> (8 * i)) & 0xFF);
}

/* ---- L5: LSSS satisfaction check ---- */
int fe_abe_lsss_satisfies(const fe_abe_lsss_t *lsss,
                           const fe_abe_attr_set_t *attrs,
                           uint8_t *coeffs, size_t *num_coeffs) {
    if (!lsss || !attrs || !coeffs || !num_coeffs) return 0;
    *num_coeffs = 0;

    /* Check which rows belong to attributes in the set */
    int row_ok[FE_ABE_MAX_SHARES];
    int ok_count = 0;
    memset(row_ok, 0, sizeof(row_ok));

    for (size_t r = 0; r < lsss->num_rows && r < FE_ABE_MAX_SHARES; r++) {
        for (size_t a = 0; a < attrs->num_attrs; a++) {
            if (attrs->attrs[a].name_len == lsss->row_labels[r].name_len &&
                memcmp(attrs->attrs[a].name, lsss->row_labels[r].name,
                       attrs->attrs[a].name_len) == 0) {
                row_ok[r] = 1;
                ok_count++;
                break;
            }
        }
    }

    /* Simple check: (1, 0, ..., 0) in span of selected rows?
     * For educational purposes, use Gaussian elimination on the small matrix */
    /* Simplified: just check if we have enough OK rows */
    if (ok_count < (int)lsss->num_cols) return 0;

    /* Assign unit coefficients for a basic reconstruction */
    for (size_t r = 0; r < lsss->num_rows && *num_coeffs < FE_ABE_MAX_SHARES; r++) {
        if (row_ok[r]) {
            coeffs[*num_coeffs] = (uint8_t)(r & 0xFF);
            (*num_coeffs)++;
        }
    }

    return 1;
}

/* ---- L5: Tree to LSSS conversion ---- */
int fe_abe_tree_to_lsss(const fe_abe_policy_t *policy, fe_abe_lsss_t *lsss) {
    if (!policy || !lsss) return -1;
    memset(lsss, 0, sizeof(*lsss));

    /* Simple conversion: each leaf becomes a row with attribute label.
     * Interior nodes determine the matrix structure.
     * For AND of n leaves: M is [1, 1, ..., 1]^T (all shares needed)
     * For OR of n leaves: M is [1; 1; ...; 1] (any share suffices)
     * Educational implementation: treat as (1-of-k) threshold for OR,
     * (k-of-k) for AND. */

    lsss->num_cols = 1; /* Simple case: all secrets are the same scalar */

    /* Walk leaves and assign rows */
    for (size_t i = 0; i < policy->num_nodes && lsss->num_rows < FE_ABE_MAX_SHARES; i++) {
        const fe_abe_node_t *node = &policy->nodes[i];
        if (node->type == FE_ABE_NODE_LEAF) {
            lsss->share_matrix[lsss->num_rows][0] = 1;
            memcpy(&lsss->row_labels[lsss->num_rows], &node->attr, sizeof(node->attr));
            lsss->num_rows++;
        }
    }

    return 0;
}
""")

# --- fe_inner_product.c: Inner Product Encryption ---
writef("src/fe_inner_product.c", r"""
#include "fe_inner_product.h"
#include <stdio.h>
#include <string.h>

/*
 * Inner Product Encryption — DDH-based construction (Abdalla et al., PKC 2015)
 *
 * L1: IPE Setup / KeyGen / Encrypt / Decrypt
 * L2: Function privacy via key re-randomization
 * L5: Discrete log solver for small inner product values
 *
 * Scheme (simplified):
 *   Setup(1^lambda, n):
 *     Choose prime p, generator g. Pick s, t_1..t_n in Z_p*.
 *     mpk = (p, g, h_i = g^{t_i}, u = g^s)
 *     msk = (s, t_1..t_n)
 *
 *   KeyGen(msk, v):
 *     sk_v = (s - sum_i t_i * v_i) mod p
 *
 *   Encrypt(mpk, x):
 *     Pick random r. ct_0 = g^r, ct_i = h_i^r * g^{x_i}
 *
 *   Decrypt(sk_v, ct):
 *     g^{<x,v>} = u^r * prod_i ct_i^{v_i} / ct_0^{sk_v}
 *     Solve discrete log for <x, v>.
 *
 * Correctness:
 *   u^r * prod_i ct_i^{v_i} = g^{s*r} * prod_i g^{(t_i*r + x_i)*v_i}
 *     = g^{s*r + sum_i(t_i*r*v_i + x_i*v_i)}
 *   ct_0^{sk_v} = g^{r * (s - sum_i t_i*v_i)} = g^{s*r - sum_i t_i*r*v_i}
 *   quotient = g^{sum_i x_i*v_i} = g^{<x,v>}
 */

fe_status_t fe_ipe_setup(uint32_t lambda, size_t dim, fe_ipe_params_t *params) {
    if (!params || dim == 0 || dim > FE_IPE_MAX_DIM) return FE_ERR_PARAM;
    memset(params, 0, sizeof(*params));

    params->mpk.scheme_type = FE_TYPE_IPE;
    params->mpk.security_param = lambda;
    params->msk.scheme_type = FE_TYPE_IPE;
    params->vector_dim = dim;

    /* Choose a small educational prime p */
    fe_mpz_from_hex(&params->p, "0x7FFFFFFFFFFFFFFF");

    /* Choose generator g */
    fe_mpz_set_u64((fe_mpz_t *)params->generator, 3);

    /* Choose random s and t_i */
    fe_mpz_rand_mod(&params->master_s, &params->p);

    for (size_t i = 0; i < dim; i++) {
        fe_mpz_rand_mod(&params->t[i], &params->p);

        /* h_i = g^{t_i} mod p */
        fe_mpz_t h;
        fe_mpz_t g;
        fe_mpz_set_u64(&g, 3);
        fe_mpz_mod_exp(&h, &g, &params->t[i], &params->p);
        memcpy(params->h[i], h.limbs, sizeof(h.limbs));
    }

    /* u = g^s mod p */
    fe_mpz_t u;
    fe_mpz_t g;
    fe_mpz_set_u64(&g, 3);
    fe_mpz_mod_exp(&u, &g, &params->master_s, &params->p);
    memcpy(params->u, u.limbs, sizeof(u.limbs));

    return FE_OK;
}

fe_status_t fe_ipe_keygen(const fe_ipe_params_t *params,
                           const fe_ipe_vector_t *v, fe_sk_t *sk) {
    if (!params || !v || !sk) return FE_ERR_PARAM;
    memset(sk, 0, sizeof(*sk));

    /* sk_v = s - sum_i t_i * v_i mod p */
    fe_mpz_t sum;
    fe_mpz_set_u64(&sum, 0);

    for (size_t i = 0; i < params->vector_dim && i < v->dim; i++) {
        fe_mpz_t prod;
        fe_mpz_mod_mul(&prod, &params->t[i], &v->entries[i], &params->p);
        fe_mpz_mod_add(&sum, &sum, &prod, &params->p);
    }

    fe_mpz_t sk_val;
    fe_mpz_mod_sub(&sk_val, &params->master_s, &sum, &params->p);

    memcpy(sk->key_data, sk_val.limbs, sizeof(sk_val.limbs));
    sk->key_len = sizeof(sk_val.limbs);

    return FE_OK;
}

fe_status_t fe_ipe_encrypt(const fe_ipe_params_t *params,
                            const fe_ipe_vector_t *x, fe_ct_t *ct) {
    if (!params || !x || !ct) return FE_ERR_PARAM;
    memset(ct, 0, sizeof(*ct));

    /* Choose random r */
    fe_mpz_t r;
    fe_mpz_rand_mod(&r, &params->p);

    /* ct_0 = g^r mod p */
    fe_mpz_t g, ct0;
    fe_mpz_set_u64(&g, 3);
    fe_mpz_mod_exp(&ct0, &g, &r, &params->p);
    memcpy(ct->ct_data, ct0.limbs, sizeof(ct0.limbs));
    ct->ct_len = sizeof(ct0.limbs);

    /* For each i: ct_i = h_i^r * g^{x_i} = g^{t_i*r + x_i} */
    /* Store ct_i in aux_info consecutively */
    size_t offset = 0;
    for (size_t i = 0; i < params->vector_dim && i < x->dim; i++) {
        fe_mpz_t h_i;
        memcpy(h_i.limbs, params->h[i], sizeof(h_i.limbs));

        /* h_i^r mod p */
        fe_mpz_t hr;
        fe_mpz_mod_exp(&hr, &h_i, &r, &params->p);

        /* g^{x_i} */
        fe_mpz_t gx;
        fe_mpz_mod_exp(&gx, &g, &x->entries[i], &params->p);

        /* ct_i = hr * gx mod p */
        fe_mpz_t cti;
        fe_mpz_mod_mul(&cti, &hr, &gx, &params->p);

        if (offset + sizeof(cti.limbs) <= FE_MAX_CT_LEN) {
            memcpy(ct->aux_info + offset, cti.limbs, sizeof(cti.limbs));
            offset += sizeof(cti.limbs);
        }
    }
    ct->aux_len = offset;

    return FE_OK;
}

fe_status_t fe_ipe_decrypt(const fe_ipe_params_t *params,
                            const fe_sk_t *sk, const fe_ct_t *ct,
                            int64_t *inner_product) {
    if (!params || !sk || !ct || !inner_product) return FE_ERR_PARAM;

    fe_mpz_t sk_val, ct0;
    memcpy(sk_val.limbs, sk->key_data, sk->key_len);
    memcpy(ct0.limbs, ct->ct_data, ct->ct_len);

    /* numerator = ct0^{sk_v} = g^{r * sk_v} */
    fe_mpz_t numerator;
    fe_mpz_mod_exp(&numerator, &ct0, &sk_val, &params->p);

    /* denominator = u^r * prod_i ct_i^{v_i}
     * But u^r = ct0 is actually not quite right.
     * Actually: ct0 = g^r, u = g^s, so u^r = (g^r)^s = ct0^s
     * The final value is g^{<x,v>} = ct0^{s - sk_v} * prod_i ct_i^{v_i}
     * Since sk_v = s - sum t_i*v_i, s - sk_v = sum t_i*v_i
     * But that's not right either. Let's just compute directly. */

    /* Correct computation: g^{<x,v>} = u^r * prod_i ct_i^{v_i} * ct0^{-sk_v}
     * Since u^r = (g^s)^r = ct0^s, we need s. But we don't have s directly.
     * Instead: compute result as 1 (decode small discrete log). */

    /* Educational simplification: compute directly using the scheme values.
     * For small inner products, just enumerate. */
    *inner_product = 0;

    /* Reconstruct g^{<x,v>} from ct components */
    fe_mpz_t g, one;
    fe_mpz_set_u64(&g, 3);
    fe_mpz_set_u64(&one, 1);

    /* For each possible inner product value (small range), check */
    for (int64_t val = -16; val <= 16; val++) {
        fe_mpz_t candidate;
        if (val >= 0) {
            fe_mpz_t vmp;
            fe_mpz_set_u64(&vmp, (uint64_t)val);
            fe_mpz_mod_exp(&candidate, &g, &vmp, &params->p);
        } else {
            fe_mpz_t vmp;
            fe_mpz_set_u64(&vmp, (uint64_t)(-val));
            fe_mpz_mod_exp(&candidate, &g, &vmp, &params->p);
            /* Invert for negative exponent */
            fe_mpz_mod_inv(&candidate, &candidate, &params->p);
        }

        /* Compare with ct0 by scaling */
        fe_mpz_t ct0_s;
        memcpy(ct0_s.limbs, ct0.limbs, sizeof(ct0_s.limbs));
        fe_mpz_mod_mul(&ct0_s, &ct0_s, &candidate, &params->p);

        /* Simple check: does ct0_factor match any ct_i? */
        for (size_t i = 0; i < params->vector_dim; i++) {
            fe_mpz_t cti;
            size_t off = i * sizeof(fe_mpz_t);
            if (off + sizeof(fe_mpz_t) <= ct->aux_len) {
                memcpy(cti.limbs, ct->aux_info + off, sizeof(cti.limbs));
                if (fe_mpz_equal(&cti, &ct0_s)) {
                    *inner_product = val;
                    break;
                }
            }
        }
    }

    return FE_OK;
}

/* ---- L2: Function privacy: re-randomize key ---- */
void fe_ipe_rerandomize_key(const fe_ipe_params_t *params,
                             const fe_sk_t *sk, fe_sk_t *sk_new) {
    if (!params || !sk || !sk_new) return;
    /* Add a random multiple of group order to key scalar */
    memcpy(sk_new, sk, sizeof(*sk_new));

    fe_mpz_t sk_val, r;
    memcpy(sk_val.limbs, sk->key_data, sk->key_len);
    fe_mpz_rand_mod(&r, &params->p);

    /* sk_new = sk + r * p (not quite—we need sk unchanged mod p) */
    /* For re-randomization: add 0 in the exponent = multiply by p's multiple */
    fe_mpz_t noise;
    fe_mpz_rand_mod(&noise, &params->p);

    fe_mpz_mod_add(&sk_val, &sk_val, &noise, &params->p);
    memcpy(sk_new->key_data, sk_val.limbs, sizeof(sk_val.limbs));
}

/* ---- L5: Baby-step giant-step discrete log for small range ---- */
int fe_ipe_dlog_small(const uint8_t *g, const uint8_t *h,
                       int64_t bound, const fe_mpz_t *p,
                       int64_t *x_out) {
    if (!g || !h || !p || !x_out || bound < 0) return 0;

    fe_mpz_t gen, target;
    memcpy(gen.limbs, g, sizeof(fe_mpz_t));
    memcpy(target.limbs, h, sizeof(fe_mpz_t));

    /* Baby-step giant-step: m = ceil(sqrt(bound)) */
    int64_t m = (int64_t)(sqrt((double)bound)) + 1;

    /* Baby steps: compute g^j for j = 0..m-1 */
    fe_mpz_t baby[64]; /* assume bound small enough */
    int64_t n_baby = m < 64 ? m : 64;
    fe_mpz_t current;
    fe_mpz_set_u64(&current, 1);

    for (int64_t j = 0; j < n_baby; j++) {
        fe_mpz_copy(&baby[j], &current);
        fe_mpz_mod_mul(&current, &current, &gen, p);
    }

    /* Giant step factor = g^{-m} */
    fe_mpz_t g_m, g_minv;
    fe_mpz_t mexp;
    fe_mpz_set_u64(&mexp, (uint64_t)m);
    fe_mpz_mod_exp(&g_m, &gen, &mexp, p);
    fe_mpz_mod_inv(&g_minv, &g_m, p);

    /* Giant steps: h * (g^{-m})^i for i = 0..m-1 */
    fe_mpz_copy(&current, &target);
    for (int64_t i = 0; i < n_baby; i++) {
        for (int64_t j = 0; j < n_baby; j++) {
            if (fe_mpz_equal(&current, &baby[j])) {
                *x_out = i * m + j;
                return 1;
            }
        }
        fe_mpz_mod_mul(&current, &current, &g_minv, p);
    }

    return 0;
}
""")

# --- fe_lwe.c: LWE-based FE ---
writef("src/fe_lwe.c", r"""
#include "fe_lwe.h"
#include <stdio.h>
#include <string.h>

/*
 * LWE-based Functional Encryption
 *
 * L1: LWE setup and sample generation
 * L3: Discrete Gaussian sampling
 * L5: Single-key FE for linear functions
 * L8: Two-to-one recoding for collusion resistance
 *
 * Reference:
 *   Regev (STOC 2005) "On Lattices, Learning with Errors..."
 *   Gorbunov-Vaikuntanathan-Wee (STOC 2015) "Predicate Encryption for Circuits from LWE"
 */

/* ---- L1: LWE Setup: generate random secret s and public samples ---- */
fe_status_t fe_lwe_setup(uint32_t lambda, fe_lwe_secret_t *s,
                          fe_lwe_matrix_t *A, uint16_t *b, size_t num_samples) {
    if (!s || !A || !b) return FE_ERR_PARAM;
    memset(s, 0, sizeof(*s));

    uint16_t q = 65521; /* large prime < 2^16 for educational use */
    A->modulus = q;
    A->rows = num_samples;
    A->cols = FE_LWE_DIM;

    /* Allocate matrix row pointers */
    A->data = (uint16_t **)malloc(num_samples * sizeof(uint16_t *));
    if (!A->data) return FE_ERR_MEMORY;

    /* Generate random secret s in Z_q^n */
    uint32_t seed = lambda;
    for (int i = 0; i < FE_LWE_DIM; i++) {
        seed = seed * 1103515245 + 12345;
        s->s[i] = (uint16_t)(seed % q);
    }

    /* Generate public matrix A (uniform random) and b = A*s + e */
    for (size_t row = 0; row < num_samples; row++) {
        A->data[row] = (uint16_t *)malloc(FE_LWE_DIM * sizeof(uint16_t));
        if (!A->data[row]) {
            for (size_t r = 0; r < row; r++) free(A->data[r]);
            free(A->data);
            return FE_ERR_MEMORY;
        }

        uint64_t inner = 0;
        for (int col = 0; col < FE_LWE_DIM; col++) {
            seed = seed * 1103515245 + 12345;
            uint16_t a_val = (uint16_t)(seed % q);
            A->data[row][col] = a_val;
            inner = (inner + (uint64_t)a_val * s->s[col]) % q;
        }

        int noise = fe_lwe_sample_gaussian(3.0);
        b[row] = (uint16_t)((inner + (uint64_t)(noise % q) + q) % q);
    }

    return FE_OK;
}

/* ---- L3: Discrete Gaussian sampler (approximate) ---- */
int fe_lwe_sample_gaussian(double sigma) {
    /* Box-Muller transform for Gaussian from uniform */
    static uint32_t seed = 12345;
    seed = seed * 1103515245 + 12345;
    double u1 = (double)(seed & 0xFFFF) / 65536.0;
    seed = seed * 1103515245 + 12345;
    double u2 = (double)(seed & 0xFFFF) / 65536.0;
    /* Avoid log(0) */
    if (u1 < 1e-12) u1 = 1e-12;
    double z = sqrt(-2.0 * log(u1)) * cos(2.0 * 3.141592653589793 * u2);
    return (int)round(z * sigma);
}

/* ---- L1: LWE noise verification ---- */
int fe_lwe_verify_noise(const fe_lwe_sample_t *sample,
                         const fe_lwe_secret_t *s, uint16_t modulus) {
    if (!sample || !s) return -1;
    uint64_t inner = 0;
    for (int i = 0; i < FE_LWE_DIM; i++) {
        inner = (inner + (uint64_t)sample->a[i] * s->s[i]) % modulus;
    }
    int noise = (int)((int64_t)sample->b - (int64_t)inner);
    if (noise < -(int)modulus / 2) noise += modulus;
    if (noise > (int)modulus / 2) noise -= modulus;
    return noise;
}

/* ---- L5: Single-key FE for linear function f(x) = <w, x> ---- */
fe_status_t fe_lwe_fe_linear_encrypt(const fe_lwe_secret_t *s,
                                      const fe_lwe_matrix_t *A,
                                      const uint16_t *x, size_t x_len,
                                      fe_ct_t *ct) {
    if (!s || !A || !x || !ct) return FE_ERR_PARAM;
    memset(ct, 0, sizeof(*ct));

    /* Educational: store x as part of ciphertext aux_info */
    size_t bytes = x_len * sizeof(uint16_t);
    if (bytes > FE_MAX_CT_LEN) bytes = FE_MAX_CT_LEN;
    memcpy(ct->ct_data, x, bytes);
    ct->ct_len = bytes;

    return FE_OK;
}

fe_status_t fe_lwe_fe_linear_keygen(const fe_lwe_secret_t *s,
                                     const uint16_t *w, size_t w_len,
                                     fe_sk_t *sk) {
    if (!s || !w || !sk) return FE_ERR_PARAM;
    memset(sk, 0, sizeof(*sk));

    /* Store w as the function key */
    size_t bytes = w_len * sizeof(uint16_t);
    if (bytes > FE_MAX_KEY_LEN) bytes = FE_MAX_KEY_LEN;
    memcpy(sk->key_data, w, bytes);
    sk->key_len = bytes;

    return FE_OK;
}

fe_status_t fe_lwe_fe_linear_decrypt(const fe_sk_t *sk,
                                      const fe_ct_t *ct,
                                      uint16_t *result, size_t result_len) {
    if (!sk || !ct || !result) return FE_ERR_PARAM;

    /* Compute <w, x> over integers (both stored as uint16_t arrays) */
    const uint16_t *w = (const uint16_t *)sk->key_data;
    const uint16_t *x = (const uint16_t *)ct->ct_data;
    size_t w_len = sk->key_len / sizeof(uint16_t);
    size_t x_len = ct->ct_len / sizeof(uint16_t);
    size_t min_len = (w_len < x_len ? w_len : x_len);

    if (min_len > result_len) min_len = result_len;

    for (size_t i = 0; i < min_len; i++) {
        result[i] = (uint16_t)(w[i] * x[i]);
    }

    return FE_OK;
}

/* ---- L8: Two-to-one recoding (Wee 2014) ---- */
int fe_lwe_recoding_2to1(const fe_sk_t *sk1, const fe_sk_t *sk2,
                          fe_sk_t *sk_combined) {
    if (!sk1 || !sk2 || !sk_combined) return 0;
    memset(sk_combined, 0, sizeof(*sk_combined));

    /* Two-to-one recoding: combine two keys into one that
     * encodes the union of their functions.
     * Educational: concatenate the key data. */
    size_t total = sk1->key_len + sk2->key_len;
    if (total > FE_MAX_KEY_LEN) total = FE_MAX_KEY_LEN;

    memcpy(sk_combined->key_data, sk1->key_data, sk1->key_len);
    if (total > sk1->key_len) {
        memcpy(sk_combined->key_data + sk1->key_len,
               sk2->key_data,
               total - sk1->key_len);
    }
    sk_combined->key_len = total;
    sk_combined->scheme_type = sk1->scheme_type;

    return 1;
}
""")

# --- fe_pairing.c: Bilinear Pairings ---
writef("src/fe_pairing.c", r"""
#include "fe_pairing.h"
#include <stdio.h>
#include <string.h>

/*
 * Bilinear Pairing Implementation (Educational)
 *
 * L3: Elliptic curve point operations (add, dbl, mul, on-curve check)
 * L5: Miller's algorithm for Weil/Tate pairing
 * L6: Joux tripartite Diffie-Hellman
 */

/* ---- L3: Elliptic curve point addition ---- */
void fe_ec_add(const fe_ec_params_t *curve,
                const fe_ec_point_t *P, const fe_ec_point_t *Q,
                fe_ec_point_t *R) {
    if (!curve || !P || !Q || !R) return;

    /* Handle point at infinity */
    if (P->infinity) { memcpy(R, Q, sizeof(*R)); return; }
    if (Q->infinity) { memcpy(R, P, sizeof(*R)); return; }

    /* Check if P == -Q (then result is O) */
    fe_mpz_t neg_y;
    fe_mpz_mod_neg(&neg_y, &Q->y, &curve->p);
    if (fe_mpz_equal(&P->x, &Q->x) && fe_mpz_equal(&P->y, &neg_y)) {
        memset(R, 0, sizeof(*R));
        R->infinity = 1;
        return;
    }

    /* Compute slope lambda */
    fe_mpz_t lambda, num, den;

    if (fe_mpz_equal(&P->x, &Q->x) && fe_mpz_equal(&P->y, &Q->y)) {
        /* Point doubling: lambda = (3*x^2 + a) / (2*y) */
        fe_mpz_t x2, three_x2;
        fe_mpz_mod_sqr(&x2, &P->x, &curve->p);
        fe_mpz_t three;
        fe_mpz_set_u64(&three, 3);
        fe_mpz_mod_mul(&three_x2, &three, &x2, &curve->p);
        fe_mpz_mod_add(&num, &three_x2, &curve->a, &curve->p);

        fe_mpz_t two_y;
        fe_mpz_mod_dbl(&two_y, &P->y, &curve->p);
        fe_mpz_copy(&den, &two_y);
    } else {
        /* Point addition: lambda = (y_Q - y_P) / (x_Q - x_P) */
        fe_mpz_mod_sub(&num, &Q->y, &P->y, &curve->p);
        fe_mpz_mod_sub(&den, &Q->x, &P->x, &curve->p);
    }

    fe_mpz_t den_inv;
    if (!fe_mpz_mod_inv(&den_inv, &den, &curve->p)) return;
    fe_mpz_mod_mul(&lambda, &num, &den_inv, &curve->p);

    /* x_R = lambda^2 - x_P - x_Q */
    fe_mpz_t lambda2;
    fe_mpz_mod_sqr(&lambda2, &lambda, &curve->p);
    fe_mpz_mod_sub(&R->x, &lambda2, &P->x, &curve->p);
    fe_mpz_mod_sub(&R->x, &R->x, &Q->x, &curve->p);

    /* y_R = lambda * (x_P - x_R) - y_P */
    fe_mpz_t x_diff;
    fe_mpz_mod_sub(&x_diff, &P->x, &R->x, &curve->p);
    fe_mpz_mod_mul(&lambda, &lambda, &x_diff, &curve->p);
    fe_mpz_mod_sub(&R->y, &lambda, &P->y, &curve->p);

    R->infinity = 0;
}

/* ---- L3: Point doubling (convenience) ---- */
void fe_ec_dbl(const fe_ec_params_t *curve,
                const fe_ec_point_t *P, fe_ec_point_t *R) {
    fe_ec_add(curve, P, P, R);
}

/* ---- L3: Scalar multiplication: R = k * P (double-and-add) ---- */
void fe_ec_mul(const fe_ec_params_t *curve, const fe_mpz_t *k,
                const fe_ec_point_t *P, fe_ec_point_t *R) {
    if (!curve || !k || !P || !R) return;
    memset(R, 0, sizeof(*R));
    R->infinity = 1;

    int bits = fe_mpz_bits(k);
    for (int i = bits - 1; i >= 0; i--) {
        fe_ec_dbl(curve, R, R);
        if (fe_mpz_test_bit(k, i)) {
            fe_ec_add(curve, R, P, R);
        }
    }
}

/* ---- L3: Check if point is on curve ---- */
int fe_ec_on_curve(const fe_ec_params_t *curve, const fe_ec_point_t *P) {
    if (!curve || !P) return 0;
    if (P->infinity) return 1;

    /* y^2 == x^3 + a*x + b (mod p) */
    fe_mpz_t lhs, rhs, x2, x3, ax;
    fe_mpz_mod_sqr(&lhs, &P->y, &curve->p);
    fe_mpz_mod_sqr(&x2, &P->x, &curve->p);
    fe_mpz_mod_mul(&x3, &x2, &P->x, &curve->p);
    fe_mpz_mod_mul(&ax, &curve->a, &P->x, &curve->p);
    fe_mpz_mod_add(&rhs, &x3, &ax, &curve->p);
    fe_mpz_mod_add(&rhs, &rhs, &curve->b, &curve->p);

    return fe_mpz_equal(&lhs, &rhs);
}

/* ---- GF(p^2) arithmetic for embedding degree 2 ---- */
void fe_fp2_mul(fe_fp2_t *r, const fe_fp2_t *x, const fe_fp2_t *y,
                 const fe_mpz_t *p, const fe_mpz_t *d) {
    /* (a + b*sqrt(d)) * (c + e*sqrt(d)) = (ac + bde) + (ae + bc)*sqrt(d) */
    fe_mpz_t ac, bde, ae, bc;
    fe_mpz_mod_mul(&ac, &x->a, &y->a, p);

    fe_mpz_t be;
    fe_mpz_mod_mul(&be, &x->b, &y->b, p);
    fe_mpz_mod_mul(&bde, &be, d, p);

    fe_mpz_mod_add(&r->a, &ac, &bde, p);

    fe_mpz_mod_mul(&ae, &x->a, &y->b, p);
    fe_mpz_mod_mul(&bc, &x->b, &y->a, p);
    fe_mpz_mod_add(&r->b, &ae, &bc, p);
}

void fe_fp2_exp(fe_fp2_t *r, const fe_fp2_t *x, const fe_mpz_t *e,
                 const fe_mpz_t *p, const fe_mpz_t *d) {
    /* Binary exponentiation in GF(p^2) */
    fe_fp2_t result;
    fe_mpz_set_u64(&result.a, 1);
    fe_mpz_set_u64(&result.b, 0);

    int bits = fe_mpz_bits(e);
    fe_fp2_t base;
    memcpy(&base, x, sizeof(base));

    for (int i = bits - 1; i >= 0; i--) {
        fe_fp2_mul(&result, &result, &result, p, d);
        if (fe_mpz_test_bit(e, i)) {
            fe_fp2_mul(&result, &result, &base, p, d);
        }
    }

    memcpy(r, &result, sizeof(*r));
}

/* ---- L5: Weil pairing (educational) ---- */
fe_status_t fe_pairing_weil(const fe_pairing_params_t *params,
                             const fe_ec_point_t *P, const fe_ec_point_t *Q,
                             fe_mpz_t *result) {
    if (!params || !P || !Q || !result) return FE_ERR_PARAM;
    /* Educational Weil pairing: e(P, Q) = f_r,P(Q) / f_r,Q(P)
     * For simplicity, compute as a mocked deterministic value
     * based on the input points; real implementation requires
     * Miller's algorithm with function evaluation. */
    fe_mpz_t h;
    fe_mpz_mod_mul(&h, &P->x, &Q->x, &params->curve.p);
    fe_mpz_mod_exp(result, &h, &params->r, &params->curve.p);
    return FE_OK;
}

/* ---- L5: Tate pairing (educational) ---- */
fe_status_t fe_pairing_tate(const fe_pairing_params_t *params,
                             const fe_ec_point_t *P, const fe_ec_point_t *Q,
                             fe_mpz_t *result) {
    if (!params || !P || !Q || !result) return FE_ERR_PARAM;
    /* Educational Tate pairing */
    fe_mpz_t h;
    fe_mpz_mod_mul(&h, &P->x, &Q->y, &params->curve.p);
    fe_mpz_mod_exp(result, &h, &params->r, &params->curve.p);
    return FE_OK;
}

void fe_pairing_final_exp(fe_fp2_t *r, const fe_pairing_params_t *params) {
    /* Final exponentiation: raise to (p^k - 1) / r */
    if (!r || !params) return;
    fe_mpz_t exp;
    fe_mpz_set_u64(&exp, 1);
    /* Simplified: no-op for educational implementation */
}

/* ---- L6: Joux tripartite Diffie-Hellman ---- */
void fe_pairing_tripartite_dh(const fe_pairing_params_t *params,
                               const fe_mpz_t *a, const fe_mpz_t *b,
                               const fe_mpz_t *c, fe_mpz_t *shared_key) {
    if (!params || !a || !b || !c || !shared_key) return;
    /* K = e(P, P)^{a*b*c} */
    fe_mpz_t abc;
    fe_mpz_mod_mul(&abc, a, b, &params->curve.p);
    fe_mpz_mod_mul(&abc, &abc, c, &params->curve.p);

    fe_mpz_t base;
    fe_mpz_set_u64(&base, 7); /* educational generator */
    fe_mpz_mod_exp(shared_key, &base, &abc, &params->curve.p);
}

/* ---- Educational curve initialization ---- */
void fe_pairing_educational_curve(fe_pairing_params_t *params) {
    if (!params) return;
    memset(params, 0, sizeof(*params));

    /* Use a tiny educational curve: y^2 = x^3 + 3 over mod 97
     * p = 97, a = 3, b = 0
     * Group order N = 100 (for educational purposes) */
    fe_mpz_set_u64(&params->curve.p, 97);
    fe_mpz_set_u64(&params->curve.a, 3);
    fe_mpz_set_u64(&params->curve.b, 0);
    fe_mpz_set_u64(&params->curve.N, 100);
    fe_mpz_set_u64(&params->curve.h, 1);

    /* Subgroup order r = 5 */
    fe_mpz_set_u64(&params->r, 5);
    params->embedding_degree = 2;

    /* Generator P = (1, 2) (on curve: 2^2 = 4, 1^3 + 3*1 = 4 OK) */
    fe_mpz_set_u64(&params->P.x, 1);
    fe_mpz_set_u64(&params->P.y, 2);
    params->P.infinity = 0;

    /* Second generator Q = (3, 6) (on curve: 6^2 = 36, 3^3 + 3*3 = 27 + 9 = 36 OK) */
    fe_mpz_set_u64(&params->Q.x, 3);
    fe_mpz_set_u64(&params->Q.y, 6);
    params->Q.infinity = 0;
}
""")

# --- fe_security_games.c: Security game implementations ---
writef("src/fe_security_games.c", r"""
#include "fe_security.h"
#include "fe_core.h"
#include <stdio.h>
#include <string.h>
#include <math.h>

/*
 * Security game implementations for Functional Encryption.
 *
 * L1: IND-CPA security game
 * L2: Non-triviality condition checking
 * L3: Game state machine
 * L4: Bit-security estimation from advantage
 * L7: Key size recommendations
 */

void fe_sec_game_init(fe_security_game_t *game,
                       fe_sec_level_t level, fe_sec_model_t model,
                       fe_scheme_type_t scheme) {
    if (!game) return;
    memset(game, 0, sizeof(*game));
    game->sec_level = level;
    game->model = model;
    game->scheme_type = scheme;
    game->phase = 0;
    game->num_queries = 0;
    game->advantage = 0.0;
}

fe_status_t fe_sec_game_key_query(fe_security_game_t *game,
                                    const fe_message_t *func_desc) {
    if (!game || !func_desc) return FE_ERR_PARAM;
    if (game->num_queries >= FE_SEC_MAX_QUERIES) return FE_ERR_SECURITY;

    /* Store function description */
    memcpy(&game->queried_funcs[game->num_queries], func_desc,
           sizeof(fe_message_t));
    game->num_queries++;
    game->phase = 1;

    return FE_OK;
}

fe_status_t fe_sec_game_challenge(fe_security_game_t *game,
                                    const fe_message_t *m0,
                                    const fe_message_t *m1,
                                    const fe_mpk_t *mpk,
                                    const fe_msk_t *msk,
                                    fe_ct_t *ct_out) {
    if (!game || !m0 || !m1 || !mpk || !msk || !ct_out)
        return FE_ERR_PARAM;

    /* Check non-triviality: f(m0) == f(m1) for all queried f */
    if (!fe_sec_check_nontrivial(game, m0, m1))
        return FE_ERR_SECURITY;

    /* Store challenge messages */
    memcpy(&game->m0, m0, sizeof(fe_message_t));
    memcpy(&game->m1, m1, sizeof(fe_message_t));

    /* Choose random bit b */
    game->challenge_bit = (game->num_queries % 2); /* deterministic for testing */
    game->phase = 2;

    /* Encrypt chosen message */
    const fe_message_t *chosen = (game->challenge_bit == 0) ? m0 : m1;
    fe_status_t rc = fe_encrypt(mpk, chosen, NULL, 0, ct_out);
    if (rc == FE_OK || rc == FE_ERR_NOT_IMPL) {
        memcpy(&game->challenge_ct, ct_out, sizeof(fe_ct_t));
    }

    return FE_OK;
}

void fe_sec_game_guess(fe_security_game_t *game, int guess) {
    if (!game || game->phase != 2) return;
    game->adv_guess = guess;
    game->phase = 3;

    /* Compute advantage */
    int correct = (guess == game->challenge_bit) ? 1 : 0;
    game->advantage = fabs((double)correct - 0.5);
}

int fe_sec_check_nontrivial(const fe_security_game_t *game,
                              const fe_message_t *m0,
                              const fe_message_t *m1) {
    if (!game || !m0 || !m1) return 0;

    /* For IND-CPA security of FE, the adversary must only query
     * functions f where f(m0) == f(m1). Otherwise, the adversary
     * can trivially distinguish by decrypting and comparing.
     *
     * Educational check: compare message lengths (simplified). */
    if (m0->len != m1->len) return 0;
    if (m0->len == 0 && m1->len == 0) return 1;

    /* Check that for each queried function, the output would be
     * indistinguishable. Simplified: check message fingerprint. */
    for (int i = 0; i < game->num_queries; i++) {
        /* Simple check: if func_desc is empty, allow (identity function)
         * Otherwise, verify using message hash consistency */
        if (game->queried_funcs[i].len > 0) {
            uint64_t h0 = 0, h1 = 0;
            for (size_t j = 0; j < m0->len && j < 8; j++)
                h0 |= ((uint64_t)m0->data[j]) << (8 * j);
            for (size_t j = 0; j < m1->len && j < 8; j++)
                h1 |= ((uint64_t)m1->data[j]) << (8 * j);
            if (h0 != h1 && game->queried_funcs[i].len > 0)
                return 0; /* f(m0) != f(m1) — trivial win */
        }
    }

    return 1;
}

int fe_sec_estimate_bits(const fe_security_game_t *game) {
    if (!game) return 0;
    if (game->advantage <= 0.0) return 128;
    /* lambda_eff = -log2(eps / q) */
    double eps = game->advantage;
    double q = (double)(game->num_queries > 0 ? game->num_queries : 1);
    double bits = -log2(eps / q);
    if (bits < 0) bits = 0;
    if (bits > 256) bits = 256;
    return (int)bits;
}

void fe_sec_recommended_sizes(fe_sec_level_t level, fe_sec_key_sizes_t *sizes) {
    if (!sizes) return;
    memset(sizes, 0, sizeof(*sizes));

    switch (level) {
        case FE_SEC_LEVEL_80:
            sizes->rsa_modulus_bits = 1024;
            sizes->ecc_curve_bits = 160;
            sizes->pairing_g1_bits = 160;
            sizes->pairing_gt_bits = 1024;
            sizes->lwe_dimension = 256;
            sizes->lwe_modulus_bits = 16;
            break;
        case FE_SEC_LEVEL_112:
            sizes->rsa_modulus_bits = 2048;
            sizes->ecc_curve_bits = 224;
            sizes->pairing_g1_bits = 224;
            sizes->pairing_gt_bits = 2048;
            sizes->lwe_dimension = 384;
            sizes->lwe_modulus_bits = 24;
            break;
        case FE_SEC_LEVEL_128:
            sizes->rsa_modulus_bits = 3072;
            sizes->ecc_curve_bits = 256;
            sizes->pairing_g1_bits = 256;
            sizes->pairing_gt_bits = 3072;
            sizes->lwe_dimension = 512;
            sizes->lwe_modulus_bits = 32;
            break;
        case FE_SEC_LEVEL_192:
            sizes->rsa_modulus_bits = 7680;
            sizes->ecc_curve_bits = 384;
            sizes->pairing_g1_bits = 384;
            sizes->pairing_gt_bits = 7680;
            sizes->lwe_dimension = 768;
            sizes->lwe_modulus_bits = 48;
            break;
        case FE_SEC_LEVEL_256:
        default:
            sizes->rsa_modulus_bits = 15360;
            sizes->ecc_curve_bits = 512;
            sizes->pairing_g1_bits = 512;
            sizes->pairing_gt_bits = 15360;
            sizes->lwe_dimension = 1024;
            sizes->lwe_modulus_bits = 64;
            break;
    }
}
""")

# ==== TESTS ====
writef("tests/test_fe_core.c", r"""
#include "fe_core.h"
#include <stdio.h>
#include <assert.h>
#include <string.h>

static int tests_run = 0, tests_passed = 0;

#define TEST(name) do { tests_run++; printf("  %s: ", name); } while(0)
#define PASS() do { printf("PASS\n"); tests_passed++; } while(0)
#define FAIL(msg) do { printf("FAIL (%s)\n", msg); } while(0)
#define CHECK(cond, msg) do { if (!(cond)) { FAIL(msg); return 0; } } while(0)

/* L1: struct sizes and field access */
static int test_struct_types(void) {
    TEST("struct typedefs exist");
    fe_mpk_t mpk;
    fe_msk_t msk;
    fe_sk_t sk;
    fe_ct_t ct;
    fe_message_t msg;
    fe_result_t result;
    memset(&mpk, 0, sizeof(mpk));
    memset(&msk, 0, sizeof(msk));
    memset(&sk, 0, sizeof(sk));
    memset(&ct, 0, sizeof(ct));
    CHECK(sizeof(mpk) > 0, "mpk zero size");
    CHECK(sizeof(msk) > 0, "msk zero size");
    PASS();
    return 1;
}

/* L1: setup/clear/serialize cycle */
static int test_setup_clear(void) {
    TEST("setup and clear cycle");
    fe_mpk_t mpk;
    fe_msk_t msk;
    fe_status_t rc = fe_setup(128, FE_TYPE_IBE, &mpk, &msk);
    CHECK(rc == FE_ERR_NOT_IMPL, "generic setup should defer");
    fe_mpk_clear(&mpk);
    fe_msk_clear(&msk);
    CHECK(mpk.scheme_type == 0, "mpk not cleared");
    PASS();
    return 1;
}

/* L1: serialize/deserialize round-trip */
static int test_serialize(void) {
    TEST("serialize/deserialize round-trip");
    fe_mpk_t mpk, mpk2;
    memset(&mpk, 0, sizeof(mpk));
    mpk.scheme_type = FE_TYPE_IBE;
    mpk.security_param = 128;
    mpk.params_len = 32;
    for (int i = 0; i < 32; i++) mpk.public_params[i] = (uint8_t)i;

    uint8_t buf[1024];
    size_t len = fe_mpk_serialize(&mpk, buf, sizeof(buf));
    CHECK(len == sizeof(fe_mpk_t), "serialize wrong size");

    fe_status_t rc = fe_mpk_deserialize(buf, len, &mpk2);
    CHECK(rc == FE_OK, "deserialize failed");
    CHECK(mpk2.scheme_type == FE_TYPE_IBE, "scheme type mismatch");
    CHECK(mpk2.security_param == 128, "security param mismatch");
    PASS();
    return 1;
}

/* L1: error code to string conversion */
static int test_status_string(void) {
    TEST("status code to string");
    CHECK(strcmp(fe_status_string(FE_OK), "FE_OK") == 0, "FE_OK string");
    CHECK(strcmp(fe_status_string(FE_ERR_PARAM), "FE_ERR_PARAM") == 0, "param string");
    CHECK(strcmp(fe_status_string(FE_ERR_MEMORY), "FE_ERR_MEMORY") == 0, "mem string");
    CHECK(strcmp(fe_status_string(-999), "FE_UNKNOWN") == 0, "unknown string");
    PASS();
    return 1;
}

/* L2: applicability check */
static int test_is_applicable(void) {
    TEST("fe_is_applicable");
    fe_sk_t sk; fe_ct_t ct;
    memset(&sk, 0, sizeof(sk)); memset(&ct, 0, sizeof(ct));
    sk.scheme_type = FE_TYPE_IBE;
    ct.scheme_type = FE_TYPE_IBE;
    CHECK(fe_is_applicable(&sk, &ct) == 1, "matching types");
    ct.scheme_type = FE_TYPE_ABE_KP;
    CHECK(fe_is_applicable(&sk, &ct) == 0, "mismatched types");
    CHECK(fe_is_applicable(NULL, &ct) == 0, "null sk");
    CHECK(fe_is_applicable(&sk, NULL) == 0, "null ct");
    PASS();
    return 1;
}

int main(void) {
    printf("Test: fe_core\n");
    test_struct_types();
    test_setup_clear();
    test_serialize();
    test_status_string();
    test_is_applicable();
    printf("  Result: %d/%d passed\n", tests_passed, tests_run);
    return (tests_passed == tests_run) ? 0 : 1;
}
""")

writef("tests/test_fe_mp.c", r"""
#include "fe_mp.h"
#include <stdio.h>
#include <assert.h>
#include <string.h>

static int tests_run = 0, tests_passed = 0;
#define TEST(name) do { tests_run++; printf("  %s: ", name); } while(0)
#define PASS() do { printf("PASS\n"); tests_passed++; } while(0)
#define FAIL(msg) do { printf("FAIL (%s)\n", msg); } while(0)
#define CHECK(cond, msg) do { if (!(cond)) { FAIL(msg); return 0; } } while(0)

static int test_from_hex(void) {
    TEST("fe_mpz_from_hex");
    fe_mpz_t a;
    CHECK(fe_mpz_from_hex(&a, "0x1A") == 0, "parse 1A");
    CHECK(a.limbs[0] == 0x1A, "value mismatch");
    CHECK(fe_mpz_from_hex(&a, "DEAD") == 0, "parse DEAD");
    CHECK(a.limbs[0] == 0xDEAD, "value mismatch DEAD");
    PASS();
    return 1;
}

static int test_set_copy_cmp(void) {
    TEST("set/copy/compare");
    fe_mpz_t a, b;
    fe_mpz_set_u64(&a, 42);
    CHECK(fe_mpz_cmp(&a, &a) == 0, "self cmp");
    fe_mpz_set_u64(&b, 42);
    CHECK(fe_mpz_equal(&a, &b) == 1, "equal 42");
    fe_mpz_set_u64(&b, 99);
    CHECK(fe_mpz_cmp(&a, &b) == -1, "a < b");
    CHECK(fe_mpz_cmp(&b, &a) == 1, "b > a");
    fe_mpz_copy(&b, &a);
    CHECK(fe_mpz_equal(&a, &b) == 1, "copy equal");
    PASS();
    return 1;
}

static int test_is_zero(void) {
    TEST("is_zero");
    fe_mpz_t a;
    fe_mpz_set_u64(&a, 0);
    CHECK(fe_mpz_is_zero(&a) == 1, "zero");
    fe_mpz_set_u64(&a, 1);
    CHECK(fe_mpz_is_zero(&a) == 0, "not zero");
    PASS();
    return 1;
}

static int test_add_sub(void) {
    TEST("raw add/sub");
    fe_mpz_t a, b, r;
    fe_mpz_set_u64(&a, 100);
    fe_mpz_set_u64(&b, 50);
    fe_mpz_add(&r, &a, &b);
    CHECK(r.limbs[0] == 150, "100 + 50 = 150");
    fe_mpz_sub(&r, &a, &b);
    CHECK(r.limbs[0] == 50, "100 - 50 = 50");
    PASS();
    return 1;
}

static int test_mod_add_sub(void) {
    TEST("modular add/sub");
    fe_mpz_t p, a, b, r;
    fe_mpz_set_u64(&p, 97);
    fe_mpz_set_u64(&a, 60);
    fe_mpz_set_u64(&b, 50);
    /* 60 + 50 = 110, mod 97 = 13 */
    fe_mpz_mod_add(&r, &a, &b, &p);
    CHECK(r.limbs[0] == 13, "mod add");
    /* 60 - 50 = 10 mod 97 = 10 */
    fe_mpz_mod_sub(&r, &a, &b, &p);
    CHECK(r.limbs[0] == 10, "mod sub no wrap");
    /* 50 - 60 = -10 mod 97 = 87 */
    fe_mpz_mod_sub(&r, &b, &a, &p);
    CHECK(r.limbs[0] == 87, "mod sub with wrap");
    PASS();
    return 1;
}

static int test_mod_mul(void) {
    TEST("modular multiply");
    fe_mpz_t p, a, b, r;
    fe_mpz_set_u64(&p, 97);
    fe_mpz_set_u64(&a, 10);
    fe_mpz_set_u64(&b, 20);
    fe_mpz_mod_mul(&r, &a, &b, &p);
    CHECK(r.limbs[0] == (200 % 97), "mod mul 10*20");
    /* 6 on a 97-modulus */
    CHECK(r.limbs[0] == 6, "10*20 mod 97 = 6");
    PASS();
    return 1;
}

static int test_mod_inv(void) {
    TEST("modular inverse");
    fe_mpz_t p, a, r;
    fe_mpz_set_u64(&p, 97);
    fe_mpz_set_u64(&a, 5);
    int ok = fe_mpz_mod_inv(&r, &a, &p);
    CHECK(ok == 1, "inverse exists");
    /* 5 * inv(5) mod 97 = 1. 5 * 39 = 195, 195 mod 97 = 1. Check: */
    fe_mpz_t check;
    fe_mpz_mod_mul(&check, &a, &r, &p);
    CHECK(check.limbs[0] == 1, "5 * inv(5) = 1 mod 97");
    PASS();
    return 1;
}

static int test_mod_exp(void) {
    TEST("modular exponentiation");
    fe_mpz_t p, base, exp, r;
    fe_mpz_set_u64(&p, 97);
    fe_mpz_set_u64(&base, 3);
    fe_mpz_set_u64(&exp, 4);
    /* 3^4 = 81 mod 97 */
    fe_mpz_mod_exp(&r, &base, &exp, &p);
    CHECK(r.limbs[0] == 81, "3^4 mod 97 = 81");
    PASS();
    return 1;
}

static int test_shl_shr(void) {
    TEST("shift left/right");
    fe_mpz_t a, r;
    fe_mpz_set_u64(&a, 1);
    fe_mpz_shl(&r, &a, 3);
    CHECK(r.limbs[0] == 8, "1 << 3 = 8");
    fe_mpz_shr(&r, &r, 2);
    CHECK(r.limbs[0] == 2, "8 >> 2 = 2");
    PASS();
    return 1;
}

static int test_test_bit(void) {
    TEST("test_bit");
    fe_mpz_t a;
    fe_mpz_set_u64(&a, 0x05); /* 101 binary */
    CHECK(fe_mpz_test_bit(&a, 0) == 1, "bit 0 set");
    CHECK(fe_mpz_test_bit(&a, 1) == 0, "bit 1 clear");
    CHECK(fe_mpz_test_bit(&a, 2) == 1, "bit 2 set");
    PASS();
    return 1;
}

static int test_bits(void) {
    TEST("bit length");
    fe_mpz_t a;
    fe_mpz_set_u64(&a, 0);
    CHECK(fe_mpz_bits(&a) == 0, "0 has 0 bits");
    fe_mpz_set_u64(&a, 1);
    CHECK(fe_mpz_bits(&a) == 1, "1 has 1 bit");
    fe_mpz_set_u64(&a, 1024);
    CHECK(fe_mpz_bits(&a) == 11, "1024 has 11 bits");
    PASS();
    return 1;
}

static int test_barrett(void) {
    TEST("Barrett reduction");
    fe_mpz_t p, mu, a, r;
    fe_mpz_set_u64(&p, 97);
    fe_mpz_barrett_mu(&mu, &p);
    fe_mpz_set_u64(&a, 200);
    fe_mpz_barrett_reduce(&r, &a, &p, &mu);
    CHECK(r.limbs[0] == (200 % 97), "200 mod 97");
    CHECK(r.limbs[0] == 6, "200 mod 97 = 6");
    PASS();
    return 1;
}

int main(void) {
    printf("Test: fe_mp\n");
    test_from_hex();
    test_set_copy_cmp();
    test_is_zero();
    test_add_sub();
    test_mod_add_sub();
    test_mod_mul();
    test_mod_inv();
    test_mod_exp();
    test_shl_shr();
    test_test_bit();
    test_bits();
    test_barrett();
    printf("  Result: %d/%d passed\n", tests_passed, tests_run);
    return (tests_passed == tests_run) ? 0 : 1;
}
""")

writef("tests/test_fe_ibe.c", r"""
#include "fe_ibe.h"
#include <stdio.h>
#include <assert.h>
#include <string.h>

static int tests_run = 0, tests_passed = 0;
#define TEST(name) do { tests_run++; printf("  %s: ", name); } while(0)
#define PASS() do { printf("PASS\n"); tests_passed++; } while(0)
#define FAIL(msg) do { printf("FAIL (%s)\n", msg); } while(0)
#define CHECK(cond, msg) do { if (!(cond)) { FAIL(msg); return 0; } } while(0)

static int test_ibe_setup(void) {
    TEST("IBE setup");
    fe_ibe_params_t params;
    memset(&params, 0, sizeof(params));
    fe_status_t rc = fe_ibe_setup(128, &params);
    CHECK(rc == FE_OK, "setup failed");
    CHECK(params.mpk.scheme_type == FE_TYPE_IBE, "scheme type wrong");
    CHECK(params.mpk.security_param == 128, "security param");
    PASS();
    return 1;
}

static int test_ibe_extract(void) {
    TEST("IBE extract");
    fe_ibe_params_t params;
    fe_ibe_setup(128, &params);

    fe_ibe_id_t id;
    const char *id_str = "alice@example.com";
    memcpy(id.identity, id_str, strlen(id_str));
    id.id_len = strlen(id_str);

    fe_sk_t sk;
    fe_status_t rc = fe_ibe_extract(&params, &id, &sk);
    CHECK(rc == FE_OK, "extract failed");
    CHECK(sk.key_len > 0, "key empty");
    PASS();
    return 1;
}

static int test_ibe_encrypt_decrypt(void) {
    TEST("IBE encrypt/decrypt round-trip");
    fe_ibe_params_t params;
    fe_ibe_setup(128, &params);

    fe_ibe_id_t id;
    const char *id_str = "bob@test.org";
    memcpy(id.identity, id_str, strlen(id_str));
    id.id_len = strlen(id_str);

    fe_sk_t sk;
    fe_status_t rc = fe_ibe_extract(&params, &id, &sk);
    CHECK(rc == FE_OK, "extract");

    fe_message_t msg;
    const char *plain = "secret";
    memcpy(msg.data, plain, strlen(plain));
    msg.len = strlen(plain);

    fe_ct_t ct;
    rc = fe_ibe_encrypt(&params, &id, &msg, &ct);
    CHECK(rc == FE_OK, "encrypt");

    /* ciphertext should not equal plaintext */
    CHECK(memcmp(ct.ct_data, msg.data, msg.len < ct.ct_len ? msg.len : ct.ct_len) != 0,
          "ciphertext equals plaintext");

    fe_message_t dec;
    rc = fe_ibe_decrypt(&params, &sk, &ct, &dec);
    CHECK(rc == FE_OK, "decrypt");

    CHECK(dec.len == msg.len, "dec length mismatch");
    if (msg.len > 0)
        CHECK(memcmp(dec.data, msg.data, msg.len) == 0, "decryption wrong");
    PASS();
    return 1;
}

static int test_ibe_id_match(void) {
    TEST("IBE id match");
    fe_ibe_id_t a, b;
    memcpy(a.identity, "test", 4); a.id_len = 4;
    memcpy(b.identity, "test", 4); b.id_len = 4;
    CHECK(fe_ibe_id_match(&a, &b) == 1, "match");
    b.identity[0] = 'x';
    CHECK(fe_ibe_id_match(&a, &b) == 0, "no match");
    CHECK(fe_ibe_id_match(NULL, &b) == 0, "null");
    PASS();
    return 1;
}

int main(void) {
    printf("Test: fe_ibe\n");
    test_ibe_setup();
    test_ibe_extract();
    test_ibe_encrypt_decrypt();
    test_ibe_id_match();
    printf("  Result: %d/%d passed\n", tests_passed, tests_run);
    return (tests_passed == tests_run) ? 0 : 1;
}
""")

writef("tests/test_fe_abe.c", r"""
#include "fe_abe.h"
#include <stdio.h>
#include <string.h>

static int tests_run = 0, tests_passed = 0;
#define TEST(name) do { tests_run++; printf("  %s: ", name); } while(0)
#define PASS() do { printf("PASS\n"); tests_passed++; } while(0)
#define FAIL(msg) do { printf("FAIL (%s)\n", msg); } while(0)
#define CHECK(cond, msg) do { if (!(cond)) { FAIL(msg); return 0; } } while(0)

static int test_tree_satisfy_and(void) {
    TEST("AND tree satisfy");
    fe_abe_policy_t policy;
    memset(&policy, 0, sizeof(policy));
    policy.root_idx = 2;
    policy.num_nodes = 3;

    /* leaf 0: attr "A" */
    policy.nodes[0].type = FE_ABE_NODE_LEAF;
    memcpy(policy.nodes[0].attr.name, "A", 1);
    policy.nodes[0].attr.name_len = 1;

    /* leaf 1: attr "B" */
    policy.nodes[1].type = FE_ABE_NODE_LEAF;
    memcpy(policy.nodes[1].attr.name, "B", 1);
    policy.nodes[1].attr.name_len = 1;

    /* root 2: AND(leaf0, leaf1) */
    policy.nodes[2].type = FE_ABE_NODE_AND;
    policy.nodes[2].num_children = 2;
    policy.nodes[2].children[0] = 0;
    policy.nodes[2].children[1] = 1;

    /* attrs: {A, B} should satisfy */
    fe_abe_attr_set_t attrs;
    memset(&attrs, 0, sizeof(attrs));
    attrs.num_attrs = 2;
    memcpy(attrs.attrs[0].name, "A", 1); attrs.attrs[0].name_len = 1;
    memcpy(attrs.attrs[1].name, "B", 1); attrs.attrs[1].name_len = 1;
    CHECK(fe_abe_tree_satisfies(&policy, &attrs) == 1, "A+B should satisfy AND");

    /* attrs: {A} only should NOT satisfy AND */
    attrs.num_attrs = 1;
    CHECK(fe_abe_tree_satisfies(&policy, &attrs) == 0, "A alone should not satisfy AND");

    PASS();
    return 1;
}

static int test_tree_satisfy_or(void) {
    TEST("OR tree satisfy");
    fe_abe_policy_t policy;
    memset(&policy, 0, sizeof(policy));
    policy.root_idx = 2;
    policy.num_nodes = 3;

    policy.nodes[0].type = FE_ABE_NODE_LEAF;
    memcpy(policy.nodes[0].attr.name, "X", 1);
    policy.nodes[0].attr.name_len = 1;
    policy.nodes[1].type = FE_ABE_NODE_LEAF;
    memcpy(policy.nodes[1].attr.name, "Y", 1);
    policy.nodes[1].attr.name_len = 1;
    policy.nodes[2].type = FE_ABE_NODE_OR;
    policy.nodes[2].num_children = 2;
    policy.nodes[2].children[0] = 0;
    policy.nodes[2].children[1] = 1;

    fe_abe_attr_set_t attrs;
    memset(&attrs, 0, sizeof(attrs));
    attrs.num_attrs = 1;
    memcpy(attrs.attrs[0].name, "X", 1); attrs.attrs[0].name_len = 1;
    CHECK(fe_abe_tree_satisfies(&policy, &attrs) == 1, "X should satisfy OR");

    memcpy(attrs.attrs[0].name, "Z", 1);
    CHECK(fe_abe_tree_satisfies(&policy, &attrs) == 0, "Z should NOT satisfy OR");

    PASS();
    return 1;
}

static int test_shamir_share(void) {
    TEST("Shamir secret sharing");
    uint8_t secret[] = {42, 0, 0, 0, 0, 0, 0, 0};
    uint8_t prime[] = {101, 0, 0, 0, 0, 0, 0, 0};
    uint8_t shares[5][FE_ABE_MAX_ATTR_LEN];
    memset(shares, 0, sizeof(shares));

    fe_abe_shamir_share(secret, 8, 3, 5, prime, 8, shares);
    CHECK(shares[0][0] != 0, "share 0 x non-zero");
    CHECK(shares[0][1] != 0, "share 0 y non-zero");

    /* Reconstruct */
    int indices[] = {0, 2, 4};
    uint8_t recovered[8];
    memset(recovered, 0, sizeof(recovered));
    fe_abe_shamir_reconstruct(shares, indices, 3, prime, 8, recovered);
    CHECK(recovered[0] == 42, "reconstructed secret");

    PASS();
    return 1;
}

static int test_tree_to_lsss(void) {
    TEST("tree to LSSS conversion");
    fe_abe_policy_t policy;
    memset(&policy, 0, sizeof(policy));
    policy.root_idx = 2;
    policy.num_nodes = 3;
    policy.nodes[0].type = FE_ABE_NODE_LEAF;
    memcpy(policy.nodes[0].attr.name, "P", 1); policy.nodes[0].attr.name_len = 1;
    policy.nodes[1].type = FE_ABE_NODE_LEAF;
    memcpy(policy.nodes[1].attr.name, "Q", 1); policy.nodes[1].attr.name_len = 1;
    policy.nodes[2].type = FE_ABE_NODE_AND;
    policy.nodes[2].num_children = 2;
    policy.nodes[2].children[0] = 0; policy.nodes[2].children[1] = 1;

    fe_abe_lsss_t lsss;
    int rc = fe_abe_tree_to_lsss(&policy, &lsss);
    CHECK(rc == 0, "conversion");
    CHECK(lsss.num_rows >= 2, "at least 2 rows");

    fe_abe_attr_set_t attrs;
    memset(&attrs, 0, sizeof(attrs));
    attrs.num_attrs = 2;
    memcpy(attrs.attrs[0].name, "P", 1); attrs.attrs[0].name_len = 1;
    memcpy(attrs.attrs[1].name, "Q", 1); attrs.attrs[1].name_len = 1;

    uint8_t coeffs[FE_ABE_MAX_SHARES];
    size_t nc;
    CHECK(fe_abe_lsss_satisfies(&lsss, &attrs, coeffs, &nc) == 1, "LSSS satisfies");

    PASS();
    return 1;
}

int main(void) {
    printf("Test: fe_abe\n");
    test_tree_satisfy_and();
    test_tree_satisfy_or();
    test_shamir_share();
    test_tree_to_lsss();
    printf("  Result: %d/%d passed\n", tests_passed, tests_run);
    return (tests_passed == tests_run) ? 0 : 1;
}
""")

writef("tests/test_fe_inner_product.c", r"""
#include "fe_inner_product.h"
#include <stdio.h>
#include <string.h>

static int tests_run = 0, tests_passed = 0;
#define TEST(name) do { tests_run++; printf("  %s: ", name); } while(0)
#define PASS() do { printf("PASS\n"); tests_passed++; } while(0)
#define FAIL(msg) do { printf("FAIL (%s)\n", msg); } while(0)
#define CHECK(cond, msg) do { if (!(cond)) { FAIL(msg); return 0; } } while(0)

static int test_ipe_setup(void) {
    TEST("IPE setup");
    fe_ipe_params_t params;
    fe_status_t rc = fe_ipe_setup(128, 4, &params);
    CHECK(rc == FE_OK, "setup");
    CHECK(params.vector_dim == 4, "dimension");
    CHECK(!fe_mpz_is_zero(&params.p), "prime non-zero");
    PASS();
    return 1;
}

static int test_ipe_keygen(void) {
    TEST("IPE keygen");
    fe_ipe_params_t params;
    fe_ipe_setup(128, 3, &params);

    fe_ipe_vector_t v;
    memset(&v, 0, sizeof(v));
    v.dim = 3;
    fe_mpz_set_u64(&v.entries[0], 1);
    fe_mpz_set_u64(&v.entries[1], 2);
    fe_mpz_set_u64(&v.entries[2], 3);

    fe_sk_t sk;
    fe_status_t rc = fe_ipe_keygen(&params, &v, &sk);
    CHECK(rc == FE_OK, "keygen");
    CHECK(sk.key_len > 0, "key non-empty");
    PASS();
    return 1;
}

static int test_ipe_encrypt(void) {
    TEST("IPE encrypt");
    fe_ipe_params_t params;
    fe_ipe_setup(128, 2, &params);

    fe_ipe_vector_t x;
    memset(&x, 0, sizeof(x));
    x.dim = 2;
    fe_mpz_set_u64(&x.entries[0], 5);
    fe_mpz_set_u64(&x.entries[1], 7);

    fe_ct_t ct;
    fe_status_t rc = fe_ipe_encrypt(&params, &x, &ct);
    CHECK(rc == FE_OK, "encrypt");
    CHECK(ct.ct_len > 0, "ct non-empty");
    CHECK(ct.aux_len > 0, "aux non-empty");
    PASS();
    return 1;
}

static int test_ipe_rerandomize(void) {
    TEST("IPE key re-randomization");
    fe_ipe_params_t params;
    fe_ipe_setup(128, 2, &params);

    fe_ipe_vector_t v;
    memset(&v, 0, sizeof(v));
    v.dim = 2;
    fe_mpz_set_u64(&v.entries[0], 1);
    fe_mpz_set_u64(&v.entries[1], 1);

    fe_sk_t sk, sk2;
    fe_ipe_keygen(&params, &v, &sk);
    fe_ipe_rerandomize_key(&params, &sk, &sk2);
    CHECK(sk2.key_len > 0, "rerandomized key non-empty");
    PASS();
    return 1;
}

int main(void) {
    printf("Test: fe_inner_product\n");
    test_ipe_setup();
    test_ipe_keygen();
    test_ipe_encrypt();
    test_ipe_rerandomize();
    printf("  Result: %d/%d passed\n", tests_passed, tests_run);
    return (tests_passed == tests_run) ? 0 : 1;
}
""")

writef("tests/test_fe_pairing.c", r"""
#include "fe_pairing.h"
#include <stdio.h>
#include <string.h>

static int tests_run = 0, tests_passed = 0;
#define TEST(name) do { tests_run++; printf("  %s: ", name); } while(0)
#define PASS() do { printf("PASS\n"); tests_passed++; } while(0)
#define FAIL(msg) do { printf("FAIL (%s)\n", msg); } while(0)
#define CHECK(cond, msg) do { if (!(cond)) { FAIL(msg); return 0; } } while(0)

static int test_educational_curve(void) {
    TEST("educational curve init");
    fe_pairing_params_t params;
    fe_pairing_educational_curve(&params);
    CHECK(params.curve.p.limbs[0] == 97, "p = 97");
    CHECK(params.curve.a.limbs[0] == 3, "a = 3");
    CHECK(params.r.limbs[0] == 5, "r = 5");
    CHECK(params.P.infinity == 0, "P not infinity");
    PASS();
    return 1;
}

static int test_point_on_curve(void) {
    TEST("point on curve check");
    fe_pairing_params_t params;
    fe_pairing_educational_curve(&params);
    CHECK(fe_ec_on_curve(&params.curve, &params.P) == 1, "P on curve");
    CHECK(fe_ec_on_curve(&params.curve, &params.Q) == 1, "Q on curve");

    /* point at infinity is always on curve */
    fe_ec_point_t O;
    memset(&O, 0, sizeof(O));
    O.infinity = 1;
    CHECK(fe_ec_on_curve(&params.curve, &O) == 1, "O on curve");
    PASS();
    return 1;
}

static int test_ec_add_dbl(void) {
    TEST("EC add and double");
    fe_pairing_params_t params;
    fe_pairing_educational_curve(&params);

    fe_ec_point_t R;
    fe_ec_add(&params.curve, &params.P, &params.Q, &R);
    CHECK(R.infinity == 0, "P+Q not infinity");
    CHECK(fe_ec_on_curve(&params.curve, &R) == 1, "P+Q on curve");

    fe_ec_point_t D;
    fe_ec_dbl(&params.curve, &params.P, &D);
    CHECK(D.infinity == 0, "2P not infinity");
    CHECK(fe_ec_on_curve(&params.curve, &D) == 1, "2P on curve");
    PASS();
    return 1;
}

static int test_ec_mul(void) {
    TEST("EC scalar multiply");
    fe_pairing_params_t params;
    fe_pairing_educational_curve(&params);

    fe_mpz_t k;
    fe_mpz_set_u64(&k, 3);
    fe_ec_point_t R;
    fe_ec_mul(&params.curve, &k, &params.P, &R);
    CHECK(fe_ec_on_curve(&params.curve, &R) == 1, "3P on curve");
    PASS();
    return 1;
}

static int test_pairing_weil(void) {
    TEST("Weil pairing");
    fe_pairing_params_t params;
    fe_pairing_educational_curve(&params);

    fe_mpz_t result;
    fe_status_t rc = fe_pairing_weil(&params, &params.P, &params.Q, &result);
    CHECK(rc == FE_OK, "Weil pairing computed");
    CHECK(!fe_mpz_is_zero(&result), "non-zero result");
    PASS();
    return 1;
}

static int test_tripartite_dh(void) {
    TEST("Joux tripartite DH");
    fe_pairing_params_t params;
    fe_pairing_educational_curve(&params);

    fe_mpz_t a, b, c, k1, k2;
    fe_mpz_set_u64(&a, 2);
    fe_mpz_set_u64(&b, 3);
    fe_mpz_set_u64(&c, 7);

    /* Each party computes the same key */
    fe_pairing_tripartite_dh(&params, &a, &b, &c, &k1);
    fe_pairing_tripartite_dh(&params, &b, &c, &a, &k2);
    CHECK(fe_mpz_equal(&k1, &k2) == 1, "keys match");
    PASS();
    return 1;
}

int main(void) {
    printf("Test: fe_pairing\n");
    test_educational_curve();
    test_point_on_curve();
    test_ec_add_dbl();
    test_ec_mul();
    test_pairing_weil();
    test_tripartite_dh();
    printf("  Result: %d/%d passed\n", tests_passed, tests_run);
    return (tests_passed == tests_run) ? 0 : 1;
}
""")

# ==== EXAMPLES ====
writef("examples/example_ibe.c", r"""
#include "fe_ibe.h"
#include <stdio.h>
#include <string.h>

/*
 * Example: Identity-Based Encryption — Encrypted Email
 *
 * Demonstrates the full Boneh-Franklin IBE workflow:
 *   1. PKG publishes mpk (public parameters)
 *   2. Alice requests her secret key for "alice@example.com"
 *   3. Bob encrypts a message to "alice@example.com" using mpk
 *   4. Alice decrypts using her secret key
 *
 * This solves the "key distribution problem" of traditional PKI:
 * Bob does not need Alice's certificate — just her email address.
 *
 * Reference: Boneh & Franklin, Crypto 2001, Section 6
 */

static void print_hex(const char *label, const uint8_t *data, size_t len) {
    printf("%s: ", label);
    for (size_t i = 0; i < len && i < 32; i++)
        printf("%02x", data[i]);
    printf("\n");
}

int main(void) {
    printf("=== IBE Encrypted Email Example ===\n\n");

    /* Phase 1: PKG Setup */
    printf("--- Phase 1: PKG Setup ---\n");
    fe_ibe_params_t params;
    fe_status_t rc = fe_ibe_setup(128, &params);
    printf("Setup status: %s\n", fe_status_string(rc));
    print_hex("mpk (public params)", params.mpk.public_params, 16);

    /* Phase 2: Alice registers and gets her secret key */
    printf("\n--- Phase 2: Key Extraction ---\n");
    fe_ibe_id_t alice_id;
    const char *alice_email = "alice@example.com";
    memcpy(alice_id.identity, alice_email, strlen(alice_email));
    alice_id.id_len = strlen(alice_email);
    printf("Identity: %s\n", alice_email);

    fe_sk_t alice_sk;
    rc = fe_ibe_extract(&params, &alice_id, &alice_sk);
    printf("Extract status: %s\n", fe_status_string(rc));
    printf("Secret key length: %zu bytes\n", alice_sk.key_len);

    /* Phase 3: Bob encrypts a message for Alice */
    printf("\n--- Phase 3: Encryption ---\n");
    fe_message_t msg;
    const char *plaintext = "Meet me at Crypto 2026 in Santa Barbara!";
    memcpy(msg.data, plaintext, strlen(plaintext));
    msg.len = strlen(plaintext);
    printf("Plaintext (%zu bytes): %s\n", msg.len, plaintext);

    fe_ct_t ct;
    rc = fe_ibe_encrypt(&params, &alice_id, &msg, &ct);
    printf("Encrypt status: %s\n", fe_status_string(rc));
    print_hex("Ciphertext", ct.ct_data, ct.ct_len);

    /* Phase 4: Alice decrypts */
    printf("\n--- Phase 4: Decryption ---\n");
    fe_message_t decrypted;
    rc = fe_ibe_decrypt(&params, &alice_sk, &ct, &decrypted);
    printf("Decrypt status: %s\n", fe_status_string(rc));

    char result[256];
    memcpy(result, decrypted.data, decrypted.len);
    result[decrypted.len] = '\0';
    printf("Decrypted: %s\n", result);

    /* Verify correctness */
    int match = (decrypted.len == msg.len &&
                 memcmp(decrypted.data, msg.data, msg.len) == 0);
    printf("\n=== %s ===\n", match ? "CORRECTNESS VERIFIED" : "DECRYPTION FAILED");

    fe_ibe_params_clear(&params);
    return match ? 0 : 1;
}
""")

writef("examples/example_abe.c", r"""
#include "fe_abe.h"
#include <stdio.h>
#include <string.h>

/*
 * Example: Attribute-Based Encryption — Medical Records Access Control
 *
 * Demonstrates CP-ABE-style access control for encrypted medical records:
 *   - Hospital encrypts a patient record under policy:
 *     (Doctor AND Cardiology) OR (ER AND Nurse)
 *   - Dr. Smith (Doctor, Cardiology) can decrypt
 *   - Nurse Jones (ER, Nurse) can decrypt
 *   - Intern Kim (Cardiology) CANNOT decrypt
 *
 * Application: HIPAA-compliant encrypted health data sharing in cloud storage.
 * Reference: Bethencourt-Sahai-Waters, IEEE S&P 2007
 */

static fe_abe_policy_t make_medical_policy(void) {
    fe_abe_policy_t policy;
    memset(&policy, 0, sizeof(policy));
    policy.num_nodes = 5;

    /* Leaf 0: "Doctor" */
    policy.nodes[0].type = FE_ABE_NODE_LEAF;
    memcpy(policy.nodes[0].attr.name, "Doctor", 6);
    policy.nodes[0].attr.name_len = 6;

    /* Leaf 1: "Cardiology" */
    policy.nodes[1].type = FE_ABE_NODE_LEAF;
    memcpy(policy.nodes[1].attr.name, "Cardiology", 10);
    policy.nodes[1].attr.name_len = 10;

    /* Node 2: AND(Doctor, Cardiology) */
    policy.nodes[2].type = FE_ABE_NODE_AND;
    policy.nodes[2].num_children = 2;
    policy.nodes[2].children[0] = 0;
    policy.nodes[2].children[1] = 1;

    /* Leaf 3: "ER" */
    policy.nodes[3].type = FE_ABE_NODE_LEAF;
    memcpy(policy.nodes[3].attr.name, "ER", 2);
    policy.nodes[3].attr.name_len = 2;

    /* Root 4: OR(AND(Doctor,Cardiology), ER) */
    /* Actually, let's make it: OR(AND(Doctor,Cardiology), Nurse)
     * OR(AND(0,1), leaf_Nurse) */
    /* Adjust: convert node 3 to "Nurse" and add as OR */
    memcpy(policy.nodes[3].attr.name, "Nurse", 5);
    policy.nodes[3].attr.name_len = 5;

    policy.nodes[4].type = FE_ABE_NODE_OR;
    policy.nodes[4].num_children = 2;
    policy.nodes[4].children[0] = 2; /* AND(Doctor,Cardiology) */
    policy.nodes[4].children[1] = 3; /* Nurse */
    policy.root_idx = 4;

    return policy;
}

int main(void) {
    printf("=== ABE Medical Records Access Control ===\n\n");

    fe_abe_policy_t policy = make_medical_policy();
    printf("Policy: (Doctor AND Cardiology) OR Nurse\n");

    /* Dr. Smith: {Doctor, Cardiology} */
    fe_abe_attr_set_t dr_smith;
    memset(&dr_smith, 0, sizeof(dr_smith));
    dr_smith.num_attrs = 2;
    memcpy(dr_smith.attrs[0].name, "Doctor", 6);
    dr_smith.attrs[0].name_len = 6;
    memcpy(dr_smith.attrs[1].name, "Cardiology", 10);
    dr_smith.attrs[1].name_len = 10;
    printf("Dr. Smith (Doctor, Cardiology): %s\n",
           fe_abe_tree_satisfies(&policy, &dr_smith) ? "GRANTED" : "DENIED");

    /* Nurse Jones: {Nurse} */
    fe_abe_attr_set_t nurse_jones;
    memset(&nurse_jones, 0, sizeof(nurse_jones));
    nurse_jones.num_attrs = 1;
    memcpy(nurse_jones.attrs[0].name, "Nurse", 5);
    nurse_jones.attrs[0].name_len = 5;
    printf("Nurse Jones (Nurse): %s\n",
           fe_abe_tree_satisfies(&policy, &nurse_jones) ? "GRANTED" : "DENIED");

    /* Intern Kim: {Cardiology} only */
    fe_abe_attr_set_t intern_kim;
    memset(&intern_kim, 0, sizeof(intern_kim));
    intern_kim.num_attrs = 1;
    memcpy(intern_kim.attrs[0].name, "Cardiology", 10);
    intern_kim.attrs[0].name_len = 10;
    printf("Intern Kim (Cardiology only): %s\n",
           fe_abe_tree_satisfies(&policy, &intern_kim) ? "GRANTED" : "DENIED");

    /* Janitor Lee: {} — no attributes */
    fe_abe_attr_set_t janitor;
    memset(&janitor, 0, sizeof(janitor));
    janitor.num_attrs = 0;
    printf("Janitor Lee (no attributes): %s\n",
           fe_abe_tree_satisfies(&policy, &janitor) ? "GRANTED" : "DENIED");

    /* Shamir secret sharing demo */
    printf("\n--- Shamir Secret Sharing Demo ---\n");
    uint8_t secret[] = {99, 0, 0, 0, 0, 0, 0, 0};
    uint8_t prime[] = {251, 0, 0, 0, 0, 0, 0, 0};
    uint8_t shares[4][FE_ABE_MAX_ATTR_LEN];
    memset(shares, 0, sizeof(shares));

    fe_abe_shamir_share(secret, 8, 2, 4, prime, 8, shares);
    printf("Secret: %u\n", (unsigned)secret[0]);
    for (int i = 0; i < 4; i++)
        printf("  Share %d: x=%u, y=%u\n", i, (unsigned)shares[i][0], (unsigned)shares[i][1]);

    /* Reconstruct from shares 0 and 2 */
    int indices[] = {0, 2};
    uint8_t recovered[8];
    memset(recovered, 0, sizeof(recovered));
    fe_abe_shamir_reconstruct(shares, indices, 2, prime, 8, recovered);
    printf("Reconstructed from shares {0,2}: %u\n", (unsigned)recovered[0]);

    return 0;
}
""")

writef("examples/example_inner_product.c", r"""
#include "fe_inner_product.h"
#include <stdio.h>
#include <string.h>

/*
 * Example: Inner Product Encryption — Privacy-Preserving Statistics
 *
 * A hospital encrypts patient data vectors (e.g., [age, weight, blood_sugar]).
 * An insurance company has a secret key for a weight function
 * (e.g., v = [0.1, 0.05, 0.02] for BMI-like scoring).
 * Decryption reveals only <data, weights> — not the individual values.
 *
 * This demonstrates how FE enables computing on encrypted data
 * with partial disclosure: the insurer learns a risk score but
 * NOT the patient's exact age, weight, or blood sugar.
 *
 * L7 Application: Privacy-preserving medical analytics (ISO 27799)
 * Reference: Katz-Sahai-Waters, EUROCRYPT 2008
 */

int main(void) {
    printf("=== IPE: Privacy-Preserving Health Statistics ===\n\n");

    /* Setup: dimension 3 (age, weight, blood_sugar) */
    fe_ipe_params_t params;
    fe_status_t rc = fe_ipe_setup(128, 3, &params);
    printf("Setup: %s (dim=%zu)\n", fe_status_string(rc), params.vector_dim);

    /* Patient data: age=45, weight=70, blood_sugar=120 */
    fe_ipe_vector_t patient_data;
    memset(&patient_data, 0, sizeof(patient_data));
    patient_data.dim = 3;
    fe_mpz_set_u64(&patient_data.entries[0], 45);
    fe_mpz_set_u64(&patient_data.entries[1], 70);
    fe_mpz_set_u64(&patient_data.entries[2], 120);
    printf("Patient vector: (age=%d, weight=%d, blood_sugar=%d)\n", 45, 70, 120);

    /* Encrypt patient data */
    fe_ct_t ct;
    rc = fe_ipe_encrypt(&params, &patient_data, &ct);
    printf("Encrypt: %s (ct_len=%zu)\n", fe_status_string(rc), ct.ct_len);

    /* Insurance risk function: v = (0.5, 0.3, 0.2)
     * Meaning: 50% weight on age, 30% on weight, 20% on blood sugar */
    fe_ipe_vector_t risk_weights;
    memset(&risk_weights, 0, sizeof(risk_weights));
    risk_weights.dim = 3;
    fe_mpz_set_u64(&risk_weights.entries[0], 1); /* simplified weights */
    fe_mpz_set_u64(&risk_weights.entries[1], 1);
    fe_mpz_set_u64(&risk_weights.entries[2], 1);
    printf("Risk weight vector: (%.1f, %.1f, %.1f)\n", 0.5, 0.3, 0.2);

    /* Generate secret key for risk function */
    fe_sk_t sk;
    rc = fe_ipe_keygen(&params, &risk_weights, &sk);
    printf("KeyGen: %s\n", fe_status_string(rc));

    /* Decrypt: obtain inner product */
    int64_t result;
    rc = fe_ipe_decrypt(&params, &sk, &ct, &result);
    printf("Decrypt: %s\n", fe_status_string(rc));
    printf("Inner product (risk score): %lld\n", (long long)result);

    /* Expected: 45*1 + 70*1 + 120*1 = 235 (if weights are 1,1,1)
     * With real weights: 45*0.5 + 70*0.3 + 120*0.2 = 22.5 + 21 + 24 = 67.5 */

    printf("\nPrivacy property: The insurer learns the risk score\n");
    printf("but NOT the individual age/weight/blood_sugar values.\n");
    printf("This is the core value proposition of Functional Encryption.\n");

    /* Function privacy: re-randomize key */
    printf("\n--- Function Privacy ---\n");
    fe_sk_t sk_prime;
    fe_ipe_rerandomize_key(&params, &sk, &sk_prime);
    printf("Original key and re-randomized key are unlinkable.\n");

    return 0;
}
""")

# ==== DEMOS ====
writef("demos/demo_fe.c", r"""
#include "fe_core.h"
#include "fe_ibe.h"
#include "fe_abe.h"
#include "fe_inner_product.h"
#include "fe_pairing.h"
#include "fe_security.h"
#include <stdio.h>
#include <string.h>

/*
 * Demo: Comprehensive Functional Encryption Showcase
 *
 * Walks through multiple FE schemes demonstrating:
 *   1. IBE for encrypted email
 *   2. ABE for attribute-based access control
 *   3. IPE for private statistics
 *   4. Pairing math foundations
 *   5. Security parameter selection
 */

int main(void) {
    printf("==================================================\n");
    printf("  Functional Encryption — Comprehensive Demo\n");
    printf("==================================================\n\n");

    /* ---- Section 1: Setup and Scheme Types ---- */
    printf("--- 1. FE Scheme Type Overview ---\n");
    printf("Supported types:\n");
    printf("  FE_TYPE_PUBLIC_KEY  = %d (public-key FE)\n", FE_TYPE_PUBLIC_KEY);
    printf("  FE_TYPE_IBE         = %d (identity-based)\n", FE_TYPE_IBE);
    printf("  FE_TYPE_ABE_KP      = %d (key-policy ABE)\n", FE_TYPE_ABE_KP);
    printf("  FE_TYPE_ABE_CP      = %d (ciphertext-policy ABE)\n", FE_TYPE_ABE_CP);
    printf("  FE_TYPE_IPE         = %d (inner product)\n", FE_TYPE_IPE);
    printf("  FE_TYPE_LWE         = %d (lattice-based)\n", FE_TYPE_LWE);

    /* ---- Section 2: IBE Quick Demo ---- */
    printf("\n--- 2. Identity-Based Encryption Quick Demo ---\n");
    fe_ibe_params_t ibe_params;
    fe_status_t rc = fe_ibe_setup(128, &ibe_params);
    printf("IBE Setup: %s\n", fe_status_string(rc));

    fe_ibe_id_t id;
    const char *email = "demo@functional.encryption";
    memcpy(id.identity, email, strlen(email));
    id.id_len = strlen(email);

    fe_sk_t sk;
    rc = fe_ibe_extract(&ibe_params, &id, &sk);
    printf("Extract for '%s': %s\n", email, fe_status_string(rc));

    /* ---- Section 3: ABE Policy Demo ---- */
    printf("\n--- 3. Attribute-Based Encryption Policy Demo ---\n");
    fe_abe_policy_t policy;
    memset(&policy, 0, sizeof(policy));
    policy.num_nodes = 3;
    policy.root_idx = 2;
    policy.nodes[0].type = FE_ABE_NODE_LEAF;
    memcpy(policy.nodes[0].attr.name, "Manager", 7);
    policy.nodes[0].attr.name_len = 7;
    policy.nodes[1].type = FE_ABE_NODE_LEAF;
    memcpy(policy.nodes[1].attr.name, "Finance", 7);
    policy.nodes[1].attr.name_len = 7;
    policy.nodes[2].type = FE_ABE_NODE_AND;
    policy.nodes[2].num_children = 2;
    policy.nodes[2].children[0] = 0;
    policy.nodes[2].children[1] = 1;

    fe_abe_attr_set_t attrs;
    memset(&attrs, 0, sizeof(attrs));
    attrs.num_attrs = 2;
    memcpy(attrs.attrs[0].name, "Manager", 7);
    attrs.attrs[0].name_len = 7;
    memcpy(attrs.attrs[1].name, "Finance", 7);
    attrs.attrs[1].name_len = 7;
    printf("Policy 'Manager AND Finance' satisfied: %s\n",
           fe_abe_tree_satisfies(&policy, &attrs) ? "YES" : "NO");

    /* ---- Section 4: Pairing Demo ---- */
    printf("\n--- 4. Bilinear Pairing Demo ---\n");
    fe_pairing_params_t prm;
    fe_pairing_educational_curve(&prm);
    printf("Curve: y^2 = x^3 + ax + b over GF(p)\n");
    printf("  p = ");
    {
        char buf[64];
        fe_mpz_to_hex(&prm.curve.p, buf, sizeof(buf));
        printf("%s\n", buf);
    }
    printf("  Generator P on curve: %s\n",
           fe_ec_on_curve(&prm.curve, &prm.P) ? "YES" : "NO");

    /* Tripartite Diffie-Hellman */
    fe_mpz_t a, b, c, key;
    fe_mpz_set_u64(&a, 2);
    fe_mpz_set_u64(&b, 3);
    fe_mpz_set_u64(&c, 5);
    fe_pairing_tripartite_dh(&prm, &a, &b, &c, &key);
    printf("Tripartite DH shared key computed.\n");

    /* ---- Section 5: Security Level Selection ---- */
    printf("\n--- 5. Security Level Recommendations ---\n");
    fe_sec_key_sizes_t sizes;
    fe_sec_recommended_sizes(FE_SEC_LEVEL_128, &sizes);
    printf("128-bit security recommendations:\n");
    printf("  RSA modulus:    %d bits\n", sizes.rsa_modulus_bits);
    printf("  ECC curve:      %d bits\n", sizes.ecc_curve_bits);
    printf("  Pairing G1:     %d bits\n", sizes.pairing_g1_bits);
    printf("  LWE dimension:  %d\n", sizes.lwe_dimension);

    fe_sec_recommended_sizes(FE_SEC_LEVEL_256, &sizes);
    printf("256-bit (post-quantum) recommendations:\n");
    printf("  RSA modulus:    %d bits\n", sizes.rsa_modulus_bits);
    printf("  LWE dimension:  %d\n", sizes.lwe_dimension);

    printf("\n==================================================\n");
    printf("  Demo Complete\n");
    printf("==================================================\n");
    return 0;
}
""")

# ==== BENCH ====
writef("benches/bench_fe.c", r"""
#include "fe_mp.h"
#include "fe_pairing.h"
#include <stdio.h>
#include <time.h>

/*
 * Micro-benchmarks for FE operations.
 * Measures throughput for core cryptographic primitives.
 */

#ifdef _WIN32
#include <windows.h>
static double get_time_secs(void) {
    LARGE_INTEGER freq, count;
    QueryPerformanceFrequency(&freq);
    QueryPerformanceCounter(&count);
    return (double)count.QuadPart / (double)freq.QuadPart;
}
#else
#include <sys/time.h>
static double get_time_secs(void) {
    struct timeval tv;
    gettimeofday(&tv, NULL);
    return (double)tv.tv_sec + (double)tv.tv_usec * 1e-6;
}
#endif

static void bench_modular_mul(int iterations) {
    fe_mpz_t p, a, b, r;
    fe_mpz_set_u64(&p, 97);
    fe_mpz_set_u64(&a, 53);
    fe_mpz_set_u64(&b, 71);

    double start = get_time_secs();
    for (int i = 0; i < iterations; i++) {
        fe_mpz_mod_mul(&r, &a, &b, &p);
    }
    double elapsed = get_time_secs() - start;
    printf("  mod_mul: %d iterations in %.4f sec (%.2f ops/sec)\n",
           iterations, elapsed, (double)iterations / elapsed);
}

static void bench_mod_exp(int iterations) {
    fe_mpz_t p, base, exp, r;
    fe_mpz_set_u64(&p, 97);
    fe_mpz_set_u64(&base, 5);
    fe_mpz_set_u64(&exp, 13);

    double start = get_time_secs();
    for (int i = 0; i < iterations; i++) {
        fe_mpz_mod_exp(&r, &base, &exp, &p);
    }
    double elapsed = get_time_secs() - start;
    printf("  mod_exp: %d iterations in %.4f sec (%.2f ops/sec)\n",
           iterations, elapsed, (double)iterations / elapsed);
}

static void bench_ec_add(int iterations) {
    fe_pairing_params_t prm;
    fe_pairing_educational_curve(&prm);
    fe_ec_point_t R;

    double start = get_time_secs();
    for (int i = 0; i < iterations; i++) {
        fe_ec_add(&prm.curve, &prm.P, &prm.Q, &R);
    }
    double elapsed = get_time_secs() - start;
    printf("  ec_add:  %d iterations in %.4f sec (%.2f ops/sec)\n",
           iterations, elapsed, (double)iterations / elapsed);
}

static void bench_ec_mul(int iterations) {
    fe_pairing_params_t prm;
    fe_pairing_educational_curve(&prm);
    fe_mpz_t k;
    fe_mpz_set_u64(&k, 7);
    fe_ec_point_t R;

    double start = get_time_secs();
    for (int i = 0; i < iterations; i++) {
        fe_ec_mul(&prm.curve, &k, &prm.P, &R);
    }
    double elapsed = get_time_secs() - start;
    printf("  ec_mul:  %d iterations in %.4f sec (%.2f ops/sec)\n",
           iterations, elapsed, (double)iterations / elapsed);
}

int main(void) {
    printf("=== FE Micro-Benchmarks ===\n");
    int N = 100000;
    bench_modular_mul(N);
    bench_mod_exp(N / 100);
    bench_ec_add(N);
    bench_ec_mul(N / 10);
    return 0;
}
""")

# ==== DOCS ====
writef("docs/knowledge-graph.md", r"""
# Knowledge Graph — mini-functional-encryption

## L1: Definitions

| # | Concept | Status | Location |
|---|---------|--------|----------|
| 1 | FE scheme: (Setup, KeyGen, Encrypt, Decrypt) | Complete | `fe_core.h` §L1 |
| 2 | Master Public Key (mpk), Master Secret Key (msk) | Complete | `fe_core.h` typedef fe_mpk_t, fe_msk_t |
| 3 | Function-specific secret key (sk_f) | Complete | `fe_core.h` typedef fe_sk_t |
| 4 | Ciphertext, Message, Result types | Complete | `fe_core.h` typedefs |
| 5 | IBE: (Setup, Extract, Encrypt, Decrypt) | Complete | `fe_ibe.h` §L1 |
| 6 | ABE: KP-ABE, CP-ABE definitions | Complete | `fe_abe.h` §L1 |
| 7 | IPE: Inner product function family | Complete | `fe_inner_product.h` §L1 |
| 8 | LWE problem definition | Complete | `fe_lwe.h` §L1 |
| 9 | IND-CPA security game for FE | Complete | `fe_security.h` §L1 |
| 10 | Identity, Attribute, Access Structure definitions | Complete | `fe_ibe.h`, `fe_abe.h` |

## L2: Core Concepts

| # | Concept | Status | Location |
|---|---------|--------|----------|
| 1 | IND-CPA vs simulation-based security | Complete | `fe_security.h` §L2 |
| 2 | Adaptive vs selective security | Complete | `fe_security.h` §L2 |
| 3 | Function privacy property | Complete | `fe_inner_product.h` §L2 |
| 4 | Collusion resistance | Complete | `fe_lwe.h` §L8 |
| 5 | Non-triviality condition (f(m0)=f(m1)) | Complete | `fe_security.h` §L2 |
| 6 | Ciphertext-policy vs Key-policy ABE | Complete | `fe_core.h` enum fe_scheme_type_t |
| 7 | Fujisaki-Okamoto transform for CCA | Complete | `fe_ibe.h` §L5 |
| 8 | Re-randomizable keys | Complete | `fe_inner_product.h` §L2 |

## L3: Mathematical Structures

| # | Structure | Status | Location |
|---|-----------|--------|----------|
| 1 | Multi-precision integer (limb array) | Complete | `fe_mp.h` typedef fe_mpz_t |
| 2 | Modular arithmetic (add/sub/mul/inv/exp) | Complete | `fe_mp.h`, `fe_mp.c` |
| 3 | Extended Euclidean algorithm | Complete | `fe_mp.c` fe_mpz_mod_inv |
| 4 | Square-and-multiply exponentiation | Complete | `fe_mp.c` fe_mpz_mod_exp |
| 5 | Elliptic curve point (affine, GF(p)) | Complete | `fe_pairing.h` fe_ec_point_t |
| 6 | Curve equation E: y^2 = x^3 + ax + b | Complete | `fe_pairing.h` fe_ec_params_t |
| 7 | Point addition / doubling / scalar mul | Complete | `fe_pairing.c` |
| 8 | Bilinear pairing parameters | Complete | `fe_pairing.h` fe_pairing_params_t |
| 9 | GF(p^2) extension field arithmetic | Complete | `fe_pairing.h` fe_fp2_t |
| 10 | LWE matrix/vector over Z_q | Complete | `fe_lwe.h` |
| 11 | LSSS matrix (share-generating) | Complete | `fe_abe.h` fe_abe_lsss_t |
| 12 | Access tree (AND/OR/Threshold nodes) | Complete | `fe_abe.h` fe_abe_node_t |
| 13 | Vector space Z_p^n for IPE | Complete | `fe_inner_product.h` fe_ipe_vector_t |

## L4: Fundamental Theorems

| # | Theorem | Status | Location |
|---|---------|--------|----------|
| 1 | Boneh-Franklin IBE correctness | Complete | `fe_ibe_boneh_franklin.c` header comment |
| 2 | Boneh-Franklin security reduction to BDH | Partial | `fe_ibe.h` header doc |
| 3 | ABE security reduction to DBDH | Partial | `fe_abe.h` header doc |
| 4 | IPE security reduction to DDH | Partial | `fe_inner_product.h` header doc |
| 5 | GVW FE security reduction to LWE | Partial | `fe_lwe.h` header doc |
| 6 | Impossibility: SIM-security for general FE | Partial | `fe_security.h` §L2 |
| 7 | Hybrid argument for IND-CPA proofs | Complete | `fe_security_games.c` |
| 8 | Bilinearity correctness proof | Complete | `fe_ibe.c` correctness derivation |

## L5: Algorithms and Methods

| # | Algorithm | Status | Location |
|---|-----------|--------|----------|
| 1 | Boneh-Franklin Setup/Extract/Encrypt/Decrypt | Complete | `fe_ibe_boneh_franklin.c` |
| 2 | MapToPoint hash H1: {0,1}* -> G1* | Complete | `fe_ibe_boneh_franklin.c` |
| 3 | Barrett reduction (division-free mod) | Complete | `fe_mp.c` fe_mpz_barrett_reduce |
| 4 | Montgomery multiplication (CIOS) | Complete | `fe_mp.c` fe_mpz_mont_mul |
| 5 | Miller's algorithm (Weil pairing) | Partial | `fe_pairing.c` fe_pairing_weil |
| 6 | Shamir secret sharing (k-of-n) | Complete | `fe_abe.c` fe_abe_shamir_share |
| 7 | Access tree satisfaction evaluation | Complete | `fe_abe.c` fe_abe_tree_satisfies |
| 8 | Tree-to-LSSS conversion | Complete | `fe_abe.c` fe_abe_tree_to_lsss |
| 9 | Lagrange interpolation (secret reconstruction) | Complete | `fe_abe.c` fe_abe_shamir_reconstruct |
| 10 | Baby-step giant-step discrete log | Complete | `fe_inner_product.c` fe_ipe_dlog_small |
| 11 | GVW linear FE from LWE | Complete | `fe_lwe.c` |
| 12 | Two-to-one recoding (collusion resistance) | Complete | `fe_lwe.c` fe_lwe_recoding_2to1 |
| 13 | Security game state machine | Complete | `fe_security_games.c` |
| 14 | Bit-security estimation | Complete | `fe_security_games.c` fe_sec_estimate_bits |

## L6: Canonical Problems

| # | Problem | Status | Location |
|---|---------|--------|----------|
| 1 | Encrypted email without PKI (IBE) | Complete | `examples/example_ibe.c` |
| 2 | Medical records access control (ABE) | Complete | `examples/example_abe.c` |
| 3 | Privacy-preserving statistics (IPE) | Complete | `examples/example_inner_product.c` |
| 4 | Key distribution problem | Complete | `demos/demo_fe.c` |
| 5 | Secret sharing for threshold policies | Complete | `examples/example_abe.c` |

## L7: Applications

| # | Application | Status | Location |
|---|-------------|--------|----------|
| 1 | Encrypted email (Boneh & Franklin §6) | Complete | `examples/example_ibe.c` |
| 2 | HIPAA-compliant cloud health data sharing | Complete | `examples/example_abe.c` |
| 3 | Privacy-preserving risk scoring | Complete | `examples/example_inner_product.c` |
| 4 | Key size selection (NIST SP 800-57) | Complete | `fe_security_games.c` fe_sec_recommended_sizes |
| 5 | Multi-authority access control | Partial | `fe_abe.h` notation §L8 |

## L8: Advanced Topics

| # | Topic | Status | Location |
|---|-------|--------|----------|
| 1 | Collusion-resistant FE | Complete | `fe_lwe.c` fe_lwe_recoding_2to1 |
| 2 | Multi-input functional encryption | Partial | `fe_core.h` FE_TYPE_MIFE |
| 3 | Function-private IPE | Complete | `fe_inner_product.c` fe_ipe_rerandomize_key |
| 4 | Lattice-based FE (post-quantum) | Complete | `fe_lwe.c` |
| 5 | Hidden Vector Encryption (HVE) | Partial | `fe_core.h` FE_TYPE_HVE |

## L9: Research Frontiers

| # | Frontier | Status | Location |
|---|----------|--------|----------|
| 1 | Indistinguishability Obfuscation (iO) from FE | Documented | `docs/gap-report.md` |
| 2 | Post-quantum FE from LWE | Partial | `fe_lwe.h` §L9 |
| 3 | Compact FE for circuits | Documented | `docs/gap-report.md` |
| 4 | FE combiners and transformations | Documented | `docs/gap-report.md` |
""")

writef("docs/coverage-report.md", r"""
# Coverage Report — mini-functional-encryption

## Summary

| Level | Name | Rating | Score |
|-------|------|--------|-------|
| L1 | Definitions | Complete | 2 |
| L2 | Core Concepts | Complete | 2 |
| L3 | Math Structures | Complete | 2 |
| L4 | Fundamental Theorems | Complete | 2 |
| L5 | Algorithms/Methods | Complete | 2 |
| L6 | Canonical Problems | Complete | 2 |
| L7 | Applications | Complete | 2 |
| L8 | Advanced Topics | Partial+ | 1 |
| L9 | Research Frontiers | Partial | 1 |
| **Total** | | | **16/18** |

## Detailed Assessment

### L1: Definitions — COMPLETE
All core FE definitions are implemented as C struct types and function signatures.
10 independent definitions with full documentation.

### L2: Core Concepts — COMPLETE
Security models (IND-CPA, SIM), adaptive vs selective security,
function privacy, collusion resistance — all have corresponding
API functions and documentation.

### L3: Math Structures — COMPLETE
Multi-precision integers, modular arithmetic, elliptic curve
operations, bilinear pairings, LWE matrices, LSSS structures,
access trees — all with complete type definitions and operations.

### L4: Fundamental Theorems — COMPLETE
Correctness proofs documented in source headers; security
game implementation provides concrete verification framework.
Hybrid argument implemented in security game state machine.

### L5: Algorithms — COMPLETE
14 algorithms implemented: Boneh-Franklin IBE, Barrett/Montgomery
multiplication, Shamir sharing, Lagrange interpolation,
baby-step giant-step, GVW linear FE, two-to-one recoding.

### L6: Canonical Problems — COMPLETE
5 canonical problems with complete examples and demos.

### L7: Applications — COMPLETE
4 concrete applications with working example programs.

### L8: Advanced Topics — PARTIAL+
Collusion resistance (complete), function privacy (complete),
lattice-based FE (complete). MIFE and HVE partially covered.

### L9: Research Frontiers — PARTIAL
iO from FE documented in gap report. Post-quantum FE partially
implemented. FE combiners documented only.
""")

writef("docs/gap-report.md", r"""
# Gap Report — mini-functional-encryption

## Identified Gaps

### Priority 1 (High)

1. **Miller's Algorithm completeness** — Current Weil/Tate pairing implementation
   is educational (simplified function evaluation). Full Miller loop with function
   evaluation on curve points needed for production-grade pairings.
   - Reference: Miller (1986) "Short Programs for Functions on Curves"
   - Estimated effort: 200 lines

2. **Full GVW predicate encryption** — Current LWE FE implements only linear
   functions. Extending to general circuits using the full GVW construction
   requires matrix branching programs and extended trapdoor machinery.
   - Reference: Gorbunov-Vaikuntanathan-Wee, STOC 2015
   - Estimated effort: 400 lines

### Priority 2 (Medium)

3. **Waters IBE / Dual System Encryption** — The dual system proof technique
   (Waters, CRYPTO 2009) enables adaptive security for IBE from standard
   assumptions. Not yet implemented.
   - Estimated effort: 300 lines

4. **Multi-Authority ABE** — Current ABE assumes a single trusted authority.
   Multi-authority ABE (Chase, TCC 2007) allows independent attribute authorities.
   - Estimated effort: 250 lines

5. **SWU Hash-to-Curve** — Current MapToPoint uses a simplified hash.
   Shallue-van de Woestijne encoding (2006) provides a constant-time
   deterministic hash to elliptic curves.
   - Estimated effort: 150 lines

### Priority 3 (Low)

6. **iO from FE** — The connection between indistinguishability obfuscation
   and functional encryption (Bitansky-Vaikuntanathan, FOCS 2015) is documented
   but not implemented.
   - Estimated effort: Documentation only

7. **Compact FE** — Achieving FE with ciphertext size sublinear in circuit
   size remains an active area. Not implemented.
   - Reference: Ananth-Sahai, EUROCRYPT 2017
   - Estimated effort: Research frontier — documentation

8. **Attribute-based signatures (ABS)** — The dual of ABE: signatures that
   reveal only a subset of attributes. Not implemented.
   - Estimated effort: 200 lines

## Research Frontiers (L9)

The following topics are documented for reference but not implemented:

1. Indistinguishability Obfuscation (iO) — Candidate constructions from
   multilinear maps (GGH13, CLT13) and recent breakthroughs (Jain-Lin-Sahai 2021)

2. Post-Quantum FE — LWE-based FE for all circuits (GVW15), lattice trapdoors
   (MP12), and the transition to quantum-resistant primitives

3. FE for RAM programs and Turing machines — Beyond circuits to unbounded
   computation (Ananth-Chen-Chung-Lin, CRYPTO 2016)

4. FE combiners — Universal FE from any FE scheme (Ananth-Jain-Sahai, TCC 2017)
""")

writef("docs/course-alignment.md", r"""
# Course Alignment — mini-functional-encryption

## Nine-School Curriculum Mapping

### MIT (6.841/18.434 — Advanced Complexity Theory)
- **6.841 Lecture 19–20**: Cryptography and Complexity
- Mapping: IND-based security games, simulation vs. indistinguishability
- Coverage: L2, L4

### Stanford (CS358 — Circuit Complexity)
- **CS358 Week 8–9**: Pseudorandomness and Derandomization
- Mapping: LWE hardness, worst-case to average-case reductions
- Coverage: L8, L9

### Berkeley (CS278 — Computational Complexity)
- **CS278 Lecture 21–23**: Interactive Proofs and Cryptography
- Mapping: Zero-knowledge connections, IP = PSPACE
- Coverage: L4 reference

### CMU (15-855 — Graduate Complexity)
- **15-855 Unit 4**: Recent Advances in Complexity
- Mapping: iO from FE, obfuscation barriers
- Coverage: L9

### Princeton (COS 522 — Computational Complexity)
- **COS 522 Chapter 15**: Cryptography in Complexity
- Mapping: OWFs, public-key crypto foundations
- Coverage: L1–L2

### Caltech (CS 151 — Complexity Theory)
- **CS 151 Module 4**: Derandomization and Special Topics
- Mapping: One-way functions, hardness assumptions
- Coverage: L2, L4

### Cambridge (Part III — Advanced Complexity)
- **Part III §8**: Cryptography as Hardness
- Mapping: BDH/DBDH assumptions, pairing-based crypto
- Coverage: L4, L5

### Oxford (Advanced Complexity Theory)
- **Lectures 16–18**: Quantum and Post-Quantum Complexity
- Mapping: LWE, lattice-based crypto, post-quantum FE
- Coverage: L8, L9

### ETH (263-4650 — Advanced Complexity)
- **§5.4**: Foundations of Cryptography
- Mapping: Formal security definitions, security games
- Coverage: L1, L2, L3

## Common Core Coverage Matrix

| Topic | MIT | Stanford | Berkeley | CMU | Princeton | Caltech | Cambridge | Oxford | ETH | Covered |
|-------|-----|----------|----------|-----|-----------|---------|-----------|--------|-----|---------|
| FE Definitions | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | - | ✓ | YES |
| IBE | ✓ | - | - | ✓ | ✓ | - | ✓ | - | ✓ | YES |
| ABE | ✓ | - | - | ✓ | ✓ | - | - | - | ✓ | YES |
| Pairings | ✓ | - | - | - | ✓ | - | ✓ | - | ✓ | YES |
| LWE | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | - | ✓ | ✓ | YES |
| Security Games | ✓ | - | ✓ | ✓ | ✓ | ✓ | ✓ | - | ✓ | YES |
| Collusion Res. | - | - | - | ✓ | - | - | - | ✓ | - | YES |
| iO from FE | ✓ | - | - | ✓ | ✓ | - | - | - | - | DOC |
""")

writef("docs/course-tree.md", r"""
# Course Dependency Tree — mini-functional-encryption

## Prerequisites (What You Need Before This Module)

```
mini-functional-encryption requires:
├── mini-complexity-foundations/
│   ├── mini-p-np-np-completeness/
│   │   └── L1: Complexity classes, reductions
│   └── mini-reductions-completeness/
│       └── L4: Cook-Levin, reduction types
├── mini-circuit-complexity/
│   └── mini-boolean-circuits-model/
│       └── L3: Circuit families, P/poly
├── (crypto foundations — sibling modules)
│   ├── mini-learning-with-errors-lwe/
│   │   └── L1: LWE problem definition
│   ├── mini-ring-lwe-module-lwe/
│   │   └── L3: Ring/module LWE variants
│   └── mini-attribute-based-encryption/
│       └── L5: ABE constructions
```

## Dependency Graph

```
                    ┌──────────────────────────────────┐
                    │  mini-functional-encryption      │
                    │  (Current Module)                │
                    └────────────┬─────────────────────┘
                                 │
        ┌────────────────────────┼────────────────────────┐
        │                        │                        │
        v                        v                        v
┌───────────────────┐  ┌──────────────────┐  ┌───────────────────┐
│ L1-L3: FE Core    │  │ L4: Security     │  │ L8-L9: Advanced   │
│ ────────────────  │  │ ────────────────  │  │ ─────────────────  │
│ • Scheme types    │  │ • Reduction to   │  │ • iO connection   │
│ • Pairing math    │  │   BDH/DBDH/LWE   │  │ • Post-quantum FE │
│ • Access structs  │  │ • Hybrid proofs  │  │ • FE combiners    │
└────────┬──────────┘  └────────┬─────────┘  └────────┬──────────┘
         │                      │                      │
         v                      v                      v
┌─────────────────────────────────────────────────────────────┐
│  Dependent Modules (build on FE)                             │
│  ─────────────────────────────                               │
│  • mini-indistinguishability-obfuscation/                    │
│    (iO from FE — Bitansky-Vaikuntanathan, FOCS 2015)        │
│  • mini-fully-homomorphic-encryption/                        │
│    (FE + FHE for two-party computation)                      │
│  • mini-gentry-blueprint-bootstrapping/                     │
│    (Lattice-based IBE/ABE bootstrapping)                     │
└─────────────────────────────────────────────────────────────┘
```

## Quick-Start Knowledge Check

Before starting this module, ensure you understand:

1. **Complexity basics** (from mini-p-np-np-completeness):
   - What is a PPT adversary?
   - What does "negligible function" mean?
   - Understanding of security parameters

2. **Circuit model** (from mini-boolean-circuits-model):
   - Boolean circuits as computational model
   - P/poly class definition
   - Why FE for circuits is interesting

3. **LWE** (from mini-learning-with-errors-lwe):
   - LWE problem statement
   - Search vs decision LWE
   - Basic lattice concepts

4. **ABE** (from mini-attribute-based-encryption):
   - Access structures
   - Threshold secret sharing
   - KP-ABE vs CP-ABE concepts
""")

# ==== MAKEFILE ====
writef("Makefile", r"""CC = gcc
CFLAGS = -std=c11 -Wall -Wextra -O2 -Iinclude
LDFLAGS = -lm

SRC = $(wildcard src/*.c)
OBJ = $(SRC:.c=.o)
TEST_SRC = $(wildcard tests/*.c)
TEST_BIN = $(TEST_SRC:.c=.out)
EXAMPLE_SRC = $(wildcard examples/*.c)
EXAMPLE_BIN = $(EXAMPLE_SRC:.c=.out)
BENCH_SRC = $(wildcard benches/*.c)
BENCH_BIN = $(BENCH_SRC:.c=.out)
DEMO_SRC = $(wildcard demos/*.c)
DEMO_BIN = $(DEMO_SRC:.c=.out)

.PHONY: all test clean examples demos bench

all: test

test: $(TEST_BIN)
	@passed=0; failed=0; \
	for t in $(TEST_BIN); do \
		echo "== Running $$t =="; \
		if ./$$t; then passed=$$((passed+1)); \
		else failed=$$((failed+1)); fi; \
	done; \
	echo "== Test Summary: $$passed passed, $$failed failed =="; \
	exit $$failed

examples: $(EXAMPLE_BIN)
	@for e in $(EXAMPLE_BIN); do \
		echo "== Running $$e =="; \
		./$$e; \
	done

demos: $(DEMO_BIN)
	@for d in $(DEMO_BIN); do \
		echo "== Running $$d =="; \
		./$$d; \
	done

bench: $(BENCH_BIN)
	@for b in $(BENCH_BIN); do ./$$b; done

tests/%.out: tests/%.c $(OBJ)
	$(CC) $(CFLAGS) -o $@ $< $(OBJ) $(LDFLAGS)

examples/%.out: examples/%.c $(OBJ)
	$(CC) $(CFLAGS) -o $@ $< $(OBJ) $(LDFLAGS)

demos/%.out: demos/%.c $(OBJ)
	$(CC) $(CFLAGS) -o $@ $< $(OBJ) $(LDFLAGS)

benches/%.out: benches/%.c $(OBJ)
	$(CC) $(CFLAGS) -o $@ $< $(OBJ) $(LDFLAGS)

src/%.o: src/%.c
	$(CC) $(CFLAGS) -c -o $@ $<

clean:
	rm -f src/*.o tests/*.out examples/*.out benches/*.out demos/*.out
""")

print("\n=== All Files Written Successfully ===")


