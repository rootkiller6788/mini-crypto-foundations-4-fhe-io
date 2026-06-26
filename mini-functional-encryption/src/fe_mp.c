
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
    /* Copy a to avoid aliasing issues when r == a */
    fe_mpz_t src; fe_mpz_copy(&src, a);
    if (n >= 64) {
        int w = n / 64, b = n % 64;
        memset(r->limbs, 0, sizeof(r->limbs));
        for (int i = FE_MP_LIMBS - 1; i >= w; i--)
            r->limbs[i] = src.limbs[i - w];
        if (b > 0) {
            fe_mpz_t t; fe_mpz_copy(&t, r);
            memset(r->limbs, 0, sizeof(r->limbs));
            fe_mpz_shl(r, &t, b);
        }
        return;
    }
    memset(r->limbs, 0, sizeof(r->limbs));
    for (int i = FE_MP_LIMBS - 1; i >= 0; i--) {
        r->limbs[i] = src.limbs[i] << n;
        if (i > 0) r->limbs[i] |= (src.limbs[i - 1] >> (64 - n));
    }
}

void fe_mpz_shr(fe_mpz_t *r, const fe_mpz_t *a, int n) {
    if (n <= 0) { fe_mpz_copy(r, a); return; }
    /* Copy a to avoid aliasing issues when r == a */
    fe_mpz_t src; fe_mpz_copy(&src, a);
    if (n >= 64) {
        int w = n / 64, b = n % 64;
        memset(r->limbs, 0, sizeof(r->limbs));
        for (int i = 0; i < FE_MP_LIMBS - w; i++)
            r->limbs[i] = src.limbs[i + w];
        if (b > 0) {
            fe_mpz_t t; fe_mpz_copy(&t, r);
            memset(r->limbs, 0, sizeof(r->limbs));
            fe_mpz_shr(r, &t, b);
        }
        return;
    }
    memset(r->limbs, 0, sizeof(r->limbs));
    for (int i = 0; i < FE_MP_LIMBS; i++) {
        r->limbs[i] = src.limbs[i] >> n;
        if (i + 1 < FE_MP_LIMBS)
            r->limbs[i] |= (src.limbs[i + 1] << (64 - n));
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
    /* Final reduction: ensure r < p */
    while (fe_mpz_cmp(r, p) >= 0) fe_mpz_sub(r, r, p);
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
