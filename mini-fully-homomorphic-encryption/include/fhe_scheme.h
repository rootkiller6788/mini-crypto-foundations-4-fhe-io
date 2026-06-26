/**
 * fhe_scheme.h — GSW Scheme Implementation
 *
 * The Gentry-Sahai-Waters (GSW) FHE scheme: matrix ciphertexts with
 * asymmetric noise growth. Multiplication noise grows as poly(λ) × (N+1)B
 * rather than B^2, enabling leveled FHE without modulus switching.
 *
 * Knowledge Coverage:
 *   L4: GSW scheme correctness: C·sk = μ·sk + e (small noise e)
 *   L5: Homomorphic NAND via matrix multiplication: C_nand = I_N - C1·C2
 *   L5: Flatten / BitDecomp / PowerOfTwo operations
 *   L4: Security reduction from LWE_{n,q,χ} to GSW IND-CPA
 *
 * GSW Scheme Overview:
 *   - Secret key sk = (1, -s)^T ∈ Z_q^{N+1} (or similar form)
 *   - Ciphertext C ∈ Z_q^{(N+1)×(N+1)·ℓ} satisfying C·sk = μ·sk + e
 *   - Homomorphic addition: C_add = C1 + C2  (noise adds)
 *   - Homomorphic multiplication: C_mul = C1 · G^{-1}(C2) (asymmetric noise)
 *
 * References:
 *   Gentry, Sahai, Waters (2013). "Homomorphic Encryption from Learning
 *     with Errors: Conceptually-Simpler, Asymptotically-Faster, Attribute-Based."
 *     CRYPTO 2013.
 *   Alperin-Sheriff & Peikert (2014). "Faster Bootstrapping." CRYPTO.
 *
 * Curriculum Mapping:
 *   Stanford CS355 — GSW scheme analysis
 *   MIT 6.876 — Matrix FHE constructions
 *   Berkeley CS294 — Lattice-based FHE
 */

#ifndef FHE_SCHEME_H
#define FHE_SCHEME_H

#include "fhe_core.h"
#include "fhe_math.h"

/* ---------------------------------------------------------------------------
 * L5: GSW Scheme Operations
 * --------------------------------------------------------------------------- */

/**
 * GSW secret key: vector t = (1, s_1, ..., s_n) ∈ Z_q^{n+1}
 * or in ring setting: (1, -s) in R_q^{2}
 * GSW.PowerOfTwo(sk) = (sk, 2·sk, 4·sk, ..., 2^{ℓ-1}·sk)
 */
typedef struct {
    fhe_poly_t *vec;     /* vector of ring elements */
    size_t      dim;     /* dimension */
    size_t      N;       /* ring dimension */
    uint64_t    q;       /* modulus */
} fhe_gsw_sk_t;

/** BitDecomp(x): decompose each coefficient of x into ℓ bits */
int fhe_bitdecomp(fhe_poly_t *out, const fhe_poly_t *x, size_t ell);

/** BitDecomp^{-1}(y): recombine bits into polynomial */
int fhe_bitdecomp_inv(fhe_poly_t *out, const fhe_poly_t *in, size_t ell);

/** PowerOfTwo(b): returns (b, 2b, 4b, ..., 2^{ℓ-1}b) */
int fhe_power_of_two(fhe_poly_t **out, const fhe_poly_t *b, size_t ell);

/** Flatten(c): BitDecomp(BitDecomp^{-1}(c)), ensures small entries
 *  for correct matrix multiplication in GSW */
int fhe_flatten(fhe_poly_t **out, fhe_poly_t **in,
                size_t rows, size_t ell);

/**
 * GSW.KeyGen(1^λ) → (pk, sk, ek):
 *   Sample s ← χ^n (small secret)
 *   Sample A ← Z_q^{m×n} uniformly
 *   Compute b = A·s + e (mod q)
 *   Output pk = (A, b), sk = s
 */
int fhe_gsw_keygen(fhe_public_key_t *pk, fhe_secret_key_t *sk,
                   fhe_eval_key_t *ek, const fhe_params_t *params);

/**
 * GSW.Encrypt(pk, μ) → C:
 *   Sample R ← {0,1}^{N×ℓ} uniformly
 *   C = Flatten(μ·I_N + BitDecomp(R·A || R·b))
 *   Output C as GSW ciphertext
 */
int fhe_gsw_encrypt(fhe_gsw_ct_t *ct, const fhe_plaintext_t *m,
                    const fhe_public_key_t *pk, const fhe_params_t *params);

/**
 * GSW.Decrypt(sk, C) → μ:
 *   Let v be row i of C (coefficient closest to q/2).
 *   Compute x = ⟨v, PowerOfTwo(sk)⟩ mod q.
 *   Output μ = round(x · (2/q)) mod 2
 */
int fhe_gsw_decrypt(fhe_plaintext_t *m, const fhe_gsw_ct_t *ct,
                    const fhe_secret_key_t *sk, const fhe_params_t *params);

/**
 * GSW.HomNAND(C1, C2) → C_nand:
 *   C_nand = Flatten(I_N - C1 · G^{-1}(C2))
 *   where G is the gadget matrix for bit decomposition.
 *   This implements NAND (functionally complete), enabling any circuit.
 */
int fhe_gsw_nand(fhe_gsw_ct_t *out, const fhe_gsw_ct_t *c1,
                 const fhe_gsw_ct_t *c2, const fhe_params_t *params);

/**
 * GSW.HomAdd(C1, C2) → C_add:
 *   C_add = Flatten(C1 + C2)
 *   Noise grows additively: σ_new ≈ √(σ1² + σ2²)
 */
int fhe_gsw_add(fhe_gsw_ct_t *out, const fhe_gsw_ct_t *c1,
                const fhe_gsw_ct_t *c2, const fhe_params_t *params);

/**
 * GSW.HomMult(C1, C2) → C_mul:
 *   C_mul = Flatten(C1 · G^{-1}(C2))
 *   Asymmetric noise: if C1 encrypts μ1 with noise e1,
 *   noise ≈ (N+1)ℓ·B·e1 + μ1·e2
 */
int fhe_gsw_mult(fhe_gsw_ct_t *out, const fhe_gsw_ct_t *c1,
                 const fhe_gsw_ct_t *c2, const fhe_params_t *params);

/* ---------------------------------------------------------------------------
 * L4: Security Theorems
 * ---------------------------------------------------------------------------
 * Theorem (GSW IND-CPA Security):
 *   If LWE_{n,q,χ} is hard, then GSW is IND-CPA secure.
 *
 * Proof sketch (reduction):
 *   Given LWE oracle O that returns either (A, A·s+e) or (A, u) uniform:
 *   1. Set pk = (A, b) from oracle (A is the public matrix)
 *   2. For challenge (μ0, μ1): pick bit b, encrypt μb using pk
 *   3. If oracle = LWE: encryption produces valid GSW ciphertext
 *   4. If oracle = uniform: ciphertext is statistically independent of μ
 *   5. Distinguishing GSW ciphertexts ⇒ distinguishing LWE from uniform
 */

/** Security parameter estimation: given λ, compute required N */
size_t fhe_gsw_estimate_N(size_t lambda);

/** Compute noise growth for a circuit of depth d with NAND gates */
double fhe_gsw_noise_after_depth(int depth, const fhe_params_t *params);

/* ---------------------------------------------------------------------------
 * L5: GSW Allocations and Helpers
 * --------------------------------------------------------------------------- */

fhe_gsw_ct_t* fhe_gsw_ct_alloc(size_t N, uint64_t q);
void          fhe_gsw_ct_free(fhe_gsw_ct_t *ct);
int           fhe_gsw_ct_copy(fhe_gsw_ct_t *dst, const fhe_gsw_ct_t *src);

/** Encode a bit μ ∈ {0,1} into a plaintext polynomial */
void fhe_plaintext_encode_bit(fhe_plaintext_t *pt, int bit, const fhe_params_t *params);

/** Decode a plaintext polynomial back to a bit */
int fhe_plaintext_decode_bit(const fhe_plaintext_t *pt, const fhe_params_t *params);

/** Encode an integer mod p into a plaintext polynomial (constant term) */
void fhe_plaintext_encode_int(fhe_plaintext_t *pt, uint64_t val, const fhe_params_t *params);

/** Decode an integer from a plaintext polynomial */
uint64_t fhe_plaintext_decode_int(const fhe_plaintext_t *pt, const fhe_params_t *params);

#endif /* FHE_SCHEME_H */
