/**
 * fhe_bootstrapping.h �� Gentry's Bootstrapping Theorem
 *
 * Converts a Somewhat Homomorphic Encryption (SHE) scheme into a
 * Fully Homomorphic Encryption (FHE) scheme by "refreshing" ciphertexts.
 *
 * Knowledge Coverage:
 *   L4: Gentry's Bootstrapping Theorem (STOC 2009)
 *   L5: Recrypt algorithm: Enc(pk2, sk1), then Eval homomorphically
 *   L5: Squashing the decryption circuit for bootstrappability
 *   L8: FHEW / TFHE gate bootstrapping (Ducas-Micciancio 2015)
 *   L5: Modulus switching: scale down modulus to reduce noise
 *
 * Bootstrapping Principle:
 *   Given ct = Enc(pk1, m) with large noise, and an encryption
 *   of sk1 under pk2: Enc(pk2, sk1), compute:
 *     ct_new = Eval(pk2, Dec_sk1, Enc(pk2, ct), Enc(pk2, sk1))
 *   The result ct_new encrypts the same m under pk2 with fresh noise.
 *
 * Circular Security:
 *   Bootstrapping requires encrypting sk1 under pk2 where pk2 might
 *   depend on sk1. This assumes "circular security" (1-circular secure),
 *   which is a standard but non-standard-model assumption.
 *
 * References:
 *   Gentry (2009). "Fully Homomorphic Encryption Using Ideal Lattices." STOC.
 *   Gentry (2009). PhD Thesis, Stanford University.
 *   Ducas & Micciancio (2015). "FHEW: Bootstrapping in < 1 sec." EUROCRYPT.
 *   Chillotti et al. (2016). "TFHE: Fast FHE over the Torus." ASIACRYPT.
 *
 * Curriculum Mapping:
 *   Stanford CS355 �� Gentry's blueprint
 *   MIT 6.876 �� Bootstrapping and circular security
 *   Berkeley CS294 �� FHEW/TFHE fast bootstrapping
 */

#ifndef FHE_BOOTSTRAPPING_H
#define FHE_BOOTSTRAPPING_H

#include "fhe_core.h"
#include "fhe_math.h"
#include "fhe_scheme.h"

/* ---------------------------------------------------------------------------
 * L4: Gentry's Bootstrapping Theorem
 * ---------------------------------------------------------------------------
 * Theorem (Bootstrapping):
 *   Let E be an SHE scheme that can homomorphically evaluate its own
 *   augmented decryption circuit Dec* (the decryption circuit plus one
 *   additional NAND gate). Then E can be transformed into an FHE scheme.
 *
 * Definition (Bootstrappable):
 *   An SHE scheme E is "bootstrappable" if its decryption circuit D_E
 *   (with depth d_D) can be evaluated by E itself, i.e.,
 *   the set of circuits evaluable by E includes D_E + one NAND gate.
 */

#define BOOTSTRAP_DEC_DEPTH_MAX 32

typedef struct {
    fhe_params_t inner_params;
    fhe_params_t outer_params;
    size_t       dec_depth;
    int          use_squashing;
    size_t       squashing_s;
} fhe_bootstrap_params_t;

/**
 * Recrypt: Refresh a "noisy" ciphertext into a "fresh" one.
 * Input:  ct_old = Enc(pk1, m) with high noise
 *         enc_sk = Enc(pk2, sk1), encrypted secret key hint
 * Output: ct_new = Enc(pk2, m) with low noise
 * Security assumption: 1-circular security.
 */
int fhe_recrypt(fhe_ciphertext_t *ct_new, const fhe_ciphertext_t *ct_old,
                const fhe_ciphertext_t *enc_sk,
                const fhe_public_key_t *pk2,
                const fhe_bootstrap_params_t *bparams);

/**
 * Squash: Transform the decryption circuit to be shallow enough
 * for bootstrapping. Replaces high-degree polynomial operations
 * with a sparse subset sum using "hints" about sk.
 * Hint_{i,j} = Enc(pk, s_i * 2^j) for digit decomposition.
 */
int fhe_squash_decryption_circuit(fhe_poly_t **hints, size_t num_hints,
                                   const fhe_secret_key_t *sk,
                                   const fhe_params_t *params);

/* ---------------------------------------------------------------------------
 * L5: FHEW-style Gate Bootstrapping
 * ---------------------------------------------------------------------------
 * FHEW (Ducas-Micciancio 2015): Bootstrapping a single NAND gate
 * in <1 second. Uses a homomorphic accumulator.
 */

typedef struct {
    fhe_gsw_ct_t *acc;
    fhe_poly_t   *test_vec;
    size_t        N;
    uint64_t      q;
} fhe_fhew_accumulator_t;

int fhe_fhew_accum_init(fhe_fhew_accumulator_t *acc,
                        const fhe_poly_t *test_vector,
                        const fhe_params_t *params);
int fhe_fhew_accum_update(fhe_fhew_accumulator_t *acc,
                          int bit, const fhe_gsw_ct_t *key_enc,
                          const fhe_params_t *params);
int fhe_fhew_extract(fhe_ciphertext_t *ct_out,
                     const fhe_fhew_accumulator_t *acc,
                     const fhe_params_t *params);

/**
 * FHEW gate bootstrapping: evaluate a NAND gate and refresh noise.
 * This is the core loop: every NAND gate followed by bootstrapping,
 * enabling circuits of arbitrary depth.
 */
int fhe_fhew_bootstrap_nand(fhe_ciphertext_t *ct_out,
                            const fhe_ciphertext_t *ct_a,
                            const fhe_ciphertext_t *ct_b,
                            const fhe_secret_key_t *sk_encrypted,
                            const fhe_params_t *params);

/* ---------------------------------------------------------------------------
 * L5: Modulus Switching (Brakerski 2012)
 * ---------------------------------------------------------------------------
 * Scale ciphertext from modulus q to q' < q, reducing noise proportionally.
 * c mod q with noise e. Scale: c' = round(c * q'/q). Noise e' = e * q'/q.
 * If q'/q < 1/2, noise reduced by factor ~q/q'. Alternative to bootstrapping
 * for leveled FHE: each multiplication switches to smaller modulus.
 */

int fhe_modulus_switch(fhe_ciphertext_t *ct_out, const fhe_ciphertext_t *ct_in,
                       uint64_t new_q);
int fhe_key_switch(fhe_ciphertext_t *ct_out, const fhe_ciphertext_t *ct_in,
                   const fhe_eval_key_t *ksk, const fhe_params_t *params);

#endif /* FHE_BOOTSTRAPPING_H */
