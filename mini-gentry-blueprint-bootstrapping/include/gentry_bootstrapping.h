/*
 * gentry_bootstrapping.h — Gentry's Bootstrapping Theorem for FHE
 *
 * Implements the core bootstrapping blueprint from Gentry's 2009 STOC paper
 * "Fully Homomorphic Encryption Using Ideal Lattices".
 *
 * The Bootstrapping Theorem (Gentry 2009):
 *   If ε is a bootstrapable somewhat homomorphic encryption scheme,
 *   then ε can be converted into a fully homomorphic encryption scheme.
 *
 * A scheme is "bootstrappable" if it can homomorphically evaluate its
 * own (augmented) decryption circuit plus one additional NAND gate.
 *
 * Key Insight: Given a ciphertext c = Enc(pk, m) with noise η,
 * bootstrapping produces Enc(pk₂, m) with FIXED small noise η₀,
 * regardless of the original noise level. This "refreshes" the
 * ciphertext, enabling unlimited-depth circuit evaluation.
 *
 * The bootstrap procedure (Recrypt):
 *   1. Encrypt the secret key: Enc(pk₂, sk₁)  (circular security)
 *   2. Homomorphically decrypt c under the encryption of sk₁
 *   3. Output is Enc(pk₂, m) with fresh noise
 *
 * Knowledge coverage:
 *   L1: Bootstrapable scheme, Recrypt, circular security, noise budget
 *   L2: Homomorphic evaluation of decryption, ciphertext refresh
 *   L3: Ring operations under homomorphic encryption
 *   L4: Gentry's Bootstrapping Theorem (correctness proof)
 *   L5: Recrypt algorithm, depth estimation, squashing parameter selection
 *   L6: Circuit evaluation with bootstrapping
 *   L7: Encrypted database query, private function evaluation
 *   L8: Second-generation FHE (BGV, GSW), leveled→fully step
 *
 * Reference:
 *   Gentry (STOC 2009) — "Fully Homomorphic Encryption Using Ideal Lattices"
 *   Gentry, Halevi (EUROCRYPT 2011) — "Implementing Gentry's FHE Scheme"
 *   Smart, Vercauteren (PKC 2010) — "Fully Homomorphic Encryption with Small Key"
 *   Brakerski, Gentry, Vaikuntanathan (ITCS 2012) — BGV scheme
 *   Gentry, Sahai, Waters (CRYPTO 2013) — GSW scheme
 *
 * Courses: MIT 6.875, Stanford CS355, Berkeley CS294, CMU 15-859, Princeton COS 598C
 */

#ifndef GENTRY_BOOTSTRAPPING_H
#define GENTRY_BOOTSTRAPPING_H

#include "lattice_crypto.h"
#include "she_scheme.h"
#include "homomorphic_ops.h"
#include "noise_model.h"

/* ================================================================
 * L1: Core Definitions — Bootstrapable Scheme
 * ================================================================ */

/*
 * BootstrapParameters captures the conditions under which a SHE
 * scheme can bootstrap itself. The fundamental inequality:
 *
 *   D_dec(ε_sk) + depth(NAND) ≤ D_eval(ε)
 *
 * where D_dec is the depth of the augmented decryption circuit
 * (after squashing), and D_eval is the maximum circuit depth the
 * SHE scheme can evaluate before decryption fails.
 */
typedef struct {
    int    max_eval_depth;       /* D_eval: max multiplicative depth SHE can handle */
    int    dec_circuit_depth;    /* D_dec: depth of (squashed) decryption circuit */
    double fresh_noise;         /* η₀: noise in fresh ciphertext */
    double noise_ceiling;       /* η_max: noise at which decryption fails */
    int    squashing_enabled;    /* Whether decryption circuit has been squashed */
    int    sec_param;            /* λ: security parameter */
    double circular_security_degradation; /* security loss from key-encrypts-key */
} BootstrapParameters;

/* Bootstrapable scheme verdict */
typedef enum {
    BOOTSTRAP_FULLY = 0,        /* Can bootstrap: FHE ready */
    BOOTSTRAP_NEARLY = 1,       /* Close but needs more squashing */
    BOOTSTRAP_DEPTH_TOO_DEEP = 2, /* Decryption circuit too deep */
    BOOTSTRAP_NOISE_TOO_HIGH = 3,  /* Noise ceiling too low */
    BOOTSTRAP_NOT_CIRCULAR = 4,    /* Circular security assumption not met */
    BOOTSTRAP_ERROR = 5
} BootstrapVerdict;

/*
 * RecryptState holds the state of a bootstrapping operation.
 * This is the central data structure for Gentry's Recrypt algorithm.
 */
typedef struct {
    SHEPublicKey*  pk2;          /* Secondary public key for output encryption */
    SHECiphertext* encrypted_sk; /* Enc(pk₂, sk₁): circular security core */
    SHECiphertext* input_ct;     /* Input ciphertext to be refreshed */
    SHECiphertext* output_ct;    /* Output: Enc(pk₂, m) with fresh noise */
    double         input_noise;  /* Noise level of input */
    double         output_noise; /* Noise level after bootstrapping */
    int            depth_before; /* Homomorphic depth before bootstrapping */
    int            depth_after;  /* Homomorphic depth after bootstrapping */
    double         elapsed_ms;   /* Timing */
} RecryptState;

/* ================================================================
 * L1: FHE Construction from Bootstrapable SHE
 * ================================================================ */

/*
 * FHEContext: A fully homomorphic encryption scheme obtained by
 * applying Gentry's bootstrapping theorem to a bootstrapable
 * SHE scheme. Supports evaluation of circuits of arbitrary depth.
 */
typedef struct {
    SHEScheme*      base_scheme;     /* Underlying bootstrapable SHE */
    BootstrapParameters params;      /* Bootstrap parameters */
    SHEKeyPair*     key_pair;        /* Current key pair */
    int             bootstrap_count; /* How many times bootstrapping applied */
    double          total_overhead_ms; /* Performance tracking */
    int             depth_capacity;  /* Remaining evaluable depth */
} FHEContext;

/* ================================================================
 * L4: Bootstrapping Theorem — Parameter Analysis
 * ================================================================ */

/* Check if given SHE scheme parameters satisfy bootstrappability */
BootstrapVerdict gentry_check_bootstrappable(const SHEScheme* scheme,
                                               const SHECircuit* dec_circuit,
                                               BootstrapParameters* out_params);

/* Compute the depth of the (augmented) decryption circuit */
int gentry_compute_decryption_depth(const SHEScheme* scheme);

/* Estimate required squashing to make decryption circuit shallow enough */
int gentry_estimate_squashing_params(const SHEScheme* scheme,
                                       int target_depth,
                                       int* out_sparse_subset_size,
                                       int* out_hint_precision);

/* ================================================================
 * L5: Recrypt Algorithm — The Core Bootstrap Operation
 * ================================================================ */

/*
 * gentry_recrypt: Execute one bootstrap "refresh" operation.
 *
 * Given ciphertext c = Enc(pk₁, m) with noise η,
 * produce c' = Enc(pk₂, m) with fresh noise η₀.
 *
 * Algorithm (Gentry §4.1):
 *   1. sk₁_enc = Enc(pk₂, sk₁)  [circular security — one-time precomputation]
 *   2. Evaluate the decryption circuit homomorphically:
 *      c' = Eval(pk₂, Dec, sk₁_enc, c)
 *   3. Output c' (now encrypts m under pk₂ with fresh noise)
 *
 * Complexity: O(λ³) per recrypt (dominated by the decryption circuit evaluation)
 */
RecryptState* gentry_recrypt_init(const SHEKeyPair* kp1,
                                    const SHEKeyPair* kp2,
                                    const SHECiphertext* input_ct);

int gentry_recrypt_execute(RecryptState* state,
                             const SHEScheme* scheme,
                             const BootstrapParameters* params);

SHECiphertext* gentry_recrypt_get_output(const RecryptState* state);

void gentry_recrypt_free(RecryptState* state);

/* ================================================================
 * L5: Full Bootstrapping Pipeline
 * ================================================================ */

/*
 * gentry_perform_bootstrapping: Full bootstrap cycle.
 *
 * Steps:
 *   1. Measure current noise level
 *   2. If noise exceeds threshold, invoke Recrypt
 *   3. Update ciphertext with refreshed version
 *   4. Update noise budget
 *
 * Returns 0 on success, negative on error.
 */
int gentry_perform_bootstrapping(FHEContext* fhe,
                                   SHECiphertext** ciphertext,
                                   int force);

/* ================================================================
 * L6: Homomorphic Circuit Evaluation with Bootstrapping
 * ================================================================ */

/*
 * Evaluate an arbitrary-depth circuit using bootstrapping.
 * Bootstrapping is invoked whenever the noise budget nears depletion.
 */
int fhe_evaluate_circuit(FHEContext* fhe,
                          const SHEGate* gates, int num_gates,
                          SHECiphertext** inputs, int num_inputs,
                          SHECiphertext*** outputs, int* num_outputs);

/*
 * Decision procedure: when to bootstrap?
 * Returns 1 if bootstrapping should be invoked before the next
 * multiplication, based on current noise budget and operation type.
 */
int fhe_should_bootstrap(const NoiseBudget* budget,
                           SHEGateType next_op);

/* ================================================================
 * L7: Application — Encrypted Computation Delegation
 * ================================================================ */

typedef struct {
    FHEContext* fhe;
    SHECiphertext** encrypted_input;
    int num_inputs;
    int num_outputs;
    SHECiphertext** encrypted_output;
    double compute_time_ms;
} FHEPrivateCompute;

/*
 * Client-side: Encrypt sensitive data for cloud computation.
 * The client sends encrypted data, the cloud evaluates a function,
 * and returns encrypted results that only the client can decrypt.
 */
FHEPrivateCompute* fhe_client_encrypt(FHEContext* fhe,
                                        const int* plaintexts,
                                        int num_inputs);

/*
 * Server-side: Evaluate a function on encrypted data.
 * This is the "universal" homomorphic processing loop.
 */
int fhe_server_evaluate(FHEPrivateCompute* pc,
                          int (*function)(const int*, int, int*),
                          int output_len);

/*
 * Client-side: Decrypt the result from the server.
 */
int* fhe_client_decrypt(FHEPrivateCompute* pc);

void fhe_private_compute_free(FHEPrivateCompute* pc);

/* ================================================================
 * L8: Second-Generation FHE — Leveled to Fully
 * ================================================================ */

/*
 * BGV-style modulus switching: Reduce modulus and noise simultaneously.
 *   q_i -> q_{i-1}, noise η -> (q_{i-1}/q_i)·η + small_addition
 * Effectively "resets" the noise growth rate without bootstrapping.
 */
int bgv_modulus_switch(SHECiphertext* ct, int new_modulus_bits);

/*
 * GSW-style flattening: Reduce error growth to additive from multiplicative.
 * GSW avoids bootstrapping for moderate-depth circuits through
 * the "approximate eigenvector" method.
 */
int gsw_flatten_ciphertext(SHECiphertext* ct);

/*
 * Convert a "leveled" FHE scheme (fixed depth L) to a "pure" FHE
 * (unlimited depth) via bootstrapping. This is the canonical
 * application of Gentry's blueprint to second-generation schemes.
 */
int leveled_to_fully_homomorphic(FHEContext* fhe);

/* ================================================================
 * Analysis & Reporting
 * ================================================================ */

void gentry_bootstrap_params_print(const BootstrapParameters* params);

const char* gentry_bootstrap_verdict_string(BootstrapVerdict v);

void gentry_recrypt_state_print(const RecryptState* state);

void gentry_noise_budget_print(const NoiseBudget* budget);

void gentry_fhe_context_print(const FHEContext* fhe);

#endif /* GENTRY_BOOTSTRAPPING_H */
