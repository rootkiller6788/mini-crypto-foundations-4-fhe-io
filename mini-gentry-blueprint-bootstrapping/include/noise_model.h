/*
 * noise_model.h — Noise Growth Analysis for RLWE-based FHE
 *
 * Provides rigorous noise tracking and prediction for the
 * bootstrapping theorem. The noise budget is the fundamental
 * resource in FHE — monitored like fuel in a spacecraft.
 *
 * The Noise Budget Concept:
 *   Budget = η_max - η_current
 *   When budget ≤ 0, decryption fails.
 *   Bootstrapping refills the budget to η_max - η₀.
 *
 * Noise Evolution Under Operations:
 *   Addition:  η_new = η_a + η_b + small_constant
 *   Multiplication (raw): η_new = η_a·η_b·(n·B²) + relinearization_noise
 *   Relinearization: η_new += log_base(q)·B·fresh_noise
 *   Modulus switching: η_new ≈ (q'/q)·η_old + rounding_noise
 *   Bootstrapping: η_new = η₀ (reset to fresh noise)
 *
 * Knowledge coverage:
 *   L1: Noise budget, noise growth
 *   L2: Additive vs multiplicative noise accumulation
 *   L3: Ring norm analysis for noise bounds
 *   L4: Noise ceiling theorem (decryption fails when noise ≥ q/4)
 *   L5: Noise estimation for circuit depth planning
 *   L8: Asymptotic noise analysis for leveled FHE
 *
 * Reference:
 *   Gentry (STOC 2009) — Noise analysis for bootstrapping
 *   Brakerski, Gentry, Vaikuntanathan (ITCS 2012) — BGV noise management
 *   Costache, Smart (2016) — Which ring for LWE-based FHE?
 *
 * Courses: MIT 6.875, CMU 15-859, Princeton COS 598C
 */

#ifndef NOISE_MODEL_H
#define NOISE_MODEL_H

#include "she_scheme.h"

/* ================================================================
 * L1: Noise Budget Tracking
 * ================================================================ */

/* Initialize noise budget from fresh scheme parameters */
NoiseBudget* noise_budget_create(const SHEParams* params);

/* Deep copy */
NoiseBudget* noise_budget_copy(const NoiseBudget* budget);

/* Free */
void noise_budget_free(NoiseBudget* budget);

/* Record an additive operation */
void noise_budget_consume_add(NoiseBudget* budget, int count);

/* Record a multiplicative operation */
void noise_budget_consume_mul(NoiseBudget* budget, int count);

/* Record a bootstrapping (refills budget) */
void noise_budget_replenish(NoiseBudget* budget, double fresh_noise);

/* Check if budget can sustain one more multiplication */
int noise_budget_can_multiply(const NoiseBudget* budget);

/* Check if budget can sustain d more multiplications */
int noise_budget_can_sustain(const NoiseBudget* budget, int additional_depth);

/* ================================================================
 * L2: Noise Growth Models
 * ================================================================ */

/*
 * NoiseGrowthModel: Predicts noise accumulation over circuit evaluation.
 *
 * Three models of increasing precision:
 *   SIMPLE:  Upper-bound model, pessimistic but fast
 *   AVERAGE: Statistical model based on expected noise
 *   TIGHT:   Tight bound using subgaussian tail analysis
 */
typedef enum {
    NOISE_MODEL_SIMPLE = 0,
    NOISE_MODEL_AVERAGE = 1,
    NOISE_MODEL_TIGHT = 2
} NoiseModelType;

typedef struct {
    NoiseModelType type;
    double         fresh_noise;        /* η₀ */
    double         add_overhead;       /* Overhead per addition */
    double         mul_coeff;          /* Coefficient for multiplicative term */
    double         relin_overhead;     /* Relinearization noise */
    double         noise_ceiling;      /* q/4 — decryption threshold */
    int            ring_dim;           /* n */
    double         secret_bound;       /* B */
} NoiseGrowthModel;

/* Create noise growth model */
NoiseGrowthModel* noise_model_create(NoiseModelType type,
                                        const SHEParams* params);

/* Free model */
void noise_model_free(NoiseGrowthModel* model);

/* Estimate noise after d additions */
double noise_est_add(const NoiseGrowthModel* model,
                       double input_noise, int num_adds);

/* Estimate noise after d multiplications */
double noise_est_mul_chain(const NoiseGrowthModel* model,
                              double input_noise, int num_muls);

/* Estimate noise after a circuit of given structure */
double noise_est_circuit(const NoiseGrowthModel* model,
                           double input_noise,
                           const SHECircuit* circuit);

/* Maximum sustainable multiplicative depth */
int noise_est_max_depth(const NoiseGrowthModel* model,
                          double input_noise);

/* ================================================================
 * L4: Noise Ceiling Analysis
 * ================================================================ */

/*
 * Compute the exact noise ceiling for a given parameter set.
 *
 * The decryption condition is:
 *   |c0 + c1·s mod q| < q/4  →  bit = (c0 + c1·s mod q) mod 2
 *
 * For RLWE-based schemes with odd modulus q:
 *   noise_ceiling = floor(q/4)
 *
 * The tight bound considers the canonical embedding norm
 * expansion factor δ_R = ||x·y||_can ≤ ||x||_can · ||y||_can
 */
double noise_ceiling_compute(const SHEParams* params);

/* Check if noise level is safe for decryption */
int noise_is_safe(double noise, double ceiling);

/* Margin in bits: log₂(ceiling/noise) */
double noise_margin_bits(double noise, double ceiling);

/* ================================================================
 * L5: Depth-Aware Parameter Selection
 * ================================================================ */

/*
 * Given a target circuit depth L, find the minimal parameter set
 * that supports L levels of multiplication without bootstrapping.
 *
 * Returns 0 on success, sets out_params.
 */
int noise_params_for_depth(int target_depth, int sec_bits,
                              SHEParams* out_params);

/*
 * Determine required bootstrapping frequency for a given circuit.
 *
 * Returns number of bootstrap operations needed to evaluate
 * the circuit to completion.
 */
int noise_required_bootstraps(const SHECircuit* circuit,
                                const NoiseGrowthModel* model,
                                int* bootstrap_positions,
                                int max_positions);

/* ================================================================
 * L8: Asymptotic Noise Analysis (Leveled FHE)
 * ================================================================ */

/*
 * BGV modulus chain analysis:
 *
 * Given L levels, modulus sizes q_L > q_{L-1} > ... > q_0,
 * compute the noise after each level of evaluation.
 *
 * The key BGV insight: by reducing modulus after each multiplication,
 * noise growth becomes ~ L·poly(n)·B² instead of ~ η₀^(2^L).
 */
typedef struct {
    int       levels;
    int64_t*  moduli;         /* q_L, q_{L-1}, ..., q_0 */
    double*   noise_per_level;
    double    total_noise_growth;
    double    noise_growth_rate; /* Linear factor per level */
} BGVModulusChain;

BGVModulusChain* bgv_chain_create(const SHEParams* base_params, int levels);
void bgv_chain_free(BGVModulusChain* chain);
void bgv_chain_print(const BGVModulusChain* chain);

/*
 * Compute the asymptotic noise growth in leveled FHE:
 *   η_L = η₀ + Σ_{i=1}^L (q_{i-1}/q_i)·n·B²·poly(n)
 *
 * With optimal modulus sizes, this is linear in L.
 */
double bgv_noise_after_level(const BGVModulusChain* chain, int level);

/* ================================================================
 * Utilities
 * ================================================================ */

void noise_budget_print_bar(const NoiseBudget* budget, int width);
void noise_model_print(const NoiseGrowthModel* model);

/*
 * Convert noise level to "remaining depth" estimate.
 * This is the fundamental question: "How many more multiplications
 * can I do before I need to bootstrap?"
 */
int noise_to_depth_remaining(double noise, double ceiling,
                               const NoiseGrowthModel* model);

#endif /* NOISE_MODEL_H */
