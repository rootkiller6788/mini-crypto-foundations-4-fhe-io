/*
 * noise_model.c — Noise budget tracking and growth prediction for FHE
 *
 * The noise budget is the fundamental resource in FHE. Every homomorphic
 * operation consumes budget; when budget reaches zero, decryption fails.
 * Bootstrapping fully replenishes the budget.
 *
 * Three additive noise models:
 *   SIMPLE:  Pessimistic upper-bound, fast
 *   AVERAGE: Statistical expectation, moderate accuracy
 *   TIGHT:   Subgaussian tail bound, high accuracy (more complex)
 *
 * Reference:
 *   Gentry (STOC 2009) — §4: Bootstrapping and noise analysis
 *   Brakerski, Gentry, Vaikuntanathan (ITCS 2012) — §3: Modulus switching and noise
 *   Costache, Smart (2016) — "Which ring for LWE-based FHE?"
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>
#include <assert.h>
#include "noise_model.h"

/* ----------------------------------------------------------------------------
 * Noise Budget Tracking  (L1)
 * ---------------------------------------------------------------------------- */

NoiseBudget* noise_budget_create(const SHEParams* params) {
    if (!params) return NULL;
    NoiseBudget* budget = (NoiseBudget*)calloc(1, sizeof(NoiseBudget));
    if (!budget) return NULL;
    budget->initial_budget = params->noise_max - params->noise_fresh;
    budget->current_budget = budget->initial_budget;
    budget->consumed = 0.0;
    budget->operations_done = 0;
    budget->bootstraps_done = 0;
    return budget;
}

NoiseBudget* noise_budget_copy(const NoiseBudget* budget) {
    if (!budget) return NULL;
    NoiseBudget* copy = (NoiseBudget*)calloc(1, sizeof(NoiseBudget));
    if (!copy) return NULL;
    memcpy(copy, budget, sizeof(NoiseBudget));
    return copy;
}

void noise_budget_free(NoiseBudget* budget) {
    free(budget);
}

void noise_budget_consume_add(NoiseBudget* budget, int count) {
    if (!budget || count <= 0) return;
    /* Additions consume very little noise: ~1 per operation */
    for (int i = 0; i < count; i++) {
        budget->current_budget -= 1.0;
        budget->consumed += 1.0;
        budget->operations_done++;
    }
    if (budget->current_budget < 0.0) budget->current_budget = 0.0;
}

void noise_budget_consume_mul(NoiseBudget* budget, int count) {
    if (!budget || count <= 0) return;
    /* Multiplications are expensive: noise doubles roughly each time.
     * η → η²·n·B² + fresh. We use a simplified model:
     * Each multiplication consumes budget_factor * current_budget.
     * For conservative tracking: consume = initial_budget / max_depth. */
    double per_mul = budget->initial_budget / 8.0;
    for (int i = 0; i < count; i++) {
        budget->current_budget -= per_mul;
        budget->consumed += per_mul;
        budget->operations_done++;
    }
    if (budget->current_budget < 0.0) budget->current_budget = 0.0;
}

void noise_budget_replenish(NoiseBudget* budget, double fresh_noise) {
    (void)fresh_noise;  /* Budget fully resets to initial; fresh_noise tracked elsewhere */
    if (!budget) return;
    /* Bootstrapping resets noise to fresh_noise.
     * The budget is fully restored. */
    budget->current_budget = budget->initial_budget;
    budget->consumed = 0.0;
    budget->bootstraps_done++;
}

int noise_budget_can_multiply(const NoiseBudget* budget) {
    if (!budget) return 0;
    return (budget->current_budget > budget->initial_budget * 0.125) ? 1 : 0;
}

int noise_budget_can_sustain(const NoiseBudget* budget, int additional_depth) {
    if (!budget || additional_depth < 0) return 0;
    double per_level = budget->initial_budget / 8.0;
    return (budget->current_budget > per_level * additional_depth) ? 1 : 0;
}

/* ----------------------------------------------------------------------------
 * Noise Growth Models  (L2, L5)
 * ---------------------------------------------------------------------------- */

NoiseGrowthModel* noise_model_create(NoiseModelType type,
                                     const SHEParams* params) {
    if (!params) return NULL;
    NoiseGrowthModel* model = (NoiseGrowthModel*)calloc(1, sizeof(NoiseGrowthModel));
    if (!model) return NULL;
    model->type = type;
    model->fresh_noise = params->noise_fresh;
    model->noise_ceiling = params->noise_max;
    model->ring_dim = params->n;
    model->secret_bound = (double)params->B;

    switch (type) {
        case NOISE_MODEL_SIMPLE:
            /* Pessimistic: each addition costs 1, each multiplication
             * multiplies noise by n*B^2 and adds fresh noise. */
            model->add_overhead = 1.0;
            model->mul_coeff = (double)params->n * params->B * params->B;
            model->relin_overhead = 2.0 * params->sigma * params->n;
            break;
        case NOISE_MODEL_AVERAGE:
            /* Statistical: noise grows by expected values.
             * Average addition overhead is smaller, multiplication
             * coefficient reduced by factor 2 for average case. */
            model->add_overhead = 0.5;
            model->mul_coeff = (double)params->n * params->B * 0.5;
            model->relin_overhead = params->sigma * sqrt((double)params->n);
            break;
        case NOISE_MODEL_TIGHT:
            /* Tight subgaussian bound: Σ (subgaussian norm)^2.
             * add_overhead is dominated by subgaussian squared norm
             * of fresh noise terms. */
            model->add_overhead = 0.3;
            model->mul_coeff = sqrt((double)params->n) * params->B;
            model->relin_overhead = params->sigma * log((double)params->n);
            break;
        default:
            free(model);
            return NULL;
    }
    return model;
}

void noise_model_free(NoiseGrowthModel* model) {
    free(model);
}

double noise_est_add(const NoiseGrowthModel* model,
                     double input_noise, int num_adds) {
    if (!model) return input_noise;
    double noise = input_noise;
    for (int i = 0; i < num_adds; i++) {
        noise += model->add_overhead;
    }
    return noise;
}

/*
 * noise_est_mul_chain: Estimate noise after d sequential multiplications.
 *
 * In RLWE FHE, each multiplication produces noise:
 *   η_new ≈ η_a·η_b·n·B² + relin_noise
 *
 * For a chain where we multiply into accum (fresh ciphertext as one operand):
 *   η_next ≈ η_curr·fresh·n·B² + relin_noise
 *
 * For multiple consecutive multiplications, the noise grows multiplicatively.
 */
double noise_est_mul_chain(const NoiseGrowthModel* model,
                           double input_noise, int num_muls) {
    if (!model) return input_noise;
    double noise = input_noise;
    for (int i = 0; i < num_muls; i++) {
        noise = noise * noise * model->mul_coeff +
                model->relin_overhead + model->fresh_noise;
        /* Clamp at ceiling */
        if (noise > model->noise_ceiling) {
            noise = model->noise_ceiling;
            break;
        }
    }
    return noise;
}

/*
 * noise_est_circuit: Estimate noise after evaluating a circuit.
 *
 * Walks the circuit gates, tracking the maximum noise among all wires.
 * This is an overestimate — uses max wire noise at each gate output.
 */
double noise_est_circuit(const NoiseGrowthModel* model,
                         double input_noise,
                         const SHECircuit* circuit) {
    if (!model || !circuit) return input_noise;
    int total_wires = circuit->num_gates + circuit->num_inputs;
    double* wire_noise = (double*)calloc((size_t)total_wires, sizeof(double));
    if (!wire_noise) return model->noise_ceiling;

    /* Initialize input wires */
    for (int i = 0; i < circuit->num_inputs; i++) {
        wire_noise[i] = input_noise;
    }

    double max_noise = input_noise;
    for (int i = 0; i < circuit->num_gates; i++) {
        SHEGate* g = &circuit->gates[i];
        double na = wire_noise[g->input_a];
        double nb = (g->input_b >= 0) ? wire_noise[g->input_b] : na;
        double n_out;

        switch (g->type) {
            case GATE_ADD:
                n_out = na + nb + model->add_overhead;
                break;
            case GATE_MULT:
                n_out = na * nb * model->mul_coeff +
                        model->relin_overhead + model->fresh_noise;
                break;
            case GATE_NAND:
                n_out = na * nb * model->mul_coeff +
                        model->relin_overhead + model->fresh_noise +
                        model->add_overhead;  /* NOT adds small amount */
                break;
            case GATE_REFRESH:
                n_out = model->fresh_noise;  /* Bootstrapping resets noise */
                break;
            case GATE_MODSWITCH:
                n_out = na * 0.1 + model->relin_overhead * 0.1;
                break;
            case GATE_KEYSWITCH:
                n_out = na + model->relin_overhead;
                break;
            default:
                n_out = na;
                break;
        }

        wire_noise[g->output] = n_out;
        if (n_out > max_noise) max_noise = n_out;
    }

    free(wire_noise);
    return (max_noise > model->noise_ceiling) ? model->noise_ceiling : max_noise;
}

int noise_est_max_depth(const NoiseGrowthModel* model,
                        double input_noise) {
    if (!model) return 0;
    double noise = input_noise;
    int depth = 0;
    while (noise < model->noise_ceiling && depth < 100) {
        noise = noise * noise * model->mul_coeff +
                model->relin_overhead + model->fresh_noise;
        depth++;
    }
    return depth - 1;
}

/* ----------------------------------------------------------------------------
 * Noise Ceiling Analysis  (L4)
 * ---------------------------------------------------------------------------- */

double noise_ceiling_compute(const SHEParams* params) {
    if (!params) return 0.0;
    /* The fundamental invariant: For decryption to succeed,
     * ||c0 + c1·s||_∞ < q/4.
     * Hence the noise ceiling is floor(q/4). */
    double ceiling = floor((double)params->q / 4.0);
    return ceiling;
}

int noise_is_safe(double noise, double ceiling) {
    return (noise < ceiling) ? 1 : 0;
}

double noise_margin_bits(double noise, double ceiling) {
    if (noise <= 0.0 || ceiling <= 0.0) return -1.0;
    if (noise >= ceiling) return 0.0;
    return log2(ceiling / noise);
}

/* ----------------------------------------------------------------------------
 * Depth-Aware Parameter Selection  (L5)
 * ---------------------------------------------------------------------------- */

int noise_params_for_depth(int target_depth, int sec_bits,
                           SHEParams* out_params) {
    if (target_depth < 0 || sec_bits < 1 || !out_params) return -1;
    memset(out_params, 0, sizeof(SHEParams));

    /* The fundamental inequality: to support depth L,
     * need log₂(q) ≳ Ω(L·log(n·B²)).
     * More precisely: η_{max} / η_{fresh} > (n·B²)^L */
    int n = (sec_bits < 32) ? 16 : (sec_bits < 64) ? 256 : 1024;
    /* Find q large enough for target_depth */
    double needed_ratio = pow((double)n * 1.0, (double)target_depth);
    int64_t q = 4 * (int64_t)ceil(3.2 * sqrt((double)n) * 2.0 * needed_ratio);
    /* Round up to a reasonable modulus size */
    if (q < 7681) q = 7681;
    if (target_depth > 3) {
        int bits = (int)(log2(needed_ratio) * target_depth / 2.0);
        if (bits < 20) bits = 20;
        if (bits > 60) bits = 60;
        q = 1LL << bits;
    }

    out_params->n = n;
    out_params->q = q;
    out_params->sigma = 3.2;
    out_params->B = 1;
    out_params->depth = target_depth;
    out_params->sec_bits = sec_bits;
    out_params->t = (double)q / 2.0;
    out_params->delta = (double)q / out_params->t;
    out_params->q_over_4 = q / 4;
    out_params->noise_fresh = out_params->sigma * sqrt((double)n) * 2.0;
    out_params->noise_max = (double)q / 4.0;
    return 0;
}

/*
 * noise_required_bootstraps: Determine where bootstrapping is needed.
 *
 * For a circuit with given gate structure, the noise after each
 * multiplicative layer grows exponentially. We compute positions
 * where bootstrapping gates must be inserted to keep noise below ceiling.
 */
int noise_required_bootstraps(const SHECircuit* circuit,
                              const NoiseGrowthModel* model,
                              int* bootstrap_positions,
                              int max_positions) {
    if (!circuit || !model || !bootstrap_positions || max_positions <= 0) return 0;
    int count = 0;
    double noise_accum = model->fresh_noise;
    int consecutive_muls = 0;

    for (int i = 0; i < circuit->num_gates && count < max_positions; i++) {
        SHEGate* g = &circuit->gates[i];
        if (g->type == GATE_MULT || g->type == GATE_NAND) {
            consecutive_muls++;
            noise_accum = noise_accum * noise_accum * model->mul_coeff +
                          model->relin_overhead + model->fresh_noise;
        } else if (g->type == GATE_ADD) {
            noise_accum += model->add_overhead;
        }

        if (noise_accum > model->noise_ceiling * 0.5 || consecutive_muls >= 3) {
            bootstrap_positions[count++] = i;
            noise_accum = model->fresh_noise;
            consecutive_muls = 0;
        }
    }
    return count;
}

/* ----------------------------------------------------------------------------
 * BGV Modulus Chain Analysis  (L8)
 * ---------------------------------------------------------------------------- */

BGVModulusChain* bgv_chain_create(const SHEParams* base_params, int levels) {
    if (!base_params || levels <= 0) return NULL;
    BGVModulusChain* chain = (BGVModulusChain*)calloc(1, sizeof(BGVModulusChain));
    if (!chain) return NULL;

    chain->levels = levels;
    chain->moduli = (int64_t*)calloc((size_t)levels, sizeof(int64_t));
    chain->noise_per_level = (double*)calloc((size_t)levels, sizeof(double));
    if (!chain->moduli || !chain->noise_per_level) {
        free(chain->moduli); free(chain->noise_per_level); free(chain);
        return NULL;
    }

    /* Build modulus chain: q_L > q_{L-1} > ... > q_0.
     * Each level reduces modulus by roughly log₂(n·B²) bits. */
    int64_t q = base_params->q;
    int log_reduce = (int)ceil(log2((double)base_params->n * base_params->B * base_params->B));
    for (int i = levels - 1; i >= 0; i--) {
        chain->moduli[i] = q;
        q >>= log_reduce;
        if (q < 16) q = 16;
    }

    /* Compute noise at each level */
    chain->noise_per_level[0] = base_params->noise_fresh;
    double noise = chain->noise_per_level[0];
    for (int i = 1; i < levels; i++) {
        noise = noise * noise * (double)base_params->n * base_params->B * base_params->B +
                base_params->noise_fresh;
        chain->noise_per_level[i] = noise;
    }

    chain->total_noise_growth = noise - chain->noise_per_level[0];
    if (chain->total_noise_growth > 0 && levels > 1) {
        chain->noise_growth_rate = chain->total_noise_growth / (double)(levels - 1);
    } else {
        chain->noise_growth_rate = 0.0;
    }
    return chain;
}

void bgv_chain_free(BGVModulusChain* chain) {
    if (!chain) return;
    free(chain->moduli);
    free(chain->noise_per_level);
    free(chain);
}

void bgv_chain_print(const BGVModulusChain* chain) {
    if (!chain) { printf("BGVModulusChain: (null)\n"); return; }
    printf("BGVModulusChain: levels=%d growth=%.1f rate=%.2f\n",
           chain->levels, chain->total_noise_growth, chain->noise_growth_rate);
    for (int i = 0; i < chain->levels && i < 8; i++) {
        printf("  L%d: q=%lld noise=%.1f\n", i,
               (long long)chain->moduli[i], chain->noise_per_level[i]);
    }
    if (chain->levels > 8) printf("  ... (%d more levels)\n", chain->levels - 8);
}

/*
 * bgv_noise_after_level: Compute accumulated noise at level ℓ.
 *
 * BGV key insight: By reducing modulus after each multiplication,
 * noise grows LINEARLY in L, not exponentially. The modulus switching
 * scales noise down by factor q_{ℓ-1}/q_ℓ, preventing exponential growth.
 *
 * η_ℓ = (q_{ℓ-1}/q_ℓ)·η_{ℓ-1}·n·B² + η_fresh
 */
double bgv_noise_after_level(const BGVModulusChain* chain, int level) {
    if (!chain || level < 0) return 0.0;
    if (level >= chain->levels) level = chain->levels - 1;
    return chain->noise_per_level[level];
}

/* ----------------------------------------------------------------------------
 * Utilities
 * ---------------------------------------------------------------------------- */

void noise_budget_print_bar(const NoiseBudget* budget, int width) {
    if (!budget) { printf("NoiseBudget: (null)\n"); return; }
    double ratio = budget->current_budget / budget->initial_budget;
    int fill = (int)(ratio * width);
    if (fill < 0) fill = 0;
    if (fill > width) fill = width;

    printf("[");
    for (int i = 0; i < width; i++) {
        printf("%c", (i < fill) ? '#' : ' ');
    }
    printf("] %.0f%% (%.0f/%.0f) ops=%d bootstraps=%d\n",
           ratio * 100.0,
           budget->current_budget, budget->initial_budget,
           budget->operations_done, budget->bootstraps_done);
}

void noise_model_print(const NoiseGrowthModel* model) {
    if (!model) { printf("NoiseGrowthModel: (null)\n"); return; }
    printf("NoiseGrowthModel: type=%d fresh=%.1f add=%.2f mul=%.2f\n"
           "                  relin=%.1f ceil=%.1f dim=%d B=%.1f\n",
           model->type, model->fresh_noise, model->add_overhead,
           model->mul_coeff, model->relin_overhead, model->noise_ceiling,
           model->ring_dim, model->secret_bound);
}

int noise_to_depth_remaining(double noise, double ceiling,
                             const NoiseGrowthModel* model) {
    if (!model || noise >= ceiling) return 0;
    double n = noise;
    int depth = 0;
    while (n < ceiling && depth < 50) {
        n = n * n * model->mul_coeff +
            model->relin_overhead + model->fresh_noise;
        if (n < ceiling) depth++;
    }
    return depth;
}
