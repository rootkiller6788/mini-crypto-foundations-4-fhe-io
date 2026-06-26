
/**
 * params.c - Parameter Selection and Security Estimation
 *
 * Provides concrete parameter sets for Ring-LWE and Module-LWE
 * instantiations. Parameters follow NIST PQC recommendations
 * and the methodology of Albrecht et al. (2015, 2018).
 *
 * Security estimation uses the core-SVP hardness model:
 *   security ~ 0.292 * beta
 * where beta is the BKZ blocksize needed to solve the
 * underlying lattice problem.
 *
 * Knowledge coverage:
 *   L1 - Parameter sets for RLWE/MLWE
 *   L4 - Security estimation via core-SVP
 *   L6 - Standardized parameter presets (NIST levels)
 *   L8 - BKZ lattice reduction model
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>
#include <stdint.h>
#include "params.h"
#include "rlwe.h"
#include "module_lwe.h"

/* =================================================================
 * Parameter validation
 * ================================================================= */

bool params_validate(const ParamSet *ps) {
    if (!ps) return false;
    if (!params_n_is_power_of_two(ps->n)) return false;
    if (!params_n_in_range(ps->n)) return false;
    if (ps->q < 2) return false;
    if (ps->sigma < 0) return false;
    return true;
}

bool params_is_ntt_friendly(size_t n, uint64_t q) {
    if (n == 0) return false;
    uint64_t two_n = 2 * (uint64_t)n;
    return (q - 1) % two_n == 0;
}

bool params_n_is_power_of_two(size_t n) {
    return n > 0 && (n & (n - 1)) == 0;
}

bool params_n_in_range(size_t n) {
    return n > 0 && n <= POLY_MAX_DEGREE;
}

bool params_q_is_prime(uint64_t q) {
    if (q < 2) return false;
    if (q == 2 || q == 3) return true;
    if (q % 2 == 0) return false;
    if (q % 3 == 0) return false;

    /* Trial division up to sqrt(q) with 6k +/- 1 pattern */
    uint64_t limit = (uint64_t)sqrt((double)q) + 1;
    for (uint64_t i = 5; i <= limit; i += 6) {
        if (q % i == 0 || q % (i + 2) == 0) return false;
    }
    return true;
}

/* =================================================================
 * Preset parameter sets (L6)
 * ================================================================= */

static const ParamSet presets[] = {
    /* NewHope-512 */
    {
        .n = 512, .q = 12289,
        .sigma = 2.828, .eta = 0, .secret_hw = 64,
        .secret_dist = RLWE_ERR_TERNARY,
        .error_dist  = RLWE_ERR_BINOMIAL,
        .target_sec  = RLWE_SEC_128,
        .estimated_bits = 128,
        .ntt_friendly = true,
        .noise_bound = 12.0,
        .failure_prob = 1e-6,
        .preset_id = PARAMS_PRESET_NEWHOPE512,
        .name = "NewHope-512",
        .source = "Alkim et al., USENIX Security 2016"
    },
    /* NewHope-1024 */
    {
        .n = 1024, .q = 12289,
        .sigma = 2.828, .eta = 0, .secret_hw = 64,
        .secret_dist = RLWE_ERR_TERNARY,
        .error_dist  = RLWE_ERR_BINOMIAL,
        .target_sec  = RLWE_SEC_256,
        .estimated_bits = 256,
        .ntt_friendly = true,
        .noise_bound = 12.0,
        .failure_prob = 1e-9,
        .preset_id = PARAMS_PRESET_NEWHOPE1024,
        .name = "NewHope-1024",
        .source = "Alkim et al., USENIX Security 2016"
    },
    /* Kyber-512 (MLWE, k=2) */
    {
        .n = 256, .q = 3329,
        .sigma = 0.0, .eta = 2, .secret_hw = 0,
        .secret_dist = RLWE_ERR_BINOMIAL,
        .error_dist  = RLWE_ERR_BINOMIAL,
        .target_sec  = RLWE_SEC_128,
        .estimated_bits = 128,
        .ntt_friendly = true,
        .noise_bound = 4.0,
        .failure_prob = 2e-16,
        .preset_id = PARAMS_PRESET_KYBER512,
        .name = "Kyber-512",
        .source = "Schwabe et al., NIST PQC Round 3"
    },
    /* Kyber-768 (MLWE, k=3) */
    {
        .n = 256, .q = 3329,
        .sigma = 0.0, .eta = 2, .secret_hw = 0,
        .secret_dist = RLWE_ERR_BINOMIAL,
        .error_dist  = RLWE_ERR_BINOMIAL,
        .target_sec  = RLWE_SEC_192,
        .estimated_bits = 192,
        .ntt_friendly = true,
        .noise_bound = 4.0,
        .failure_prob = 2e-16,
        .preset_id = PARAMS_PRESET_KYBER768,
        .name = "Kyber-768",
        .source = "Schwabe et al., NIST PQC Round 3"
    },
    /* Kyber-1024 (MLWE, k=4) */
    {
        .n = 256, .q = 3329,
        .sigma = 0.0, .eta = 2, .secret_hw = 0,
        .secret_dist = RLWE_ERR_BINOMIAL,
        .error_dist  = RLWE_ERR_BINOMIAL,
        .target_sec  = RLWE_SEC_256,
        .estimated_bits = 256,
        .ntt_friendly = true,
        .noise_bound = 4.0,
        .failure_prob = 2e-16,
        .preset_id = PARAMS_PRESET_KYBER1024,
        .name = "Kyber-1024",
        .source = "Schwabe et al., NIST PQC Round 3"
    },
    /* LPR Tiny (n=256) */
    {
        .n = 256, .q = 7681,
        .sigma = 3.19, .eta = 0, .secret_hw = 32,
        .secret_dist = RLWE_ERR_TERNARY,
        .error_dist  = RLWE_ERR_GAUSSIAN,
        .target_sec  = RLWE_SEC_128,
        .estimated_bits = 100,
        .ntt_friendly = true,
        .noise_bound = 20.0,
        .failure_prob = 1e-3,
        .preset_id = PARAMS_PRESET_LPR_TINY,
        .name = "LPR-Tiny",
        .source = "Lyubashevsky-Peikert-Regev, Eurocrypt 2013"
    },
    /* LPR Medium (n=512) */
    {
        .n = 512, .q = 12289,
        .sigma = 3.19, .eta = 0, .secret_hw = 64,
        .secret_dist = RLWE_ERR_TERNARY,
        .error_dist  = RLWE_ERR_GAUSSIAN,
        .target_sec  = RLWE_SEC_128,
        .estimated_bits = 150,
        .ntt_friendly = true,
        .noise_bound = 20.0,
        .failure_prob = 1e-5,
        .preset_id = PARAMS_PRESET_LPR_MEDIUM,
        .name = "LPR-Medium",
        .source = "Lyubashevsky-Peikert-Regev, Eurocrypt 2013"
    },
    /* LPR Large (n=1024) */
    {
        .n = 1024, .q = 12289,
        .sigma = 3.19, .eta = 0, .secret_hw = 64,
        .secret_dist = RLWE_ERR_TERNARY,
        .error_dist  = RLWE_ERR_GAUSSIAN,
        .target_sec  = RLWE_SEC_256,
        .estimated_bits = 280,
        .ntt_friendly = true,
        .noise_bound = 20.0,
        .failure_prob = 1e-9,
        .preset_id = PARAMS_PRESET_LPR_LARGE,
        .name = "LPR-Large",
        .source = "Lyubashevsky-Peikert-Regev, Eurocrypt 2013"
    }
};

static const size_t num_presets = sizeof(presets) / sizeof(presets[0]);

const ParamSet* params_get_preset(ParamsPreset preset) {
    for (size_t i = 0; i < num_presets; i++) {
        if (presets[i].preset_id == preset) return &presets[i];
    }
    return NULL;
}

void params_to_rlwe(const ParamSet *ps, RLWEParams *rp) {
    if (!ps || !rp) return;
    rp->n = ps->n;
    rp->q = ps->q;
    rp->sigma = ps->sigma;
    rp->h = ps->secret_hw;
    rp->k_binomial = (uint8_t)ps->eta;
    rp->secret_dist = ps->secret_dist;
    rp->error_dist  = ps->error_dist;
    rp->sec_level   = ps->target_sec;
    rp->noise_bound = ps->noise_bound;
}

void params_to_mlwe(const ParamSet *ps, MLWEParams *mp) {
    if (!ps || !mp) return;
    mp->k = (ps->preset_id >= PARAMS_PRESET_KYBER512 &&
             ps->preset_id <= PARAMS_PRESET_KYBER1024) ?
             (size_t)(ps->preset_id - PARAMS_PRESET_KYBER512 + 2) : 2;
    mp->n = ps->n;
    mp->q = ps->q;
    mp->sigma = ps->sigma;
    mp->eta = ps->eta;
    mp->error_dist = ps->error_dist;
    mp->sec_level  = ps->target_sec;
    mp->noise_bound = ps->noise_bound;
}

size_t params_list_presets(const ParamSet **buf, size_t max_presets) {
    if (!buf || max_presets == 0) return 0;
    size_t count = 0;
    for (size_t i = 0; i < num_presets && count < max_presets; i++) {
        buf[count++] = &presets[i];
    }
    return count;
}

const char* params_preset_name(ParamsPreset preset) {
    const ParamSet *ps = params_get_preset(preset);
    return ps ? ps->name : "Unknown";
}

const char* params_describe(const ParamSet *ps) {
    if (!ps) return "NULL";
    static char buf[256];
    snprintf(buf, sizeof(buf),
             "%s: n=%zu q=%llu sigma=%.2f sec=%d (source: %s)",
             ps->name,
             (unsigned long long)ps->n,
             (unsigned long long)ps->q,
             ps->sigma,
             ps->estimated_bits,
             ps->source ? ps->source : "unknown");
    return buf;
}

/* =================================================================
 * Security estimation (L4/L8)
 * ================================================================= */

int params_estimate_rlwe_security(size_t n, uint64_t q, double sigma, size_t k) {
    if (n == 0 || q == 0) return -1;
    double dn = (double)n;
    double dq = (double)q;
    if (dn < 64) return (int)(dn / 2.0);
    double effective_sigma = (sigma > 0) ? sigma : sqrt((double)k / 2.0);
    double log_q = log2(dq);
    double log_e = (effective_sigma > 1.0) ? log2(effective_sigma) : 1.0;
    double est = 0.292 * sqrt(dn * log_q / log_e);
    if (sigma == 0.0 && k > 0) est *= 1.2;
    int security = (int)est;
    if (security < 0) security = 0;
    if (security > 512) security = 512;
    return security;
}

int params_estimate_mlwe_security(size_t n, uint64_t q, double sigma,
                                  size_t module_rank) {
    if (n == 0 || q == 0 || module_rank == 0) return -1;

    /* MLWE security: effective dimension = n * k */
    size_t effective_n = n * module_rank;

    /* Use module_rank as k for binomial eta estimation in the RLWE function */
    return params_estimate_rlwe_security(effective_n, q, sigma, module_rank);
}
