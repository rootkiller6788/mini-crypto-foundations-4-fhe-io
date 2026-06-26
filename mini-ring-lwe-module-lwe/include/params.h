/**
 * params.h - Parameter Selection and Security Estimation
 *
 * Concrete parameter sets and security estimation for Ring-LWE and
 * Module-LWE instantiations. Parameters selected following:
 *   Albrecht, Player, Scott (2015) "On the concrete hardness of LWE"
 *   NIST PQC Round 3: Kyber, Dilithium parameter specifications
 *
 * Knowledge coverage:
 *   L1 - Parameter sets for RLWE/MLWE schemes
 *   L4 - Security estimation via core-SVP (BKZ) model
 *   L6 - Standardized parameter selection (NIST levels)
 *   L8 - Lattice reduction modeling and BKZ algorithm analysis
 */

#ifndef PARAMS_H
#define PARAMS_H

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include "rlwe.h"
#include "module_lwe.h"

/** Parameter preset identifiers from literature. */
typedef enum {
    PARAMS_PRESET_NEWHOPE512,
    PARAMS_PRESET_NEWHOPE1024,
    PARAMS_PRESET_KYBER512,
    PARAMS_PRESET_KYBER768,
    PARAMS_PRESET_KYBER1024,
    PARAMS_PRESET_LPR_TINY,
    PARAMS_PRESET_LPR_MEDIUM,
    PARAMS_PRESET_LPR_LARGE,
    PARAMS_PRESET_SEAL_BFV,
    PARAMS_PRESET_CUSTOM,
    PARAMS_PRESET_COUNT
} ParamsPreset;

/** Complete parameter bundle for RLWE/MLWE encryption. */
typedef struct {
    size_t   n;
    uint64_t q;
    double   sigma;
    size_t   eta;
    size_t   secret_hw;
    RLWE_ErrorDist secret_dist;
    RLWE_ErrorDist error_dist;
    RLWE_SecLevel target_sec;
    int        estimated_bits;
    bool       ntt_friendly;
    double     noise_bound;
    double     failure_prob;
    ParamsPreset preset_id;
    const char  *name;
    const char  *source;
} ParamSet;

/** Check if parameter set passes all validity constraints. O(1). */
bool params_validate(const ParamSet *ps);

/** Check if q supports NTT for degree n (q = 1 mod 2n). O(1). */
bool params_is_ntt_friendly(size_t n, uint64_t q);

/** Check if n is a power of 2. O(log n). */
bool params_n_is_power_of_two(size_t n);

/** Check if n <= POLY_MAX_DEGREE. O(1). */
bool params_n_in_range(size_t n);

/** Primality test for q (trial division up to sqrt(q) for q < 2^32). */
bool params_q_is_prime(uint64_t q);

/** Get parameter set for given preset identifier. */
const ParamSet* params_get_preset(ParamsPreset preset);

/** Convert ParamSet to RLWEParams. O(1). */
void params_to_rlwe(const ParamSet *ps, RLWEParams *rp);

/** Convert ParamSet to MLWEParams. O(1). */
void params_to_mlwe(const ParamSet *ps, MLWEParams *mp);

/** List available presets. Returns number written. */
size_t params_list_presets(const ParamSet **buf, size_t max_presets);

/**
 * Estimate bit-security of RLWE parameters via BKZ/core-SVP model.
 * Lattice dimension d = n. Root-Hermite factor delta derived from
 * noise rate sigma/q. BKZ blocksize beta found via model matching.
 * Security estimate: ~0.292 * beta (core-SVP hardness constant from
 * Becker-Ducas-Gama-Laarhoven 2016).
 *
 * @returns: estimated bit security (>= 0), or -1 on invalid input.
 */
int params_estimate_rlwe_security(size_t n, uint64_t q, double sigma, size_t k);

/**
 * Estimate bit-security of MLWE parameters.
 * Module dimension d = n * k amplifies attack cost.
 */
int params_estimate_mlwe_security(size_t n, uint64_t q, double sigma,
                                  size_t module_rank);

/** Human-readable parameter description. */
const char* params_describe(const ParamSet *ps);

/** Get ParamSet name string. O(1). */
const char* params_preset_name(ParamsPreset preset);

#endif /* PARAMS_H */
