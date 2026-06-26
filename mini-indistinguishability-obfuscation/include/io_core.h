/*
 * io_core.h — Indistinguishability Obfuscation: Core Definitions
 *
 * L1 Definitions:
 *   - Indistinguishability Obfuscator (iO)
 *   - Virtual Black-Box (VBB) Obfuscator
 *   - Program Obfuscation
 *   - Circuit Family
 *   - PPT Adversary
 *   - Negligible Function
 *   - Security Parameter
 *
 * L2 Core Concepts:
 *   - Indistinguishability game (iO Game)
 *   - Functional equivalence preservation
 *   - Polynomial slowdown property
 *   - Best-possible obfuscation
 *   - VBB vs iO distinction
 *
 * Reference:
 *   Barak, Goldreich, Impagliazzo, Rudich, Sahai, Vadhan, Yang (CRYPTO 2001)
 *     "On the (Im)possibility of Obfuscating Programs"
 *   Garg, Gentry, Halevi, Raykova, Sahai, Waters (FOCS 2013)
 *     "Candidate Indistinguishability Obfuscation and Functional Encryption
 *      for All Circuits"
 *   Sahai, Waters (STOC 2014)
 *     "How to Use Indistinguishability Obfuscation"
 *
 * Courses: MIT 6.841, Stanford CS358, Princeton COS 551
 */

#ifndef IO_CORE_H
#define IO_CORE_H

#include <stdint.h>
#include <stddef.h>

/* ================================================================
 * L1: Security Parameter & Negligible Functions
 * ================================================================ */

typedef uint32_t security_param_t;

#define IO_MAX_LAMBDA     256
#define IO_DEFAULT_LAMBDA 128

/* Negligible function ε(n) < 1/p(n) for every polynomial p, for large enough n */
typedef double negl_value_t;

#define IO_NEGL(n)  (1.0 / (1ULL << (n)))

/* ================================================================
 * L1: Program & Circuit Representation
 * ================================================================ */

typedef struct IOCircuit IOCircuit;

typedef struct {
    IOCircuit** circuits;
    size_t      count;
} IOCircuitFamily;

/* ================================================================
 * L1: Obfuscator Definition (Syntactic Properties)
 * ================================================================ */

typedef struct {
    IOCircuit* obfuscated_circuit;
    size_t     original_size;
    size_t     obfuscated_size;
    double     slowdown_factor;
    int        preserves_functionality;
} IOObfuscation;

typedef struct IOObfuscator IOObfuscator;

/* ================================================================
 * L2: iO Security Definition (Indistinguishability Game)
 * ================================================================ */

typedef enum {
    IO_GAME_NOT_STARTED,
    IO_GAME_CIRCUITS_SUBMITTED,
    IO_GAME_CHALLENGE_ISSUED,
    IO_GAME_GUESS_RECEIVED
} IOGameState;

typedef struct {
    security_param_t lambda;
    IOGameState      state;
    IOCircuit*       C0;
    IOCircuit*       C1;
    int              b;
    IOObfuscation*   challenge;
    int              guess;
    int              adversary_wins;
    double           advantage;
} IOSecurityGame;

/* ================================================================
 * L2: VBB Obfuscation Definition (for comparison)
 * ================================================================ */

typedef enum {
    VBB_IMPOSSIBLE_GENERAL,
    VBB_POSSIBLE_SPECIAL,
    VBB_UNKNOWN
} VBBStatus;

typedef struct {
    uint8_t* program_code;
    size_t   code_length;
    uint8_t* auxiliary_string;
    size_t   aux_length;
    int      is_point_function;
} UnobfuscatableProgram;

typedef struct {
    UnobfuscatableProgram* programs;
    size_t                 count;
    char*                  description;
} BarakCounterexample;

/* ================================================================
 * L1: PPT Adversary Model
 * ================================================================ */

typedef struct {
    security_param_t lambda;
    size_t           runtime_bound;
    size_t           steps_used;
    int              output_ready;
} PPTAdversary;

/* ================================================================
 * Core API: iO Game
 * ================================================================ */

IOSecurityGame* io_game_create(security_param_t lambda);
int io_game_submit(IOSecurityGame* game, IOCircuit* C0, IOCircuit* C1);
int io_game_challenge(IOSecurityGame* game, IOObfuscator* obf);
int io_game_guess(IOSecurityGame* game, int guess);
int io_game_evaluate(IOSecurityGame* game);
void io_game_free(IOSecurityGame* game);

/* ================================================================
 * Core API: Obfuscator Operations
 * ================================================================ */

typedef enum {
    OBF_TYPE_IO,
    OBF_TYPE_VBB_POINT,
    OBF_TYPE_BEST_POSSIBLE
} ObfuscatorType;

IOObfuscator* io_obfuscator_create(ObfuscatorType type, security_param_t lambda);
IOObfuscation* io_obfuscate(IOObfuscator* obf, const IOCircuit* circuit);
int io_obfuscated_eval(const IOObfuscation* obf, const uint8_t* input,
                       size_t input_len, uint8_t* output, size_t output_len);
int io_verify_equivalence(const IOCircuit* C0, const IOCircuit* C1,
                           const uint8_t** test_inputs, size_t n_tests);
int io_check_slowdown(const IOObfuscation* obf, double max_factor);
void io_obfuscator_free(IOObfuscator* obf);
void io_obfuscation_free(IOObfuscation* obf);

/* ================================================================
 * L2: Best-Possible Obfuscation (Goldwasser-Rothblum 2007)
 * ================================================================ */

typedef enum {
    BP_PADDING,
    BP_CANONICAL,
    BP_UNIVERSAL
} BestPossibleStrategy;

typedef struct {
    BestPossibleStrategy strategy;
    double               simulation_error;
    int                  is_optimal;
} BestPossibleResult;

BestPossibleResult* io_best_possible(const IOObfuscator* io,
                                      const IOCircuit* circuit,
                                      BestPossibleStrategy strategy);
void io_best_possible_free(BestPossibleResult* bp);

/* ================================================================
 * Utility: Adversary Advantage Analysis
 * ================================================================ */

double io_statistical_distance(const int* dist0, const int* dist1, size_t n);
double io_empirical_advantage(const int* guesses, size_t n_samples,
                               int true_bit);
int io_is_computationally_negligible(double value, security_param_t lambda);

/* ================================================================
 * VBB Impossibility: Barak's Unobfuscatable Function Construction
 * ================================================================ */

BarakCounterexample* barak_construct_counterexample(size_t security_param);
int barak_verify_equivalence(const BarakCounterexample* ce, size_t idx);
int barak_break_vbb(const BarakCounterexample* ce, size_t idx);
void barak_counterexample_free(BarakCounterexample* ce);

#endif /* IO_CORE_H */
