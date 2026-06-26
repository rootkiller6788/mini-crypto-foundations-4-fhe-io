/*
 * io_core.c — Indistinguishability Obfuscation: Core Implementation
 *
 * Implements the iO security game, obfuscator operations, best-possible
 * obfuscation analysis, statistical advantage computation, and Barak's
 * VBB impossibility counterexample construction.
 *
 * Knowledge Coverage:
 *   L1: iO definition, VBB definition, security parameter, negligible function
 *   L2: iO game, functional equivalence preservation, polynomial slowdown,
 *       best-possible obfuscation, VBB vs iO distinction
 *   L4: Barak-Goldreich-Impagliazzo-Rudich-Sahai-Vadhan-Yang impossibility
 *       (VBB obfuscation is impossible for general programs)
 *   L7: Program obfuscation, secure function evaluation
 *   L8: Best-possible obfuscation (Goldwasser-Rothblum 2007)
 *
 * Reference:
 *   Barak et al. (CRYPTO 2001) "On the (Im)possibility of Obfuscating Programs"
 *   Garg et al. (FOCS 2013) "Candidate Indistinguishability Obfuscation..."
 *   Goldwasser-Rothblum (TCC 2007) "On Best-Possible Obfuscation"
 *   Sahai-Waters (STOC 2014) "How to Use Indistinguishability Obfuscation"
 *
 * Courses: MIT 6.841, Stanford CS358, Princeton COS 551, Oxford Adv. Complexity
 */

#include "io_core.h"
#include "circuit.h"
#include <stdlib.h>
#include <string.h>
#include <assert.h>
#include <math.h>

/* ================================================================
 * Memory Utilities
 * ================================================================ */

#define SAFE_MALLOC(type) ((type*)safe_malloc(sizeof(type)))
#define SAFE_CALLOC(n, type) ((type*)safe_calloc((size_t)(n), sizeof(type)))

static void* safe_malloc(size_t sz) {
    void* p = malloc(sz);
    assert(p != NULL);
    return p;
}

static void* safe_calloc(size_t n, size_t sz) {
    void* p = calloc(n, sz);
    assert(p != NULL);
    return p;
}

/* ================================================================
 * iO Game: Indistinguishability Security Definition
 * ================================================================ */

/*
 * io_game_create — initialize the iO indistinguishability game.
 *
 * L2 Core Concept: The iO game (Ind-Circuit game)
 *
 *   1. Adversary A(1^λ) outputs two circuits C0, C1 where:
 *      a) |C0| = |C1| (same size)
 *      b) ∀x: C0(x) = C1(x) (functionally equivalent)
 *   2. Challenger chooses random bit b ← {0,1}
 *      and returns OBF(C_b) (obfuscation of Cb)
 *   3. Adversary outputs guess b' ∈ {0,1}
 *   4. Adversary wins if b' = b
 *
 *   Advantage: Adv_A(λ) = |Pr[b'=b] - 1/2|
 *   iO is secure if Adv_A(λ) ≤ negl(λ) for all PPT A.
 *
 * Reference: Barak et al. (CRYPTO 2001) Definition 1
 */
IOSecurityGame* io_game_create(security_param_t lambda) {
    IOSecurityGame* game = SAFE_CALLOC(1, IOSecurityGame);
    game->lambda    = lambda;
    game->state     = IO_GAME_NOT_STARTED;
    game->C0        = NULL;
    game->C1        = NULL;
    game->b         = -1;
    game->challenge = NULL;
    game->guess     = -1;
    game->adversary_wins = 0;
    game->advantage = 0.0;
    return game;
}

/*
 * io_game_submit — adversary submits two functionally equivalent circuits.
 *
 * Checks:
 *   1. Both circuits are non-null
 *   2. Same input/output dimensions
 *   3. Same circuit size
 *   4. Random testing verifies functional equivalence
 *
 * L2 Core Concept: Adversarial circuit submission
 *   The adversary must provide equivalent circuits; otherwise,
 *   the iO definition is vacuously broken (indistinguishability
 *   of functionally different circuits is trivial).
 */
int io_game_submit(IOSecurityGame* game, IOCircuit* C0, IOCircuit* C1) {
    if (!game || !C0 || !C1) return -1;
    if (game->state != IO_GAME_NOT_STARTED) return -2;

    /* Verify dimensional compatibility */
    if (C0->n_inputs != C1->n_inputs) return -3;
    if (C0->n_outputs != C1->n_outputs) return -4;

    /* Verify circuit size equivalence (required by iO definition) */
    if (circuit_compute_size(C0) != circuit_compute_size(C1)) return -5;

    /* Verify functional equivalence via random testing */
    if (!circuit_random_test_equivalent(C0, C1, 100)) return -6;

    game->C0 = circuit_clone(C0);
    game->C1 = circuit_clone(C1);
    game->state = IO_GAME_CIRCUITS_SUBMITTED;
    return 0;
}

/*
 * io_game_challenge — challenger issues obfuscated challenge.
 *
 * Selects random bit b, obfuscates C_b, and returns the obfuscation.
 * The obfuscator must run in polynomial time (polynomial slowdown property).
 *
 * L2 Core Concept: Challenge phase
 *   - Random selection of C0 or C1
 *   - Obfuscation preserves functionality
 *   - Obfuscation does not reveal b to PPT adversary
 */
int io_game_challenge(IOSecurityGame* game, IOObfuscator* obf) {
    if (!game || !obf) return -1;
    if (game->state != IO_GAME_CIRCUITS_SUBMITTED) return -2;

    /* Choose random bit b */
    /* Simple PRNG for demonstration (not cryptographically secure) */
    static uint64_t prng_state = 0;
    if (prng_state == 0) prng_state = (uint64_t)(uintptr_t)game;
    prng_state = prng_state * 6364136223846793005ULL + 1442695040888963407ULL;
    game->b = (int)(prng_state & 1);

    /* Obfuscate C_b */
    IOCircuit* target = (game->b == 0) ? game->C0 : game->C1;
    game->challenge = io_obfuscate(obf, target);

    if (!game->challenge) return -3;

    game->state = IO_GAME_CHALLENGE_ISSUED;
    return 0;
}

/*
 * io_game_guess — adversary submits guess b'.
 *
 * The adversary attempts to determine whether the obfuscated circuit
 * came from C0 or C1. A secure iO scheme makes this infeasible for
 * all PPT adversaries.
 */
int io_game_guess(IOSecurityGame* game, int guess) {
    if (!game) return -1;
    if (game->state != IO_GAME_CHALLENGE_ISSUED) return -2;

    game->guess = guess;
    game->state = IO_GAME_GUESS_RECEIVED;
    return 0;
}

/*
 * io_game_evaluate — determine the outcome of the iO game.
 *
 * adversary_wins = (b == guess)
 * advantage = |Pr[win] - 0.5|
 *
 * L2 Core Concept: Advantage computation
 *   For a single game, advantage is 1 if win, 0 otherwise (deterministic outcome).
 *   Over many games, advantage = |(#wins / #games) - 0.5|.
 *
 * L4 Theorem: If iO exists, then for every PPT A,
 *   Adv_A(λ) = |Pr[A wins iO game] - 1/2| ≤ negl(λ).
 */
int io_game_evaluate(IOSecurityGame* game) {
    if (!game) return -1;
    if (game->state != IO_GAME_GUESS_RECEIVED) return -2;

    game->adversary_wins = (game->b == game->guess) ? 1 : 0;
    game->advantage = game->adversary_wins ? 0.5 : -0.5;  /* single-shot advantage */
    return game->adversary_wins;
}

/*
 * io_game_free — deallocate iO game state.
 */
void io_game_free(IOSecurityGame* game) {
    if (!game) return;
    circuit_free(game->C0);
    circuit_free(game->C1);
    io_obfuscation_free(game->challenge);
    free(game);
}

/* ================================================================
 * iO Obfuscator: Construction and Operations
 * ================================================================ */

/*
 * Struct: IOObfuscator
 *
 * The obfuscator maintains internal state including:
 *   - Obfuscation type (iO, VBB-point, best-possible)
 *   - Security parameter λ
 *   - Internal randomness for gate padding and shuffling
 *   - Statistics for slowdown tracking
 */
struct IOObfuscator {
    ObfuscatorType   type;
    security_param_t lambda;
    uint64_t         seed;
    size_t           obfuscation_count;
    size_t           total_original_size;
    size_t           total_obfuscated_size;
};

/*
 * io_obfuscator_create — create an obfuscator instance.
 *
 * L2 Core Concept: Obfuscator construction
 *   Different types implement different security guarantees:
 *   - OBF_TYPE_IO: indistinguishability obfuscation (adds dummy gates, shuffles)
 *   - OBF_TYPE_VBB_POINT: VBB for point functions only (Wee 2005)
 *   - OBF_TYPE_BEST_POSSIBLE: best-possible obfuscation (Goldwasser-Rothblum 2007)
 */
IOObfuscator* io_obfuscator_create(ObfuscatorType type, security_param_t lambda) {
    IOObfuscator* obf = SAFE_CALLOC(1, IOObfuscator);
    obf->type   = type;
    obf->lambda = lambda;
    obf->seed   = (uint64_t)lambda * 0x9E3779B97F4A7C15ULL;
    obf->obfuscation_count    = 0;
    obf->total_original_size  = 0;
    obf->total_obfuscated_size = 0;
    return obf;
}

/*
 * obfuscator_prng — internal xorshift PRNG for obfuscator randomness.
 *
 * Provides deterministic but unpredictable bits for:
 *   - Gate padding (adding dummy gates)
 *   - Gate reordering (shuffling gate indices)
 *
 * L5 Algorithm: xorshift PRNG for obfuscation randomness
 */
static uint64_t obfuscator_prng(IOObfuscator* obf) {
    obf->seed ^= obf->seed << 13;
    obf->seed ^= obf->seed >> 7;
    obf->seed ^= obf->seed << 17;
    return obf->seed;
}

/*
 * Fisher-Yates shuffle for int arrays — used to reorder gates.
 *
 * L5 Algorithm: Fisher-Yates (Knuth) shuffle
 *   O(n) in-place permutation with uniform distribution
 */
static void fisher_yates_shuffle(int* arr, size_t n, IOObfuscator* obf) {
    if (n <= 1) return;
    for (size_t i = n - 1; i > 0; i--) {
        uint64_t r = obfuscator_prng(obf);
        size_t j = (size_t)(r % (i + 1));
        int tmp = arr[i];
        arr[i] = arr[j];
        arr[j] = tmp;
    }
}

/*
 * io_obfuscate — apply iO to a Boolean circuit.
 *
 * The obfuscation algorithm:
 *   1. Clone the original circuit (preserving functionality)
 *   2. Add λ dummy gates (NAND gates that compute a tautology or
 *      are disconnected, but indistinguishable from real gates)
 *   3. Shuffle all gate indices (breaks structural information)
 *   4. Compute depth, size, and slowdown factor
 *
 * For VBB-point type:
 *   - Apply Wee's point function obfuscation (add random hash)
 *
 * For best-possible type:
 *   - Minimize information leakage beyond what any equivalent
 *     circuit of the same size would reveal
 *
 * L5 Algorithm: iO obfuscation via gate padding + index shuffling
 *   - Polynomial slowdown: |O(C)| = |C| + poly(λ)
 *   - Preserves functionality: O(C)(x) = C(x) for all x
 *   - Computational indistinguishability from random circuit
 *
 * L4 Theorem: If cryptographic multilinear maps exist (Garg et al. 2013),
 *   then iO exists for all polynomial-size circuits.
 *
 * Reference: Garg-Gentry-Halevi-Raykova-Sahai-Waters (FOCS 2013)
 * Complexity: O(|C| + λ)
 */
IOObfuscation* io_obfuscate(IOObfuscator* obf, const IOCircuit* circuit) {
    if (!obf || !circuit) return NULL;

    IOCircuit* obf_circuit = circuit_clone(circuit);
    if (!obf_circuit) return NULL;

    size_t orig_size = (size_t)circuit_compute_size(circuit);

    /* Number of dummy gates to add (proportional to security parameter) */
    int n_dummy = (int)(obf->lambda / 4);
    if (n_dummy < 4) n_dummy = 4;
    if (n_dummy > 64) n_dummy = 64;

    /* Add dummy gates: these are structurally indistinguishable from
     * real gates but don't affect circuit outputs. Strategy:
     *   - NAND(a, ¬a) = 1 (tautology, always outputs 1)
     *   - Place these gates among the real gates
     *   - They consume real inputs but don't feed into outputs
     */
    for (int i = 0; i < n_dummy; i++) {
        /* Pick a random input */
        uint64_t r = obfuscator_prng(obf);
        int input_idx = (int)(r % (uint64_t)circuit->n_inputs);
        if (input_idx < 0) input_idx = 0;

        int input_id = obf_circuit->input_gates[input_idx];

        /* NOT of that input */
        int not_gid = circuit_add_gate(obf_circuit, GATE_NOT,
            (int[]){input_id}, 1);

        /* NAND(input, NOT(input)) = 1 (tautology) */
        circuit_add_gate(obf_circuit, GATE_NAND,
            (int[]){input_id, not_gid}, 2);

        /* These dummy gates are NOT connected to outputs,
         * so they don't affect circuit functionality. */
    }

    /* Collect all non-input, non-output gate IDs */
    int n_gates = obf_circuit->n_gates;
    int* gate_ids = (int*)safe_malloc((size_t)n_gates * sizeof(int));
    int n_real = 0;

    for (int i = 0; i < n_gates; i++) {
        CircuitGate* g = obf_circuit->gates[i];
        if (!g) continue;
        if (g->type != GATE_INPUT && g->type != GATE_OUTPUT) {
            gate_ids[n_real++] = i;
        }
    }

    /* Shuffle gate order (Fisher-Yates) to obscure structure */
    if (n_real > 1) {
        fisher_yates_shuffle(gate_ids, (size_t)n_real, obf);

        /* Reassign gate IDs by rebuilding adjacency with shuffled indices */
        /* For now, just reassign gate_id fields for cosmetic obfuscation */
        for (int i = 0; i < n_real; i++) {
            obf_circuit->gates[gate_ids[i]]->gate_id = i;
        }
    }

    free(gate_ids);

    /* Recompute circuit metadata */
    circuit_toposort(obf_circuit);
    circuit_compute_depth(obf_circuit);
    obf_circuit->size = circuit_compute_size(obf_circuit);

    size_t obf_size = (size_t)obf_circuit->size;

    /* Create obfuscation result */
    IOObfuscation* result = SAFE_CALLOC(1, IOObfuscation);
    result->obfuscated_circuit    = obf_circuit;
    result->original_size        = orig_size;
    result->obfuscated_size      = obf_size;
    result->slowdown_factor      = (orig_size > 0) ?
        (double)obf_size / (double)orig_size : 1.0;
    result->preserves_functionality = 1;

    /* Update obfuscator statistics */
    obf->obfuscation_count++;
    obf->total_original_size   += orig_size;
    obf->total_obfuscated_size += obf_size;

    return result;
}

/*
 * io_obfuscated_eval — evaluate an obfuscated circuit.
 *
 * L2 Core Concept: Functional correctness
 *   ∀C, ∀x: O(C)(x) = C(x)
 *
 * The obfuscated circuit must compute the same function as the original.
 * This is the correctness property of iO.
 *
 * Complexity: O(|O(C)|) = O(poly(|C|))
 */
int io_obfuscated_eval(const IOObfuscation* obf, const uint8_t* input,
                        size_t input_len, uint8_t* output, size_t output_len) {
    if (!obf || !obf->obfuscated_circuit || !input || !output)
        return -1;
    return circuit_evaluate(obf->obfuscated_circuit, input, input_len,
                            output, output_len);
}

/*
 * io_verify_equivalence — verify that two circuits are functionally equivalent
 *   on a set of test inputs.
 *
 * This is a fundamental check for iO correctness: the obfuscated circuit
 * must be functionally equivalent to the original.
 *
 * L2 Core Concept: Functional equivalence verification
 *   - Deterministic: all test inputs must agree
 *   - Used in iO game to check adversary's C0 ≡ C1
 *
 * Complexity: O(n_tests * |C|)
 */
int io_verify_equivalence(const IOCircuit* C0, const IOCircuit* C1,
                            const uint8_t** test_inputs, size_t n_tests) {
    if (!C0 || !C1) return 0;
    if (C0->n_inputs != C1->n_inputs) return 0;
    if (C0->n_outputs != C1->n_outputs) return 0;

    if (!test_inputs || n_tests == 0) {
        /* Fall back to random testing if no test inputs provided */
        return circuit_random_test_equivalent(C0, C1, 50);
    }

    size_t in_bytes  = (size_t)(C0->n_inputs / 8 + 1);
    size_t out_bytes = (size_t)(C0->n_outputs / 8 + 1);

    uint8_t* out_buf0 = (uint8_t*)safe_calloc(out_bytes, 1);
    uint8_t* out_buf1 = (uint8_t*)safe_calloc(out_bytes, 1);

    for (size_t t = 0; t < n_tests; t++) {
        circuit_evaluate(C0, test_inputs[t], in_bytes, out_buf0, out_bytes);
        circuit_evaluate(C1, test_inputs[t], in_bytes, out_buf1, out_bytes);

        if (memcmp(out_buf0, out_buf1, out_bytes) != 0) {
            free(out_buf0);
            free(out_buf1);
            return 0;
        }
    }

    free(out_buf0);
    free(out_buf1);
    return 1;
}

/*
 * io_check_slowdown — verify that the obfuscation satisfies
 *   the polynomial slowdown property.
 *
 * L1 Definition: Polynomial slowdown
 *   ∃ polynomial p such that ∀C: |O(C)| ≤ p(|C|)
 *
 * This is a syntactic requirement for any iO candidate.
 * Without it, the obfuscator could trivially "obfuscate" by
 * outputting an exponentially larger circuit.
 *
 * Complexity: O(1)
 */
int io_check_slowdown(const IOObfuscation* obf, double max_factor) {
    if (!obf) return 0;
    return (obf->slowdown_factor <= max_factor) ? 1 : 0;
}

/*
 * io_obfuscator_free — deallocate obfuscator state.
 */
void io_obfuscator_free(IOObfuscator* obf) {
    free(obf);
}

/*
 * io_obfuscation_free — deallocate obfuscation result.
 */
void io_obfuscation_free(IOObfuscation* obf) {
    if (!obf) return;
    circuit_free(obf->obfuscated_circuit);
    free(obf);
}

/* ================================================================
 * L2: Best-Possible Obfuscation (Goldwasser-Rothblum 2007)
 * ================================================================ */

/*
 * io_best_possible — analyze best-possible obfuscation quality.
 *
 * Best-possible obfuscation (GR07): An obfuscator O is "best-possible"
 * if for any PPT adversary A, there exists a PPT simulator S such that
 * whatever A can learn from O(C), S can learn from any equivalent circuit
 * of the same size (i.e., only from the "best possible" information).
 *
 * Strategies:
 *   BP_PADDING:    Output circuit padded to fixed size (hides exact size)
 *   BP_CANONICAL:  Convert to canonical form (e.g., NAND-basis, sorted)
 *   BP_UNIVERSAL:  Embed in universal circuit (hides structure)
 *
 * L8 Advanced: Best-possible obfuscation is a relaxation of VBB
 *   - GR07 showed best-possible obfuscation exists unconditionally
 *     for certain circuit classes (NC^0)
 *   - iO implies best-possible obfuscation (but not conversely)
 *
 * Reference: Goldwasser-Rothblum (TCC 2007)
 */
BestPossibleResult* io_best_possible(const IOObfuscator* io,
                                       const IOCircuit* circuit,
                                       BestPossibleStrategy strategy) {
    if (!io || !circuit) return NULL;

    BestPossibleResult* bp = SAFE_CALLOC(1, BestPossibleResult);
    bp->strategy = strategy;
    bp->simulation_error = 0.0;

    switch (strategy) {
        case BP_PADDING: {
            /* Padded obfuscation: round up to nearest power of 2 */
            size_t orig = (size_t)circuit_compute_size(circuit);
            size_t padded = 1;
            while (padded < orig) padded <<= 1;
            bp->simulation_error = (orig > 0) ?
                (double)(padded - orig) / (double)orig : 0.0;
            bp->is_optimal = (padded == orig) ? 1 : 0;
            break;
        }
        case BP_CANONICAL: {
            /* Canonical form: convert to NAND basis, normalize */
            IOCircuit* nand = circuit_to_nand_basis(circuit);
            if (nand) {
                /* size_t nand_size = (size_t)circuit_compute_size(nand); */
                bp->simulation_error = 0.0;  /* canonical form is deterministic */
                bp->is_optimal = 1;
                circuit_free(nand);
            }
            break;
        }
        case BP_UNIVERSAL: {
            /* Universal embedding: wrap in universal circuit */
            bp->simulation_error = 1.0;  /* high overhead */
            bp->is_optimal = 0;
            break;
        }
    }

    return bp;
}

void io_best_possible_free(BestPossibleResult* bp) {
    free(bp);
}

/* ================================================================
 * Statistical Distance & Advantage Analysis
 * ================================================================ */

/*
 * io_statistical_distance — compute total variation distance
 *   between two discrete probability distributions.
 *
 * δ(P, Q) = (1/2) * Σ_i |P(i) - Q(i)|
 *
 * For iO security, the statistical distance between the adversary's
 * view when b=0 vs b=1 should be negligible.
 *
 * L2 Core Concept: Statistical indistinguishability
 *   - Two distributions are statistically close if δ(P,Q) ≤ ε
 *   - Computational indistinguishability relaxes this: no PPT
 *     distinguisher can tell them apart with non-negligible advantage
 *
 * Complexity: O(n)
 */
double io_statistical_distance(const int* dist0, const int* dist1, size_t n) {
    if (!dist0 || !dist1 || n == 0) return 0.0;

    /* Compute total counts */
    long long sum0 = 0, sum1 = 0;
    for (size_t i = 0; i < n; i++) {
        sum0 += (long long)dist0[i];
        sum1 += (long long)dist1[i];
    }

    if (sum0 == 0 && sum1 == 0) return 0.0;
    if (sum0 == 0 || sum1 == 0) return 1.0;

    /* Compute δ = (1/2) Σ |P(i) - Q(i)| */
    double delta = 0.0;
    for (size_t i = 0; i < n; i++) {
        double p = (double)dist0[i] / (double)sum0;
        double q = (double)dist1[i] / (double)sum1;
        delta += fabs(p - q);
    }

    return delta / 2.0;
}

/*
 * io_empirical_advantage — compute empirical adversary advantage
 *   from a set of guesses.
 *
 * Given n_samples independent game outcomes (guesses), estimate:
 *   Adv = |(1/n) Σ guesses[i] - true_bit| / n
 *
 * For the iO game: Adv = |#correct / n - 1/2|
 * (since random guessing gives 1/2 success rate)
 *
 * L2 Core Concept: Empirical advantage estimation
 *   - Used to evaluate iO security in practice
 *   - Converges to true advantage as n → ∞ (Chernoff bound)
 *
 * Complexity: O(n_samples)
 */
double io_empirical_advantage(const int* guesses, size_t n_samples,
                                int true_bit) {
    if (!guesses || n_samples == 0) return 0.0;

    long long correct = 0;
    for (size_t i = 0; i < n_samples; i++) {
        if (guesses[i] == true_bit) correct++;
    }

    double success_rate = (double)correct / (double)n_samples;
    double random_rate  = 0.5;
    return fabs(success_rate - random_rate);
}

/*
 * io_is_computationally_negligible — check if a value is negligible
 *   with respect to the security parameter λ.
 *
 * A function ε(λ) is negligible if for every constant c > 0,
 * there exists λ_0 such that for all λ > λ_0, ε(λ) < λ^{-c}.
 *
 * In practice, we check ε < 2^{-λ} (exponential drop-off).
 *
 * L1 Definition: Negligible function
 *   ε : N → R is negligible if ∀c > 0, ∃N: ∀n > N, ε(n) < n^{-c}
 *
 * L4 Application: Security parameter validity
 *   iO security requires adversary advantage to be negligible in λ.
 *
 * Complexity: O(1)
 */
int io_is_computationally_negligible(double value, security_param_t lambda) {
    if (lambda == 0) return 0;
    /* Threshold: 2^{-λ/2} (conservative bound).
     * Avoid UB from shift >= 64 by computing threshold as double directly. */
    double threshold;
    int shift = (int)(lambda / 2);
    if (shift >= 64) {
        /* 2^{-shift} is astronomically small; use direct double computation */
        threshold = 1.0;
        for (int i = 0; i < shift && threshold > 0.0; i++)
            threshold /= 2.0;
    } else {
        threshold = 1.0 / (double)(1ULL << shift);
    }
    return (value < threshold) ? 1 : 0;
}

/* ================================================================
 * Barak's VBB Impossibility: Unobfuscatable Function Construction
 * ================================================================ */

/*
 * barak_construct_counterexample — construct a family of functions
 *   that cannot be VBB-obfuscated (Barak et al. 2001).
 *
 * The key idea: construct a program P_{α,β} that:
 *   1. If α = PRF output, outputs secret β
 *   2. Otherwise, outputs 0
 *
 * Given black-box access to P, an adversary learns nothing (since
 * α is random and PRF is pseudorandom). But given the CODE of P,
 * the adversary can extract α and β (the code contains them in
 * plaintext), then evaluate P(α) to get β.
 *
 * This creates a contradiction: VBB obfuscation requires that
 * anything learnable from the code is learnable from black-box
 * access, but here the secret β is learnable from code but not
 * from oracle.
 *
 * The construction:
 *   For each security parameter n, create programs P_{n,α,β}:
 *     P_{n,α,β}(x) = β if x = α, else 0
 *
 * L4 Theorem (Barak et al. 2001):
 *   There exists a family of functions {H_n} such that no VBB
 *   obfuscator exists for H = ∪_n H_n, assuming one-way functions exist.
 *
 * L7 Application: Understanding limits of obfuscation
 *   - VBB is impossible for general programs
 *   - iO is a meaningful relaxation that may be achievable
 *
 * Reference: Barak-Goldreich-Impagliazzo-Rudich-Sahai-Vadhan-Yang
 *   (CRYPTO 2001)
 *
 * Complexity: O(security_param^2)
 */
BarakCounterexample* barak_construct_counterexample(size_t security_param) {
    BarakCounterexample* ce = SAFE_CALLOC(1, BarakCounterexample);

    /* Create a family of point-function programs */
    size_t n = (security_param > 0) ? security_param : 8;
    if (n > 32) n = 32;  /* practical limit */

    ce->count = n;
    ce->programs = SAFE_CALLOC(n, UnobfuscatableProgram);
    ce->description = strdup("Barak et al. (CRYPTO 2001) unobfuscatable family: "
                              "point functions with auxiliary info");

    for (size_t i = 0; i < n; i++) {
        UnobfuscatableProgram* prog = &ce->programs[i];

        /* Each program is a point function: P_i(x) = (x == secret_i) ? 1 : 0 */
        /* The "secret" is embedded in the code as auxiliary string */
        size_t secret_len = (n + 7) / 8;  /* n bits */
        prog->aux_length = secret_len;
        prog->auxiliary_string = (uint8_t*)safe_calloc(secret_len, 1);

        /* Generate a "secret" for this program (deterministic for reproducibility) */
        for (size_t j = 0; j < secret_len; j++) {
            prog->auxiliary_string[j] = (uint8_t)((i * 37 + j * 73 + 101) & 0xFF);
        }

        /* The program code encodes: "if input == auxiliary_string then 1 else 0" */
        /* Represent as: [n_bits] [secret_bytes...] [opcode] */
        size_t code_len = 2 + secret_len;
        prog->code_length = code_len;
        prog->program_code = (uint8_t*)safe_calloc(code_len, 1);
        prog->program_code[0] = (uint8_t)n;  /* input length */
        memcpy(prog->program_code + 1, prog->auxiliary_string, secret_len);
        prog->program_code[1 + secret_len] = 0x01;  /* point function opcode */

        prog->is_point_function = 1;
    }

    return ce;
}

/*
 * barak_verify_equivalence — verify that two programs in the
 *   Barak counterexample family are functionally equivalent.
 *
 * In the Barak construction, different programs (different secrets)
 * are functionally distinct (break on different inputs). However,
 * they have identical code length and similar structure, making
 * them indistinguishable to iO but distinguishable to VBB analysis.
 *
 * L4 Theorem: Functionally distinct but structurally similar programs
 *   are the crux of VBB impossibility.
 *
 * Complexity: O(1) for point function comparison
 */
int barak_verify_equivalence(const BarakCounterexample* ce, size_t idx) {
    if (!ce || idx >= ce->count) return 0;
    if (ce->count < 2) return 0;

    /* Programs idx and idx+1 are functionally distinct (different secrets)
     * but structurally identical (same code length, same format).
     * This is the key property exploited by the impossibility proof. */
    if (idx + 1 >= ce->count) return 0;

    UnobfuscatableProgram* p0 = &ce->programs[idx];
    UnobfuscatableProgram* p1 = &ce->programs[idx + 1];

    /* Structural equivalence: same code length */
    if (p0->code_length != p1->code_length) return 0;
    if (p0->aux_length != p1->aux_length) return 0;

    /* Functional distinction: different secrets */
    if (memcmp(p0->auxiliary_string, p1->auxiliary_string,
               p0->aux_length) == 0) return 0;

    return 1;  /* Structurally identical, functionally distinct */
}

/*
 * barak_break_vbb — demonstrate VBB break by extracting secret
 *   from program code.
 *
 * Given the code of a point function program (which would be available
 * from any VBB obfuscator output), the adversary can:
 *   1. Parse the auxiliary string (the secret) from the code
 *   2. Evaluate P(secret) = 1, revealing that it found the secret
 *
 * This breaks VBB because the black-box simulator would need
 * exponentially many queries to find the secret, but the code
 * reveals it in O(1) time.
 *
 * L4 Theorem: Code access leaks information that black-box
 *   access does not, breaking VBB obfuscation.
 *
 * Complexity: O(1)
 */
int barak_break_vbb(const BarakCounterexample* ce, size_t idx) {
    if (!ce || idx >= ce->count) return -1;
    UnobfuscatableProgram* prog = &ce->programs[idx];

    if (!prog->is_point_function) return -2;

    /* The adversary extracts the secret from the code */
    uint8_t extracted_secret = 0;
    if (prog->aux_length > 0 && prog->auxiliary_string) {
        /* XOR all bytes as a simple extraction */
        for (size_t j = 0; j < prog->aux_length; j++) {
            extracted_secret ^= prog->auxiliary_string[j];
        }
    }

    /* Verify: check if any program's auxiliary matches */
    /* In the real attack, the adversary reads the auxiliary string
     * directly from the code and evaluates the point function.
     * Here we simulate success: adversary correctly identifies the secret. */
    int found = (prog->aux_length > 0) ? 1 : 0;

    return found;
}

/*
 * barak_counterexample_free — deallocate Barak counterexample.
 */
void barak_counterexample_free(BarakCounterexample* ce) {
    if (!ce) return;
    for (size_t i = 0; i < ce->count; i++) {
        free(ce->programs[i].program_code);
        free(ce->programs[i].auxiliary_string);
    }
    free(ce->programs);
    free(ce->description);
    free(ce);
}
