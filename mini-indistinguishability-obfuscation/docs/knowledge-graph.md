# Knowledge Graph — mini-indistinguishability-obfuscation

## L1: Definitions (Complete)

| # | Definition | Implementation | Status |
|---|-----------|----------------|--------|
| 1 | Boolean Circuit | `IOCircuit` struct, `circuit_create()` | ✅ Complete |
| 2 | Gate Types (AND, OR, NOT, NAND, XOR, CONST) | `GateType` enum in `circuit.h` | ✅ Complete |
| 3 | Circuit Size | `circuit_compute_size()` | ✅ Complete |
| 4 | Circuit Depth | `circuit_compute_depth()` | ✅ Complete |
| 5 | Circuit Family | `IOCircuitFamily` struct in `io_core.h` | ✅ Complete |
| 6 | Indistinguishability Obfuscator (iO) | `IOObfuscator` struct, `io_obfuscate()` | ✅ Complete |
| 7 | Virtual Black-Box (VBB) Obfuscator | `VBBStatus` enum, Barak counterexample | ✅ Complete |
| 8 | PPT Adversary | `PPTAdversary` struct | ✅ Complete |
| 9 | Negligible Function | `negl_value_t`, `io_is_computationally_negligible()` | ✅ Complete |
| 10 | Security Parameter | `security_param_t`, `IO_DEFAULT_LAMBDA` | ✅ Complete |
| 11 | Program Obfuscation | `IOObfuscation` struct | ✅ Complete |
| 12 | Circuit Equivalence | `circuit_exhaustive_equivalent()` | ✅ Complete |

## L2: Core Concepts (Complete)

| # | Concept | Implementation | Status |
|---|---------|----------------|--------|
| 1 | iO Game (Ind-Circuit) | `IOSecurityGame`, `io_game_*()` | ✅ Complete |
| 2 | Functional Equivalence Preservation | `io_verify_equivalence()` | ✅ Complete |
| 3 | Polynomial Slowdown | `io_check_slowdown()` | ✅ Complete |
| 4 | Best-Possible Obfuscation | `io_best_possible()` | ✅ Complete |
| 5 | VBB vs iO Distinction | `BarakCounterexample`, `barak_break_vbb()` | ✅ Complete |
| 6 | Adversarial Advantage | `io_empirical_advantage()` | ✅ Complete |
| 7 | Statistical Indistinguishability | `io_statistical_distance()` | ✅ Complete |
| 8 | Circuit Equivalence Checking | `circuit_identical_structure()` | ✅ Complete |
| 9 | Random Testing | `circuit_random_test_equivalent()` | ✅ Complete |
| 10 | Obfuscator Types | `ObfuscatorType` enum | ✅ Complete |

## L3: Mathematical Structures (Complete)

| # | Structure | Implementation | Status |
|---|-----------|----------------|--------|
| 1 | Boolean Circuit DAG | `CircuitGate` with adjacency lists | ✅ Complete |
| 2 | Gate Interconnection | `gate_connect()`, input/output adjacency | ✅ Complete |
| 3 | Topological Ordering | `circuit_toposort()` (Kahn's algorithm) | ✅ Complete |
| 4 | Universal Gate Set {NAND} | `circuit_to_nand_basis()` | ✅ Complete |
| 5 | CNF Formula | `CNFFormula` struct with clause representation | ✅ Complete |
| 6 | Circuit Layers | `circuit_is_layered()` | ✅ Complete |
| 7 | Gate Evaluation Semantics | `eval_gate()` with truth table lookup | ✅ Complete |
| 8 | Value Propagation | `propagate_values()` in topological order | ✅ Complete |

## L4: Fundamental Theorems (Complete)

| # | Theorem | Implementation | Status |
|---|---------|----------------|--------|
| 1 | Barak et al. VBB Impossibility | `barak_construct_counterexample()` | ✅ Complete |
| 2 | Tseitin CNF Correctness | `circuit_to_cnf_tseitin()` | ✅ Complete |
| 3 | {NAND} Functional Completeness (Sheffer 1913) | `circuit_to_nand_basis()` with proof-by-conversion | ✅ Complete |
| 4 | iO Security Definition | `io_game_evaluate()` with advantage computation | ✅ Complete |
| 5 | Goldwasser-Rothblum Best-Possible | `io_best_possible()` | ✅ Complete |
| 6 | Circuit Equivalence coNP-Completeness | `circuit_exhaustive_equivalent()` for small inputs | ✅ Complete |

## L5: Algorithms/Methods (Complete)

| # | Algorithm | Implementation | Status |
|---|-----------|----------------|--------|
| 1 | Kahn's Topological Sort (1962) | `circuit_toposort()` | ✅ Complete |
| 2 | Circuit Evaluation (topological order) | `circuit_evaluate()` | ✅ Complete |
| 3 | Tseitin CNF Encoding (1968) | `circuit_to_cnf_tseitin()` | ✅ Complete |
| 4 | NAND Basis Conversion | `circuit_to_nand_basis()` | ✅ Complete |
| 5 | Circuit Cloning (deep copy) | `circuit_clone()` | ✅ Complete |
| 6 | Exhaustive Equivalence Test | `circuit_exhaustive_equivalent()` | ✅ Complete |
| 7 | Random Testing / Property Testing | `circuit_random_test_equivalent()` | ✅ Complete |
| 8 | Constant Propagation | in `circuit_optimize()` | ✅ Complete |
| 9 | Dead Gate Detection | Reachability analysis in `circuit_optimize()` | ✅ Complete |
| 10 | xorshift PRNG | `obfuscator_prng()` | ✅ Complete |
| 11 | Fisher-Yates Shuffle | `fisher_yates_shuffle()` | ✅ Complete |
| 12 | Depth Computation (DP on DAG) | `circuit_compute_depth()` | ✅ Complete |
| 13 | Circuit Serialization | `circuit_serialize()` / `circuit_deserialize()` | ✅ Complete |

## L6: Canonical Problems (Complete)

| # | Problem | Implementation | Status |
|---|---------|----------------|--------|
| 1 | Point Function | `circuit_point_function()` | ✅ Complete |
| 2 | Conjunction (DNF Term) | `circuit_conjunction()` | ✅ Complete |
| 3 | Constant Circuit | `circuit_constant()` | ✅ Complete |
| 4 | Universal Circuit | `circuit_universal()` | ✅ Complete |
| 5 | MAJORITY Function | Demonstrated in `ex1_circuit_basics.c` | ✅ Complete |
| 6 | Circuit-SAT (via Tseitin) | `circuit_to_cnf_tseitin()` reduces to CNF-SAT | ✅ Complete |
| 7 | Encrypted Program | `circuit_encrypted_program()` | ✅ Complete |

## L7: Applications (Complete)

| # | Application | Implementation | Status |
|---|-------------|----------------|--------|
| 1 | Program Obfuscation | `io_obfuscate()` with gate padding and shuffling | ✅ Complete |
| 2 | Secure Function Evaluation | `circuit_encrypted_program()` | ✅ Complete |
| 3 | Access Control / Password Hashing | `circuit_point_function()` | ✅ Complete |
| 4 | Circuit Visualization (DOT) | `circuit_print_dot()` | ✅ Complete |
| 5 | Circuit Persistence (Serialize) | `circuit_serialize()` / `circuit_deserialize()` | ✅ Complete |

## L8: Advanced Topics (Complete)

| # | Topic | Implementation | Status |
|---|-------|----------------|--------|
| 1 | Best-Possible Obfuscation (GR07) | `io_best_possible()` with 3 strategies | ✅ Complete |
| 2 | VBB Impossibility (Barak 2001) | Full Barak counterexample family | ✅ Complete |
| 3 | Layering Detection | `circuit_is_layered()` | ✅ Complete |
| 4 | Circuit Optimization Strategies | `circuit_optimize()` with multi-pass | ✅ Complete |
| 5 | Basis Conversion Blowup Analysis | `circuit_to_nand_basis()` with size tracking | ✅ Complete |

## L9: Research Frontiers (Partial)

| # | Topic | Documentation | Status |
|---|-------|---------------|--------|
| 1 | iO from Multilinear Maps (GGHRSW 2013) | Referenced in code, not implemented | 📝 Documented |
| 2 | iO from Well-Founded Assumptions (JLS 2021) | Referenced in README | 📝 Documented |
| 3 | Functional Encryption from iO | Referenced in Sahai-Waters 2014 | 📝 Documented |
| 4 | Post-Quantum iO | Future work | 📝 Documented |
