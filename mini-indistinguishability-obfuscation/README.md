# mini-indistinguishability-obfuscation

Indistinguishability Obfuscation (iO) mini-library: Boolean circuit model, iO security game, VBB impossibility, best-possible obfuscation.

## Module Status: COMPLETE ✅

- L1-L6: Complete
- L7: Complete (5 applications)
- L8: Complete (5 advanced topics)
- L9: Partial (documented, 4 research frontier items)

Score: 17/18

---

## Nine-Layer Knowledge Coverage

| Level | Name | Status | Items |
|-------|------|--------|-------|
| L1 | Definitions | ✅ Complete | 12 core definitions (circuit, iO, VBB, security parameter, negligible function) |
| L2 | Core Concepts | ✅ Complete | 10 concepts (iO game, equivalence preservation, slowdown, best-possible) |
| L3 | Math Structures | ✅ Complete | 8 structures (circuit DAG, topological order, CNF, universal basis) |
| L4 | Fundamental Laws | ✅ Complete | 6 theorems (Barak impossibility, Tseitin correctness, iO security) |
| L5 | Algorithms/Methods | ✅ Complete | 13 algorithms (topological sort, CNF encoding, NAND conversion, optimization) |
| L6 | Canonical Problems | ✅ Complete | 7 problems (point function, conjunction, MAJORITY, universal circuit) |
| L7 | Applications | ✅ Complete | 5 applications (obfuscation, encryption, access control, visualization, persistence) |
| L8 | Advanced Topics | ✅ Complete | 5 topics (best-possible, VBB impossibility, layering, optimization, basis conversion) |
| L9 | Research Frontiers | ⚠️ Partial | 4 items (GGHRSW 2013, JLS 2021, FE from iO, post-quantum — documented) |

---

## Core Definitions

| Definition | Notation | Code |
|-----------|----------|------|
| Boolean Circuit | C : {0,1}^n → {0,1}^m | `IOCircuit`, `circuit_create(n, m)` |
| Circuit Size | \|C\| = # of gates | `circuit_compute_size()` |
| Circuit Depth | d(C) = longest path | `circuit_compute_depth()` |
| iO Security | O(C0) ≈_c O(C1) for C0≡C1 | `io_game_*()` |
| VBB Security | O(C) ≈_c S^C | `BarakCounterexample` |
| Negligible Function | ε(n) < 1/p(n) ∀p, ∀n large | `io_is_computationally_negligible()` |

---

## Core Theorems

| Theorem | Reference | Implementation |
|---------|-----------|----------------|
| **Barak's VBB Impossibility** | Barak et al. (CRYPTO 2001) | `barak_construct_counterexample()`: family of unobfuscatable point functions; code reveals secret that oracle conceals |
| **Tseitin CNF Encoding** | Tseitin (1968) | `circuit_to_cnf_tseitin()`: any Boolean circuit → equisatisfiable CNF in O(\|C\|) |
| **{NAND} Completeness** | Sheffer (1913) | `circuit_to_nand_basis()`: all Boolean functions expressible with NAND only |
| **Best-Possible Obfuscation** | Goldwasser-Rothblum (TCC 2007) | `io_best_possible()`: 3 strategies (padding, canonical, universal) |
| **iO Security** | Garg et al. (FOCS 2013) | `io_game_*()`: full 4-phase iO game with advantage computation |

---

## Core Algorithms

| Algorithm | Time Complexity | Implementation |
|-----------|----------------|----------------|
| Topological Sort (Kahn) | O(V+E) | `circuit_toposort()` |
| Circuit Evaluation | O(\|C\|) | `circuit_evaluate()` |
| Tseitin CNF Encoding | O(\|C\|) | `circuit_to_cnf_tseitin()` |
| NAND Basis Conversion | O(\|C\|) | `circuit_to_nand_basis()` |
| Exhaustive Equivalence | O(2^n · \|C\|) | `circuit_exhaustive_equivalent()` |
| Random Testing | O(k · \|C\|) | `circuit_random_test_equivalent()` |
| Constant Propagation | O(\|C\|^2) | `circuit_optimize()` |
| Fisher-Yates Shuffle | O(n) | `fisher_yates_shuffle()` |
| Statistical Distance | O(n) | `io_statistical_distance()` |
| Empirical Advantage | O(n) | `io_empirical_advantage()` |

---

## Canonical Problems

| Problem | Complexity | Implementation |
|---------|-----------|----------------|
| Point Function | NC¹ | `circuit_point_function()` |
| Conjunction (DNF Term) | AC⁰ | `circuit_conjunction()` |
| MAJORITY | TC⁰ | `ex1_circuit_basics.c` |
| Circuit-SAT | NP-complete | `circuit_to_cnf_tseitin()` |
| Circuit Equivalence | coNP-complete | `circuit_exhaustive_equivalent()` |
| Universal Circuit | P/poly | `circuit_universal()` |

---

## Nine-School Curriculum Mapping

| School | Course | Key Alignment |
|--------|--------|---------------|
| MIT | 6.841 Advanced Complexity | Barak impossibility, iO constructions |
| Stanford | CS358 Circuit Complexity | Circuit model, gate types, depth analysis |
| Berkeley | CS278 Comp. Complexity | Circuit families, P/poly, MAJORITY |
| CMU | 15-855 Graduate Complexity | Circuit-SAT, equivalence checking |
| Princeton | COS 522/551 | Tseitin encoding, VBB impossibility |
| Caltech | CS 151/154 | Boolean circuits, complexity barriers |
| Cambridge | Part II/III Complexity | Layered circuits, NC hierarchy |
| Oxford | Adv. Complexity Theory | Boolean function complexity |
| ETH | 263-4650 Adv. Complexity | Lower bounds, SAT encoding |

---

## Build & Test

```bash
make          # build library, tests, examples
make test     # build and run all tests
make examples # build and run all examples
make clean    # remove build artifacts
make count    # line count for include/ + src/ (admission check)
```

## Directory Structure

```
mini-indistinguishability-obfuscation/
├── Makefile
├── README.md           ← This file
├── include/
│   ├── circuit.h       ← Boolean circuit model (gates, DAG, CNF)
│   └── io_core.h       ← iO definitions, game, obfuscator, Barak
├── src/
│   ├── circuit.c       ← Circuit implementation (1700+ lines)
│   └── io_core.c       ← iO implementation (800+ lines)
├── tests/
│   └── test_all.c      ← Comprehensive test suite (30+ tests)
├── examples/
│   ├── ex1_circuit_basics.c      ← Circuit construction & truth tables
│   ├── ex2_io_game.c             ← iO security game simulation
│   ├── ex3_barak_vbb.c           ← Barak's VBB impossibility
│   └── ex4_tseitin_conversion.c  ← Tseitin CNF & optimization
├── docs/
│   ├── knowledge-graph.md        ← L1-L9 knowledge items
│   ├── coverage-report.md        ← Coverage assessment
│   ├── gap-report.md             ← Gaps & resolution plan
│   ├── course-alignment.md       ← Nine-school mapping
│   └── course-tree.md            ← Prerequisite dependency tree
├── benches/            ← (reserved for benchmarks)
└── demos/              ← (reserved for demos)
```

## References

- Barak, Goldreich, Impagliazzo, Rudich, Sahai, Vadhan, Yang (CRYPTO 2001): "On the (Im)possibility of Obfuscating Programs"
- Garg, Gentry, Halevi, Raykova, Sahai, Waters (FOCS 2013): "Candidate Indistinguishability Obfuscation and Functional Encryption for All Circuits"
- Sahai, Waters (STOC 2014): "How to Use Indistinguishability Obfuscation"
- Goldwasser, Rothblum (TCC 2007): "On Best-Possible Obfuscation"
- Tseitin (1968): "On the complexity of derivation in propositional calculus"
- Wee (STOC 2005): "On Obfuscating Point Functions"
