# Course Tree — mini-indistinguishability-obfuscation

## Prerequisite Knowledge Dependencies

```
Boolean Logic (L1)
  ├── Boolean Circuit Model (L3)
  │     ├── Circuit Evaluation (L5)
  │     │     ├── Topological Sort (L5)
  │     │     └── Value Propagation (L5)
  │     ├── Circuit Analysis (L3)
  │     │     ├── Depth Computation (L3)
  │     │     ├── Size Computation (L1)
  │     │     └── Layered Detection (L8)
  │     └── Circuit Transformations (L5)
  │           ├── Tseitin CNF Conversion (L4)
  │           ├── NAND Basis Conversion (L3)
  │           └── Circuit Optimization (L5)
  │
  ├── Circuit Equivalence (L2)
  │     ├── Exhaustive Equivalence (L5)
  │     └── Random Testing (L5)
  │
  └── Program Obfuscation (L1)
        ├── Security Definitions (L1)
        │     ├── iO Definition (L1)
        │     ├── VBB Definition (L1)
        │     └── Negligible Functions (L1)
        ├── iO Game (L2)
        │     ├── Adversary Model (L1)
        │     ├── Challenge Phase (L2)
        │     └── Advantage Computation (L2)
        ├── Barak's VBB Impossibility (L4)
        │     ├── Point Functions (L6)
        │     ├── Unobfuscatable Programs (L4)
        │     └── Code vs Oracle Access (L7)
        └── Best-Possible Obfuscation (L8)
              ├── Padding Strategy (L8)
              ├── Canonical Form Strategy (L8)
              └── Universal Embedding (L8)
```

## Upstream Dependencies (other modules)

| Dependency | Module | Status |
|-----------|--------|--------|
| Boolean logic basics | 0.mini-complexity-foundations | Assumed prerequisite |
| Circuit model theory | 1.mini-circuit-complexity | Supplements this module |
| Computational indistinguishability | mini-crypto-foundations-1 | Supplements this module |
| Cryptographic primitives (PRG, OWF) | mini-crypto-foundations-2 | Referenced |

## Downstream Dependencies (modules that use this)

| Consumer | Topic | Relationship |
|----------|-------|-------------|
| Functional encryption + iO | mini-crypto-foundations-5 | Builds on iO constructions |
| Garbled circuits | Yao's protocol | Circuit model reused |
