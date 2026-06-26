# Course Tree: mini-ring-lwe-module-lwe

## Prerequisites
- mini-complexity-foundations: P, NP, one-way functions, hardness assumptions
- mini-circuit-complexity: Boolean circuits (for understanding FHE circuit model)

## Dependencies within this module
```
L1: Definitions (polynomial ring, RLWE/MLWE problems)
  ├── L2: Core concepts (hardness, security model)
  ├── L3: Math structures (rings, modules, distributions)
  │     ├── L5: Algorithms (polynomial arithmetic)
  │     │     ├── NTT (forward/inverse/convolution)
  │     │     ├── Error sampling (Gaussian, binomial, ternary)
  │     │     └── RLWE/MLWE keygen/encrypt/decrypt
  │     └── L6: Parameter selection
  ├── L4: Fundamental laws (correctness, security reductions)
  │     ├── L7: Applications (additive HE, noise analysis)
  │     └── L8: Advanced (BKZ, core-SVP, noise capacity)
  └── L9: Research frontiers (PQC standardization, FHE)
```

## Future modules
- FHE schemes based on RLWE/MLWE (BGV, BFV, CKKS)
- Lattice signatures (Dilithium, Falcon)
- Bootstrapping (Gentry-style)
