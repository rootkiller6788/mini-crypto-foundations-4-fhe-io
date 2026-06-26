
# Course Dependency Tree — mini-functional-encryption

## Prerequisites (What You Need Before This Module)

```
mini-functional-encryption requires:
├── mini-complexity-foundations/
│   ├── mini-p-np-np-completeness/
│   │   └── L1: Complexity classes, reductions
│   └── mini-reductions-completeness/
│       └── L4: Cook-Levin, reduction types
├── mini-circuit-complexity/
│   └── mini-boolean-circuits-model/
│       └── L3: Circuit families, P/poly
├── (crypto foundations — sibling modules)
│   ├── mini-learning-with-errors-lwe/
│   │   └── L1: LWE problem definition
│   ├── mini-ring-lwe-module-lwe/
│   │   └── L3: Ring/module LWE variants
│   └── mini-attribute-based-encryption/
│       └── L5: ABE constructions
```

## Dependency Graph

```
                    ┌──────────────────────────────────┐
                    │  mini-functional-encryption      │
                    │  (Current Module)                │
                    └────────────┬─────────────────────┘
                                 │
        ┌────────────────────────┼────────────────────────┐
        │                        │                        │
        v                        v                        v
┌───────────────────┐  ┌──────────────────┐  ┌───────────────────┐
│ L1-L3: FE Core    │  │ L4: Security     │  │ L8-L9: Advanced   │
│ ────────────────  │  │ ────────────────  │  │ ─────────────────  │
│ • Scheme types    │  │ • Reduction to   │  │ • iO connection   │
│ • Pairing math    │  │   BDH/DBDH/LWE   │  │ • Post-quantum FE │
│ • Access structs  │  │ • Hybrid proofs  │  │ • FE combiners    │
└────────┬──────────┘  └────────┬─────────┘  └────────┬──────────┘
         │                      │                      │
         v                      v                      v
┌─────────────────────────────────────────────────────────────┐
│  Dependent Modules (build on FE)                             │
│  ─────────────────────────────                               │
│  • mini-indistinguishability-obfuscation/                    │
│    (iO from FE — Bitansky-Vaikuntanathan, FOCS 2015)        │
│  • mini-fully-homomorphic-encryption/                        │
│    (FE + FHE for two-party computation)                      │
│  • mini-gentry-blueprint-bootstrapping/                     │
│    (Lattice-based IBE/ABE bootstrapping)                     │
└─────────────────────────────────────────────────────────────┘
```

## Quick-Start Knowledge Check

Before starting this module, ensure you understand:

1. **Complexity basics** (from mini-p-np-np-completeness):
   - What is a PPT adversary?
   - What does "negligible function" mean?
   - Understanding of security parameters

2. **Circuit model** (from mini-boolean-circuits-model):
   - Boolean circuits as computational model
   - P/poly class definition
   - Why FE for circuits is interesting

3. **LWE** (from mini-learning-with-errors-lwe):
   - LWE problem statement
   - Search vs decision LWE
   - Basic lattice concepts

4. **ABE** (from mini-attribute-based-encryption):
   - Access structures
   - Threshold secret sharing
   - KP-ABE vs CP-ABE concepts
