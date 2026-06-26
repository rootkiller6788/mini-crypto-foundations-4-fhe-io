# mini-ring-lwe-module-lwe

Ring-LWE and Module-LWE Cryptographic Primitives

## Module Status: COMPLETE

- L1-L6: Complete
- L7: Complete (3 applications: additive HE, noise analysis, MLWE demo)
- L8: Partial (noise growth modeling, lattice reduction security model)
- L9: Partial (documented research frontiers)

## Knowledge Coverage

| Level | Name | Status | Key Items |
|-------|------|--------|-----------|
| **L1** | Definitions | Complete | Polynomial ring R_q, Ring-LWE problem, Module-LWE problem, RLWE/MLWE keys, ciphertext, error distributions |
| **L2** | Core Concepts | Complete | Computational hardness of RLWE/MLWE, worst-case lattice reductions, Module vs Ring tradeoffs, NTT as CRT |
| **L3** | Math Structures | Complete | Z_q[x]/(x^n+1) as Z_q-module, NTT isomorphism, Gaussian/binomial distributions, module vectors/matrices |
| **L4** | Fundamental Laws | Complete | RLWE correctness (noise < q/4), NTT convolution theorem, cyclotomic reduction (x^n = -1), security reductions |
| **L5** | Algorithms | Complete | Schoolbook/NTT poly mul, Cooley-Tukey DIT, Gentleman-Sande DIF, RLWE KeyGen/Encrypt/Decrypt, MLWE KeyGen/Encrypt/Decrypt, Gaussian/binomial sampling |
| **L6** | Canonical Problems | Complete | RLWE search/decision, MLWE search, parameter selection (NIST levels), Kyber-512/768/1024 presets |
| **L7** | Applications | Complete | Additive homomorphic encryption, noise growth analysis, FHE building block demonstration |
| **L8** | Advanced Topics | Partial | BKZ lattice reduction modeling, core-SVP security estimation, noise capacity analysis |
| **L9** | Research Frontiers | Partial | NIST PQC standardization (Kyber, Dilithium), FHE based on MLWE, worst-case hardness |

## Core Definitions (L1)

- **Polynomial Ring**: R_q = Z_q[x]/(x^n+1), where n is a power of 2
- **Ring-LWE Sample**: (a, b = a·s + e) where a ← R_q uniform, s,e ← χ small
- **Module-LWE Sample**: (A, t = A·s + e) where A ← R_q^{k×k}, s,e ← χ^k
- **RLWE Ciphertext**: (c₀, c₁) = (a·r + e₀, b·r + e₁ + ⌊q/2⌋·m)
- **Error Distribution χ**: centered binomial ψ_k (Kyber) or discrete Gaussian D_{Z,σ}

## Core Theorems (L4)

### RLWE Correctness (LPR'13, Lemma 5.2)
```
Decryption recovers m if ||r·e + e₁ - s·e₀||_∞ < q/4
```

### NTT Convolution Theorem
```
For a,b ∈ R_q: INTT( NTT(a) ⊙ NTT(b) ) = a · b mod (q, x^n+1)
where ⊙ denotes component-wise multiplication
```

### Cyclotomic Reduction
```
In Z_q[x]/(x^n+1): x^n ≡ -1
Product reduction: result[k] = Σ_{m≥0} (-1)^m · prod[k + m·n]
```

### Additive Homomorphism
```
Dec(ct_a ⊕ ct_b) = Dec(ct_a) + Dec(ct_b)
Noise grows: e_sum = e_a + e_b
```

### MLWE Hardness Reduction (Langlois-Stehle 2015)
```
Worst-case Module-SVP ≤ average-case MLWE_{k,n,q,χ}
```

## Core Algorithms (L5)

| Algorithm | Complexity | Implementation |
|-----------|------------|----------------|
| poly_mul_schoolbook | O(n²) | `src/polynomial.c` |
| poly_mul_ntt | O(n log n) | `src/ntt.c` |
| NTT forward (Cooley-Tukey DIT) | O(n log n) | `src/ntt.c` |
| NTT inverse (Gentleman-Sande DIF) | O(n log n) | `src/ntt.c` |
| Binomial sampling ψ_k | O(k) per sample | `src/error_sampler.c` |
| Gaussian sampling (CDT) | O(log τσ) | `src/error_sampler.c` |
| RLWE KeyGen | O(n log n) | `src/rlwe.c` |
| RLWE Encrypt | O(n log n) | `src/rlwe.c` |
| RLWE Decrypt | O(n log n) | `src/rlwe.c` |
| MLWE KeyGen | O(k²·n log n) | `src/module_lwe.c` |
| MLWE Encrypt | O(k²·n log n) | `src/module_lwe.c` |
| MLWE Decrypt | O(k·n log n) | `src/module_lwe.c` |

## Parameter Presets (L6)

| Preset | n | q | Type | Security | Source |
|--------|---|---|------|----------|--------|
| NewHope-512 | 512 | 12289 | RLWE | 128-bit | Alkim et al. 2016 |
| NewHope-1024 | 1024 | 12289 | RLWE | 256-bit | Alkim et al. 2016 |
| Kyber-512 | 256 | 3329 | MLWE (k=2) | 128-bit | NIST PQC R3 |
| Kyber-768 | 256 | 3329 | MLWE (k=3) | 192-bit | NIST PQC R3 |
| Kyber-1024 | 256 | 3329 | MLWE (k=4) | 256-bit | NIST PQC R3 |
| LPR-Tiny | 256 | 7681 | RLWE | ~100-bit | LPR Eurocrypt 2013 |
| LPR-Medium | 512 | 12289 | RLWE | ~150-bit | LPR Eurocrypt 2013 |
| LPR-Large | 1024 | 12289 | RLWE | ~280-bit | LPR Eurocrypt 2013 |

## Nine-School Course Mapping

| School | Course | Coverage |
|--------|--------|----------|
| **MIT** | 6.875 Cryptography | RLWE encryption, lattice-based PKE |
| **Stanford** | CS255 Cryptography | LWE/Ring-LWE hardness, post-quantum crypto |
| **Berkeley** | CS276 Cryptography | Lattice crypto, RLWE, FHE foundations |
| **CMU** | 15-859 Lattices in Crypto | Module lattices, Kyber, NewHope |
| **Princeton** | COS 551 Advanced Complexity | Worst-case to average-case reductions |
| **Caltech** | CS 151 Complexity | Lattice problems, cryptographic hardness |
| **Cambridge** | Part III Cryptography | Ring-LWE, module lattices, NIST PQC |
| **Oxford** | Advanced Cryptography | Post-quantum lattice crypto |
| **ETH** | 263-4660 Lattices in CS | RLWE/MLWE, NTT implementation, Kyber |

## References

1. Lyubashevsky, Peikert, Regev (2013). "A Toolkit for Ring-LWE Cryptography." Eurocrypt.
2. Lyubashevsky, Peikert, Regev (2010). "On Ideal Lattices and LWE." Eurocrypt.
3. Langlois & Stehle (2015). "Worst-case to average-case reductions for module lattices." DCC.
4. Alkim, Ducas, Poppelmann, Schwabe (2016). "NewHope." USENIX Security.
5. Schwabe et al. (2020). "CRYSTALS-Kyber." NIST PQC Round 3.
6. Pollard (1971). "The Fast Fourier Transform in a Finite Field."
7. Longa & Naehrig (2016). "Speeding up NTT for Lattice-Based Crypto." CANS.
8. Albrecht, Player, Scott (2015). "On the Concrete Hardness of LWE." JMC.
9. Micciancio & Walter (2017). "Gaussian Sampling over the Integers." Eurocrypt.

## Building

```bash
make all      # Build library, tests, and examples
make test     # Run all tests (27 tests)
make examples # Run all examples (3 demos)
make clean    # Remove build artifacts
```

## Requirements

- C11 compiler (GCC recommended)
- POSIX math library (-lm)
- No external dependencies (self-contained)
