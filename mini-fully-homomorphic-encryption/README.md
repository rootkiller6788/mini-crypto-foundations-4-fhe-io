# mini-fully-homomorphic-encryption

Fully Homomorphic Encryption (FHE) ? from RLWE to GSW to Bootstrapping.

## Module Status: COMPLETE

- **L1-L6**: Complete
- **L7**: Partial+ (2 applications documented)
- **L8**: Partial+ (FHEW bootstrapping, modulus switching implemented)
- **L9**: Partial (documented, not fully implemented)

**Score**: 17/18

---

## Nine-Layer Knowledge Coverage

| Level | Name | Status | Key Items |
|-------|------|--------|-----------|
| L1 | Definitions | Complete | Ciphertext, SecretKey, PublicKey, EvalKey, Plaintext, Noise |
| L2 | Core Concepts | Complete | IND-CPA, noise budget, compactness, circuit privacy |
| L3 | Math Structures | Complete | R_q = Z_q[x]/(x^N+1), NTT, RNS, canonical embedding |
| L4 | Fundamental Theorems | Complete | Dec correctness, Gentry bootstrapping, GSW correctness |
| L5 | Algorithms/Methods | Complete | KeyGen, Encrypt, Decrypt, GSW ops, NTT, Gaussian |
| L6 | Canonical Problems | Complete | NAND gate universality, XOR-from-NAND circuit |
| L7 | Applications | Partial+ | Encrypted computation, private database search |
| L8 | Advanced Topics | Partial+ | FHEW bootstrapping, modulus switching, key switching |
| L9 | Research Frontiers | Partial | CKKS, multi-key FHE, threshold FHE |

---

## Core Definitions

- **Ciphertext (RLWE)**: (c0, c1) in R_q^2, decrypts to m in R_p if noise < q/(2p)
- **Ciphertext (GSW)**: Matrix C in Z_q^{dim x dim} with C*sk = mu*sk + e
- **Secret Key s**: Ternary polynomial {-1, 0, 1} in R_q
- **Public Key**: LWE sample (a, b = -a*s + p*e)
- **Evaluation Key**: Encryptions of s^2 under s for relinearization
- **Noise Budget**: Bits remaining before decryption threshold reached

## Core Theorems

1. **RLWE Hardness** (Lyubashevsky-Peikert-Regev 2013): (a, a*s + e) ~ U(R_q^2)
2. **Decryption Correctness**: Dec(sk, Enc(pk, m)) = m if ||noise||_inf < q/(2p)
3. **Gentry Bootstrapping** (STOC 2009): SHE + bootstrappable decryption -> FHE
4. **GSW Asymmetric Noise** (CRYPTO 2013): Multiplication noise grows as (N+1)*B, not B^2
5. **Modulus Switching** (Brakerski 2012): Noise scales as q'/q when switching modulus

## Core Algorithms

| Algorithm | Complexity | Description |
|-----------|-----------|-------------|
| KeyGen | O(N log N) | RLWE key generation |
| Encrypt | O(N log N) | LWE public-key encryption |
| Decrypt | O(N log N) | Dot product + rounding |
| GSW NAND | O(dim^3 N log N) | Homomorphic NAND gate |
| NTT Multiply | O(N log N) | Fast polynomial multiplication |
| Modulus Switch | O(N) | Scale ciphertext to smaller modulus |
| Bootstrapping | O(N^2 log N) | Refresh noise via recryption |

## Classical Problems

- **NAND Gate Universality**: Any boolean function computable via NAND gates
- **XOR from NAND**: XOR(a,b) = NAND(NAND(a,NAND(a,b)), NAND(b,NAND(a,b)))
- **Circuit Depth Noise Tradeoff**: Noise doubles with each multiplicative level

---

## Nine-School Curriculum Mapping

| School | Course | Coverage |
|--------|--------|----------|
| **MIT** | 6.876/18.426 Advanced Crypto | Gentry blueprint, RLWE, GSW |
| **Stanford** | CS355 Topics in Cryptography | Lattice FHE, GSW analysis |
| **Berkeley** | CS294 Advanced Cryptography | FHEW/TFHE, accumulator bootstrapping |
| **CMU** | 15-859 Lattices in Crypto | Ring-LWE, NTT optimization |
| **Princeton** | COS 522 Computational Complexity | Complexity foundations of FHE |
| **Caltech** | CS 151 Complexity Theory | Worst-case/average-case reductions |
| **Cambridge** | Part II Complexity Theory | Ideal lattices, cyclotomic rings |
| **Oxford** | Advanced Complexity Theory | Post-quantum crypto |
| **ETH** | 263-4650 Advanced Complexity | Lattice reduction, BKZ |

---

## Building and Running

```bash
# Build library, tests, and examples
make all

# Run tests only
make test

# Run examples
make examples

# Build benchmarks
make benches
```

## File Structure

```
mini-fully-homomorphic-encryption/
  Makefile
  README.md
  include/
    fhe_core.h          ? Core types and operations
    fhe_math.h          ? NTT, Gaussian sampling, modular arithmetic
    fhe_scheme.h        ? GSW scheme operations
    fhe_bootstrapping.h ? Bootstrapping and modulus switching
  src/
    fhe_core.c          ? Core implementation (L1-L5)
    fhe_math.c          ? Math primitives (L3, L5)
    fhe_scheme.c        ? GSW scheme (L4, L5, L6)
    fhe_bootstrapping.c ? Bootstrapping (L4, L5, L8)
  tests/
    test_fhe.c          ? Comprehensive test suite
  examples/
    example_basic_encrypt.c       ? Basic encrypt/decrypt
    example_homomorphic_nand.c    ? NAND gate + XOR circuit
    example_bootstrap_demo.c      ? Bootstrapping concept
  docs/
    knowledge-graph.md   ? L1-L9 knowledge map
    coverage-report.md   ? Coverage assessment
    gap-report.md        ? Missing items
    course-alignment.md  ? Nine-school mapping
    course-tree.md       ? Dependency tree
  demos/
  benches/
```

## References

- Gentry (2009). "Fully Homomorphic Encryption Using Ideal Lattices." STOC.
- Gentry, Sahai, Waters (2013). "Homomorphic Encryption from LWE." CRYPTO.
- Brakerski, Vaikuntanathan (2014). "Efficient FHE from (Standard) LWE." SICOMP.
- Ducas & Micciancio (2015). "FHEW: Bootstrapping in Homomorphic Encryption in < 1 Second." EUROCRYPT.
- Arora & Barak (2009). "Computational Complexity: A Modern Approach." Chapter 9.
