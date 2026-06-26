# mini-learning-with-errors-lwe

**Learning With Errors (LWE)** ? the foundational hardness assumption for
post-quantum cryptography and fully homomorphic encryption.

## Module Status: COMPLETE ?

- **L1-L6**: Complete (all core definitions, concepts, structures, theorems, algorithms, problems)
- **L7**: Complete (5 applications: PKE, commitment, extract, FHE building block, NIST PQC)
- **L8**: Partial+ (4/5 advanced topics: modulus switching, Ring-LWE, LLL, noise flooding)
- **L9**: Partial (documented: meta-complexity, quantum attacks, GSW, TFHE)

**Line count**: include/ + src/ = 3236 lines ? (?3000)

## Core Definitions (L1)

| Definition | Type | Description |
|-----------|------|-------------|
| LWE_Params | struct | n (dim), q (modulus), m (samples), alpha (error rate), B (error bound) |
| LWE_SecretKey | struct | Secret vector s ? Z_q^n |
| LWE_Instance | struct | Public LWE sample (A, b = A?s + e) |
| LWE_Ciphertext | struct | Regev ciphertext (c1 ? Z_q^n, c2 ? Z_q) |
| LWE_PublicKey | struct | Public key (A, b) for encryption |
| DiscreteGaussianParams | struct | D_{Z,?} parameters (sigma, tail_bound, center) |
| LatticeBasis | struct | Integer basis B ? Z^{n?n} |
| Rq_Poly | struct | Ring-LWE polynomial in Z_q[x]/(x^n+1) |

## Core Theorems (L4)

### Regev Correctness Theorem (2005)
```
Given: ct = Enc(pk, ?), sk = s, and |?r, e?| < q/4,
then: Dec(sk, ct) = ? with certainty.

Proof: d = c2 - ?c1, s? = r^T?e + ???q/2?
       If ?=0: |d| = |r^T?e| < q/4 ? output 0
       If ?=1: |d - q/2| = |r^T?e| < q/4 ? output 1
```

### Noise Growth Theorem
```
Additive: e_sum = e? + e?, ||e_sum|| ? ||e?|| + ||e?||
Max depth: d_max = ?(q/4) / (m?B)?
```

### Minkowski Bound
```
??(L) ? ?n ? det(L)^(1/n)
```

### LLL Approximation Factor
```
||b?|| ? 2^{(n-1)/2} ? ??(L)
```

## Core Algorithms (L5)

| Algorithm | Complexity | Description |
|-----------|-----------|-------------|
| KeyGen | O(m?n + m) | Generate (pk, sk) = ((A, b=As+e), s) |
| Encrypt | O(m?n + m) | ct = (r^T?A, r^T?b + ???q/2?) |
| Decrypt | O(n) | d = c2 - ?c1,s?, compare to q/4 |
| HomomorphicAdd | O(n) | ct_sum = ct1 + ct2 (XOR of plaintexts) |
| DiscreteGaussian | O(1) expected | Rejection sampling D_{Z,?} |
| SVP Enumeration | O(R^n) | Schnorr-Euchner for small n |
| CVP Babai | O(n?) | Nearest plane algorithm |
| LLL Reduce | O(n? log? B) | Basis reduction (delta=0.75) |
| ModSwitch | O(n) | Scale ciphertext to smaller modulus |

## Canonical Problems (L6)

- **SVP**: Shortest Vector Problem ? NP-hard, basis of lattice security
- **CVP**: Closest Vector Problem ? Babai approximation
- **BDD**: Bounded Distance Decoding ? LWE decryption = BDD
- **SIS**: Short Integer Solution ? Ajtai 1996, "dual" of LWE
- **LWE**: Learning With Errors ? Regev 2005, search and decision
- **Ring-LWE**: LWE over polynomial rings ? efficiency + security

## Curriculum Mapping

| School | Course | Topics |
|--------|--------|--------|
| MIT | 6.875 Cryptography | Regev PKE, FHE, post-quantum |
| Stanford | CS355 Advanced Crypto | Lattice crypto, Ring-LWE, MLWE |
| Berkeley | CS276 Grad Crypto | LWE, SIS, lattice trapdoors |
| CMU | 15-859BB Applied Crypto | Kyber, PQC, practical parameters |
| Princeton | COS 551 Adv Complexity | Lattice hardness, reductions |
| Cambridge | Part II Lattice Crypto | SIS?LWE, Regev scheme |
| ETH | 263-4650 Adv Complexity | BDD, Ring-LWE, noise analysis |

## Building & Testing

```bash
make        # Compile library + tests + examples
make test   # Run test suite (~25 tests)
make examples  # Build example programs
make clean  # Remove build artifacts
```

## References

- Regev, O. "On lattices, learning with errors." STOC 2005 / J. ACM 2009.
- Peikert, C. "A decade of lattice cryptography." 2016.
- Lyubashevsky, Peikert, Regev. "On Ideal Lattices and Learning with Errors over Rings." EUROCRYPT 2010.
- Brakerski, Gentry, Vaikuntanathan. "FHE without Bootstrapping." ITCS 2012.
- Albrecht, Player, Scott. "On the concrete hardness of LWE." J. Math. Cryptol. 2015.
- Micciancio, Regev. "Worst-case to average-case reductions." SIAM J. Comput. 2007.
- Ajtai. "Generating hard instances of lattice problems." STOC 1996.
- Lenstra, Lenstra, Lovasz. "Factoring polynomials with rational coefficients." 1982.
