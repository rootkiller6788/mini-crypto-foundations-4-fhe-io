# Course Alignment — mini-gentry-blueprint-bootstrapping

## Mapping to Nine-University Curriculum

### MIT — 6.875 Cryptography and Cryptanalysis
| Topic | Alignment | Location |
|-------|-----------|----------|
| Lattice-based cryptography | RLWE primitives | `lattice_crypto.c` |
| Fully Homomorphic Encryption | Gentry blueprint | `gentry_bootstrapping.c` |
| Bootstrapping theorem | Recrypt algorithm | `gentry_bootstrapping.c` |

### Stanford — CS355 Advanced Cryptography
| Topic | Alignment | Location |
|-------|-----------|----------|
| Homomorphic encryption | SHE scheme | `she_scheme.c` |
| GSW scheme | GSW implementation | `homomorphic_ops.c` |
| Circular security | Bootstrap params | `gentry_bootstrapping.c` |

### Berkeley — CS294 Lattices in Cryptography
| Topic | Alignment | Location |
|-------|-----------|----------|
| Ring-LWE hardness | RLWE sampling | `lattice_crypto.c` |
| Ideal lattices | Ring operations | `lattice_crypto.c` |
| Noise analysis | Noise growth models | `noise_model.c` |

### CMU — 15-859/18.434 Advanced Cryptography
| Topic | Alignment | Location |
|-------|-----------|----------|
| SHE construction | KeyGen/Enc/Dec | `she_scheme.c` |
| Leveled FHE | BGV modulus chain | `noise_model.c` |
| BGV scheme | Modulus switching | `homomorphic_ops.c` |

### Princeton — COS 598C Advanced Cryptography
| Topic | Alignment | Location |
|-------|-----------|----------|
| FHE applications | Private compute | `gentry_bootstrapping.c` |
| Key switching | KeySwitchKey | `homomorphic_ops.c` |
| Squashing | Squash params | `gentry_bootstrapping.c` |

### Caltech — CS 151 Complexity / CS 154 Limits
| Topic | Alignment | Location |
|-------|-----------|----------|
| Computational hardness | RLWE assumption | `lattice_crypto.h` |
| Feasible computation on encrypted data | FHE circuit eval | `gentry_bootstrapping.c` |

### Cambridge — Part III Advanced Cryptography
| Topic | Alignment | Location |
|-------|-----------|----------|
| FHE bootstrapping theory | Bootstrapping theorem | `gentry_bootstrapping.c` |
| Noise management | Budget tracking | `noise_model.c` |

### Oxford — Advanced Complexity Theory
| Topic | Alignment | Location |
|-------|-----------|----------|
| Quantum-resistant crypto | Lattice foundations | `lattice_crypto.c` |
| FHE security proofs | RLWE reduction | `lattice_crypto.h` doc |

### ETH — 263-4650 Advanced Complexity
| Topic | Alignment | Location |
|-------|-----------|----------|
| Circuit complexity for FHE | Homomorphic circuit eval | `homomorphic_ops.c` |
| Depth-bounded computation | Noise depth analysis | `noise_model.c` |
