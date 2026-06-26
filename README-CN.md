# mini-crypto-foundations-4-fhe-io（密码学基础 IV：FHE · iO）

**全同态加密、属性加密、功能加密、不可区分混淆与格密码** ——
从零构建、零外部依赖的 C 语言实现，涵盖基于最坏情况格困难假设的后量子公钥密码体制。

本模块涵盖现代密码学基础的第四支柱：
LWE（容错学习）→ FHE（全同态加密）→ FE（功能加密）→
ABE（属性基加密）→ iO（不可区分混淆）。
每个方案均从第一性原理实现：多项式环、NTT 数论变换、离散高斯分布、
GSW 矩阵密文、Gentry 自举定理和电路混淆。

**核心突破**：Gentry 2009（理想格上的 FHE）、Regev 2005（LWE 困难性）、
GSW 2013（基于 LWE 的更简洁 FHE）、Garg 等 2013（候选 iO 构造）、Sahai-Waters 2005（ABE）。

## 子模块

| 子模块 | 主题 | 对标课程 |
|--------|------|----------|
| [mini-learning-with-errors-lwe](mini-learning-with-errors-lwe/) | LWE 问题、Regev 公钥加密、离散高斯、格理论基础（SVP/CVP/SIS） | MIT 6.876, Stanford CS355 |
| [mini-ring-lwe-module-lwe](mini-ring-lwe-module-lwe/) | Ring-LWE、Module-LWE、NTT、分圆多项式环、误差采样、参数选择 | MIT 6.876, Stanford CS355 |
| [mini-fully-homomorphic-encryption](mini-fully-homomorphic-encryption/) | FHE 核心：RLWE 密文、GSW 方案、噪声预算、自举、NTT 数学原语 | MIT 6.876/18.426, Stanford CS355 |
| [mini-gentry-blueprint-bootstrapping](mini-gentry-blueprint-bootstrapping/) | Gentry 2009 自举定理、RLWE 原语、噪声增长模型、SHE 方案 | MIT 6.876, Stanford CS355 |
| [mini-gsw-scheme](mini-gsw-scheme/) | GSW 全同态加密方案：矩阵密文、非对称噪声增长、同态 NAND、分级 FHE | MIT 6.876, Stanford CS355 |
| [mini-attribute-based-encryption](mini-attribute-based-encryption/) | KP-ABE、CP-ABE、访问树、LSSS、Shamir 秘密共享、Lagrange 插值 | MIT 6.876, Stanford CS355 |
| [mini-functional-encryption](mini-functional-encryption/) | FE 核心、IBE（Boneh-Franklin）、内积加密、双线性配对、基于 LWE 的 FE | MIT 6.876, Stanford CS355 |
| [mini-indistinguishability-obfuscation](mini-indistinguishability-obfuscation/) | iO 定义、VBB vs iO、电路模型、Barak 不可能性、功能等价 | MIT 6.876, Stanford CS355 |

## 设计理念

- **格优先方法** — 每个方案都从 LWE/RLWE/Module-LWE 困难假设从头构建，具有明确的最坏情况到平均情况归约路径。
- **噪声作为第一资源** — FHE 密文像燃料表一样追踪噪声预算；自举为其补充能量。噪声增长分析是核心设计，而非事后补充。
- **定理驱动实现** — 每个模块围绕关键定理的概念验证 C 实现构建（Gentry 自举、GSW NAND、Regev PKE、Boneh-Franklin IBE）。
- **零外部依赖** — 纯 C（C99），仅使用 `libc` 和 `libm`。所有密码原语（NTT、高斯采样、大整数运算、配对）均自包含。

## 构建

```bash
cd mini-attribute-based-encryption
make          # 构建库、测试和示例
make test     # 运行测试套件
make examples # 运行示例程序
```

每个子模块均为自包含目录，自带 `Makefile`。请在子模块目录中构建和运行。

## 项目结构

```
mini-crypto-foundations-4-fhe-io/
├── .gitignore                                  # 构建产物 + IDE + 操作系统文件
├── README.md                                   # 英文说明文档
├── README-CN.md                                # 中文说明文档
├── mini-learning-with-errors-lwe/              # LWE 问题、Regev PKE、高斯采样
│   ├── include/                                # lwe_core.h, lwe_distributions.h, lwe_encryption.h, lwe_lattice.h
│   ├── src/                                    # 核心 + 加密 + 格 + 进阶实现
│   ├── tests/                                  # 完整测试套件
│   ├── examples/                               # 示例：基础、加密、格
│   └── docs/                                   # 知识图谱、覆盖率、课程对标
├── mini-ring-lwe-module-lwe/                   # Ring-LWE、Module-LWE、NTT、多项式运算
│   ├── include/                                # polynomial.h, ntt.h, rlwe.h, module_lwe.h, error_sampler.h, params.h
│   ├── src/                                    # 多项式运算、NTT、RLWE/MLWE 方案、误差采样
│   ├── tests/                                  # 按组件测试（多项式、NTT、RLWE、MLWE）
│   ├── examples/                               # 示例：RLWE 基础、MLWE、噪声分析
│   └── docs/                                   # 知识图谱、覆盖率、课程对标
├── mini-fully-homomorphic-encryption/          # FHE 核心类型、GSW 方案、自举、NTT 数学
│   ├── include/                                # fhe_core.h, fhe_math.h, fhe_scheme.h, fhe_bootstrapping.h
│   ├── src/                                    # FHE 核心、NTT 数学、GSW 方案、自举
│   ├── tests/                                  # 统一 FHE 测试套件
│   ├── examples/                               # 示例：基础加密、NAND 电路、自举
│   └── docs/                                   # 知识图谱、覆盖率、课程对标
├── mini-gentry-blueprint-bootstrapping/        # Gentry 2009 自举定理、RLWE、SHE
│   ├── include/                                # gentry_bootstrapping.h, homomorphic_ops.h, lattice_crypto.h, noise_model.h, she_scheme.h
│   ├── src/                                    # 自举、同态运算、格密码、噪声、SHE
│   ├── tests/                                  # SHE + 自举测试
│   └── docs/                                   # 知识图谱、覆盖率、课程对标
├── mini-gsw-scheme/                            # GSW FHE：矩阵密文、分级 FHE、噪声分析
│   ├── include/                                # gsw_core.h, gsw_keygen.h, gsw_encrypt.h, gsw_decrypt.h, gsw_homomorphic.h, gsw_bootstrapping.h, gsw_lwe.h, gsw_noise.h
│   ├── src/                                    # 完整 GSW 流水线实现
│   ├── tests/                                  # GSW 单元 + 集成测试
│   └── docs/                                   # 知识图谱、覆盖率、课程对标
├── mini-attribute-based-encryption/            # KP-ABE、CP-ABE、访问策略、秘密共享
│   ├── include/                                # abe_core.h, abe_cpabe.h, abe_kpabe.h, abe_policy.h, abe_secret_sharing.h
│   ├── src/                                    # ABE 核心、CP-ABE、KP-ABE、策略树、秘密共享
│   ├── tests/                                  # ABE、CP-ABE、KP-ABE、策略、秘密共享测试
│   ├── examples/                               # 示例：医疗、企业、军事访问策略
│   └── docs/                                   # 知识图谱、覆盖率、课程对标
├── mini-functional-encryption/                 # FE、IBE、内积加密、配对、LWE-FE
│   ├── include/                                # fe_core.h, fe_ibe.h, fe_abe.h, fe_inner_product.h, fe_lwe.h, fe_pairing.h, fe_security.h, fe_mp.h
│   ├── src/                                    # FE 核心、IBE、ABE、IPE、配对、LWE-FE、安全性
│   ├── tests/                                  # FE 组件测试
│   └── docs/                                   # 知识图谱、覆盖率、课程对标
└── mini-indistinguishability-obfuscation/      # iO 定义、VBB vs iO、电路模型
    ├── include/                                # io_core.h, circuit.h
    ├── src/                                    # iO 核心游戏、电路模型
    ├── tests/                                  # iO + 电路测试
    ├── examples/                               # 示例：电路基础、iO 游戏、Barak VBB、Tseitin
    └── docs/                                   # 知识图谱、覆盖率、课程对标
```

## 参考文献

- Gentry (2009). "Fully Homomorphic Encryption Using Ideal Lattices." STOC.
- Regev (2005). "On Lattices, Learning with Errors, Random Linear Codes, and Cryptography." STOC.
- Gentry, Sahai, Waters (2013). "Homomorphic Encryption from Learning with Errors." CRYPTO.
- Garg, Gentry, Halevi, Raykova, Sahai, Waters (2013). "Candidate Indistinguishability Obfuscation." FOCS.
- Sahai, Waters (2005). "Fuzzy Identity-Based Encryption." EUROCRYPT.
- Boneh, Franklin (2001). "Identity-Based Encryption from the Weil Pairing." CRYPTO.
- Lyubashevsky, Peikert, Regev (2010/2013). "On Ideal Lattices and LWE." / "A Toolkit for Ring-LWE."
- Gorbunov, Vaikuntanathan, Wee (2015). "Functional Encryption from LWE." STOC.
- Goldreich. *Foundations of Cryptography*（密码学基础），卷 I/II.
- Arora & Barak (2009). *Computational Complexity: A Modern Approach*（计算复杂性：现代方法），第 9 章.

## 许可证

MIT
