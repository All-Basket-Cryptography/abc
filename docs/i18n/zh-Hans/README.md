# All-Basket Cryptography

[en](../../../README.md) · [de](../de/README.md) · [es](../es/README.md) · [fr](../fr/README.md) · [ja](../ja/README.md) · [ko](../ko/README.md) · [pt-BR](../pt-BR/README.md) · **zh-Hans** · [zh-Hant](../zh-Hant/README.md)

All-Basket Cryptography（ABC）是一个用于实现、验证和比较密码算法的开源项目。项目为 146 种方案提供了 11 种编程语言的入口。每种方案对应特定用途的算法及其参数。

## 快速入门

在仓库根目录使用 Python 3.12 或更新版本运行以下示例。在 Windows 上进行本地构建或测试时，请先加载 [ABC 环境](../../../tools/build/README.md#windows-local-storage)。

```sh
python -B -c "from src.crypto.hash.sha256.impl.python.abc_sha256 import sha256; print(sha256(b'abc').hex())"
```

命令会输出 `abc` 的 SHA-256 摘要。

```text
ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad
```

先按用途选择算法和编程语言。各实现页面列有 API、依赖项和验证命令。

- [按应用场景选择算法](../../../src/crypto/README.md)
- [按编程语言查找实现](../../guides/languages.md)
- [接入研究用 SDK](../../../src/crypto/hash/sha256/sdk/README.md)
- [设置构建环境](../../../tools/build/README.md)

## 实现类型与使用范围

语言索引区分可移植实现、调用密码库或运行时密码功能的接口，以及独立打包的 SDK。可用的实现取决于所选方案、编程语言和目标平台。

项目产物面向研究、教学和评估。目前的发布政策尚未批准任何方案用于生产环境。一致性测试、Lean 形式化证明和性能测量各有明确的适用范围。

## 复现验证结果

- [验证矩阵与相关标准](../../plan/README.md)
- [研究复现指南](../../guides/reproducibility.md)
- [性能基准与测量方法](../../../tools/benchmarks/README.md)
- [来源和学术文献登记](../../../registry/README.md)
- [验证范围与发布政策](../../security/trust-and-source-policy.md)

## 参与项目

下列指南介绍参与方式和项目规范。如发现漏洞，请通过安全政策所列的私密渠道报告。

- [贡献指南](../../../.github/CONTRIBUTING.md)
- [行为准则](../../../.github/CODE_OF_CONDUCT.md)
- [安全政策](../../../.github/SECURITY.md)
- [许可证](../../../LICENSE)
- [如何引用 ABC](../../../CITATION.cff)

本项目首页提供简体中文译文。所链接的技术文档以英文维护。 [语言与翻译](../README.md)
