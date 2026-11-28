# Project tooling tests

[Tools](../README.md) · [Verification](../verification/README.md)

From the repository root, run the Python CLI, graph, runner and registry tests.

```sh
python -m unittest discover -s tools/tests -p "test_*.py"
python -m unittest discover -s tools/tests/fixtures/registry -p "test_*.py"
```

These tests exercise the verification infrastructure and its negative controls. For algorithm, package or target conformance, use the respective [implementation guides](../../src/crypto/README.md) and [compatibility tools](../compatibility/README.md).

這些測試驗證規劃和驗證基礎設施。演算法向量、密碼學證明與各平台套件另有對應的測試。
