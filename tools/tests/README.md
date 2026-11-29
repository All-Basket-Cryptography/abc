# Project tooling tests

[Tools](../README.md) · [Verification](../verification/README.md)

From the repository root, run the Python CLI, graph, runner and registry tests.

```sh
python -m unittest discover -s tools/tests -p "test_*.py"
python -m unittest discover -s tools/tests/fixtures/registry -p "test_*.py"
```

These tests exercise the verification infrastructure and its negative controls. For algorithm, package or target conformance, use the respective [implementation guides](../../src/crypto/README.md) and [compatibility tools](../compatibility/README.md).
