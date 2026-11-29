# ML-KEM-768 in native C

[Implementations](../README.md) · [Algorithm guide](../../README.md)

The [C header](ml_kem_768.h) exposes `abc_ml_kem_768_keygen`,
`abc_ml_kem_768_encapsulate` and `abc_ml_kem_768_decapsulate`.
The [adapter](ml_kem_768.c) uses pinned AWS-LC 5.5.0. Inputs include
a 1,184-byte encapsulation key, 2,400-byte expanded decapsulation key
and 1,088-byte ciphertext. Both KEM operations provide a 32-byte
secret. A correctly sized ciphertext failing reencryption yields
the provider's implicit-rejection secret. Operation errors preserve
the output.

From the repository root, check the selected ACVP vectors and use
the [Windows x64 native C replay](../../../../../../tools/compatibility/portfolio/README.md#native-c-post-quantum-supplement)
for the offline pinned provider build and independent OpenSSL tests.

```sh
python -B src/crypto/agreement/ml-kem-768/spec/fixtures.py
python -B -m tools.compatibility.portfolio.native_pq --output .abc/native-pq-c
```

[Specification, build provenance and coefficient proof](../../spec/README.md)
describe the ACVP selection, AWS-LC archive and Lean model.
The arithmetic model and runtime replay have distinct scope. Full
provider and adapter source correspondence remains open.
