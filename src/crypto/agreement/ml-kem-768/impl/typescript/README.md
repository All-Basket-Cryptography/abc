# ML-KEM-768 in TypeScript

[Implementations](../README.md) · [Algorithm guide](../../README.md) · [Language index](../../../../../../docs/guides/languages.md#typescript)

The per-profile entry point is [`ml_kem_768.mts`](ml_kem_768.mts). The adapter calls the pinned Noble source package. Runtime tests run on Node.js.

Use a 64-byte d∥z seed, a 1184-byte encapsulation key and a 1088-byte ciphertext. Encapsulation uses fresh provider randomness. A correctly sized altered ciphertext produces a 32-byte implicit-rejection secret.

Use the pinned [provider setup](../../../../../internal/providers/ecmascript/README.md), then run this command from the repository root.

```sh
node --test src/crypto/agreement/ml-kem-768/impl/typescript/ml_kem_768.test.mts
```

The tests compare NIST ACVP public keys, both sides of encapsulation across providers, key canonicality and implicit rejection.

Provider source refinement, compiled-code leakage and deployment targets remain outside the checked evidence. [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final)
