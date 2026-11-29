# Swift sponge profiles

[Algorithms](../README.md) · [Swift package](../../../../crypto/Package.swift) · [Vectors](../vectors.txt)

Choose the required library product in the public Swift package and import
that module. Each product exposes an algorithm-specific enum and one-shot
operation that consumes byte arrays. The independent SwiftPM consumer
checks the published vectors and invalid API inputs.

```sh
python -B -m tools.compatibility.portfolio.sponge --languages swift --output .abc/sponge-swift-kat
python -B -m tools.benchmarks.sponge --languages swift --output .abc/sponge-swift-bench
```
