# Kotlin AES modes SDKs

[Shared AES modes](../README.md) · [JVM provider](../java/README.md)

Kotlin has an algorithm-owned object for each profile. The objects call the
same JDK 17 AES composition used by the Java SDKs. The independent Kotlin
consumer uses public SDK methods, replays the shared corpus, and checks
cryptographic input rejection.

Set `ABC_KOTLIN_HOME` to a Kotlin 2.1.21 installation or pass
`--kotlin-home`. Add `--bench` to collect CSV timings from Kotlin.

```sh
python -B src/internal/providers/aes-modes/java/check.py --language kotlin
```
