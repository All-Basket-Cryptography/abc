# Python key derivation

[KDF profiles](../README.md) · [KDF family](../../../../crypto/kdf/README.md)

Load a profile module under `src.crypto.kdf.<profile>.impl.python` from a
checkout. The module name starts with `abc_` and replaces profile hyphens
with underscores. For example:

```python
from importlib import import_module

derive = import_module(
    "src.crypto.kdf.onestep-sha256.impl.python.abc_onestep_sha256"
).derive
```

The implementation uses the standard `hashlib` and `hmac` modules plus the
[Python KMAC core](../../sponge/python/keccak_profiles.py). The API accepts
bytes, bytearrays, and contiguous memoryviews, snapshots mutable inputs, and
returns `bytes`.

| Construction | Entry parameters |
| --- | --- |
| Counter-mode HMAC | `derive(key, fixed_info, length)` |
| One-Step hash and X9.63 | `derive(secret, info, length)` |
| One-Step HMAC | `derive(secret, info, salt, length)` |
| TLS Expand-Label | `derive(secret, label, context, length)` |
| KMAC KDF | `derive(key, label, context, length)` |

Run from the repository root with CPython 3.13. Load the
[ABC environment](../../../../../tools/build/README.md#windows-local-storage)
first on Windows.

```sh
python -B src/internal/providers/key-derivation/python/check.py src/internal/providers/key-derivation/vectors.txt
python -B src/internal/providers/key-derivation/python/check.py src/internal/providers/key-derivation/vectors.txt --bench
```

The runner calls all 20 public SDKs. Benchmark CSV reports requested output
bytes, repetitions, and elapsed nanoseconds after import and warmup.
