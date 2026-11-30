# Cryptographic randomness

[Cryptography catalog](../README.md)

Use the [operating-system entropy SDK](os-rng/README.md) to generate keys,
salts, nonces and opaque tokens. It forwards entropy errors to callers.
Use alphabet sampling when the protocol needs human-readable codes.
Choose the code length and enforce enrollment, expiration and retry
limits at the application boundary.
