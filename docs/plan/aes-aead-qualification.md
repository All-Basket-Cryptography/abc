# AES-CCM and AES-192-GCM qualification

[Roadmap](README.md) · [AEAD family](../../src/crypto/aead/README.md) · [11 language entries](../../src/crypto/providers/aes-aead/README.md) · [Lean model](../../src/crypto/providers/aes-aead/rust/spec/README.md)

These four profiles fix a 12-byte nonce, a 16-byte tag, and a packet equal to
ciphertext followed by the tag. The three CCM profiles accept AES keys of 16,
24, and 32 bytes. AES-192-GCM accepts a 24-byte key. Exact wire parameters are
part of the protocol. Uniqueness of each nonce under its key is an application
requirement. The new entries are tested as independent algorithm-facing APIs,
with provider lineage identified in the language guides.

| Profile | What to consider | Literature |
| --- | --- | --- |
| [AES-192-GCM](../../src/crypto/aead/aes192-gcm/README.md) | Counter-mode encryption with GHASH. Use when the protocol specifies the 192-bit AES GCM profile. Evaluate AES and carry-less multiplication support on the deployment target. | [SP 800-38D §§5–8](https://csrc.nist.gov/pubs/sp/800/38/d/final) · [GCM original design and test cases](https://csrc.nist.rip/groups/ST/toolkit/BCM/documents/proposedmodes/gcm/gcm-revised-spec.pdf) |
| [AES-128-CCM](../../src/crypto/aead/aes128-ccm/README.md), [AES-192-CCM](../../src/crypto/aead/aes192-ccm/README.md), [AES-256-CCM](../../src/crypto/aead/aes256-ccm/README.md) | CBC-MAC authenticates formatted plaintext and AAD. Counter mode protects the plaintext and masks the final tag. The total plaintext length is known before authentication starts. The nonce width leaves three bytes for that length, so one payload is at most 16,777,215 bytes. | [SP 800-38C, Appendices A–C](https://csrc.nist.gov/pubs/sp/800/38/c/upd1/final) · [RFC 3610 §2](https://www.rfc-editor.org/rfc/rfc3610.html#section-2) · [FIPS 197](https://csrc.nist.gov/pubs/fips/197/final) |

## Runtime replay

The [shared fixture](../../src/crypto/providers/aes-aead/vectors.txt)
contains 104 operations. It checks two empty-message cases, positive
opening, block boundaries, and negative tag, AAD, and nonce cases.
The AES-192-GCM empty known answer is also recorded in
[BoringSSL's NIST vector transcription](https://boringssl.googlesource.com/boringssl/%2B/e8c862cf1421/crypto/cipher/test/aes_192_gcm_tests.txt).
The [CCM generator](../../src/crypto/providers/aes-aead/make_vectors.py)
checks independent CBC-MAC and counter formatting over an AES block
provider against Python's AESCCM result. Frozen Go controls cover the
AAD encoding boundary at 0xfeff and 0xff00, the maximum payload, and
rejection without input mutation. The C and C++ harnesses exercise the
buffer contract through UBSan builds. C++ and Swift use an OpenSSL
provider lineage also used by C. Go AES and Bouncy Castle supply
separate implementations in the matrix.

The same 104 operations passed in ten Windows x64 language entries and in
Swift 6.1.2 on macOS arm64 using OpenSSL 3.5.9. This covers 44 profile-language
combinations and 1,144 shared-vector checks. The common fixture SHA-256 is
`2a3dee90a83ed93997d2114130d5cfabb6ea45e609e54e9c4dc095c3ddb151fe`.
[macOS Swift job](https://github.com/All-Basket-Cryptography/abc/actions/runs/46243961728/job/141286797807)

Run from the repository root with the tools specified by each language
README. The runner writes output logs and a receipt containing the
fixture SHA-256 and revision. On Windows load the project environment
before running, so the logs and artifacts stay on the project drive.

```powershell
. .\tools\build\abc-env.ps1
python -B src/crypto/providers/aes-aead/make_vectors.py --verify
python -B -m tools.compatibility.portfolio.aes_aead --inventory
python -B -m tools.compatibility.portfolio.aes_aead --output (Join-Path $env:ABC_ARTIFACT_DIR 'aes-aead-replay')
```

### Published CCM cases

The [NIST CCM test archive](https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Algorithm-Validation-Program/documents/mac/ccmtestvectors.zip)
contains 30 matching cases in `VNT128.rsp`, `VNT192.rsp`, and
`VNT256.rsp`, ten each with a 12-byte nonce, 16-byte tag, 32-byte AAD,
and 24-byte payload. The pinned archive SHA-256 is
`0e3c96761bd8f1a0b4dfe666146c32f7d367a49968375ff091b8da9ecaa673aa`.
Python, Go, C, and C++ agreed with the published cases in both directions.
For replay, save the ZIP on the project drive and project it to a fresh
local fixture. This adds 60 rows to the regular corpus.

```powershell
$archive = Join-Path $env:ABC_ARTIFACT_DIR 'ccmtestvectors.zip'
$cavp = Join-Path $env:ABC_ARTIFACT_DIR 'aes-ccm-vnt.txt'
python -B src/crypto/providers/aes-aead/cavp.py $archive --output $cavp
python -B src/crypto/providers/aes-aead/c/check.py --language c --ubsan --fixture $cavp
```

## Formal scope

The [Lean model](../../src/crypto/providers/aes-aead/rust/spec/README.md)
describes the CCM packet operations and exact obligations for their
parameters, counters, AAD lengths, authentication outcome, and GCM
profile bounds. Read the model hypotheses and audited theorem list
alongside the named tests. Source correspondence, binary behavior,
side channels, and key or nonce handling have their own obligations.

Lean 4.31.0 passed 26 exported theorem audits. The replay also rejected
three deliberate changes to the AAD encoding threshold, the separation
of tag and payload counters, and the authenticated release condition.

## Benchmarks

The [runner](../../tools/benchmarks/aes-aead.mjs) checks both Node language APIs
against the public vectors before timing seal and valid open for 64-byte,
1 KiB, and 16 KiB payloads with 24 bytes of AAD. It records nine alternating
samples per operation, inputs and code digests, and the runtime identity.
The [Windows x64 result](../status/aes-aead-benchmark-win-x64.json)
measures 24 workloads and records the host and raw samples.
Fixed public test inputs are used for reproducibility. Use fresh, unique
nonces for real messages. Public-input latency data describe the tested
workloads. Target-specific leakage and backend performance need their
own evidence.

The 1 KiB seal medians, in µs per call, on the Windows x64 Intel Core
i7-12700K and Node 24.12.0/OpenSSL 3.5.4 were:

| Profile | JavaScript | TypeScript |
| --- | ---: | ---: |
| AES-192-GCM | 3.925 | 4.316 |
| AES-128-CCM | 3.752 | 3.846 |
| AES-192-CCM | 3.829 | 4.432 |
| AES-256-CCM | 3.512 | 3.521 |

## 繁體中文

本批新增 AES-192-GCM 與 AES-128／192／256-CCM。四種方案固定
12 位元組 nonce 與完整 16 位元組標籤，透過 11 種語言入口提供。
CCM 適用於已明定明文長度、部署協定也指定相同 nonce 和標籤寬度的情境。
每次加密都要依金鑰配置唯一 nonce。測試涵蓋空資料、區塊邊界與
認證拒絕。Lean、互通向量與效能各自有列明的範圍及重跑步驟。
