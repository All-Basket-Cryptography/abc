# All-Basket Cryptography

[en](../../../README.md) · [de](../de/README.md) · [es](../es/README.md) · [fr](../fr/README.md) · [ja](../ja/README.md) · **ko** · [pt-BR](../pt-BR/README.md) · [zh-Hans](../zh-Hans/README.md) · [zh-Hant](../zh-Hant/README.md)

All-Basket Cryptography(ABC)는 암호 알고리즘을 구현하고 검증하며 비교하는 오픈 소스 프로젝트입니다. 11개 프로그래밍 언어에서 167개 프로필을 사용할 수 있습니다. 각 프로필은 특정 용도에 맞는 알고리즘과 매개변수를 정의합니다.

## 시작하기

Python 3.12 이상을 사용해 저장소 루트에서 다음 명령을 실행하세요. Windows에서 로컬 빌드나 테스트를 실행하려면 먼저 [ABC 환경](../../../tools/build/README.md#windows-local-storage)을 불러오세요.

```sh
python -B -c "from src.crypto.hash.sha256.impl.python.abc_sha256 import sha256; print(sha256(b'abc').hex())"
```

명령은 `abc`의 SHA-256 해시를 출력합니다.

```text
ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad
```

용도에 맞는 알고리즘과 구현 언어를 고르세요. 각 구현 문서에서 API, 의존성, 검증 명령을 확인할 수 있습니다.

- [용도별 알고리즘 선택](../../../src/crypto/README.md)
- [프로그래밍 언어별 구현 찾기](../../guides/languages.md)
- [연구용 SDK 통합](../../../src/crypto/hash/sha256/sdk/README.md)
- [빌드 환경 준비](../../../tools/build/README.md)

## 구현 유형과 사용 범위

언어별 색인은 이식 가능한 구현, 라이브러리나 런타임의 암호화 기능을 이용하는 인터페이스, 별도 패키지로 배포하는 SDK를 구분합니다. 사용 가능한 구현은 프로필, 언어, 대상 플랫폼에 따라 다릅니다.

산출물은 연구, 교육, 평가를 위한 것입니다. 현재 릴리스 정책에서 운영 환경 사용을 승인한 프로필은 없습니다. 적합성 테스트, Lean 증명, 성능 측정에는 각각 적용 범위가 명시되어 있습니다.

## 검증 결과 재현하기

- [검증 현황과 관련 표준](../../plan/README.md)
- [재현 가이드](../../guides/reproducibility.md)
- [벤치마크와 측정 방법](../../../tools/benchmarks/README.md)
- [출처 및 참고 문헌 레지스트리](../../../registry/README.md)
- [검증 범위와 릴리스 정책](../../security/trust-and-source-policy.md)

## 기여하기

참여 방법과 프로젝트 규칙은 아래 문서를 참고하세요. 취약점은 보안 정책에서 안내하는 비공개 채널로 신고해 주세요.

- [기여 가이드](../../../.github/CONTRIBUTING.md)
- [행동 강령](../../../.github/CODE_OF_CONDUCT.md)
- [보안 정책](../../../.github/SECURITY.md)
- [라이선스](../../../LICENSE)
- [ABC 인용 방법](../../../CITATION.cff)

이 프로젝트 소개는 한국어로 제공됩니다. 링크된 기술 문서는 영어로 관리합니다. [언어 및 번역](../README.md)
