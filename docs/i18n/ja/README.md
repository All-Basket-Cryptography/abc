# All-Basket Cryptography

[en](../../../README.md) · [de](../de/README.md) · [es](../es/README.md) · [fr](../fr/README.md) · **ja** · [ko](../ko/README.md) · [pt-BR](../pt-BR/README.md) · [zh-Hans](../zh-Hans/README.md) · [zh-Hant](../zh-Hant/README.md)

All-Basket Cryptography（ABC）は、暗号アルゴリズムを実装、検証、比較するためのオープンソースプロジェクトです。167 のプロファイルを 11 のプログラミング言語から利用できます。プロファイルは、特定の用途を想定したアルゴリズムとパラメーターの組み合わせです。

## はじめに

Python 3.12 以降を使い、リポジトリのルートで次のコマンドを実行します。Windows でビルドやテストを行う場合は、最初に [ABC の環境設定](../../../tools/build/README.md#windows-local-storage)を読み込みます。

```sh
python -B -c "from src.crypto.hash.sha256.impl.python.abc_sha256 import sha256; print(sha256(b'abc').hex())"
```

コマンドは `abc` の SHA-256 ハッシュ値を表示します。

```text
ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad
```

まず、用途に合うアルゴリズムと実装言語を選びます。各実装ページには API、依存関係、検証コマンドが記載されています。

- [用途別にアルゴリズムを選ぶ](../../../src/crypto/README.md)
- [言語別に実装を探す](../../guides/languages.md)
- [研究用 SDK を組み込む](../../../src/crypto/hash/sha256/sdk/README.md)
- [ビルド環境を準備する](../../../tools/build/README.md)

## 実装の種類と利用範囲

言語別索引では、移植可能な実装、ライブラリやランタイムの暗号機能を利用するインターフェース、独立したパッケージとして配布する SDK を区別しています。利用できる実装は、プロファイル、言語、対象プラットフォームによって異なります。

成果物は研究、教育、評価向けです。現在のリリース方針では、本番運用を承認されたプロファイルはありません。適合性試験、Lean による証明、性能計測には、それぞれ適用範囲が記載されています。

## 検証結果を再現する

- [適格性の一覧と関連規格](../../plan/README.md)
- [再現手順](../../guides/reproducibility.md)
- [ベンチマークと計測方法](../../../tools/benchmarks/README.md)
- [出典と文献のレジストリ](../../../registry/README.md)
- [検証の範囲とリリース方針](../../security/trust-and-source-policy.md)

## プロジェクトに参加する

参加方法とプロジェクトのルールは、以下のガイドを参照してください。脆弱性は、セキュリティ方針に記載された非公開窓口に報告してください。

- [貢献ガイド](../../../.github/CONTRIBUTING.md)
- [行動規範](../../../.github/CODE_OF_CONDUCT.md)
- [セキュリティ方針](../../../.github/SECURITY.md)
- [ライセンス](../../../LICENSE)
- [ABC の引用方法](../../../CITATION.cff)

このプロジェクト紹介は日本語で提供しています。リンク先の技術文書は英語で管理しています。 [言語と翻訳](../README.md)
