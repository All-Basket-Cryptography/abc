# All-Basket Cryptography

[en](../../../README.md) · [de](../de/README.md) · [es](../es/README.md) · [fr](../fr/README.md) · [ja](../ja/README.md) · [ko](../ko/README.md) · **pt-BR** · [zh-Hans](../zh-Hans/README.md) · [zh-Hant](../zh-Hant/README.md)

All-Basket Cryptography (ABC) é um projeto de código aberto para implementar, verificar e comparar algoritmos criptográficos. O projeto oferece pontos de entrada para 126 perfis em 11 linguagens de programação. Cada perfil define um algoritmo e seus parâmetros para um uso específico.

## Primeiros passos

Execute o exemplo na raiz do repositório com Python 3.12 ou mais recente. Para compilar ou testar localmente no Windows, carregue primeiro o [ambiente do ABC](../../../tools/build/README.md#windows-local-storage).

```sh
python -B -c "from src.crypto.hash.sha256.impl.python.abc_sha256 import sha256; print(sha256(b'abc').hex())"
```

O comando imprime o hash SHA-256 de `abc`.

```text
ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad
```

Comece escolhendo o algoritmo e a linguagem. A documentação de cada implementação descreve a API, as dependências e os comandos de verificação.

- [Escolher um algoritmo de acordo com o uso](../../../src/crypto/README.md)
- [Encontrar implementações por linguagem](../../guides/languages.md)
- [Integrar um SDK de pesquisa](../../../src/crypto/hash/sha256/sdk/README.md)
- [Preparar o ambiente de compilação](../../../tools/build/README.md)

## Implementações e escopo de uso

O índice por linguagem diferencia implementações portáveis, interfaces que recorrem ao provedor criptográfico de uma biblioteca ou do ambiente de execução e SDKs distribuídos como pacotes independentes. A disponibilidade varia conforme o perfil, a linguagem e a plataforma de destino.

Os artefatos destinam-se a pesquisa, ensino e avaliação. A política de lançamento vigente ainda não aprova nenhum perfil para uso em produção. Testes de conformidade, provas em Lean e medições de desempenho têm escopos documentados separadamente.

## Reproduzir resultados

- [Matriz de qualificação e padrões](../../plan/README.md)
- [Guia de reprodutibilidade](../../guides/reproducibility.md)
- [Benchmarks e metodologia de medição](../../../tools/benchmarks/README.md)
- [Registro de fontes e referências](../../../registry/README.md)
- [Escopo da verificação e política de lançamento](../../security/trust-and-source-policy.md)

## Contribuir

As orientações do projeto explicam como colaborar e quais regras seguir. Comunique possíveis vulnerabilidades pelo canal privado descrito na política de segurança.

- [Guia de contribuição](../../../.github/CONTRIBUTING.md)
- [Código de conduta](../../../.github/CODE_OF_CONDUCT.md)
- [Política de segurança](../../../.github/SECURITY.md)
- [Licença](../../../LICENSE)
- [Como citar o ABC](../../../CITATION.cff)

Esta página inicial está disponível em português do Brasil. A documentação técnica indicada nos links é mantida em inglês. [Idiomas e traduções](../README.md)
