# All-Basket Cryptography

[en](../../../README.md) · [de](../de/README.md) · [es](../es/README.md) · **fr** · [ja](../ja/README.md) · [ko](../ko/README.md) · [pt-BR](../pt-BR/README.md) · [zh-Hans](../zh-Hans/README.md) · [zh-Hant](../zh-Hant/README.md)

All-Basket Cryptography (ABC) est un projet libre consacré à l’implémentation, à la vérification et à la comparaison d’algorithmes cryptographiques. Il propose des points d’entrée pour 106 profils dans 11 langages de programmation. Chaque profil associe un algorithme à un jeu de paramètres pour un usage donné.

## Premiers pas

Exécutez cet exemple depuis la racine du dépôt avec Python 3.12 ou une version ultérieure. Pour compiler ou lancer des tests en local sous Windows, chargez d’abord l’[environnement ABC](../../../tools/build/README.md#windows-local-storage).

```sh
python -B -c "from src.crypto.hash.sha256.impl.python.abc_sha256 import sha256; print(sha256(b'abc').hex())"
```

La commande affiche l’empreinte SHA-256 de `abc`.

```text
ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad
```

Choisissez d’abord l’algorithme et le langage. La documentation de chaque implémentation présente son API, ses dépendances et les commandes de vérification.

- [Choisir un algorithme selon l’usage](../../../src/crypto/README.md)
- [Trouver les implémentations par langage](../../guides/languages.md)
- [Intégrer un SDK de recherche](../../../src/crypto/hash/sha256/sdk/README.md)
- [Préparer l’environnement de compilation](../../../tools/build/README.md)

## Implémentations et périmètre d’utilisation

L’index par langage distingue les implémentations portables, les interfaces qui s’appuient sur un fournisseur cryptographique d’une bibliothèque ou de l’environnement d’exécution et les SDK distribués sous forme de paquets. La disponibilité dépend du profil, du langage et de la plateforme cible.

Les artefacts sont destinés à la recherche, à l’enseignement et à l’évaluation. La politique de publication actuelle n’approuve encore aucun profil pour la production. Les tests de conformité, les preuves dans Lean et les mesures de performance ont chacun un périmètre documenté.

## Reproduire les résultats

- [Matrice de qualification et normes](../../plan/README.md)
- [Guide de reproductibilité](../../guides/reproducibility.md)
- [Mesures de performance et méthodologie](../../../tools/benchmarks/README.md)
- [Registre des sources et bibliographie](../../../registry/README.md)
- [Périmètre des vérifications et politique de publication](../../security/trust-and-source-policy.md)

## Contribuer

Les guides du projet indiquent comment participer et quelles règles suivre. Signalez les vulnérabilités par le canal privé prévu par la politique de sécurité.

- [Guide de contribution](../../../.github/CONTRIBUTING.md)
- [Code de conduite](../../../.github/CODE_OF_CONDUCT.md)
- [Politique de sécurité](../../../.github/SECURITY.md)
- [Licence](../../../LICENSE)
- [Citer ABC](../../../CITATION.cff)

Cette page d’accueil est disponible en français. La documentation technique liée est maintenue en anglais. [Langues et traductions](../README.md)
