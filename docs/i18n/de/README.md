# All-Basket Cryptography

[en](../../../README.md) · **de** · [es](../es/README.md) · [fr](../fr/README.md) · [ja](../ja/README.md) · [ko](../ko/README.md) · [pt-BR](../pt-BR/README.md) · [zh-Hans](../zh-Hans/README.md) · [zh-Hant](../zh-Hant/README.md)

All-Basket Cryptography (ABC) ist ein Open-Source-Projekt zur Implementierung, Überprüfung und zum Vergleich kryptografischer Verfahren. Das Projekt bietet Einstiegspunkte für 167 Profile in 11 Programmiersprachen. Ein Profil legt das Verfahren und seine Parameter für einen bestimmten Anwendungsfall fest.

## Erste Schritte

Führe das Beispiel mit Python 3.12 oder neuer im Stammverzeichnis des Repositorys aus. Für lokale Builds und Tests unter Windows lade zuerst die [ABC-Umgebung](../../../tools/build/README.md#windows-local-storage).

```sh
python -B -c "from src.crypto.hash.sha256.impl.python.abc_sha256 import sha256; print(sha256(b'abc').hex())"
```

Der Befehl gibt den SHA-256-Hash von `abc` aus.

```text
ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad
```

Wähle zuerst das Verfahren und die Programmiersprache aus. Die jeweilige Implementierungsdokumentation nennt API, Abhängigkeiten und Prüfkommandos.

- [Algorithmen nach Einsatzzweck auswählen](../../../src/crypto/README.md)
- [Implementierungen nach Programmiersprache finden](../../guides/languages.md)
- [Ein Forschungs-SDK einbinden](../../../src/crypto/hash/sha256/sdk/README.md)
- [Build-Umgebung vorbereiten](../../../tools/build/README.md)

## Implementierungen und Einsatzbereich

Die Sprachübersicht unterscheidet portable Implementierungen, Anbindungen an Kryptografie-Bibliotheken oder Laufzeiten und separat paketierte SDKs. Welche Variante verfügbar ist, hängt vom Profil, von der Sprache und von der Zielplattform ab.

Die Artefakte sind für Forschung, Lehre und Evaluation vorgesehen. Die Freigaberichtlinie weist derzeit kein Profil für den Produktionseinsatz aus. Konformitätstests, Lean-Beweise und Leistungsmessungen gelten jeweils für den dokumentierten Umfang.

## Ergebnisse nachvollziehen

- [Qualifikationsmatrix und Standards](../../plan/README.md)
- [Anleitung zur Reproduzierbarkeit](../../guides/reproducibility.md)
- [Benchmarks und Messmethodik](../../../tools/benchmarks/README.md)
- [Quellenregister und Literatur](../../../registry/README.md)
- [Umfang der Nachweise und Freigaberichtlinie](../../security/trust-and-source-policy.md)

## Mitwirken

Möglichkeiten zur Mitarbeit und Projektregeln findest du in den unten verlinkten Dokumenten. Melde Sicherheitslücken vertraulich über den Meldeweg in der Sicherheitsrichtlinie.

- [Beitragsleitfaden](../../../.github/CONTRIBUTING.md)
- [Verhaltenskodex](../../../.github/CODE_OF_CONDUCT.md)
- [Sicherheitsrichtlinie](../../../.github/SECURITY.md)
- [Lizenz](../../../LICENSE)
- [Zitierhinweise](../../../CITATION.cff)

Diese Projektübersicht ist auf Deutsch verfügbar. Die verlinkten technischen Unterlagen werden auf Englisch gepflegt. [Sprachen und Übersetzungen](../README.md)
