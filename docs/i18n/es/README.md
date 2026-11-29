# All-Basket Cryptography

[en](../../../README.md) · [de](../de/README.md) · **es** · [fr](../fr/README.md) · [ja](../ja/README.md) · [ko](../ko/README.md) · [pt-BR](../pt-BR/README.md) · [zh-Hans](../zh-Hans/README.md) · [zh-Hant](../zh-Hant/README.md)

All-Basket Cryptography (ABC) es un proyecto de código abierto para implementar, verificar y comparar algoritmos criptográficos. Ofrece puntos de entrada para 126 perfiles en 11 lenguajes de programación. Cada perfil identifica un algoritmo y sus parámetros para un uso concreto.

## Primeros pasos

Ejecuta el ejemplo desde la raíz del repositorio con Python 3.12 o una versión posterior. Para compilar y hacer pruebas en Windows, carga primero el [entorno de ABC](../../../tools/build/README.md#windows-local-storage).

```sh
python -B -c "from src.crypto.hash.sha256.impl.python.abc_sha256 import sha256; print(sha256(b'abc').hex())"
```

El comando muestra el resumen SHA-256 de `abc`.

```text
ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad
```

Empieza por elegir el algoritmo y el lenguaje. La documentación de cada implementación describe su API, sus dependencias y los comandos de verificación.

- [Elegir un algoritmo por caso de uso](../../../src/crypto/README.md)
- [Buscar implementaciones por lenguaje](../../guides/languages.md)
- [Integrar un SDK de investigación](../../../src/crypto/hash/sha256/sdk/README.md)
- [Preparar el entorno de compilación](../../../tools/build/README.md)

## Implementaciones y alcance de uso

El índice por lenguaje distingue las implementaciones portables, las interfaces que usan un proveedor criptográfico de una biblioteca o del entorno de ejecución y los SDK que se distribuyen como paquetes independientes. La disponibilidad depende del perfil, el lenguaje y la plataforma de destino.

Los artefactos están destinados a la investigación, la enseñanza y la evaluación. La política de publicación vigente aún no autoriza ningún perfil para producción. Las pruebas de conformidad, las demostraciones en Lean y las mediciones de rendimiento tienen cada una un alcance documentado.

## Reproducir resultados

- [Matriz de cualificación y estándares](../../plan/README.md)
- [Guía de reproducibilidad](../../guides/reproducibility.md)
- [Mediciones y metodología de rendimiento](../../../tools/benchmarks/README.md)
- [Registro de fuentes y bibliografía](../../../registry/README.md)
- [Alcance de la verificación y política de publicación](../../security/trust-and-source-policy.md)

## Contribuir

Las guías del proyecto explican cómo participar y qué normas se aplican. Comunica posibles vulnerabilidades por el canal privado indicado en la política de seguridad.

- [Guía de contribución](../../../.github/CONTRIBUTING.md)
- [Código de conducta](../../../.github/CODE_OF_CONDUCT.md)
- [Política de seguridad](../../../.github/SECURITY.md)
- [Licencia](../../../LICENSE)
- [Cómo citar ABC](../../../CITATION.cff)

Esta portada está disponible en español. La documentación técnica enlazada se mantiene en inglés. [Idiomas y traducciones](../README.md)
