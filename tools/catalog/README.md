# Catalog tooling

[Tools](../README.md) · [Canonical registry](../../registry/README.md) · [Catalog snapshot](../../docs/catalog/README.md)

Use `python -m tools.catalog.abc_catalog` to review the seed snapshot, or pass `--snapshot PATH` for another versioned input. Validate canonical records with `python -m tools.abc_cli registry validate --strict`. To build the static explorer and print the task status, use the project CLI.

```sh
python -m tools.abc_cli docs build
python -m tools.abc_cli status
```

Upstream maintenance helpers track pinned source, advisory state, differences and compatibility evidence. See [the maintenance drill](../../docs/status/upstream-maintenance-drill.md) before refreshing an imported revision. Keep publication, source, licensing and provenance fields tied to the cited material.

目錄工具從標準化來源建立目錄視圖，檢查登錄資料與上游版本。任何匯入都需保留出處、授權和適用範圍。
