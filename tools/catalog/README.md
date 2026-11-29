# Catalog tooling

[Tools](../README.md) · [Canonical registry](../../registry/README.md) · [Catalog snapshot](../../docs/catalog/README.md)

From the repository root, use the following commands to inspect the seed snapshot, validate canonical records, generate the static explorer, and print task status. Pass `--snapshot PATH` to the first command to inspect another versioned snapshot.

```sh
python -m tools.catalog.abc_catalog
python -m tools.abc_cli registry validate --strict
python -m tools.abc_cli docs build
python -m tools.abc_cli status
```

Upstream maintenance helpers track pinned sources, advisory status, changes, and compatibility evidence. Before refreshing an imported revision, record the source and license, preserve its provenance, and identify the scope of any supporting evidence. [Upstream maintenance drill](../../docs/status/upstream-maintenance-drill.md)
