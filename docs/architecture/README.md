# Architecture and decisions

[Documentation](../README.md) · [Source tree](../../src/README.md)

ABC keeps the shared specification beside the algorithm family, with separate implementation and binding directories. Registry records assign stable identities to algorithms, standards, implementations, targets, bindings, evidence and releases. The dependency graph selects impacted tasks, while the evidence policy defines what each result means. [Registry](../../registry/README.md) · [Graph evidence](../status/graph.md) · [Trust policy](../security/trust-and-source-policy.md)

See [recorded decisions](decisions/README.md) for design context that affects real consumers and target behavior. New decisions should explain alternatives, consequences, and tests. [Contribution guide](../../CONTRIBUTING.md)

架構把規格、各語言實作、SDK 和實際成品分開，讓證據可以對應特定來源、組態及平台。設計選擇請參閱決策紀錄。
