# Architecture and decisions

[Documentation](../README.md) · [Source tree](../../src/README.md)

ABC keeps the shared specification beside the algorithm family, with separate implementation and binding directories. Registry records assign stable identities to algorithms, standards, implementations, targets, bindings, evidence and releases. The dependency graph selects impacted tasks, while the evidence policy defines what each result means. [Registry](../../registry/README.md) · [Graph evidence](../status/graph.md) · [Trust policy](../security/trust-and-source-policy.md)

See [recorded decisions](decisions/README.md) for design context that affects consumers and target behavior. The [CI guide](ci.md) maps hosted workflows, evidence, and local replay commands. [Contribution guide](../../.github/CONTRIBUTING.md)
