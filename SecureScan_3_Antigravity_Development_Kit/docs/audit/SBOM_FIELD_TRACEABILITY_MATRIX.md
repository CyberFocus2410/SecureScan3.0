# SBOM field traceability

| Property | Origin and validation | Persistence and export | Assurance boundary |
|---|---|---|---|
| Name and version | npm slot identity, optional explicit name, supported requirement resolution; Python observed pins | Stored and emitted in both formats; distinct installations remain separate | Validated npm metadata only |
| Ecosystem and package URL | Parser selects supported ecosystem and derives an encoded URL from the parsed identity | Stored and emitted as format-native package URL and component metadata | No registry or installation verification |
| Scope | Reconciled npm `package.json` vs `packages[""]` and lock-slot flags; npm `optionalDependencies` precedence; confirmed required paths take precedence | Constrained nullable column; CycloneDX mapping plus canonical property; SPDX package comment | Contradictory or missing scope clears to unknown and blocks current coverage |
| Direct declaration and depth | Root declarations and lock slot layout | Persisted independently; component property and SPDX package comment | Depth is lock layout rather than runtime call depth |
| Dependency relationships | Local resolution is used to check declarations and required scope | No stored graph; CycloneDX emits no graph assertion and SPDX describes the listed packages | No asserted transitive graph or runtime reachability |
| License | Optional package metadata, checked as a string | Stored as declared license; SPDX conclusion remains NOASSERTION | No independent license determination |
| Vulnerability count | Worker enrichment or existing default | Same batch and audit; reported as recorded count in both formats | No coverage or vulnerability-free claim derived from count |
| Ownership | Audit foreign key | Retained by writer and migration; authenticated export queries by audit | Evidence rows belong only to the selected audit |
| Input fingerprint and validation revision | SHA-256 of raw inputs, `npm-input-validation-v2`, and `npm-scope-reconciliation-v1` | Recorded in worker ToolRun evidence | Legacy v2-only proof remains readable with unverified coverage |
| Inventory completeness | Parser outcome and order-independent component digest | Shared reconciliation compares digest and count against persisted scope, depth and identity | A generated artifact alone cannot establish current assurance |

[Persistence contract](SBOM_COMPONENT_PERSISTENCE_CONTRACT.md)
