# WP-06 Finding Correlation Specification

**Authoritative Implementation:** `backend/app/atlas/intelligence.py` (`associate_findings_to_graph`, `correlate_graph_findings`)

---

## 1. Deterministic Finding-to-Component Association (`associate_findings_to_graph`)

When persisted findings (`FindingModel` or structured finding dicts) are available for an assessment:
1. Each finding is represented as a `security_finding` node (redacted via `redact_payload()`) carrying `finding_id`, `rule_id`, `scanner`, `severity`, `file_path`, and `line`.
2. Deterministic path matching binds each finding to the corresponding `source_file` (or route/component/dependency) node via an `AFFECTED_BY` edge (`label="observed"`, `observation_modality="imported_artifact"`, `extractor="wp06_finding_associator"`).
3. Findings whose file path does not match an existing graph node are NOT fabricated onto unrelated components; they remain unlinked and are counted in `unlinked_findings`.

---

## 2. Multi-Engine Corroboration & Risk Clustering (`correlate_graph_findings`)

`correlate_graph_findings()` analyzes `AFFECTED_BY` edges in the graph to detect:
- **Multi-Engine Corroboration (`CORROBORATES`)**: When two or more distinct scanners flag the same component (or overlapping file/line region), Atlas emits a `CORROBORATES` edge (`label="inferred"`, `observation_modality="inferred_static"`) between the finding nodes and records the corroborating scanner set.
- **Component Risk Clusters**: Components with multiple findings or co-located high/critical findings are grouped into bounded risk clusters ordered deterministically by severity weight and finding count.

---

## 3. Honesty Invariants

- Finding correlation never promotes scanner findings into confirmed exploits.
- Missing or failed scanner runs are never treated as "zero findings" on a component.
- All finding snippets and messages are redacted at the parser/association boundary before storage or serialization.
