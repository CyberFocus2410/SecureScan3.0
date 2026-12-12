# WP-06 Dependency Intelligence

**Authoritative Implementation:** `backend/app/atlas/indexer.py`, `backend/app/atlas/intelligence.py`

---

## 1. Dependency Representation

Dependencies discovered from repository manifests (`requirements.txt`, `pyproject.toml`, `package.json`, `go.mod`, `Cargo.toml`, etc.) are represented as `dependency` / `package` nodes linked to the repository or declaring module via `DEPENDS_ON` / `declares_dependency` edges with `label="observed"` and `observation_modality="manifest"`.

Each dependency node records:
- Package name and declared version specifier (when present in the manifest).
- Manifest `source_file` and line provenance.
- Ecosystem classification (`pypi`, `npm`, `go`, `cargo`, etc.).

---

## 2. Finding Association & Blast-Radius Linkage

When SCA/dependency scanners (e.g., OSV-Scanner, Trivy, Syft/Grype, pip-audit) persist `FindingModel` records referencing a manifest or package:
1. `associate_findings_to_graph()` binds the `security_finding` node to the corresponding manifest/dependency/file node via `AFFECTED_BY` (`label="observed"`, `observation_modality="imported_artifact"`).
2. `analyze_blast_radius()` traverses upstream and downstream dependents within bounded depth (`max_depth`) and node budget (`max_nodes`), allowing engineers to inspect which services or routes transitively reference an affected package.

---

## 3. Revision Comparison for Dependencies

`compare_revisions()` tracks dependency drift between two immutable revisions (`rev_a` vs `rev_b`), explicitly reporting:
- `added_dependencies`
- `removed_dependencies`
alongside route, node, edge, and trust-boundary deltas.

---

## 4. Known Limitations

- Offline static dependency extraction reflects declared manifests and lockfiles present in the repository snapshot.
- Live external package registry enrichment requires verified egress policy (currently restricted under WP-01 network-policy boundaries).
