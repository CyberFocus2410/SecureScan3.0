# WP-02A Execution Checklist — Consolidated Assessment Integrity Remediation

- **Branch:** `wo/wp02-capability-completeness`
- **Reviewed Implementation:** `e709c3254c34aa91909cf0597558bcd6c4689fed`
- **Independent Review Record (WP-02R):** `427bf080ba525ef753947887e0aa7548b715634b`
- **Disposition:** `WP02A_READY_FOR_INDEPENDENT_CLOSURE`

## Task Checklist

- [x] **TASK 00 — Establish baseline** (`WP02A_EXECUTION_CHECKLIST.md` created; WP-02R review records read)
- [x] **TASK 01 — Establish universal scanner failure semantics** (removed `|| true` / empty-JSON error masking; enforced strict exit codes & JSON validation)
- [x] **TASK 02 — Correct `PsalmAdapter`** (`BLOCKER-01`: conditional `vendor/` ignore, strict exit codes `(0, 2)`, live `TaintedHtml` detection verified & persisted)
- [x] **TASK 03 — Correct `ScancodeAdapter`** (`BLOCKER-02`: added `libmagic1` to `sidecar-sast-heavy.Dockerfile`, rebuilt `securescan-sast-heavy:local`, removed `|| true` masking, live AGPL detection verified & persisted)
- [x] **TASK 04 — Correct `TalismanAdapter` and `CodeqlAdapter`** (`BLOCKER-03`: fixed `--reportDirectory` & git safe.directory, live secret detection verified; `CodeqlAdapter` validates `qlpack.yml` and mounts `:ro`)
- [x] **TASK 05 — Replace unsupported capability claims** (`BLOCKER-04`: `VERIFIED_TOOL_RECORDS` with version-mismatch invalidation; parser-less `dive`/`falcoctl`/`osquery-posture` marked `READINESS_ONLY`)
- [x] **TASK 06 — Integrate Evidence Bridge into actual persistence** (`BLOCKER-05`: wired `normalize_execution_result_to_evidence()` into `normalization.py` + live DB persistence verified)
- [x] **TASK 07 — Complete offline intelligence requirements** (`BLOCKER-06`: gated all 7 offline SCA adapters; explicit `publisher_authenticated=False` / `integrity_scope`)
- [x] **TASK 08 — Correct assessment intensity and omission reporting** (`MAJOR-01`: `INTENSITY_TIER_POLICY` + `compute_intensity_coverage_summary()` persisted to `audit.coverage_json["intensity_coverage"]`)
- [x] **TASK 09 — Re-run original benchmarks & add focused regression fixtures** (`7/7 TP, 0/7 FN, 0/7 FP, 7/7 TN` + Talisman + 8 new WP-02A tests)
- [x] **TASK 10 — Execute consolidated verification** (all 14 verification checks, final full safe baseline, frontend build, OpenAPI contract)
- [x] **TASK 11 — Deliverables and closure** (6 WP-02A docs + refreshed 105-tool inventory/matrix + `PROGRESS.md` + `HANDOFF.md` + clean local commit)
