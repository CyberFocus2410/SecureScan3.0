# WP-04A — Execution Integrity Verification (BLOCKER-01 & MAJOR-01/02)

**Branch:** `wo/wp04-engineering-assurance`  
**Date:** 2026-12-12

## 1. Preserved WP-04R BLOCKER-01 Reproductions (Before vs. After)

| Scenario | WP-04R (Before) | WP-04A (After) | Exit Code | Customer vs. Infra |
|---|---|---|---|---|
| Ruff exit code 2 (config/process error) | `COMPLETED_CLEAN` (`exit=0`) | **`ERROR`** | `2` | `infrastructure_restriction` |
| Ruff execution timeout | `COMPLETED_CLEAN` (`exit=0`) | **`TIMEOUT`** | `-1` | `infrastructure_restriction` |
| Ruff malformed JSON output | `COMPLETED_CLEAN` (`exit=0`) | **`ERROR`** (`malformed`) | `1` | `infrastructure_restriction` |
| Node `--check` timeout | `COMPLETED_CLEAN` (`exit=0`) | **`TIMEOUT`** | `-1` | `infrastructure_restriction` |
| Docker infra failure during Node (exit 125) | `e02.js.syntax_error` | **`ERROR`** (`0` syntax diagnostics) | `125` | `infrastructure_restriction` |
| Mixed AST finding + Ruff exit 2 | Masked | **`ERROR`** (AST finding preserved + incomplete coverage note) | `2` | `infrastructure_restriction` |

## 2. Tool Version & Capability Accuracy (MAJOR-01)

- **Python Linting:** `ruff 0.17.6` (`--isolated --no-cache --no-fix`) inside `securescan-012b-static:local` (`--network=none`).
- **Python AST Quality:** `python-3.11.9-ast` (syntax, complexity, maintainability, unreachable code, duplication).
- **JavaScript Syntax Checking:** `node v18.20.4` (`node --check`). ESLint linting is **not** executed and is no longer advertised in `LANGUAGE_SUPPORT_MATRIX` or `engineering_capabilities()`.
- **TypeScript Configuration Inspection:** `ts_config_quality` (`1.0.0`) static `tsconfig.json` validation. Neither `tsc` nor ESLint is claimed as active in offline E02.
- **Unobtainable Versions:** Reported as `"unknown"` with an explicit limitation — never `"isolated-docker"`.

## 3. Bounded JUnit XML Processing (MAJOR-02)

- Default max payload: `MAX_JUNIT_XML_BYTES = 2 * 1024 * 1024` (2 MiB), enforced on UTF-8 byte length **before** `DefusedET.fromstring()`.
- Default max testcases: `MAX_JUNIT_TESTCASES = 50_000`.
- Root element restricted to `<testsuite>` or `<testsuites>`; negative counts rejected.
- Tested below boundary, exactly at boundary (`256/256` bytes), and above boundary (`257/256` bytes → `JUNIT_XML_TOO_LARGE`).
- `defusedxml` XXE blocking preserved (`EntitiesForbidden`).
