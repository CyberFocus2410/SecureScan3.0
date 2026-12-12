# WP-04A — Live Offline E02 Benchmark Results (Original 4 Unchanged Fixtures)

**Branch:** `wo/wp04-engineering-assurance`  
**Docker Image:** `securescan-012b-static:local` (`--network=none`, `--read-only`, `--cap-drop=ALL`, `--user=1000:1000`, `-v <repo>:/repo:ro`)

## 1. Original 4 Unchanged Fixtures Re-Execution (`wp04r_independent_verify.py`)

| Fixture | Language | Outcome | Environment | Count | Actual Tool Versions & Verified Locations |
|---|---|---|---|---:|---|
| `py_defective` | Python | `COMPLETED_WITH_FINDINGS` | `wp01_offline_docker_sandbox` | **15** | `python_ast_quality` (`python-3.11.9-ast`): `app.py:4` `high_complexity`, `app.py:17` `unreachable_code`; `ruff` (`0.17.6`): `app.py:1,2` `F401`, `app.py:6..15` `E701`, `app.py:17` `F841` |
| `py_clean` | Python | `COMPLETED_CLEAN` | `wp01_offline_docker_sandbox` | **0** | `ruff` (`0.17.6`) + `python_ast_quality` (`python-3.11.9-ast`); 0 false positives |
| `js_defective` | JS / TS | `COMPLETED_WITH_FINDINGS` | `wp01_offline_docker_sandbox` | **2** | `ts_config_quality` (`1.0.0`): `tsconfig.json:1` `e02.ts.strict_disabled`; `node_syntax_check` (`v18.20.4`): `broken.js:2` `e02.js.syntax_error` |
| `js_clean` | JS (ESM) | `COMPLETED_CLEAN` | `wp01_offline_docker_sandbox` | **0** | `node_syntax_check` (`v18.20.4`); 0 false positives |

## 2. Scope Honesty Notice

These 4 synthetic fixtures verify operational offline E02 execution for Python linting (Ruff), Python AST quality, JavaScript syntax checking (`node --check`), and static `tsconfig.json` inspection. They do **not** establish ESLint linting, `mypy`/`tsc` type checking, or universal multi-language coverage (Java, Go, Rust, C/C++, PHP, Ruby, C# remain static-discovery only).
