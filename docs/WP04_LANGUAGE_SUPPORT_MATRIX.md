# WP-04 — Language Support Matrix (10 Languages)

**Source of Truth:** `LANGUAGE_SUPPORT_MATRIX` in `backend/app/engineering/discovery.py`  
**API Exposure:** `GET /api/v1/platform/workspace/engineering` (`language_matrix`)  
**UI Exposure:** `/code-intelligence` and `/functional-testing`

## 1. Support Tiers

- **Tier 1 (Live Offline E02 + Static E03–E05 Discovery/Contracts):** Python, JavaScript, TypeScript.
- **Tier 2 (Static Stack & Manifest/Test Discovery; Live Build/Runtime/Test Pending Dedicated microVM + Toolchain Images):** Java, Go, Rust, C/C++, PHP, Ruby, C#.

## 2. Complete 10-Language Matrix

| Language | Static Discovery | E02 Code Quality | E03 Build Intelligence | E04 Runtime Intelligence | E05 Functional Testing | Current Limitation |
|---|---|---|---|---|---|---|
| **Python** | `OBSERVED` (`pyproject.toml`, `requirements*.txt`, `poetry.lock`, `setup.py`, `*.py`) | `OPERATIONAL_VERIFIED` (`ruff --isolated --no-cache` in WP-01 Docker + Python AST complexity/syntax/unreachable/duplication) | `IMPLEMENTED_RESTRICTED` (static manifest validation + offline wheelhouse cache policy) | `IMPLEMENTED_RESTRICTED` (bounded startup/health/crash contract) | `IMPLEMENTED_RESTRICTED` (static `test_*.py`/`*_test.py` discovery + `defusedxml` JUnit XML parser) | Live E03–E05 execution requires dedicated microVM runtime & offline wheelhouse |
| **JavaScript** | `OBSERVED` (`package.json`, `package-lock.json`, `yarn.lock`, `pnpm-lock.yaml`, `*.js`/`*.jsx`/`*.mjs`/`*.cjs`) | `OPERATIONAL_VERIFIED` (`node --check` in WP-01 Docker `--network=none`) | `IMPLEMENTED_RESTRICTED` (static `package.json`/lockfile validation + offline npm cache policy) | `IMPLEMENTED_RESTRICTED` (bounded startup/health/crash contract) | `IMPLEMENTED_RESTRICTED` (static `*.test.js`/`*.spec.js` discovery + JUnit XML parser) | Live E03–E05 execution requires dedicated microVM runtime & offline npm cache |
| **TypeScript** | `OBSERVED` (`tsconfig.json`, `package.json`, `*.ts`/`*.tsx`) | `OPERATIONAL_VERIFIED` (`tsconfig.json` strictness & JSON validity; `node --check` on `.js`) | `IMPLEMENTED_RESTRICTED` (static `tsconfig.json`/manifest validation) | `IMPLEMENTED_RESTRICTED` (bounded startup/health/crash contract) | `IMPLEMENTED_RESTRICTED` (static `*.test.ts`/`*.spec.ts` discovery + JUnit XML parser) | `tsc` binary not in `securescan-012b-static:local`; live build/test requires microVM |
| **Java** | `OBSERVED` (`pom.xml`, `build.gradle`, `build.gradle.kts`, `*.java`) | `UNSUPPORTED_LANGUAGE` (static discovery only) | `IMPLEMENTED_RESTRICTED` (static `pom.xml`/Gradle detection) | `IMPLEMENTED_RESTRICTED` | `IMPLEMENTED_RESTRICTED` (static `*Test.java` discovery + JUnit XML parser) | Requires JDK toolchain image + dedicated microVM runtime |
| **Go** | `OBSERVED` (`go.mod`, `go.sum`, `*.go`) | `UNSUPPORTED_LANGUAGE` (static discovery only) | `IMPLEMENTED_RESTRICTED` (static `go.mod`/`go.sum` detection) | `IMPLEMENTED_RESTRICTED` | `IMPLEMENTED_RESTRICTED` (static `*_test.go` discovery) | Requires Go toolchain image + dedicated microVM runtime |
| **Rust** | `OBSERVED` (`Cargo.toml`, `Cargo.lock`, `*.rs`) | `UNSUPPORTED_LANGUAGE` (static discovery only) | `IMPLEMENTED_RESTRICTED` (static `Cargo.toml`/`Cargo.lock` detection) | `IMPLEMENTED_RESTRICTED` | `IMPLEMENTED_RESTRICTED` (static `tests/*.rs` discovery) | Requires Rust toolchain image + dedicated microVM runtime |
| **C/C++** | `OBSERVED` (`CMakeLists.txt`, `Makefile`, `*.c`, `*.cpp`, `*.h`) | `UNSUPPORTED_LANGUAGE` (static discovery only) | `IMPLEMENTED_RESTRICTED` (static CMake/Make detection) | `IMPLEMENTED_RESTRICTED` | `IMPLEMENTED_RESTRICTED` | Requires C/C++ toolchain image + dedicated microVM runtime |
| **PHP** | `OBSERVED` (`composer.json`, `composer.lock`, `*.php`) | `UNSUPPORTED_LANGUAGE` (static discovery only; Psalm runs under WP-02 security SAST) | `IMPLEMENTED_RESTRICTED` (static `composer.json` detection) | `IMPLEMENTED_RESTRICTED` | `IMPLEMENTED_RESTRICTED` (static `*Test.php` discovery + JUnit XML parser) | Requires PHP runtime image + dedicated microVM runtime |
| **Ruby** | `OBSERVED` (`Gemfile`, `Gemfile.lock`, `*.rb`) | `UNSUPPORTED_LANGUAGE` (static discovery only) | `IMPLEMENTED_RESTRICTED` (static `Gemfile` detection) | `IMPLEMENTED_RESTRICTED` | `IMPLEMENTED_RESTRICTED` (static `*_spec.rb`/`*_test.rb` discovery) | Requires Ruby toolchain image + dedicated microVM runtime |
| **C#** | `OBSERVED` (`*.csproj`, `*.sln`, `*.cs`) | `UNSUPPORTED_LANGUAGE` (static discovery only) | `IMPLEMENTED_RESTRICTED` (static `.csproj`/`.sln` detection) | `IMPLEMENTED_RESTRICTED` | `IMPLEMENTED_RESTRICTED` (static `*Tests.cs` discovery) | Requires .NET SDK image + dedicated microVM runtime |

## 3. Observed vs. Inferred Fact Separation

`discover_repository_stack(repo_root)` strictly separates:
- **`observed`:** Concrete filesystem evidence (`languages`, `manifest_files`, `lockfiles`, `entrypoints`, `test_files`, `ci_workflows`, `file_count`). Symlinks and ignored build/VCS directories (`.git`, `node_modules`, `.venv`, `__pycache__`, `dist`, `build`, `.next`, `target`) are excluded.
- **`inferred`:** Heuristic hints derived from manifests (`frameworks`, `package_managers`, `test_frameworks`, `build_system_hints`). Inferred hints are never presented as verified execution results.
