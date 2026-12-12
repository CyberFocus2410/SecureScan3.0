# WP-04A — Dedicated Application Isolation & Admission Verification (BLOCKER-02)

**Branch:** `wo/wp04-engineering-assurance`  
**Module:** `backend/app/execution/app_isolation.py`

## 1. Preserved WP-04R BLOCKER-02 Reproduction (Before vs. After)

Test condition: `APP_EXECUTION_ENABLED=true`, `APP_EXECUTION_RUNTIME=firecracker`, mocked `shutil.which("firecracker") -> "/usr/local/bin/firecracker"`, mocked `subprocess.run(["firecracker", "--version"]) -> returncode=0`.

| Output Field | WP-04R (Before) | WP-04A (After) |
|---|---|---|
| `probe_ok` | `True` (FAIL) | **`False`** (PASS) |
| `probe_runtime` | `"firecracker"` | **`"unverified"`** |
| `app_build.status` | `"AVAILABLE"` | **`"UNAVAILABLE"`** |
| `app_build.disposition` | `"OPERATIONAL_VERIFIED"` | **`"IMPLEMENTED_RESTRICTED"`** |
| `app_runtime.status` | `"AVAILABLE"` | **`"UNAVAILABLE"`** |
| `app_functional_test.status` | `"AVAILABLE"` | **`"UNAVAILABLE"`** |

## 2. Distinct Per-Backend Isolation Contracts

`BACKEND_ISOLATION_CONTRACTS` explicitly separates each proposed microVM backend (no generic shared claim):
- **`firecracker`:** `hardware_kvm_microvm` — requires `/dev/kvm`, verified guest kernel, verified read-only rootfs, `jailer`, `executor_implemented: False`.
- **`gvisor`:** `userspace_kernel_sentry` — requires `runsc` OCI runtime, containerd/docker `runsc` handler, functional sentry smoke test, `executor_implemented: False`.
- **`kata`:** `hardware_vm_oci_runtime` — requires `/dev/kvm`, `kata-runtime` OCI handler, verified guest image, functional VM smoke test, `executor_implemented: False`.

## 3. Consistent Fail-Closed Admission

- Direct `admit_engineering_operation()` denies `APP_BUILD`, `APP_RUNTIME`, and `APP_FUNCTIONAL_TEST` with `ISOLATION_UNAVAILABLE` even for `org_owner` when `EXECUTION_ENABLED=true` and `APP_EXECUTION_ENABLED=true`.
- `H-015` preserved unchanged in `HANDOFF.md`.
