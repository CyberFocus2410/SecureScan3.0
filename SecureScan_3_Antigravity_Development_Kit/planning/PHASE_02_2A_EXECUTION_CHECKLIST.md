# Phase 02.2A Execution Checklist

**Milestone:** `02.2A — OIDC Network Security and Dependency Remediation`  
**Status:** `READY_FOR_INDEPENDENT_CLOSURE`  
**Branch:** `feature/phase02-platform-foundation`  
**Parent Commit:** `078a406044bd8a1d76c8643ea1d6ded7b9be7e9c`  
**Starting Candidate SHA-256:** `2af768e12c15e96aeae95fe04317a8de7f0d6dca19a67d9d658c4fc2a921134b`  
**Remediated Candidate SHA-256:** `38414e64467d3188aa776db59fcd77ca9bf21a11d31434de3f3ccdbe6fe6eb45`  
**Last Updated:** 2026-12-06

---

## Task Checklist

- [x] **TASK 00:** Verify workspace (`feature/phase02-platform-foundation`, `078a406044bd8a1d76c8643ea1d6ded7b9be7e9c`, `2af768e12c15e96aeae95fe04317a8de7f0d6dca19a67d9d658c4fc2a921134b`, `011_oidc_auth_transactions`, Python 3.11.9)
- [x] **TASK 01:** Reproduce both Phase 02.2R blockers (`probe_oidc_ssrf.py` & `pip-audit`)
- [x] **TASK 02:** Implement canonical URL & network-address validation in `oidc_config.py` / `safe_fetch.py` (IPv4-mapped IPv6, alternate numeric IPs, private/loopback/metadata blocking, restricted dev/test localhost)
- [x] **TASK 03:** Enforce DNS resolution and connection-time destination security (DNS rebinding protection, TLS SNI/host preservation, `trust_env=False` proxy bypass prevention)
- [x] **TASK 04:** Upgrade and verify `PyJWT` & `cryptography` in `.venv`, `requirements.txt`, and `requirements.windows.lock` (`pip check` + `pip-audit` exit `0`)
- [x] **TASK 05:** Add tracked regression tests for canonical/alternate IPs, IPv4-mapped IPv6, DNS resolution, mixed DNS, connection-time enforcement, DNS rebinding, redirects, localhost allowance, TLS SNI, and bounded responses/timeouts
- [x] **TASK 06:** Preserve all Phase 01, 02.1, and 02.2 security invariants and 22 controlled deferrals
- [x] **TASK 07:** Execute full verification (probes, new tests, OIDC tests, safe_fetch tests, foundation/migration tests, complete safe backend suite, `pip-audit`, `pip check`, AST, CLI, whitespace)
- [x] **TASK 08:** Produce Phase 02.2A deliverables, regenerated candidate manifest, and update `PROGRESS.md`
