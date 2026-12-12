# SecureScan 3.0 — WP-01A Live Operational Verification

**Verification Script:** `scripts/wp01a_live_verification.py`
**Execution Date:** `2026-12-11`
**Exit Code:** `0`

## 1. Live Bubblewrap Functional Probe Under Worker Security Constraints

Executed directly inside local `securescan-012b-static:local` with `--cap-drop=ALL --security-opt=no-new-privileges:true --user=1000:1000`:
- `bwrap --version` -> exit `0` (`bubblewrap 0.8.0`)
- Functional probe (`bwrap --unshare-net --unshare-pid --ro-bind / / --dev /dev --proc /proc --tmpfs /tmp --chdir / true`) -> exit `1` (`bwrap: No permissions to create new namespace, likely because the kernel does not allow non-privileged user namespaces...`)
- **Result:** Confirms version-only checking previously produced a false positive; `BubblewrapSandbox.is_available()` now fails closed (`False`) when namespaces cannot be created.

## 2. Live Peer-Safe Container Labeling & Orphan Reconciliation

Started two concurrent disposable `securescan-012b-static:local` containers with full WP-01A labels (`securescan.managed=true`, `securescan.job_id`, `securescan.worker_id`, `securescan.lease_id`, `securescan.attempt=1`):
- `securescan-wp01a-peer-28f6fe` (`worker-peer`, active valid lease `2fee8e13-5634-4b95-8734-ce03b27b31ad`)
- `securescan-wp01a-stale-3bdd9b` (`worker-crashed`, expired TTL lease)

Ran `WorkerSupervisor(worker_id="worker-restarting").reconcile_startup()`:
- `securescan-wp01a-stale-3bdd9b` was reaped and terminated.
- `securescan-wp01a-peer-28f6fe` remained `running` and untouched.
- Both containers were cleanly removed in `finally` teardown (`docker ps -a` verified empty afterwards).

## 3. Live Authenticated Redis Heartbeat & Shutdown Clear

Started disposable `redis:7.4.1-alpine` with `redis-server --requirepass <password>` bound to loopback:
- Unauthenticated `has_verified_isolated_worker()` returned `(False, ...)`.
- Authenticated `WorkerSupervisor.publish_heartbeat()` verified `has_verified_isolated_worker()` -> `(True, ...)`.
- `WorkerSupervisor.shutdown()` cleared heartbeat immediately via `clear_worker_heartbeat()`, returning `has_verified_isolated_worker()` -> `(False, ...)` without waiting for TTL expiry.

## 4. Live PostgreSQL 16 Migration + Backup + Disposable Restoration Drill

Started two separate disposable `postgres:16.6-alpine` containers (`pg-src` and clean `pg-dst`):
1. Upgraded `pg-src` through full Alembic chain (`001_initial_tables` -> `018_multi_provider_auth`).
2. Seeded ORM tenant/org/project/repo/audit (`aud-1`) + tenant-scoped evidence and report bytes.
3. Ran `scripts/backup_restore.py backup` (using containerized `postgres:16.6-alpine` `pg_dump --format=custom` + tar archives + SHA-256 `backup_manifest.json`).
4. Ran `scripts/backup_restore.py restore` against clean disposable `pg-dst` and fresh destination evidence/report directories.
5. Verified restored PostgreSQL row count (`audits WHERE id='aud-1'`: `1`) and byte-identical SHA-256 restoration checksums:
   - Evidence `execution_receipt.json` SHA-256: `12b3f7b69ea6ab7c46b6bb0fc2685cc1ce2a5193d455060e0e4ef30b852ba09a`
   - Report `report.md` SHA-256: `35d17fe5462cd6a27f0cb62b5192d960c6b776702f16c564bc18606ab9861b6f`
