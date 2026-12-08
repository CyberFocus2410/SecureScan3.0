# Phase 02 handoff draft

**Readiness: held pending Phase 01 closure and explicit human approval.**

The verified boundary supports owner-scoped historical reads, existing session isolation checks and process/control-plane readiness. Static and dynamic assessment, repository upload and runtime database execution remain unavailable; live provider writes remain disabled. The reviewed database head is `008_evidence_indexes`, with disposable SQLite/PostgreSQL rollback and index parity evidence. PostgreSQL 16.15, Redis 7.4.1, the worktree Python 3.11 virtual environment and the installed frontend dependencies were used locally.

Before handoff, repair the cold CLI import graph, evidence validation/persistence for supported dependency inventories, and scanner/export provenance. Add standalone CLI, valid nonempty SBOM, contradictory dependency and unsupported run/export regressions. Independently reverify the three invariants and preserve FR-04 and FR-05. Obtain explicit approval of the corrected baseline and any controlled-deferral amendment. The current snapshot does not authorize Phase 02 implementation.

Once separately authorized, Phase 02 scope covers organization identity, OIDC, session issuance/refresh and termination, tenant and project boundaries, role enforcement, and revocation. Require cross-tenant and cross-project negative tests across audit, repository, evidence and artifact access. Maintain the source-execution denial boundary and avoid implicit capability grants through identity, worker registration or session settings.

## Proposed integration procedure

1. Retain the remediation branch. Resolve the listed defects there, rerun the isolated suites, migrate only disposable databases, and regenerate the allowlisted digest against the reviewed base.
2. After an explicit approval to stage and commit, stage only the re-reviewed paths. Review `git diff --cached --name-status` and `git diff --cached --check`, verify exact bytes against the new manifest, and leave virtual environments, scratch test data and unrelated files out.
3. Commit on the remediation branch only after approval. Have an authorized reviewer inspect the resulting commit and CI evidence. Keep any push, PR or branch integration under separately explicit authorization and existing repository review controls.
4. Record the human baseline decision and amendment disposition before starting foundation work. Production deployment remains outside this handoff.

[Reviewed baseline](audit/REVIEWED_BASELINE_MANIFEST.md) | [Independent findings](audit/FINAL_INVARIANT_SIGNOFF.md) | [Controlled deferrals](audit/FINAL_CONTROLLED_DEFERRALS.md)

## Phase 01.9 implementation status

The remediation branch contains fixes for the cold CI import, nonempty SBOM writer, dependency consistency, accepted scanner links and SBOM provenance. The handoff remains held until independent closure and explicit human approval. Use the regenerated manifest and Phase 01.9 regression results for that review. The amendment remains an unapproved draft. [Implementation closure report](phase-reports/PHASE_01_9_IMPLEMENTATION_CLOSURE.md)

## Phase 01.10 disposition

**Handoff held.** The independent review reproduced an enabled dependency identity consistency defect that affects CI and regenerated SBOM assurance. Phase 02 remains `NOT_STARTED`. Close the defect, verify the new manifest and obtain an explicit human decision on the corrected baseline and any exact controlled-deferral amendment. [Final baseline decision](audit/FINAL_BASELINE_DECISION.md)

## Phase 01.17 implementation status

**Handoff held pending independent closure and human approval.** The remediation branch (`codex/phase01-blocker-fixes`) now includes authoritative npm root-declaration and lock-slot scope reconciliation (`npm-scope-reconciliation-v1`) under candidate SHA-256 `b8e559d1d2f20d8331792792e2987b75a6dbb167cfe60b6e4c438d11ac2bef9f`. Phase 02 remains `NOT_STARTED`. [Phase 01.17 remediation report](phase-reports/PHASE_01_17_CLAUDE_SEMANTIC_REMEDIATION.md)

## Phase 01.18 independent disposition

**Handoff held (`BLOCKED`).** Independent verification of SHA-256 `b8e559d1d2f20d8331792792e2987b75a6dbb167cfe60b6e4c438d11ac2bef9f` confirmed closure of the Phase 01.16 required-versus-optional root conflict, but identified (1) empty and absent `package.json` reconciliation bypasses (`sbom.py:135-151,333`, `assessment_outcome.py:38-61`), and (2) `pip check` exit `1` (`sqlalchemy 2.0.36 requires greenlet`, omitted from `backend/requirements.windows.lock`). Phase 02 remains `NOT_STARTED`. Do not execute the staging/commit procedure below until these blockers are resolved, re-verified against a regenerated manifest digest, and explicitly approved by a human. [Phase 01.18 independent closure](phase-reports/PHASE_01_18_INDEPENDENT_CLOSURE.md)

## Phase 01.19 implementation status

**Handoff held pending independent closure and human approval (`READY_FOR_INDEPENDENT_CLOSURE`).** Candidate SHA-256 `c285e819fb0330f75dcf46c53eebca82831461d9ec12c3c39ba1b492ce9292a9` (125 paths, empty staging index) resolves both Phase 01.18 blockers (`npm-scope-reconciliation-v2` manifest-presence reconciliation and `greenlet==3.1.1` pinned in `backend/requirements.windows.lock` with `pip check` exit `0`). Phase 02 remains `NOT_STARTED`. [Phase 01.19 report](phase-reports/PHASE_01_19_GEMINI_REMEDIATION.md)

## Phase 01.20 final independent disposition

**Recommended for Human Approval (`PASS_WITH_CONTROLLED_DEFERRALS_RECOMMENDED`).** Candidate SHA-256 `c285e819fb0330f75dcf46c53eebca82831461d9ec12c3c39ba1b492ce9292a9` (`125` paths, including `backend/requirements.windows.lock` with `greenlet==3.1.1`) passed all independent Phase 01.20 checks. Phase 02 remains `NOT_STARTED` until a human explicitly approves (1) this baseline and the controlled-deferral amendment in `docs/audit/BASELINE_ACCEPTANCE_AMENDMENT_PROPOSAL.md`, and (2) running the allowlisted Git staging/commit procedure below (`SECURESCAN_APPROVED_MANIFEST` = `docs/audit/PHASE_01_19_BASELINE_CANDIDATE_MANIFEST.md`, `SECURESCAN_APPROVED_DIGEST` = `c285e819fb0330f75dcf46c53eebca82831461d9ec12c3c39ba1b492ce9292a9`). [Phase 01.20 final closure](phase-reports/PHASE_01_20_FINAL_INDEPENDENT_CLOSURE.md)

## Phase 01.22A human acceptance & handoff status

- **Phase 01:** `ACCEPTED_WITH_CONTROLLED_DEFERRALS` (`2026-12-06T13:23:20+05:30`).
- **Git preservation:** `COMPLETED_WITH_EXPLICIT_WHITESPACE_EXCEPTION` — local commit `9e0989bde418e4577536e1b9b7ca2e88643595d7` on `codex/phase01-blocker-fixes` (parent `a5b56e632c76540a379eca288a2211658e7553f3`, `125` paths, SHA-256 `c285e819fb0330f75dcf46c53eebca82831461d9ec12c3c39ba1b492ce9292a9`).
- **Phase 02:** `READY_TO_START` (with all 22 deferred tests and all 9 downstream phase obligations preserved). [Acceptance record](audit/HUMAN_BASELINE_ACCEPTANCE_RECORD.md)

## Prepared Git preservation commands

Run this procedure only after separate authorization to stage and create the local reviewed baseline commit, and only for the corrected snapshot. Use an independently generated manifest that enumerates every approved path, including any approved documentation in the remediation worktree. The engineering kit currently sits in the parent checkout. Include its documents only if they are placed at approved paths in the remediation worktree and included in the new manifest and digest. Review the allowlist for credential files and unrelated material before approving the digest.

Save this verifier as `verify-approved-baseline.py` in the worktree's ignored `.venv` directory. It verifies exact working-tree bytes before staging, then checks the index path set and Git-filtered blob content. The expected digest must come from the approval record independently of the manifest file.

```python
import hashlib
import os
import re
import subprocess
import sys
from pathlib import Path, PurePosixPath

def git(*args, data=None):
    return subprocess.check_output(["git", *args], input=data)

def sha256(data):
    return hashlib.sha256(data).hexdigest()

def require(condition, message):
    if not condition:
        raise SystemExit(message)

mode, raw_manifest, approved_digest, raw_pathspec = sys.argv[1:]
require(mode in {"prepare", "verify"}, "Unknown verification mode")
root = Path.cwd()
require(Path(os.fsdecode(git("rev-parse", "--show-toplevel").strip())).resolve()
        == root.resolve(), "Run from the worktree root")
require(git("branch", "--show-current").strip() == b"codex/phase01-blocker-fixes",
        "Unexpected branch")

entries = {}
manifest = Path(raw_manifest).read_text(encoding="utf-8")
for path, status, digest in re.findall(
    r"^\| `([^\x60\r\n]+)` \| (M|A \(untracked\)) \| `([0-9a-f]{64})` \|$",
    manifest, re.MULTILINE
):
    relative = PurePosixPath(path)
    require(relative.as_posix() == path and not relative.is_absolute()
            and not any(part in {".", "..", ".git", ".venv", "node_modules"}
                        for part in relative.parts)
            and not any(char in path for char in ("\\", ":", "\t", "\x00", "*", "?", "[")),
            f"Unsafe manifest path: {path}")
    target = root / relative
    require(target.resolve().is_relative_to(root.resolve()) and not target.is_symlink(),
            f"Path must be a worktree file: {path}")
    require(target.is_file() and path not in entries, f"Missing or duplicate file: {path}")
    require(subprocess.run(["git", "check-ignore", "--no-index", "-q", "--", path]).returncode == 1,
            f"Ignored or invalid manifest path: {path}")
    data = target.read_bytes()
    require(sha256(data) == digest, f"Raw content differs: {path}")
    entries[path] = (status, digest, data)

rows = "".join(f"{path}\t{status}\t{digest}\n"
               for path, (status, digest, _) in sorted(entries.items()))
require(entries and sha256(rows.encode("utf-8")) == approved_digest,
        "Manifest does not match the approved digest")

cached = git("diff", "--cached", "--no-renames", "--name-status", "-z")
if mode == "prepare":
    require(not cached, "Index already contains changes")
    Path(raw_pathspec).write_bytes(b"".join(path.encode("utf-8") + b"\0" for path in entries))
else:
    fields = cached.split(b"\0")[:-1]
    actual = {path.decode("utf-8"): status.decode("ascii")
              for status, path in zip(fields[::2], fields[1::2])}
    expected = {path: status[0] for path, (status, _, _) in entries.items()}
    require(actual == expected, "Staged name/status differs from the manifest")
    for path, (_, _, data) in entries.items():
        expected_blob = git("hash-object", f"--path={path}", "--stdin", data=data).strip()
        actual_blob = git("rev-parse", "--verify", f":{path}").strip()
        require(actual_blob == expected_blob, f"Staged content differs: {path}")
    print(f"Verified {len(entries)} staged files against {approved_digest}")
```

Set `SECURESCAN_APPROVED_MANIFEST` and `SECURESCAN_APPROVED_DIGEST` from the human approval record. Run these prepared commands from the remediation worktree root. Stop when a check fails and leave the index available for inspection.

```powershell
$env:GIT_LITERAL_PATHSPECS = '1'
$pathspec = Join-Path (Get-Location) '.venv/approved-baseline-paths.nul'
$verifier = '.venv/verify-approved-baseline.py'
$manifest = $env:SECURESCAN_APPROVED_MANIFEST
$digest = $env:SECURESCAN_APPROVED_DIGEST

.venv/Scripts/python.exe $verifier prepare $manifest $digest $pathspec
if ($LASTEXITCODE -ne 0) { throw 'Baseline manifest verification failed' }
git add "--pathspec-from-file=$pathspec" --pathspec-file-nul
if ($LASTEXITCODE -ne 0) { throw 'Staging failed' }
git diff --cached --no-renames --name-status
if ($LASTEXITCODE -ne 0) { throw 'Staged name/status inspection failed' }
git diff --cached --check
if ($LASTEXITCODE -ne 0) { throw 'Staged whitespace check failed' }
.venv/Scripts/python.exe $verifier verify $manifest $digest $pathspec
if ($LASTEXITCODE -ne 0) { throw 'Staged content verification failed' }
```

After inspecting the staged change and confirming the separately authorized commit, create the local commit and record the printed identifier in the approval record.

```powershell
.venv/Scripts/python.exe $verifier verify $manifest $digest $pathspec
if ($LASTEXITCODE -ne 0) { throw 'Final staged content verification failed' }
git commit -m 'Preserve reviewed SecureScan Phase 01 baseline'
if ($LASTEXITCODE -ne 0) { throw 'Baseline commit failed' }
git rev-parse --verify HEAD
```

## Phase 01.11 implementation status

The npm dependency identity correction and persisted evidence rule passed the unchanged probe, both export contracts and the full regression run. The candidate is ready for independent closure review. Handoff remains held pending independent verification of the candidate manifest, explicit human baseline approval and any applicable amendment decision. [Implementation and verification](phase-reports/PHASE_01_11_BASELINE_REMEDIATION.md)

## Phase 01.12 independent disposition

**Handoff held.** The reviewed candidate remains blocked by ambiguous npm metadata receiving current assurance. The full-suite cross-session failure also needs a repeatable assertion setup. Phase 02 remains `NOT_STARTED`. [Independent closure](phase-reports/PHASE_01_12_INDEPENDENT_CLOSURE.md)

The prepared Git preservation commands above apply after targeted remediation, independent validation of a regenerated manifest and recorded approval of the corrected snapshot. Run them from `C:/Users/Vivan/OneDrive/Documents/PROJECTS/SecureScan/tmp/phase01-blocker-fixes` on `codex/phase01-blocker-fixes`. Set the manifest and digest from that future approval record, verify the initial index, stage the approved allowlist, verify staged statuses, bytes and whitespace, and record the local commit identifier after separate authorization to execute those steps. The Phase 01.12 candidate digest cannot serve as the approval input.

## Phase 01.13 implementation status

Strict npm decoding, the new required input validation revision and deterministic authorization test setup are implemented. Phase 02 remains `NOT_STARTED` pending independent verification of the Phase 01.13 candidate, explicit human baseline approval and any applicable amendment decision. [Phase 01.13 evidence](phase-reports/PHASE_01_13_STRICT_INPUT_REMEDIATION.md)

## Phase 01.14 independent disposition

**Handoff held.** The strict-input and authorization fixes passed. Regenerated CycloneDX can still report a required runtime component as optional. Phase 02 remains `NOT_STARTED`. The prepared Git preservation commands above require a corrected independently verified manifest and explicit human approval of its digest. Staging and local commit require separate authorization. [Independent closure](phase-reports/PHASE_01_14_INDEPENDENT_CLOSURE.md)

## Phase 01.15 implementation

The scope round-trip correction is implemented and verified locally. Phase 02 remains `NOT_STARTED`. The prepared Git procedure requires independent verification and explicit human acceptance of the corrected digest. Staging and local commit require separate authorization. [Phase report](phase-reports/PHASE_01_15_SBOM_SEMANTIC_REMEDIATION.md)

## Phase 01.16 independent disposition

**Handoff held.** Migration head 009 and the original scope round-trip now pass independently. Contradictory root scope can still receive current assurance. Phase 02 remains `NOT_STARTED`. [Independent closure](phase-reports/PHASE_01_16_INDEPENDENT_CLOSURE.md)

The existing allowlisted Git preservation procedure is prepared for the 125-path inventory documented below. It has no authorization to stage or commit this blocked digest. It describes the exact current candidate for comparison. A corrected candidate or an implemented controlled restriction needs a fresh manifest and human-approved digest. At that point, execute the existing allowlist-only procedure only after separate authorization. The engineering kit documents are outside this source allowlist.

```powershell
Set-Location -LiteralPath 'C:/Users/Vivan/OneDrive/Documents/PROJECTS/SecureScan/tmp/phase01-blocker-fixes'
$candidateManifest = (Resolve-Path '../../SecureScan_3_Antigravity_Development_Kit/docs/audit/PHASE_01_15_BASELINE_CANDIDATE_MANIFEST.md').Path
$candidateDigest = 'c4d0d5b4abc976c568efc2648facf61f0b66bde255071e3aa31ebb279a0dfa56'
# Reviewed inventory for comparison. Use approval-record values for the existing staging verifier.
```

[125-path candidate manifest](audit/PHASE_01_15_BASELINE_CANDIDATE_MANIFEST.md) | [Controlled restriction alternative](audit/BASELINE_ACCEPTANCE_AMENDMENT_PROPOSAL.md)
