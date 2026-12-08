# Baseline acceptance amendment proposal

**Status: Draft. Unapproved and ineligible for adoption while FR-01, FR-02 and FR-03 remain open.**

If the enabled-path findings are resolved and independently verified, amend only the Phase 01 development gate to permit an explicitly scoped Phase 02 recommendation with controlled deferrals. Production and downstream release criteria retain the existing mandatory requirements. Approval would authorize Phase 02 foundation work after a recorded human decision, without authorizing an assessment mode, deployment, external write or production release.

Proposed conditions for adopting the amendment:

1. Prove unavailable execution is denied before source acquisition, archive processing, transport and parsing from all entry points, including historical read routes, queue retries and direct worker invocation. Retain denied-mode tests and positive tests for later use.
2. Require component-specific applicability rules and trustworthy execution evidence for mandatory CI coverage. Mark absent and malformed evidence unverified or failed. Distinguish legacy scanner claims from verified execution while preserving original artifact bytes.
3. Retain a row for every deferral with its owner, disabling control, user-visible status, unblocking evidence and positive acceptance test. Keep Phase 02 identity/OIDC/RBAC/session and revocation, Phase 03 isolation and static execution, Phase 04 evidence governance, Phase 08 external and dynamic engines, Phase 09 runtime database/API, Phase 13 provider writes, Phase 14 scheduling, and Phase 17 deployment, licensing and distribution with the existing owners.
4. Record the reviewed revision or patch digest, test results, limits, residual risks, approver and date. Preserve all original product and production acceptance tests. Review a new revision when a restriction changes.

The human reviewer can consider this proposal after the open defects are closed. [Current scope assignments](DEFERRED_CAPABILITIES_REGISTER.md) | [Independent blocker evidence](FR_INDEPENDENT_CLOSURE_REVIEW.md)

## Phase 01.8 review status

**Draft remains unapproved and is ineligible for adoption for the frozen snapshot.** INV-02 and INV-03 remain open. Before any future approval, independently verify a clean-process CI invocation, nonempty dependency persistence, conflicting dependency refusal and scanner/export assurance consistency. The conditional proposal above does not amend the acceptance criteria or approve Phase 02. [Final independent signoff](../phase-reports/PHASE_01_8_FINAL_SIGNOFF.md)

## Phase 01.10 disposition

**Draft held.** The contradictory dependency identity case prevents a recommendation to adopt the amendment. The historical proposal above is retained for review. A later recommendation requires verified enabled-path closure, the exact amendment submitted for explicit human approval, and a separate recorded baseline decision. [Final baseline decision](FINAL_BASELINE_DECISION.md)

## Phase 01.12 disposition

The draft remains held. Duplicate-member npm metadata can acquire current assurance on enabled paths. The issue requires baseline remediation before an independent controlled-deferral recommendation and explicit human approval. Retain the existing nine downstream phase assignments and original release obligations. [Candidate decision](FINAL_BASELINE_DECISION.md)

## Phase 01.14 disposition

The draft remains held. The regenerated CycloneDX scope defect affects an enabled path and requires correction before the controlled-deferral amendment can be recommended. The nine future phase assignments and original acceptance obligations remain preserved. [Final baseline decision](FINAL_BASELINE_DECISION.md)

## Phase 01.16 controlled restriction alternative for human consideration

**Draft only. The reviewed candidate remains blocked.**

This alternative would restrict the Phase 01 development baseline if authoritative scope reconciliation cannot be delivered safely within it. The restriction must be implemented and independently verified before a human may consider acceptance.

1. Retain authorized historical SBOM viewing and original artifact bytes. Label available component observations and explicitly mark absent or contradictory scope unknown or unverified. Regenerated output must withhold affected scope assertions and declare its limitations.
2. Disable successful SBOM assurance for affected inventories in authoritative reconciliation. CycloneDX, SPDX, relevant report metadata and standalone CI must share that decision. Mandatory CI must fail closed whenever the required SBOM evidence is unavailable.
3. Keep existing positive and negative cases. Add acceptance checks for historical readability, both restricted exports, and failing CI. Keep the original 22 deferred cases and their eligibility criteria.
4. Retain Phase 03 verified ingestion and execution prerequisites. Assign authoritative component evidence, provenance and persisted reconciliation to Phase 04. Assign the supported analyzer and verified export capability to Phase 08. Reactivation needs independent semantic round-trip tests and human approval.
5. Keep the original production acceptance requirements and all other existing downstream obligations. Record approval against an exact reviewed digest, the restriction text, the owner, and the date. Phase 02 start and Git execution require their applicable explicit authorizations.

This alternative is separate from a targeted repair that reconciles root scope and preserves positive CI assurance for valid supported input. [Phase 01.16 blocker](PHASE_01_16_CLOSURE_EVIDENCE.md)

## Phase 01.18 disposition

**Draft held.** Candidate SHA-256 `b8e559d1d2f20d8331792792e2987b75a6dbb167cfe60b6e4c438d11ac2bef9f` remains **BLOCKED** due to the empty/absent manifest scope reconciliation bypass (`sbom.py:135-151`, `sbom.py:333`, `assessment_outcome.py:38-61`) and the `pip check` `greenlet` lock omission (`backend/requirements.windows.lock`). Neither the controlled-deferral amendment nor the controlled-restriction alternative is approved or implemented. Explicit human authorization is required to either (a) perform the targeted repair and lock `greenlet` before re-verification, or (b) adopt and implement the controlled-restriction alternative above (plus the `greenlet` lock repair). [Phase 01.18 closure evidence](PHASE_01_18_CLOSURE_EVIDENCE.md)

## Phase 01.20 recommendation for human approval

**`PASS_WITH_CONTROLLED_DEFERRALS_RECOMMENDED`** (pending explicit human signature; **not** auto-approved).

Both Phase 01.18 blockers are independently closed on candidate SHA-256 `c285e819fb0330f75dcf46c53eebca82831461d9ec12c3c39ba1b492ce9292a9` (`125` paths, `102 M`, `23 A (untracked)`, empty staging index, Alembic head `009_sbom_component_scope`, `pip check` exit `0`). The controlled-restriction alternative is not needed.

**Proposed Amendment Text Submitted for Human Approval:**
1. Amend the Phase 01 restricted-development gate to accept candidate `c285e819fb0330f75dcf46c53eebca82831461d9ec12c3c39ba1b492ce9292a9` for Phase 02 foundation work only, without authorizing assessment execution, repository upload, live provider writes, or production release.
2. Maintain unavailable execution denial before source acquisition, archive processing, transport, and parsing across all routes, worker entry points, and direct services, retaining the 22 deferred positive-path acceptance tests (`15` Phase 03 isolation-dependent, `7` future runtime/API engines).
3. Enforce `npm-input-validation-v2` and `npm-scope-reconciliation-v2` with canonical inventory digest parity for current npm SBOM assurance, keeping prior `npm-scope-reconciliation-v1` / v2-only / absent-manifest records inspectable and ineligible.
4. Preserve all nine downstream phase obligations (Phases `02`, `03`, `04`, `06`, `08`, `09`, `13`, `14`, `17`) and original production release criteria in [FINAL_CONTROLLED_DEFERRALS.md](FINAL_CONTROLLED_DEFERRALS.md). [Phase 01.20 closure report](../phase-reports/PHASE_01_20_FINAL_INDEPENDENT_CLOSURE.md)
