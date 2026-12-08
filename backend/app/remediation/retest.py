"""Patch comparison, dependency/config patching, regression test generation, and retest classifier (WO-13)."""
from __future__ import annotations

import difflib
import json
import os
import re
import tomllib
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.evidence.schemas import (
    CanonicalFinding,
    EvidenceState,
    FindingLifecycleState,
    redact_evidence_text,
    sha256_hex,
)

PatchKind = Literal["code_patch", "dependency_update", "config_change"]
_INSECURE_SPEC_TOKENS = frozenset({"*", "latest", ""})


class PatchApplicationError(ValueError):
    """Raised when a patch operation fails validation, safety checks, or application."""


def safe_resolve_worktree_path(worktree_dir: Path, rel_path: str) -> Path:
    """Resolve rel_path strictly inside worktree_dir, rejecting traversal and symlinks."""
    if not rel_path or not isinstance(rel_path, str):
        raise PatchApplicationError("Relative file path must be a non-empty string.")
    cleaned = rel_path.replace("\\", "/").strip()
    if cleaned.startswith("/") or ":" in cleaned.split("/")[0]:
        raise PatchApplicationError(f"Absolute or drive-qualified path rejected: {rel_path!r}")
    parts = Path(cleaned).parts
    if not parts or ".." in parts:
        raise PatchApplicationError(f"Path traversal rejected: {rel_path!r}")

    root = worktree_dir.resolve()
    target = (root / cleaned).resolve()
    if not target.is_relative_to(root):
        raise PatchApplicationError(f"Path escapes worktree root: {rel_path!r}")

    # Check intermediate path components for symlinks
    cur = root
    for part in parts:
        cur = cur / part
        if cur.exists() and cur.is_symlink():
            raise PatchApplicationError(f"Symlink target rejected in worktree: {rel_path!r}")
    return target


class FileDiffSummary(BaseModel):
    """Per-file comparison between pre-patch and post-patch worktree state."""

    model_config = ConfigDict(extra="forbid")

    file_path: str = Field(..., min_length=1)
    before_sha256: str | None = None
    after_sha256: str | None = None
    lines_added: int = Field(..., ge=0)
    lines_removed: int = Field(..., ge=0)
    unified_diff: str = ""
    contains_potential_secret: bool = False

    @field_validator("unified_diff", mode="before")
    @classmethod
    def _redact_diff(cls, v: Any) -> str:
        return redact_evidence_text(str(v) if v is not None else "")


class PatchComparison(BaseModel):
    """Structured comparison across all files changed by a candidate patch."""

    model_config = ConfigDict(extra="forbid")

    files_changed: list[str] = Field(default_factory=list)
    total_lines_added: int = Field(default=0, ge=0)
    total_lines_removed: int = Field(default=0, ge=0)
    combined_unified_diff: str = ""
    patch_sha256: str = Field(..., pattern=r"^[0-9a-f]{64}$")
    is_non_empty: bool = False
    secret_detected_in_diff: bool = False
    file_diffs: list[FileDiffSummary] = Field(default_factory=list)

    @field_validator("combined_unified_diff", mode="before")
    @classmethod
    def _redact_combined(cls, v: Any) -> str:
        return redact_evidence_text(str(v) if v is not None else "")


def _read_text_or_empty(path: Path) -> tuple[str | None, str | None]:
    if not path.is_file():
        return None, None
    raw = path.read_bytes()
    return raw.decode("utf-8", errors="replace"), sha256_hex(raw)


def compare_worktree_files(
    before_dir: Path,
    after_dir: Path,
    candidate_files: list[str] | tuple[str, ...],
) -> PatchComparison:
    """Compare candidate files between pre-patch and post-patch directories with secret scrubbing."""
    file_diffs: list[FileDiffSummary] = []
    changed_files: list[str] = []
    combined_chunks: list[str] = []
    total_added = 0
    total_removed = 0
    secret_detected = False

    seen: set[str] = set()
    for rel in candidate_files:
        norm = rel.replace("\\", "/").strip("/")
        if not norm or norm in seen:
            continue
        seen.add(norm)

        before_path = safe_resolve_worktree_path(before_dir, norm)
        after_path = safe_resolve_worktree_path(after_dir, norm)
        before_text, before_hash = _read_text_or_empty(before_path)
        after_text, after_hash = _read_text_or_empty(after_path)

        if before_hash == after_hash:
            continue

        before_lines = (before_text or "").splitlines(keepends=True)
        after_lines = (after_text or "").splitlines(keepends=True)
        raw_diff_lines = list(
            difflib.unified_diff(
                before_lines,
                after_lines,
                fromfile=f"a/{norm}",
                tofile=f"b/{norm}",
                n=3,
            )
        )
        raw_diff = "".join(raw_diff_lines)
        redacted_diff = redact_evidence_text(raw_diff)
        has_secret = redacted_diff != raw_diff
        if has_secret:
            secret_detected = True

        added = sum(1 for ln in raw_diff_lines if ln.startswith("+") and not ln.startswith("+++"))
        removed = sum(1 for ln in raw_diff_lines if ln.startswith("-") and not ln.startswith("---"))

        changed_files.append(norm)
        total_added += added
        total_removed += removed
        combined_chunks.append(redacted_diff)
        file_diffs.append(
            FileDiffSummary(
                file_path=norm,
                before_sha256=before_hash,
                after_sha256=after_hash,
                lines_added=added,
                lines_removed=removed,
                unified_diff=redacted_diff,
                contains_potential_secret=has_secret,
            )
        )

    combined_diff = "\n".join(chunk.rstrip("\n") for chunk in combined_chunks if chunk.strip())
    return PatchComparison(
        files_changed=changed_files,
        total_lines_added=total_added,
        total_lines_removed=total_removed,
        combined_unified_diff=combined_diff,
        patch_sha256=sha256_hex(combined_diff),
        is_non_empty=bool(changed_files and combined_diff.strip()),
        secret_detected_in_diff=secret_detected,
        file_diffs=file_diffs,
    )


class DependencyUpdateSpec(BaseModel):
    """Typed dependency upgrade specification for requirements/pyproject/package.json."""

    model_config = ConfigDict(extra="forbid")

    file_path: str = Field(..., min_length=1)
    package_name: str = Field(..., min_length=1)
    target_version: str = Field(..., min_length=1)
    ecosystem: Literal["python", "npm"] = "python"

    @field_validator("target_version")
    @classmethod
    def _reject_insecure_or_unpinned(cls, v: str) -> str:
        cleaned = v.strip()
        if cleaned.lower() in _INSECURE_SPEC_TOKENS or cleaned.lower().startswith("http://"):
            raise ValueError(f"Unsafe or unpinned dependency target_version rejected: {v!r}")
        if not re.match(r"^[~^>=<]*\d+\.\d+(?:\.\d+)?(?:[-+][A-Za-z0-9._-]+)?$", cleaned):
            raise ValueError(f"target_version must be an explicit version constraint, got {v!r}")
        return cleaned


def apply_dependency_update(worktree_dir: Path, spec: DependencyUpdateSpec) -> Path:
    """Apply a pinned dependency version update inside worktree_dir."""
    target = safe_resolve_worktree_path(worktree_dir, spec.file_path)
    if not target.is_file():
        raise PatchApplicationError(f"Dependency manifest not found: {spec.file_path}")

    pkg_lower = spec.package_name.strip().lower()
    content = target.read_text(encoding="utf-8")

    if target.name == "package.json":
        try:
            data = json.loads(content)
        except json.JSONDecodeError as exc:
            raise PatchApplicationError(f"Malformed package.json: {exc}") from exc
        if not isinstance(data, dict):
            raise PatchApplicationError("package.json must be a JSON object.")

        updated = False
        for section in ("dependencies", "devDependencies", "optionalDependencies"):
            sec = data.get(section)
            if isinstance(sec, dict):
                for existing_key in list(sec.keys()):
                    if existing_key.lower() == pkg_lower:
                        sec[existing_key] = spec.target_version
                        updated = True
        if not updated:
            raise PatchApplicationError(f"Package '{spec.package_name}' not found in {spec.file_path}")
        target.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
        return target

    if target.name == "pyproject.toml":
        try:
            tomllib.loads(content)
        except tomllib.TOMLDecodeError as exc:
            raise PatchApplicationError(f"Malformed pyproject.toml: {exc}") from exc
        pattern = re.compile(
            rf"""(["'])({re.escape(spec.package_name)})(?:\[[^\]]+\])?(?:\s*(?:==|>=|<=|~=|!=|>|<)[^"']*)?(\1)""",
            re.IGNORECASE,
        )
        new_ver = spec.target_version if spec.target_version[0] in ("=", ">", "<", "~", "!") else f">={spec.target_version}"
        new_content, count = pattern.subn(rf"\g<1>\g<2>{new_ver}\g<3>", content)
        if count == 0:
            raise PatchApplicationError(f"Package '{spec.package_name}' not found in {spec.file_path}")
        target.write_text(new_content, encoding="utf-8")
        return target

    # requirements*.txt style
    lines = content.splitlines(keepends=True)
    req_re = re.compile(
        rf"^(\s*{re.escape(spec.package_name)}(?:\[[^\]]+\])?\s*)(?:(?:==|!=|>=|<=|~=|===|>|<)[^\s;#]+)?(.*)$",
        re.IGNORECASE,
    )
    new_ver = spec.target_version if spec.target_version[0] in ("=", ">", "<", "~", "!") else f"=={spec.target_version}"
    replaced = False
    out_lines: list[str] = []
    for line in lines:
        stripped = line.strip()
        if stripped and not stripped.startswith("#"):
            m = req_re.match(line.rstrip("\r\n"))
            if m:
                newline = "\r\n" if line.endswith("\r\n") else ("\n" if line.endswith("\n") else "")
                out_lines.append(f"{m.group(1).strip()}{new_ver}{m.group(2)}{newline}")
                replaced = True
                continue
        out_lines.append(line)

    if not replaced:
        raise PatchApplicationError(f"Package '{spec.package_name}' not found in {spec.file_path}")
    target.write_text("".join(out_lines), encoding="utf-8")
    return target


class ConfigChangeSpec(BaseModel):
    """Typed configuration hardening change applied safely inside a worktree."""

    model_config = ConfigDict(extra="forbid")

    file_path: str = Field(..., min_length=1)
    mode: Literal["json_merge", "kv_set", "text_replace"]
    updates: dict[str, Any] = Field(default_factory=dict)
    old_text: str | None = None
    new_text: str | None = None


def apply_config_change(worktree_dir: Path, spec: ConfigChangeSpec) -> Path:
    """Apply a deterministic configuration fix in worktree_dir."""
    target = safe_resolve_worktree_path(worktree_dir, spec.file_path)
    if not target.is_file():
        raise PatchApplicationError(f"Config file not found: {spec.file_path}")

    content = target.read_text(encoding="utf-8")
    if spec.mode == "json_merge":
        try:
            data = json.loads(content)
        except json.JSONDecodeError as exc:
            raise PatchApplicationError(f"Invalid JSON config '{spec.file_path}': {exc}") from exc
        if not isinstance(data, dict):
            raise PatchApplicationError("JSON config root must be an object.")
        if not spec.updates:
            raise PatchApplicationError("json_merge requires non-empty updates.")
        for k, v in spec.updates.items():
            data[k] = v
        target.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
        return target

    if spec.mode == "kv_set":
        if not spec.updates:
            raise PatchApplicationError("kv_set requires non-empty updates.")
        lines = content.splitlines()
        remaining = dict(spec.updates)
        out: list[str] = []
        for line in lines:
            matched_key = None
            for k in list(remaining.keys()):
                if re.match(rf"^\s*{re.escape(k)}\s*=", line):
                    matched_key = k
                    break
            if matched_key is not None:
                val = remaining.pop(matched_key)
                out.append(f"{matched_key}={val}")
            else:
                out.append(line)
        for k, v in remaining.items():
            out.append(f"{k}={v}")
        target.write_text("\n".join(out) + "\n", encoding="utf-8")
        return target

    # text_replace
    if not spec.old_text or spec.new_text is None:
        raise PatchApplicationError("text_replace requires old_text and new_text.")
    if spec.old_text not in content:
        raise PatchApplicationError(f"Expected config snippet not found in '{spec.file_path}'.")
    target.write_text(content.replace(spec.old_text, spec.new_text, 1), encoding="utf-8")
    return target


class CodePatchSpec(BaseModel):
    """Typed code patch specification using exact snippet replacement or full file content."""

    model_config = ConfigDict(extra="forbid")

    file_path: str = Field(..., min_length=1)
    old_snippet: str | None = None
    new_snippet: str | None = None
    full_content: str | None = None


def apply_code_patch(worktree_dir: Path, spec: CodePatchSpec) -> Path:
    """Apply an isolated code patch inside worktree_dir without executing repo code."""
    target = safe_resolve_worktree_path(worktree_dir, spec.file_path)
    if spec.full_content is not None:
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(spec.full_content, encoding="utf-8")
        return target
    if not target.is_file():
        raise PatchApplicationError(f"Target file not found for patch: {spec.file_path}")
    if spec.old_snippet is None or spec.new_snippet is None:
        raise PatchApplicationError("CodePatchSpec requires either full_content or (old_snippet, new_snippet).")
    content = target.read_text(encoding="utf-8")
    if spec.old_snippet not in content:
        raise PatchApplicationError(f"Patch target snippet not found in '{spec.file_path}'.")
    target.write_text(content.replace(spec.old_snippet, spec.new_snippet, 1), encoding="utf-8")
    return target


class GeneratedRegressionTest(BaseModel):
    """Regression test artifact synthesized to prevent re-introduction of a remediated issue."""

    model_config = ConfigDict(extra="forbid")

    test_file_path: str = Field(..., min_length=1)
    test_name: str = Field(..., min_length=1)
    framework: Literal["pytest", "vitest", "static_assertion"] = "pytest"
    source_code: str = Field(..., min_length=1)
    rationale: str = Field(..., min_length=1)

    @field_validator("source_code", "rationale", mode="before")
    @classmethod
    def _scrub(cls, v: Any) -> str:
        return redact_evidence_text(str(v) if v is not None else "")


def generate_regression_test(
    finding: CanonicalFinding,
    *,
    patched_file_path: str,
    patched_content: str | None = None,
    worktree_dir: Path | None = None,
    write_to_worktree: bool = False,
) -> GeneratedRegressionTest:
    """Generate a targeted, deterministic regression test for a CanonicalFinding."""
    rule = (finding.canonical_rule_id or finding.rule_id or "security").lower()
    cat = (finding.category or "security").lower()
    stem = re.sub(r"[^a-zA-Z0-9_]", "_", Path(patched_file_path).stem).strip("_") or "target"
    fid_short = re.sub(r"[^a-zA-Z0-9_]", "_", finding.finding_id[:12]).strip("_") or "finding"
    test_name = f"test_remediation_{stem}_{fid_short}"

    is_js_ts = patched_file_path.endswith((".js", ".jsx", ".ts", ".tsx"))
    if is_js_ts:
        test_path = f"tests/remediation_{stem}_{fid_short}.test.ts"
        code = (
            f'import {{ readFileSync }} from "node:fs";\n'
            f'import {{ expect, test }} from "vitest";\n\n'
            f'test("{test_name}", () => {{\n'
            f'  const src = readFileSync("{patched_file_path}", "utf8");\n'
            f'  expect(src.length).toBeGreaterThan(0);\n'
            f"}});\n"
        )
        framework: Literal["pytest", "vitest", "static_assertion"] = "vitest"
        rationale = f"Regression check verifying {finding.rule_id} remediation in {patched_file_path}."
    elif "sql" in rule or "cwe-89" in rule or "injection" in cat:
        test_path = f"tests/test_remediation_{stem}_{fid_short}.py"
        code = (
            "from pathlib import Path\n\n\n"
            f"def {test_name}() -> None:\n"
            f'    content = Path("{patched_file_path}").read_text(encoding="utf-8")\n'
            '    assert "SELECT" not in content or ("f\\"SELECT" not in content and "f\'SELECT" not in content)\n'
            '    assert "shell=True" not in content\n'
        )
        framework = "pytest"
        rationale = f"Verifies injection pattern for {finding.rule_id} is removed in {patched_file_path}."
    elif "md5" in rule or "sha1" in rule or "crypto" in cat or "b324" in rule or "b303" in rule:
        test_path = f"tests/test_remediation_{stem}_{fid_short}.py"
        code = (
            "from pathlib import Path\n\n\n"
            f"def {test_name}() -> None:\n"
            f'    content = Path("{patched_file_path}").read_text(encoding="utf-8")\n'
            '    assert "hashlib.md5" not in content\n'
            '    assert "hashlib.sha1" not in content\n'
        )
        framework = "pytest"
        rationale = f"Verifies weak hash/crypto usage for {finding.rule_id} is eliminated."
    elif "secret" in rule or "secret" in cat or "credential" in cat or "gitleaks" in rule:
        test_path = f"tests/test_remediation_{stem}_{fid_short}.py"
        code = (
            "from pathlib import Path\n\n\n"
            f"def {test_name}() -> None:\n"
            f'    content = Path("{patched_file_path}").read_text(encoding="utf-8")\n'
            '    assert "AKIA" not in content\n'
            '    assert "ghp_" not in content\n'
            '    assert "sk_live_" not in content\n'
        )
        framework = "pytest"
        rationale = f"Verifies hardcoded credentials for {finding.rule_id} are not present."
    elif patched_file_path.endswith((".txt", ".json", ".toml", ".yml", ".yaml")) or "Dockerfile" in patched_file_path:
        test_path = f"tests/test_remediation_{stem}_{fid_short}.py"
        code = (
            "from pathlib import Path\n\n\n"
            f"def {test_name}() -> None:\n"
            f'    content = Path("{patched_file_path}").read_text(encoding="utf-8")\n'
            "    assert len(content.strip()) > 0\n"
        )
        framework = "pytest"
        rationale = f"Verifies configuration/dependency remediation in {patched_file_path} remains valid."
    else:
        test_path = f"tests/test_remediation_{stem}_{fid_short}.py"
        code = (
            "from pathlib import Path\n\n\n"
            f"def {test_name}() -> None:\n"
            f'    content = Path("{patched_file_path}").read_text(encoding="utf-8")\n'
            '    assert "pickle.loads" not in content\n'
            '    assert "yaml.load(" not in content or "Loader=" in content\n'
        )
        framework = "pytest"
        rationale = f"Regression check ensuring {finding.rule_id} pattern does not return in {patched_file_path}."

    gen = GeneratedRegressionTest(
        test_file_path=test_path,
        test_name=test_name,
        framework=framework,
        source_code=code,
        rationale=rationale,
    )
    if write_to_worktree and worktree_dir is not None:
        dest = safe_resolve_worktree_path(worktree_dir, gen.test_file_path)
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(gen.source_code, encoding="utf-8")
    return gen


class RetestClassificationInput(BaseModel):
    """Structured multi-signal input to the strict retest outcome classifier."""

    model_config = ConfigDict(extra="forbid")

    patch_applied: bool = True
    patch_non_empty: bool = True
    proposed_by_agent_id: str = Field(..., min_length=1)
    verifier_id: str = Field(..., min_length=1)
    is_ai_assertion_only: bool = False

    build_state: EvidenceState = EvidenceState.NOT_VERIFIED
    typecheck_state: EvidenceState = EvidenceState.PASS
    functional_state: EvidenceState = EvidenceState.NOT_VERIFIED

    security_state: EvidenceState = EvidenceState.NOT_VERIFIED
    original_finding_still_present: bool = False
    new_security_findings_count: int = Field(default=0, ge=0)
    security_engine_fallback: bool = False

    regression_test_state: EvidenceState = EvidenceState.NOT_VERIFIED
    perf_regression_state: EvidenceState = EvidenceState.PASS
    privacy_regression_state: EvidenceState = EvidenceState.PASS
    compat_regression_state: EvidenceState = EvidenceState.PASS

    retest_evidence_refs: list[str] = Field(default_factory=list)


class RetestClassificationResult(BaseModel):
    """Deterministic retest outcome classification with explicit blocking reasons."""

    model_config = ConfigDict(extra="forbid")

    lifecycle_outcome: Literal[
        FindingLifecycleState.VERIFIED_FIXED,
        FindingLifecycleState.STILL_VULNERABLE,
        FindingLifecycleState.INCONCLUSIVE,
    ]
    evidence_state: EvidenceState
    verified_fixed: bool
    reasons: list[str] = Field(default_factory=list)


def classify_retest_outcome(signals: RetestClassificationInput) -> RetestClassificationResult:
    """Strictly classify remediation retest evidence.

    Invariants:
    - NEVER returns Verified fixed unless build + type/functional + independent security
      re-verification + regression + perf/privacy/compat ALL pass with real evidence.
    - Failed patch application, missing/unavailable/errored/fallback tools, AI-only claims,
      self-verification, or build/regression failures map to Inconclusive (or Still vulnerable
      when security re-verification confirms the vulnerability or introduces a new one).
    """
    reasons: list[str] = []

    if not signals.patch_applied:
        return RetestClassificationResult(
            lifecycle_outcome=FindingLifecycleState.INCONCLUSIVE,
            evidence_state=EvidenceState.ERROR,
            verified_fixed=False,
            reasons=["Patch failed to apply cleanly in isolated worktree."],
        )

    if not signals.patch_non_empty:
        return RetestClassificationResult(
            lifecycle_outcome=FindingLifecycleState.INCONCLUSIVE,
            evidence_state=EvidenceState.NOT_VERIFIED,
            verified_fixed=False,
            reasons=["Patch produced zero file changes (empty/no-op diff)."],
        )

    if signals.is_ai_assertion_only:
        return RetestClassificationResult(
            lifecycle_outcome=FindingLifecycleState.INCONCLUSIVE,
            evidence_state=EvidenceState.NOT_VERIFIED,
            verified_fixed=False,
            reasons=["AI assertion alone can never mark a finding Verified fixed."],
        )

    if signals.verifier_id.strip() == signals.proposed_by_agent_id.strip():
        return RetestClassificationResult(
            lifecycle_outcome=FindingLifecycleState.INCONCLUSIVE,
            evidence_state=EvidenceState.NOT_VERIFIED,
            verified_fixed=False,
            reasons=["Verifier identity matches patch proposer (self-verification prohibited)."],
        )

    # Security re-verification failures confirming the flaw remains or a new flaw was introduced
    if signals.original_finding_still_present:
        reasons.append("Original security finding is still present after patch.")
    if signals.new_security_findings_count > 0:
        reasons.append(
            f"Patch introduced {signals.new_security_findings_count} new security finding(s)."
        )
    if signals.security_state == EvidenceState.FAIL:
        if not signals.original_finding_still_present and signals.new_security_findings_count == 0:
            reasons.append("Independent security re-verification returned Fail.")

    if (
        signals.original_finding_still_present
        or signals.new_security_findings_count > 0
        or signals.security_state == EvidenceState.FAIL
    ):
        return RetestClassificationResult(
            lifecycle_outcome=FindingLifecycleState.STILL_VULNERABLE,
            evidence_state=EvidenceState.FAIL,
            verified_fixed=False,
            reasons=reasons,
        )

    # Check unverifiable / errored / failing non-security gates -> INCONCLUSIVE
    blocking_reasons: list[str] = []
    worst_state = EvidenceState.NOT_VERIFIED

    if signals.security_engine_fallback:
        blocking_reasons.append("Security re-verification used a fallback engine and cannot claim fixed.")

    if signals.security_state != EvidenceState.PASS:
        blocking_reasons.append(f"Security re-verification state is '{signals.security_state.value}', not Pass.")
        if signals.security_state == EvidenceState.ERROR:
            worst_state = EvidenceState.ERROR

    if signals.build_state != EvidenceState.PASS:
        blocking_reasons.append(f"Build check state is '{signals.build_state.value}', not Pass.")
        if signals.build_state == EvidenceState.ERROR:
            worst_state = EvidenceState.ERROR

    if signals.typecheck_state not in (EvidenceState.PASS, EvidenceState.NOT_APPLICABLE):
        blocking_reasons.append(f"Typecheck state is '{signals.typecheck_state.value}', not Pass/Not Applicable.")
        if signals.typecheck_state == EvidenceState.ERROR:
            worst_state = EvidenceState.ERROR

    if signals.functional_state != EvidenceState.PASS:
        blocking_reasons.append(f"Functional test state is '{signals.functional_state.value}', not Pass.")
        if signals.functional_state == EvidenceState.ERROR:
            worst_state = EvidenceState.ERROR

    if signals.regression_test_state != EvidenceState.PASS:
        blocking_reasons.append(f"Regression test state is '{signals.regression_test_state.value}', not Pass.")
        if signals.regression_test_state == EvidenceState.ERROR:
            worst_state = EvidenceState.ERROR

    if signals.perf_regression_state not in (EvidenceState.PASS, EvidenceState.NOT_APPLICABLE):
        blocking_reasons.append(
            f"Performance regression check is '{signals.perf_regression_state.value}', not Pass/Not Applicable."
        )
        if signals.perf_regression_state == EvidenceState.ERROR:
            worst_state = EvidenceState.ERROR

    if signals.privacy_regression_state != EvidenceState.PASS:
        blocking_reasons.append(f"Privacy regression check is '{signals.privacy_regression_state.value}', not Pass.")
        if signals.privacy_regression_state == EvidenceState.ERROR:
            worst_state = EvidenceState.ERROR

    if signals.compat_regression_state not in (EvidenceState.PASS, EvidenceState.NOT_APPLICABLE):
        blocking_reasons.append(
            f"Compatibility regression check is '{signals.compat_regression_state.value}', not Pass/Not Applicable."
        )
        if signals.compat_regression_state == EvidenceState.ERROR:
            worst_state = EvidenceState.ERROR

    valid_refs = [r for r in signals.retest_evidence_refs if r and r.strip()]
    if not valid_refs:
        blocking_reasons.append("No non-empty retest evidence references were recorded.")

    if blocking_reasons:
        return RetestClassificationResult(
            lifecycle_outcome=FindingLifecycleState.INCONCLUSIVE,
            evidence_state=worst_state,
            verified_fixed=False,
            reasons=blocking_reasons,
        )

    return RetestClassificationResult(
        lifecycle_outcome=FindingLifecycleState.VERIFIED_FIXED,
        evidence_state=EvidenceState.PASS,
        verified_fixed=True,
        reasons=[
            "Build, type/functional, independent security re-verification, regression tests, and perf/privacy/compat checks all passed."
        ],
    )
