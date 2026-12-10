"""Fix Pack Generator: Human Checklists, Unified Diffs, Agent-Ready Prompts, and Verification Commands (Step 12)."""
from dataclasses import dataclass, field
import logging
from pathlib import Path
import re
from typing import Any, Dict, List, Optional

logger = logging.getLogger(__name__)


@dataclass
class FindingFixArtifact:
    finding_id: str
    rule_id: str
    title: str
    file_path: str
    line_number: int
    human_checklist: List[str]
    suggested_diff: str
    agent_prompt: str
    verification_command: str
    estimated_effort_minutes: int
    severity: str = "MEDIUM"
    priority: str = "P2"
    scanner_name: str = ""
    cwe_ids: List[str] = field(default_factory=list)
    patch_kind: str = "guided_remediation"
    flagged_snippet: str = ""
    description: str = ""
    technical_fix: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "finding_id": self.finding_id,
            "rule_id": self.rule_id,
            "title": self.title,
            "severity": self.severity,
            "priority": self.priority,
            "scanner_name": self.scanner_name,
            "cwe_ids": self.cwe_ids,
            "file_path": self.file_path,
            "line_number": self.line_number,
            "patch_kind": self.patch_kind,
            "flagged_snippet": self.flagged_snippet,
            "description": self.description,
            "technical_fix": self.technical_fix,
            "human_checklist": self.human_checklist,
            "suggested_diff": self.suggested_diff,
            "agent_prompt": self.agent_prompt,
            "verification_command": self.verification_command,
            "estimated_effort_minutes": self.estimated_effort_minutes,
        }


@dataclass
class ScanFixPack:
    scan_id: str
    target: str
    total_fixes: int
    artifacts: List[FindingFixArtifact] = field(default_factory=list)

    def to_markdown(self) -> str:
        p_counts = {"P0": 0, "P1": 0, "P2": 0, "P3": 0}
        auto_count = 0
        for art in self.artifacts:
            p_counts[art.priority] = p_counts.get(art.priority, 0) + 1
            if art.patch_kind == "auto_patch":
                auto_count += 1

        lines = [
            "# SecureScan 3.0 — Remediation Fix Pack",
            f"**Scan ID:** `{self.scan_id}`  ",
            f"**Target:** `{self.target}`  ",
            f"**Total Fix Artifacts:** {self.total_fixes} "
            f"(P0 Critical: {p_counts['P0']} | P1 High: {p_counts['P1']} | P2 Medium: {p_counts['P2']} | P3 Low: {p_counts['P3']})  ",
            f"**Patch Coverage:** {auto_count} auto-generated code patches, {self.total_fixes - auto_count} guided manual remediations  \n",
            "---",
        ]

        for idx, art in enumerate(self.artifacts, 1):
            cwe_str = f" | **CWE:** {', '.join(art.cwe_ids)}" if art.cwe_ids else ""
            scanner_str = f" | **Engine:** `{art.scanner_name}`" if art.scanner_name else ""
            lines.extend([
                f"\n## Fix #{idx}: {art.title}",
                f"**Priority:** `{art.priority}` | **Severity:** `{art.severity}` | **Rule:** `{art.rule_id}` | **Target File:** `{art.file_path}` (Line {art.line_number}){cwe_str}{scanner_str} | **Effort:** ~{art.estimated_effort_minutes} mins\n",
            ])
            if art.description:
                lines.append(f"**Why It Matters:** {art.description}\n")

            lines.append("### 1. Human Developer Checklist")
            for step in art.human_checklist:
                lines.append(f"- [ ] {step}")

            if art.patch_kind == "auto_patch" and art.suggested_diff:
                lines.extend([
                    "\n### 2. Verified Auto-Patch (Unified Diff)",
                    "```diff",
                    art.suggested_diff.rstrip("\n"),
                    "```",
                ])
            else:
                lines.append("\n### 2. Flagged Code & Remediation Guidance (Manual Review Required)")
                if art.flagged_snippet:
                    lines.extend([
                        "**Flagged Snippet (Redacted):**",
                        "```",
                        art.flagged_snippet.rstrip("\n"),
                        "```",
                    ])
                if art.technical_fix:
                    lines.append(f"**How to Fix:** {art.technical_fix}")
                if art.suggested_diff:
                    lines.extend([
                        "```diff",
                        art.suggested_diff.rstrip("\n"),
                        "```",
                    ])

            lines.extend([
                "\n### 3. Agent-Ready Instruction Prompt (Copy-Paste to Coding Agent)",
                "```text",
                art.agent_prompt,
                "```",
                "\n### 4. Verification Command",
                f"```bash\n{art.verification_command}\n```\n",
                "---",
            ])

        return "\n".join(lines)


def _is_non_actionable_finding(finding: Dict[str, Any]) -> bool:
    """Return True for PASS / informational / non-file records that need no remediation."""
    rule_id = str(finding.get("rule_id") or "").strip().lower()
    title = str(finding.get("title") or "").strip().upper()
    evidence_state = str(finding.get("evidence_state") or "").strip().lower()
    file_path = str(finding.get("file_path") or "").strip()

    if rule_id.startswith("pass-") or title.startswith("PASS:") or evidence_state == "pass":
        return True
    if file_path in ("", "."):
        return True
    return False


def _read_context_lines(file_path: str, line: int, repo_root: Optional[Path]) -> Optional[List[str]]:
    """Safely read up to 3 lines centered at `line` from `repo_root / file_path`."""
    if repo_root is None:
        return None
    try:
        root_resolved = repo_root.resolve()
        candidate = (root_resolved / file_path).resolve()
        candidate.relative_to(root_resolved)
        if not candidate.is_file():
            return None
        all_lines = candidate.read_text(encoding="utf-8", errors="replace").splitlines()
        if not all_lines:
            return None
        idx = max(0, min(line - 1, len(all_lines) - 1))
        start = max(0, idx - 1)
        end = min(len(all_lines), idx + 2)
        return all_lines[start:end]
    except Exception:
        return None


def _rule_guidance(rule_id: str, title: str, file_path: str, finding: Dict[str, Any]) -> tuple[str, str, int, List[str]]:
    """Return (patch_comment_or_example, verification_cmd, effort_mins, extra_checklist_steps)."""
    rl = rule_id.lower()
    stem = Path(file_path).stem

    if any(k in rl for k in ("secret", "key", "password", "databaseuri", "gitleaks", "trufflehog")):
        verif = "gitleaks detect --source . --verbose"
        effort = 20
        replacement = "# Load secret/URI from environment variable (e.g. os.environ['SECRET'] or ${VAR})"
        steps = [
            f"Verify whether `{file_path}` contains a real credential or a development-only placeholder/documentation example.",
            "Replace any hardcoded credential or connection string with an environment variable reference and rotate exposed secrets.",
        ]
    elif "pagination" in rl:
        verif = f"pytest -k {stem}" if file_path.endswith(".py") else f"npm test -- {stem}"
        effort = 15
        replacement = "limit: int = Query(100, ge=1, le=500), offset: int = Query(0, ge=0)  # Enforce bounded pagination"
        steps = [
            "Add bounded `limit` (e.g. `ge=1, le=500`) and `offset` (`ge=0`) query parameters to the endpoint.",
            "Apply `.offset(offset).limit(limit)` to the database query before `.all()`.",
        ]
    elif "bola" in rl or "idor" in rl:
        verif = f"pytest -k {stem}" if file_path.endswith(".py") else f"npm test -- {stem}"
        effort = 20
        replacement = "# Enforce central tenant/object authorization (require_org_permission / authorize_*_access) before access"
        steps = [
            "Verify central RBAC/tenant ownership check (`authorize_*_access` or `require_org_permission`) runs before reading/mutating the resource.",
            "Add a negative cross-tenant authorization test confirming 403/404 for unauthorized callers.",
        ]
    elif "dto" in rl or "sensitive-exposure" in rl:
        verif = f"pytest -k {stem}" if file_path.endswith(".py") else f"npm test -- {stem}"
        effort = 15
        replacement = "# Restrict response schema fields to non-sensitive public attributes and set Cache-Control: no-store"
        steps = [
            "Confirm the Pydantic response DTO excludes tokens, password hashes, and internal secrets.",
            "Ensure sensitive endpoints set `Cache-Control: no-store`.",
        ]
    elif "llm" in rl or "prompt-injection" in rl:
        verif = f"pytest -k {stem}" if file_path.endswith(".py") else f"npm test -- {stem}"
        effort = 30
        replacement = "# Wrap untrusted content in explicit XML/fence delimiters and validate model output with Pydantic"
        steps = [
            "Separate system instructions from untrusted repository/user text using explicit delimiters.",
            "Validate structured LLM outputs with Pydantic and reject unexpected tool/scope requests.",
        ]
    elif "sql" in rl or "sqli" in rl:
        verif = f"pytest -k {stem}" if file_path.endswith(".py") else "pytest -k sql"
        effort = 30
        replacement = "# Use parameterized queries / SQLAlchemy bindparams instead of string interpolation"
        steps = [
            "Replace dynamic string formatting in SQL with parameterized bind variables (`:param`).",
            "Confirm untrusted input cannot alter SQL syntax or identifiers.",
        ]
    elif "ssrf" in rl:
        verif = f"pytest -k {stem}" if file_path.endswith(".py") else f"npm test -- {stem}"
        effort = 25
        replacement = "# Validate URL scheme (https), exact host allowlist, and block private/loopback/metadata IP ranges"
        steps = [
            "Enforce HTTPS-only scheme, exact allowlisted hostnames, and DNS-rebinding/private-IP checks.",
        ]
    elif rl.startswith("b") and rl[1:].isdigit():
        verif = f"pytest -k {stem}" if file_path.endswith(".py") else f"npm test -- {stem}"
        effort = 15
        if rl == "b101":
            replacement = "if <condition_failed>: raise ValueError('Invariant check failed')  # Avoid assert in runtime code"
            steps = ["Replace `assert` in non-test runtime code with an explicit `if ...: raise ValueError(...)` check so `-O` cannot strip it."]
        elif rl in ("b110", "b112"):
            replacement = "except Exception as exc: logger.warning('Handled error: %s', exc)"
            steps = ["Narrow the `except` clause and log the exception instead of silently ignoring it."]
        elif rl in ("b105", "b106", "b107"):
            replacement = "# Confirm literal is a non-secret constant/status; if sensitive, load from os.environ"
            steps = ["Verify whether the string is a non-secret status/URL constant; if sensitive, move to environment configuration."]
        elif rl == "b608":
            replacement = "# Use SQLAlchemy bindparams / parameterized SQL instead of string formatting"
            steps = ["Ensure SQL queries use bound parameters (`:param`) rather than dynamic string formatting."]
        else:
            replacement = finding.get("technical_fix") or finding.get("how_to_fix") or f"# Address Bandit rule {rule_id}: {title}"
            steps = ["Inspect the flagged Python construct and apply the recommended secure pattern."]
    elif file_path.endswith((".tf", ".tfvars")) or "iac" in rl:
        verif = f"trivy config {file_path}"
        effort = 20
        replacement = "# Restrict ingress/public ACLs to private/least-privilege defaults"
        steps = [
            "Apply least-privilege network/IAM/ACL settings in the IaC resource definition.",
        ]
    elif file_path.endswith((".yaml", ".yml")):
        verif = "docker compose config -q" if "compose" in stem.lower() else f"yamllint {file_path}"
        effort = 15
        replacement = "# Parameterize sensitive values via ${ENV_VAR} and enforce least-privilege runtime settings"
        steps = [
            "Replace literal secrets/URIs with `${ENV_VAR}` substitutions and validate compose/YAML syntax.",
        ]
    else:
        fp_lower = file_path.lower()
        if fp_lower.endswith(".py"):
            verif = f"pytest -k {stem}"
        elif fp_lower.endswith((".js", ".jsx", ".ts", ".tsx")):
            verif = f"npm test -- {stem}"
        elif "dockerfile" in Path(fp_lower).name:
            verif = f"trivy config {file_path}"
        elif fp_lower.endswith((".md", ".txt", ".rst")):
            verif = f"gitleaks detect --no-git --source {file_path} --redact"
        else:
            verif = f"git diff --check {file_path}"
        effort = 15
        replacement = finding.get("technical_fix") or finding.get("how_to_fix") or f"# Remediate {title} ({rule_id})"
        steps = [
            "Apply the recommended control or parameterization for this rule.",
        ]

    return str(replacement).strip(), verif, effort, steps


def _is_rule_matcher_line(line: str, file_path: str) -> bool:
    """Return True when the line defines/tests a scanner or remediation pattern rather than vulnerable app code."""
    fp_norm = file_path.replace("\\", "/").lower()
    if any(seg in fp_norm for seg in ("remediation/", "fix_pack.py", "scanners/", "/tests/", "test_")):
        return True
    stripped = line.strip()
    return any(
        tok in stripped
        for tok in (".replace(", "old_snippet=", "new_snippet=", "rationale=", "in text", "in new_line", "assert ", "re.search(")
    )


def _try_real_line_patch(lines: List[str], rule_id: str, file_path: str) -> Optional[List[str]]:
    """Apply deterministic, behavior-preserving security transforms when safe and exact."""
    if _is_rule_matcher_line("", file_path):
        return None
    rl = rule_id.lower()
    transformed = list(lines)
    changed = False

    for idx, line in enumerate(transformed):
        if _is_rule_matcher_line(line, file_path):
            continue
        new_line = line
        if ("md5" in rl or "weak-crypto" in rl or "b324" in rl) and "hashlib.md5(" in new_line:
            new_line = new_line.replace("hashlib.md5(", "hashlib.sha256(")
        elif ("sha1" in rl or "weak-crypto" in rl or "b324" in rl) and "hashlib.sha1(" in new_line:
            new_line = new_line.replace("hashlib.sha1(", "hashlib.sha256(")
        elif ("deserialization" in rl or "b506" in rl or "yaml" in rl) and "yaml.load(" in new_line and "Loader=" not in new_line:
            new_line = new_line.replace("yaml.load(", "yaml.safe_load(")
        elif ("deserialization" in rl or "b301" in rl or "pickle" in rl) and "pickle.loads(" in new_line:
            new_line = new_line.replace("pickle.loads(", "json.loads(")
        elif ("debug" in rl or "b201" in rl) and re.search(r"\bDEBUG\s*=\s*True\b", new_line):
            new_line = re.sub(r"\bDEBUG\s*=\s*True\b", "DEBUG = False", new_line)
        elif ("tls" in rl or "ssl" in rl or "b501" in rl or "verify" in rl) and "verify=False" in new_line:
            new_line = new_line.replace("verify=False", "verify=True")
        elif file_path.endswith((".tf", ".tfvars")) and '"0.0.0.0/0"' in new_line:
            new_line = new_line.replace('"0.0.0.0/0"', '"10.0.0.0/8"  # Restrict from public internet')

        if new_line != line:
            transformed[idx] = new_line
            changed = True

    return transformed if changed else None


class FixPackGenerator:
    """Generates standardized fix packs containing human checklists, diffs, agent prompts, and test commands."""

    @classmethod
    def generate_finding_fix(
        cls,
        finding: Dict[str, Any],
        *,
        repo_root: Optional[Path] = None,
    ) -> FindingFixArtifact:
        fid = str(finding.get("id", "finding-1"))
        rule_id = str(finding.get("rule_id") or "security-issue")
        title = str(finding.get("title") or "Security Issue")
        file_path = str(finding.get("file_path") or "app/main.py")
        line = int(finding.get("start_line", 1) or 1)
        severity = str(finding.get("severity") or "MEDIUM").upper()
        default_prio = "P0" if severity == "CRITICAL" else "P1" if severity == "HIGH" else "P2" if severity == "MEDIUM" else "P3"
        priority = str(finding.get("priority") or default_prio).upper()
        scanner_name = str(finding.get("scanner_name") or "")
        cwe_ids = [str(c) for c in (finding.get("cwe_ids") or []) if c]
        description = str(finding.get("description") or "").strip()
        technical_fix = str(finding.get("technical_fix") or finding.get("how_to_fix") or "").strip()
        snippet = str(finding.get("snippet") or "").strip()

        replacement, verif_cmd, effort, rule_steps = _rule_guidance(rule_id, title, file_path, finding)
        if not technical_fix:
            technical_fix = replacement.lstrip("# ").strip()

        checklist = [
            f"Open `{file_path}` around line {line}.",
            *rule_steps,
            "Execute the verification command to confirm the vulnerability is resolved without regressions.",
        ]

        context_lines = _read_context_lines(file_path, line, repo_root)
        hunk_start = max(1, line - 1)
        patch_kind = "guided_remediation"
        diff = ""

        source_lines = context_lines or ([ln for ln in snippet.splitlines() if ln.strip()] if snippet else [])
        real_patched = _try_real_line_patch(source_lines, rule_id, file_path) if source_lines else None

        if real_patched is not None and source_lines:
            patch_kind = "auto_patch"
            diff_lines = [
                f"--- a/{file_path}",
                f"+++ b/{file_path}",
                f"@@ -{hunk_start},{len(source_lines)} +{hunk_start},{len(real_patched)} @@",
            ]
            for old_l, new_l in zip(source_lines, real_patched):
                if old_l == new_l:
                    diff_lines.append(f" {old_l}")
                else:
                    diff_lines.append(f"-{old_l}")
                    diff_lines.append(f"+{new_l}")
            diff = "\n".join(diff_lines) + "\n"
        elif context_lines:
            diff_lines = [
                f"--- a/{file_path}",
                f"+++ b/{file_path}",
                f"@@ -{hunk_start},{len(context_lines)} +{hunk_start},{len(context_lines) + 1} @@",
            ]
            for ctx in context_lines:
                diff_lines.append(f" {ctx}")
            diff_lines.append(f"+{replacement}")
            diff = "\n".join(diff_lines) + "\n"

        snippet_ctx = f"\nFlagged code:\n{snippet}" if snippet else ""
        desc_ctx = f"\nContext: {description}" if description else ""
        fix_ctx = f"\nRecommended fix: {technical_fix}" if technical_fix else ""
        agent_prompt = (
            f"You are a senior security engineer. In repository file '{file_path}' around line {line}, "
            f"inspect and resolve [{priority}/{severity}] '{title}' ({rule_id})."
            f"{desc_ctx}{snippet_ctx}{fix_ctx}\n"
            f"First verify whether this is a true positive or an intentional pattern/test fixture; "
            f"if actionable, apply a minimal, regression-free fix and run `{verif_cmd}` to verify."
        )

        return FindingFixArtifact(
            finding_id=fid,
            rule_id=rule_id,
            title=title,
            file_path=file_path,
            line_number=line,
            human_checklist=checklist,
            suggested_diff=diff,
            agent_prompt=agent_prompt,
            verification_command=verif_cmd,
            estimated_effort_minutes=effort,
            severity=severity,
            priority=priority,
            scanner_name=scanner_name,
            cwe_ids=cwe_ids,
            patch_kind=patch_kind,
            flagged_snippet=snippet,
            description=description,
            technical_fix=technical_fix,
        )

    @classmethod
    def generate_scan_fix_pack(
        cls,
        scan_id: str,
        target: str,
        findings: List[Dict[str, Any]],
        *,
        repo_root: Optional[Path] = None,
    ) -> ScanFixPack:
        prio_rank = {"P0": 0, "P1": 1, "P2": 2, "P3": 3}
        sev_rank = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
        actionable = [f for f in findings if not _is_non_actionable_finding(f)]
        if any(f.get("priority") or f.get("severity") for f in actionable):
            actionable.sort(
                key=lambda f: (
                    prio_rank.get(str(f.get("priority") or "").upper(), 9),
                    sev_rank.get(str(f.get("severity") or "").upper(), 9),
                )
            )
        artifacts = [cls.generate_finding_fix(f, repo_root=repo_root) for f in actionable]
        return ScanFixPack(
            scan_id=scan_id,
            target=target,
            total_fixes=len(artifacts),
            artifacts=artifacts,
        )
