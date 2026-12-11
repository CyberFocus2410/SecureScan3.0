"""Wave 1 core sandbox static CLI adapters and deterministic built-in security/DPDP analyzers."""
from __future__ import annotations

import json
import math
import re
from collections import Counter
from pathlib import Path
from typing import Any

from app.evidence.schemas import redact_evidence_text
from app.scanners.base import RawFinding
from app.scanners.extended_tools import (
    BuiltinAnalyzerBase,
    _CliScannerBase,
    _SEVERITY_MAP,
    _extract_json_blob,
    _find_k8s_manifests,
    _repo_rel,
    _strip_repo_prefix,
    _walk_repo_files,
)
from app.schemas.enums import Confidence, Severity


def _shannon_entropy(data: str) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    length = len(data)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


# ============================================================================
# PART A: DETERMINISTIC BUILT-IN PYTHON ANALYZERS (11 LIVE BUILT-IN ENGINES)
# ============================================================================


class SopsPlaintextValidatorAdapter(BuiltinAnalyzerBase):
    """#20 SOPS / Sealed Secrets Validator: flags committed plaintext secret files lacking encryption."""

    tool_name = "sops-validator"
    display_name = "SOPS / Plaintext Secret Validator"
    tier = "QUICK"
    category = "secrets"

    _SAFE_ENV_NAMES = {".env.example", ".env.sample", ".env.template", ".env.dist", ".env.defaults"}
    _SECRET_KEY_RE = re.compile(r"^\s*([A-Z0-9_]*(?:SECRET|PASSWORD|PASSWD|TOKEN|PRIVATE_KEY|API_KEY)[A-Z0-9_]*)\s*=\s*(.+)$")

    def is_applicable(self, worktree_dir: Path, context: dict[str, Any]) -> bool:
        return bool(_walk_repo_files(worktree_dir, context))

    def analyze(self, worktree_dir: Path, context: dict[str, Any]) -> list[RawFinding]:
        findings: list[RawFinding] = []
        for path in _walk_repo_files(worktree_dir, context):
            name_low = path.name.lower()
            rel = _repo_rel(path, worktree_dir)
            if name_low in self._SAFE_ENV_NAMES:
                continue
            if name_low == ".env" or (name_low.startswith(".env.") and not name_low.endswith(".enc")):
                try:
                    lines = path.read_text(encoding="utf-8", errors="ignore").splitlines()
                except Exception:
                    continue
                if any("sops" in ln.lower() or "ENC[AES256_GCM" in ln for ln in lines[:40]):
                    continue
                for idx, ln in enumerate(lines, start=1):
                    m = self._SECRET_KEY_RE.match(ln)
                    if m and m.group(2).strip() not in ("", '""', "''", "changeme", "placeholder"):
                        key_name = m.group(1)
                        findings.append(RawFinding(
                            rule_id="sops-validator.plaintext-env-secret",
                            title=f"Plaintext Secret `{key_name}` in Unencrypted `{path.name}`",
                            description=f"`{rel}` stores `{key_name}` in plaintext without SOPS or SealedSecrets encryption.",
                            category="secrets",
                            severity=Severity.HIGH,
                            confidence=Confidence.HIGH,
                            file_path=rel,
                            start_line=idx,
                            end_line=idx,
                            raw_snippet=f"{key_name}=[REDACTED:secret]",
                            cwe_ids=["CWE-312"],
                            owasp_refs=["A04:2025"],
                            technical_fix="Encrypt committed secret manifests with Mozilla SOPS (`sops -e`) or Bitnami SealedSecrets, and add `.env` to `.gitignore`.",
                            validation_steps="Confirm `.sops.yaml` exists and secret values carry `ENC[AES256_GCM,...]` envelopes.",
                        ))
                        break
            elif name_low in ("secrets.yaml", "secrets.yml", "secret.yaml", "secret.yml"):
                try:
                    head = path.read_text(encoding="utf-8", errors="ignore")[:3000]
                except Exception:
                    continue
                if "kind: Secret" in head and "sops:" not in head and "SealedSecret" not in head and "ENC[AES256_GCM" not in head:
                    findings.append(RawFinding(
                        rule_id="sops-validator.unencrypted-k8s-secret",
                        title=f"Unencrypted Kubernetes `Secret` Manifest (`{rel}`)",
                        description=f"Kubernetes `kind: Secret` manifest `{rel}` is stored without SOPS or SealedSecret encryption.",
                        category="secrets",
                        severity=Severity.HIGH,
                        confidence=Confidence.CONFIRMED,
                        file_path=rel,
                        start_line=1,
                        end_line=1,
                        raw_snippet="kind: Secret (missing sops / SealedSecret envelope)",
                        cwe_ids=["CWE-312"],
                        owasp_refs=["A04:2025"],
                        technical_fix="Convert raw `kind: Secret` manifests to `SealedSecret`, ExternalSecret, or SOPS-encrypted YAML.",
                        validation_steps="Verify `sops:` metadata block or `kind: SealedSecret` is present.",
                    ))
        return findings[:40]


class KeyEntropyCheckerAdapter(BuiltinAnalyzerBase):
    """#21 Key-Entropy & Weak SSH/PEM Key Checker."""

    tool_name = "key-entropy"
    display_name = "Key-Entropy / PEM Checker"
    tier = "QUICK"
    category = "crypto"

    _PEM_RE = re.compile(r"-----BEGIN ([A-Z0-9 ]*PRIVATE KEY)-----")
    _WEAK_KEY_RE = re.compile(r"""(?i)(jwt_secret|hmac_secret|signing_key|app_secret)\s*[:=]\s*['"]([^'"]{1,24})['"]""")

    def is_applicable(self, worktree_dir: Path, context: dict[str, Any]) -> bool:
        return bool(_walk_repo_files(worktree_dir, context))

    def analyze(self, worktree_dir: Path, context: dict[str, Any]) -> list[RawFinding]:
        findings: list[RawFinding] = []
        for path in _walk_repo_files(worktree_dir, context):
            if path.suffix.lower() in {".png", ".jpg", ".jpeg", ".gif", ".ico", ".woff", ".woff2", ".pdf", ".zip", ".lock"}:
                continue
            rel = _repo_rel(path, worktree_dir)
            if "test" in rel.lower() and path.suffix.lower() in {".md"}:
                continue
            try:
                text = path.read_text(encoding="utf-8", errors="ignore")
            except Exception:
                continue
            for idx, ln in enumerate(text.splitlines()[:1500], start=1):
                pm = self._PEM_RE.search(ln)
                if pm:
                    findings.append(RawFinding(
                        rule_id="key-entropy.exposed-private-key",
                        title=f"Exposed `{pm.group(1)}` Block in Repository",
                        description=f"PEM private key header detected in `{rel}` line {idx}.",
                        category="secrets",
                        severity=Severity.CRITICAL,
                        confidence=Confidence.CONFIRMED,
                        file_path=rel,
                        start_line=idx,
                        end_line=idx,
                        raw_snippet=f"-----BEGIN {pm.group(1)}----- [REDACTED:private-key]",
                        cwe_ids=["CWE-321", "CWE-798"],
                        owasp_refs=["A04:2025"],
                        technical_fix="Revoke/rotate the exposed key pair immediately and load private keys via KMS/Vault at runtime.",
                        validation_steps="Ensure zero PEM private key blocks exist in the working tree or git history.",
                    ))
                    break
                if "ssh-dss " in ln:
                    findings.append(RawFinding(
                        rule_id="key-entropy.weak-ssh-dsa",
                        title="Deprecated Weak SSH-DSS (DSA-1024) Key",
                        description=f"`{rel}` contains a deprecated `ssh-dss` key weak against discrete-log attacks.",
                        category="crypto",
                        severity=Severity.HIGH,
                        confidence=Confidence.CONFIRMED,
                        file_path=rel,
                        start_line=idx,
                        end_line=idx,
                        raw_snippet="ssh-dss ...",
                        cwe_ids=["CWE-326"],
                        owasp_refs=["A04:2025"],
                        technical_fix="Replace DSA/RSA-1024 SSH keys with `ssh-ed25519` or RSA-4096.",
                        validation_steps="Verify authorized_keys/config contain only `ssh-ed25519` or `ecdsa-sha2-nistp256+`.",
                    ))
                wm = self._WEAK_KEY_RE.search(ln)
                if wm:
                    val = wm.group(2)
                    if not val.startswith(("$", "{", "<")) and _shannon_entropy(val) < 3.5:
                        findings.append(RawFinding(
                            rule_id="key-entropy.low-entropy-signing-secret",
                            title=f"Low-Entropy Signing Secret (`{wm.group(1)}`)",
                            description=f"`{wm.group(1)}` in `{rel}` uses a short/low-entropy value vulnerable to offline brute-force.",
                            category="crypto",
                            severity=Severity.HIGH,
                            confidence=Confidence.HIGH,
                            file_path=rel,
                            start_line=idx,
                            end_line=idx,
                            raw_snippet=f"{wm.group(1)}=[REDACTED:low-entropy-key]",
                            cwe_ids=["CWE-331"],
                            owasp_refs=["A04:2025"],
                            technical_fix="Generate at least 256 bits (32 random bytes via `secrets.token_urlsafe(32)`) from environment/KMS.",
                            validation_steps="Confirm signing keys are >=32 bytes of CSPRNG output.",
                        ))
        return findings[:40]


class OmniBorLineageAdapter(BuiltinAnalyzerBase):
    """#41 OmniBOR / Artifact Traceability & Floating Dependency Checker."""

    tool_name = "omnibor"
    display_name = "OmniBOR / Artifact Traceability"
    tier = "DEEP"
    category = "supply_chain"

    _MANIFESTS = {"package.json", "requirements.txt", "pyproject.toml", "go.mod", "cargo.toml"}

    def is_applicable(self, worktree_dir: Path, context: dict[str, Any]) -> bool:
        return any(p.name.lower() in self._MANIFESTS for p in _walk_repo_files(worktree_dir, context))

    def analyze(self, worktree_dir: Path, context: dict[str, Any]) -> list[RawFinding]:
        findings: list[RawFinding] = []
        for path in _walk_repo_files(worktree_dir, context):
            name_low = path.name.lower()
            rel = _repo_rel(path, worktree_dir)
            if name_low == "package.json":
                try:
                    pkg = json.loads(path.read_text(encoding="utf-8", errors="ignore"))
                except Exception:
                    continue
                for sec in ("dependencies", "devDependencies"):
                    for dep, ver in (pkg.get(sec) or {}).items():
                        v_str = str(ver).strip()
                        if v_str in ("*", "latest", "next") or v_str.startswith(("http://", "git://")):
                            findings.append(RawFinding(
                                rule_id="omnibor.unpinned-npm-artifact",
                                title=f"Unpinned / Non-Verifiable Dependency `{dep}` (`{v_str}`)",
                                description=f"`{rel}` declares `{dep}: {v_str}`, breaking deterministic OmniBOR artifact lineage.",
                                category="supply_chain",
                                severity=Severity.MEDIUM,
                                confidence=Confidence.CONFIRMED,
                                file_path=rel,
                                start_line=1,
                                end_line=1,
                                raw_snippet=f'"{dep}": "{v_str}"',
                                cwe_ids=["CWE-1104"],
                                owasp_refs=["A08:2025"],
                                technical_fix=f"Pin `{dep}` to an exact semver version and commit `package-lock.json` integrity hashes.",
                                validation_steps="Verify `package-lock.json` records `sha512-` integrity digests.",
                            ))
            elif name_low == "requirements.txt":
                try:
                    lines = path.read_text(encoding="utf-8", errors="ignore").splitlines()
                except Exception:
                    continue
                for idx, ln in enumerate(lines, start=1):
                    s = ln.strip()
                    if not s or s.startswith(("#", "-")):
                        continue
                    if "==" not in s and "@" not in s:
                        findings.append(RawFinding(
                            rule_id="omnibor.unpinned-python-requirement",
                            title=f"Unpinned Python Requirement `{s[:60]}`",
                            description=f"`{rel}` line {idx} omits exact `==` version/hash pinning (`{s}`).",
                            category="supply_chain",
                            severity=Severity.LOW,
                            confidence=Confidence.HIGH,
                            file_path=rel,
                            start_line=idx,
                            end_line=idx,
                            raw_snippet=s[:120],
                            cwe_ids=["CWE-1104"],
                            owasp_refs=["A08:2025"],
                            technical_fix="Pin Python dependencies with `==` and `--require-hashes` where possible.",
                            validation_steps="Confirm all production requirements specify exact versions.",
                        ))
                        if len(findings) >= 25:
                            break
        return findings[:30]


class HardenRunnerWorkflowAdapter(BuiltinAnalyzerBase):
    """#58 StepSecurity Harden-Runner & Least-Privilege Workflow Permissions Analyzer."""

    tool_name = "harden-runner"
    display_name = "Harden-Runner Workflow Permissions"
    tier = "QUICK"
    category = "cicd"

    def is_applicable(self, worktree_dir: Path, context: dict[str, Any]) -> bool:
        wf_dir = worktree_dir / ".github" / "workflows"
        return wf_dir.is_dir() and any(wf_dir.glob("*.y*ml"))

    def analyze(self, worktree_dir: Path, context: dict[str, Any]) -> list[RawFinding]:
        findings: list[RawFinding] = []
        wf_dir = worktree_dir / ".github" / "workflows"
        for wf in sorted(wf_dir.glob("*.y*ml")):
            rel = _repo_rel(wf, worktree_dir)
            try:
                text = wf.read_text(encoding="utf-8", errors="ignore")
            except Exception:
                continue
            if "permissions:" not in text:
                findings.append(RawFinding(
                    rule_id="harden-runner.missing-permissions-block",
                    title=f"GitHub Workflow Missing Explicit `permissions:` Block (`{wf.name}`)",
                    description=f"`{rel}` relies on default `GITHUB_TOKEN` permissions instead of explicit `permissions: contents: read`.",
                    category="cicd",
                    severity=Severity.MEDIUM,
                    confidence=Confidence.CONFIRMED,
                    file_path=rel,
                    start_line=1,
                    end_line=1,
                    raw_snippet="Missing top-level permissions: declaration",
                    cwe_ids=["CWE-250"],
                    owasp_refs=["A08:2025"],
                    technical_fix="Add top-level `permissions:\n  contents: read` to restrict default `GITHUB_TOKEN` privileges.",
                    validation_steps="Verify `permissions:` block is declared at workflow or job scope.",
                ))
            if re.search(r"permissions:\s*write-all", text):
                findings.append(RawFinding(
                    rule_id="harden-runner.write-all-token",
                    title=f"Excessive `permissions: write-all` in `{wf.name}`",
                    description=f"`{rel}` grants unrestricted write permissions across all repository scopes.",
                    category="cicd",
                    severity=Severity.HIGH,
                    confidence=Confidence.CONFIRMED,
                    file_path=rel,
                    start_line=1,
                    end_line=1,
                    raw_snippet="permissions: write-all",
                    cwe_ids=["CWE-250"],
                    owasp_refs=["A08:2025"],
                    technical_fix="Replace `write-all` with granular job-level permissions (e.g. `contents: read`).",
                    validation_steps="Ensure no job uses `write-all`.",
                ))
            if "pull_request_target" in text and "actions/checkout" in text:
                findings.append(RawFinding(
                    rule_id="harden-runner.pr-target-checkout",
                    title=f"Dangerous `pull_request_target` with Checkout in `{wf.name}`",
                    description=f"`{rel}` combines `pull_request_target` and `actions/checkout`, risking untrusted fork secret exfiltration.",
                    category="cicd",
                    severity=Severity.CRITICAL,
                    confidence=Confidence.HIGH,
                    file_path=rel,
                    start_line=1,
                    end_line=1,
                    raw_snippet="on: pull_request_target + actions/checkout",
                    cwe_ids=["CWE-829"],
                    owasp_refs=["A08:2025"],
                    technical_fix="Use `pull_request` for untrusted code builds and add `step-security/harden-runner` egress auditing.",
                    validation_steps="Verify `head.sha` of untrusted PRs is never checked out under `pull_request_target`.",
                ))
        return findings


class PreCommitPostureAdapter(BuiltinAnalyzerBase):
    """#61 Pre-commit Security Hook Posture Analyzer."""

    tool_name = "pre-commit-posture"
    display_name = "Pre-commit Security Posture"
    tier = "QUICK"
    category = "cicd"

    def is_applicable(self, worktree_dir: Path, context: dict[str, Any]) -> bool:
        return (worktree_dir / ".pre-commit-config.yaml").is_file() or (worktree_dir / ".git").exists()

    def analyze(self, worktree_dir: Path, context: dict[str, Any]) -> list[RawFinding]:
        cfg = worktree_dir / ".pre-commit-config.yaml"
        if not cfg.is_file():
            return [RawFinding(
                rule_id="pre-commit-posture.missing-config",
                title="Missing `.pre-commit-config.yaml` Local Secret/Security Gate",
                description="Repository has no `.pre-commit-config.yaml` enforcing pre-commit secret scanning (gitleaks/detect-secrets).",
                category="cicd",
                severity=Severity.LOW,
                confidence=Confidence.CONFIRMED,
                file_path=".pre-commit-config.yaml",
                start_line=1,
                end_line=1,
                raw_snippet="No .pre-commit-config.yaml present",
                owasp_refs=["A08:2025"],
                technical_fix="Add `.pre-commit-config.yaml` with pinned `gitleaks` or `detect-secrets` hooks.",
                validation_steps="Verify `.pre-commit-config.yaml` exists with immutable commit/tag `rev:` entries.",
            )]
        text = cfg.read_text(encoding="utf-8", errors="ignore")
        findings: list[RawFinding] = []
        for idx, ln in enumerate(text.splitlines(), start=1):
            if re.search(r"rev:\s*(main|master|HEAD)\b", ln):
                findings.append(RawFinding(
                    rule_id="pre-commit-posture.mutable-hook-rev",
                    title="Mutable `rev:` Branch Reference in `.pre-commit-config.yaml`",
                    description=f"Line {idx} pins a pre-commit hook to a mutable branch (`{ln.strip()}`).",
                    category="cicd",
                    severity=Severity.MEDIUM,
                    confidence=Confidence.CONFIRMED,
                    file_path=".pre-commit-config.yaml",
                    start_line=idx,
                    end_line=idx,
                    raw_snippet=ln.strip(),
                    cwe_ids=["CWE-829"],
                    owasp_refs=["A08:2025"],
                    technical_fix="Pin `rev:` to an immutable full commit SHA or signed release tag.",
                    validation_steps="Confirm no `rev:` points to `main`, `master`, or `HEAD`.",
                ))
        if not any(k in text.lower() for k in ("gitleaks", "detect-secrets", "trufflehog", "talisman")):
            findings.append(RawFinding(
                rule_id="pre-commit-posture.no-secret-hook",
                title="`.pre-commit-config.yaml` Lacks Secret-Scanning Hook",
                description="`.pre-commit-config.yaml` does not configure `gitleaks`, `detect-secrets`, or `trufflehog`.",
                category="cicd",
                severity=Severity.LOW,
                confidence=Confidence.HIGH,
                file_path=".pre-commit-config.yaml",
                start_line=1,
                end_line=1,
                raw_snippet=".pre-commit-config.yaml without secret scanner hook",
                owasp_refs=["A04:2025"],
                technical_fix="Add the official `gitleaks` or `detect-secrets` hook to `.pre-commit-config.yaml`.",
                validation_steps="Verify secret hook ID is present in `.pre-commit-config.yaml`.",
            ))
        return findings


class CbomCryptoInventoryAdapter(BuiltinAnalyzerBase):
    """#80 CBOMkit / Cryptographic Bill of Materials & Broken Primitive Scanner."""

    tool_name = "cbomkit"
    display_name = "CBOMkit / Crypto Asset Discovery"
    tier = "STANDARD"
    category = "crypto"

    _CODE_EXTS = {".py", ".js", ".ts", ".go", ".java", ".rb", ".php", ".cs", ".rs"}
    _BROKEN_PATTERNS = [
        ("cbomkit.weak-hash-md5", "Broken Cryptographic Hash (MD5)", re.compile(r"\b(hashlib\.md5| CryptoJS\.MD5|createHash\(['\"]md5['\"]\)|md5\.New\(\))"), Severity.MEDIUM, "CWE-328"),
        ("cbomkit.weak-hash-sha1", "Deprecated Cryptographic Hash (SHA-1)", re.compile(r"\b(hashlib\.sha1|createHash\(['\"]sha1['\"]\)|sha1\.New\(\))"), Severity.MEDIUM, "CWE-328"),
        ("cbomkit.broken-cipher", "Broken Symmetric Cipher (DES/3DES/RC4/ECB)", re.compile(r"\b(ARC4|DES3|Blowfish|modes\.ECB|AES\.MODE_ECB|DES\.new)\b"), Severity.HIGH, "CWE-327"),
    ]

    def is_applicable(self, worktree_dir: Path, context: dict[str, Any]) -> bool:
        return any(p.suffix.lower() in self._CODE_EXTS for p in _walk_repo_files(worktree_dir, context))

    def analyze(self, worktree_dir: Path, context: dict[str, Any]) -> list[RawFinding]:
        findings: list[RawFinding] = []
        for path in _walk_repo_files(worktree_dir, context):
            if path.suffix.lower() not in self._CODE_EXTS:
                continue
            rel = _repo_rel(path, worktree_dir)
            if "/tests/" in f"/{rel}/" or rel.startswith("tests/") or "test_" in path.name:
                continue
            try:
                lines = path.read_text(encoding="utf-8", errors="ignore").splitlines()
            except Exception:
                continue
            for idx, ln in enumerate(lines[:2000], start=1):
                for rid, title, pat, sev, cwe in self._BROKEN_PATTERNS:
                    if pat.search(ln):
                        findings.append(RawFinding(
                            rule_id=rid,
                            title=title,
                            description=f"`{rel}` line {idx} invokes deprecated/broken cryptographic primitive.",
                            category="crypto",
                            severity=sev,
                            confidence=Confidence.HIGH,
                            file_path=rel,
                            start_line=idx,
                            end_line=idx,
                            raw_snippet=ln.strip()[:200],
                            cwe_ids=[cwe],
                            owasp_refs=["A04:2025"],
                            technical_fix="Migrate hashing to SHA-256/SHA-3 (or Argon2id for passwords) and encryption to AES-256-GCM or ChaCha20-Poly1305.",
                            validation_steps="Re-scan CBOM inventory to confirm zero MD5/SHA-1/DES/RC4/ECB calls remain in security paths.",
                        ))
                        break
                if len(findings) >= 35:
                    return findings
        return findings


class QuantumSafePqcAdapter(BuiltinAnalyzerBase):
    """#81 Quantum-Safe PQC Readiness Scanner (NIST FIPS 203/204/205 Transition)."""

    tool_name = "quantum-safe"
    display_name = "Quantum-Safe PQC Scanner"
    tier = "STANDARD"
    category = "crypto"

    _CODE_EXTS = {".py", ".js", ".ts", ".go", ".java", ".rs", ".conf", ".yaml", ".yml"}
    _CLASSICAL_ASYM_RE = re.compile(
        r"\b(rsa\.generate_private_key|RSA\.generate|ec\.generate_private_key|RS256|RS384|RS512|ES256|DiffieHellman|TLS_RSA_)\b"
    )
    _WEAK_RSA_RE = re.compile(r"(?:key_size\s*=\s*|RSA\.generate\(\s*)(512|1024)\b")

    def is_applicable(self, worktree_dir: Path, context: dict[str, Any]) -> bool:
        return any(p.suffix.lower() in self._CODE_EXTS for p in _walk_repo_files(worktree_dir, context))

    def analyze(self, worktree_dir: Path, context: dict[str, Any]) -> list[RawFinding]:
        findings: list[RawFinding] = []
        for path in _walk_repo_files(worktree_dir, context):
            if path.suffix.lower() not in self._CODE_EXTS:
                continue
            rel = _repo_rel(path, worktree_dir)
            if "test" in path.name.lower():
                continue
            try:
                lines = path.read_text(encoding="utf-8", errors="ignore").splitlines()
            except Exception:
                continue
            for idx, ln in enumerate(lines[:1500], start=1):
                if self._WEAK_RSA_RE.search(ln):
                    findings.append(RawFinding(
                        rule_id="quantum-safe.rsa-1024-deprecated",
                        title="Critically Weak RSA-512/1024 Key Size",
                        description=f"`{rel}` line {idx} configures sub-2048-bit RSA modulus.",
                        category="crypto",
                        severity=Severity.HIGH,
                        confidence=Confidence.CONFIRMED,
                        file_path=rel,
                        start_line=idx,
                        end_line=idx,
                        raw_snippet=ln.strip()[:200],
                        cwe_ids=["CWE-326"],
                        owasp_refs=["A04:2025"],
                        technical_fix="Upgrade immediately to >=3072-bit RSA / Ed25519 and plan hybrid ML-KEM (FIPS 203) / ML-DSA (FIPS 204) migration.",
                        validation_steps="Confirm key_size >= 3072 or PQC hybrid suite.",
                    ))
                elif self._CLASSICAL_ASYM_RE.search(ln) and len(findings) < 15:
                    findings.append(RawFinding(
                        rule_id="quantum-safe.classical-asymmetric-inventory",
                        title="Classical Asymmetric Primitive (Post-Quantum Transition Inventory)",
                        description=f"`{rel}` line {idx} uses classical RSA/ECC/DH without hybrid post-quantum KEM/signature agility.",
                        category="crypto",
                        severity=Severity.LOW,
                        confidence=Confidence.MEDIUM,
                        file_path=rel,
                        start_line=idx,
                        end_line=idx,
                        raw_snippet=ln.strip()[:200],
                        cwe_ids=["CWE-327"],
                        owasp_refs=["A04:2025"],
                        technical_fix="Catalog in cryptographic agility roadmap for NIST FIPS 203 (ML-KEM) / FIPS 204 (ML-DSA) hybrid TLS/JWT adoption.",
                        validation_steps="Track asymmetric call site in CBOM/PQC migration register.",
                    ))
        return findings[:25]


class SchemaPiiClassifierAdapter(BuiltinAnalyzerBase):
    """#91 OpenPII / Schema PII Classifier mapped to India DPDP Act 2023 §8(5)."""

    tool_name = "openpii-classifier"
    display_name = "Schema PII Data Classifier"
    tier = "QUICK"
    category = "dpdp"

    _PII_COL_RE = re.compile(
        r"\b(aadhaar|pan_number|pan_card|passport_no|ssn|tax_id|phone_number|mobile_no|date_of_birth|dob|biometric|upi_id|bank_account|ifsc|medical_record)\b",
        re.IGNORECASE,
    )

    def is_applicable(self, worktree_dir: Path, context: dict[str, Any]) -> bool:
        for p in _walk_repo_files(worktree_dir, context):
            n = p.name.lower()
            if p.suffix.lower() in (".sql", ".prisma") or "model" in n or "schema" in n or "migration" in str(p).lower():
                return True
        return False

    def analyze(self, worktree_dir: Path, context: dict[str, Any]) -> list[RawFinding]:
        findings: list[RawFinding] = []
        for path in _walk_repo_files(worktree_dir, context):
            n = path.name.lower()
            if not (path.suffix.lower() in (".sql", ".prisma") or ("model" in n or "schema" in n) and path.suffix.lower() in (".py", ".ts", ".js")):
                continue
            rel = _repo_rel(path, worktree_dir)
            try:
                lines = path.read_text(encoding="utf-8", errors="ignore").splitlines()
            except Exception:
                continue
            for idx, ln in enumerate(lines[:2000], start=1):
                m = self._PII_COL_RE.search(ln)
                if m and not any(enc in ln.lower() for enc in ("encrypt", "cipher", "hashed", "digest", "masked", "token")):
                    col = m.group(1)
                    findings.append(RawFinding(
                        rule_id=f"openpii.unencrypted-pii-column.{col.lower()}",
                        title=f"Regulated PII Field `{col}` Without Field-Level Encryption/Hash Marker",
                        description=(
                            f"Schema/model `{rel}` line {idx} defines personal data attribute `{col}` without "
                            "explicit column encryption, tokenization, or hashing annotation (DPDP Act 2023 §8(5) technical safeguards)."
                        ),
                        category="dpdp",
                        severity=Severity.HIGH if col.lower() in ("aadhaar", "pan_number", "pan_card", "biometric", "bank_account", "ssn") else Severity.MEDIUM,
                        confidence=Confidence.MEDIUM,
                        file_path=rel,
                        start_line=idx,
                        end_line=idx,
                        raw_snippet=ln.strip()[:200],
                        cwe_ids=["CWE-311", "CWE-359"],
                        owasp_refs=["A04:2025"],
                        technical_fix=f"Apply envelope/field-level AEAD encryption or salted tokenization for `{col}` and enforce retention purge metadata.",
                        validation_steps="Verify column storage uses encrypted type or KMS-backed cipher wrapper.",
                    ))
                    if len(findings) >= 30:
                        return findings
        return findings


class NoSqlHardeningAdapter(BuiltinAnalyzerBase):
    """#93 MongoDB & Redis Configuration Hardening Analyzer."""

    tool_name = "nosql-hardening"
    display_name = "MongoDB / Redis Hardening Checker"
    tier = "STANDARD"
    category = "database"

    def is_applicable(self, worktree_dir: Path, context: dict[str, Any]) -> bool:
        for p in _walk_repo_files(worktree_dir, context):
            n = p.name.lower()
            if n in ("redis.conf", "mongod.conf", "compose.yaml", "compose.yml", "docker-compose.yml", "docker-compose.yaml"):
                return True
        return False

    def analyze(self, worktree_dir: Path, context: dict[str, Any]) -> list[RawFinding]:
        findings: list[RawFinding] = []
        for path in _walk_repo_files(worktree_dir, context):
            n = path.name.lower()
            if n not in ("redis.conf", "mongod.conf", "compose.yaml", "compose.yml", "docker-compose.yml", "docker-compose.yaml"):
                continue
            rel = _repo_rel(path, worktree_dir)
            try:
                text = path.read_text(encoding="utf-8", errors="ignore")
            except Exception:
                continue
            if n == "redis.conf":
                if "protected-mode no" in text:
                    findings.append(RawFinding(
                        rule_id="nosql-hardening.redis-protected-mode-disabled",
                        title="Redis `protected-mode no` Exposes Unauthenticated Cache",
                        description=f"`{rel}` disables Redis protected mode.",
                        category="database",
                        severity=Severity.CRITICAL,
                        confidence=Confidence.CONFIRMED,
                        file_path=rel,
                        start_line=1,
                        end_line=1,
                        raw_snippet="protected-mode no",
                        cwe_ids=["CWE-306"],
                        owasp_refs=["A02:2025"],
                        technical_fix="Set `protected-mode yes`, bind to internal interface, enable `requirepass`/ACL and `tls-port`.",
                        validation_steps="Verify `protected-mode yes` and `requirepass` in `redis.conf`.",
                    ))
            elif n == "mongod.conf":
                if "bindIp: 0.0.0.0" in text and "authorization: enabled" not in text:
                    findings.append(RawFinding(
                        rule_id="nosql-hardening.mongodb-unauthenticated-bind-all",
                        title="MongoDB Bound to `0.0.0.0` Without `security.authorization: enabled`",
                        description=f"`{rel}` exposes MongoDB on all interfaces without RBAC authorization.",
                        category="database",
                        severity=Severity.CRITICAL,
                        confidence=Confidence.CONFIRMED,
                        file_path=rel,
                        start_line=1,
                        end_line=1,
                        raw_snippet="bindIp: 0.0.0.0 (authorization missing)",
                        cwe_ids=["CWE-306"],
                        owasp_refs=["A02:2025"],
                        technical_fix="Enable `security.authorization: enabled`, restrict `net.bindIp`, and configure TLS.",
                        validation_steps="Verify `authorization: enabled` in `mongod.conf`.",
                    ))
            else:
                if re.search(r"image:\s*redis(?::[^\s]+)?", text) and "requirepass" not in text and "REDIS_PASSWORD" not in text:
                    findings.append(RawFinding(
                        rule_id="nosql-hardening.compose-redis-no-auth",
                        title=f"Compose Redis Service Without Authentication (`{rel}`)",
                        description=f"`{rel}` defines a `redis` container without `--requirepass` or ACL configuration.",
                        category="database",
                        severity=Severity.MEDIUM,
                        confidence=Confidence.MEDIUM,
                        file_path=rel,
                        start_line=1,
                        end_line=1,
                        raw_snippet="image: redis (no requirepass/ACL)",
                        cwe_ids=["CWE-306"],
                        owasp_refs=["A02:2025"],
                        technical_fix="Configure `redis-server --requirepass ${REDIS_PASSWORD}` and keep Redis off host-exposed `0.0.0.0` ports.",
                        validation_steps="Verify Redis service requires authentication and binds only to internal bridge or `127.0.0.1`.",
                    ))
        return findings


class LlmGuardPromptAuditAdapter(BuiltinAnalyzerBase):
    """#99 LLM Guard / Guardrails Static Prompt Injection & Remote Code Analyzer."""

    tool_name = "llm-guard"
    display_name = "LLM Guard Static Prompt Audit"
    tier = "STANDARD"
    category = "ai_security"

    _CODE_EXTS = {".py", ".ts", ".js"}

    def is_applicable(self, worktree_dir: Path, context: dict[str, Any]) -> bool:
        for p in _walk_repo_files(worktree_dir, context):
            if p.suffix.lower() in self._CODE_EXTS:
                try:
                    head = p.read_text(encoding="utf-8", errors="ignore")[:4000]
                    if any(k in head for k in ("openai", "anthropic", "langchain", "litellm", "transformers", "AutoModel")):
                        return True
                except Exception:
                    continue
        return False

    def analyze(self, worktree_dir: Path, context: dict[str, Any]) -> list[RawFinding]:
        findings: list[RawFinding] = []
        for path in _walk_repo_files(worktree_dir, context):
            if path.suffix.lower() not in self._CODE_EXTS:
                continue
            rel = _repo_rel(path, worktree_dir)
            try:
                lines = path.read_text(encoding="utf-8", errors="ignore").splitlines()
            except Exception:
                continue
            for idx, ln in enumerate(lines[:2000], start=1):
                if "trust_remote_code=True" in ln:
                    findings.append(RawFinding(
                        rule_id="llm-guard.trust-remote-code",
                        title="HuggingFace `trust_remote_code=True` Arbitrary Model Code Execution",
                        description=f"`{rel}` line {idx} enables `trust_remote_code=True`, allowing remote Python execution from model repos.",
                        category="ai_security",
                        severity=Severity.CRITICAL,
                        confidence=Confidence.CONFIRMED,
                        file_path=rel,
                        start_line=idx,
                        end_line=idx,
                        raw_snippet=ln.strip()[:200],
                        cwe_ids=["CWE-94"],
                        owasp_refs=["LLM05:2025"],
                        technical_fix="Set `trust_remote_code=False` and pin verified `revision=` commit SHAs with Safetensors weights.",
                        validation_steps="Ensure zero `trust_remote_code=True` calls exist.",
                    ))
        return findings


class AiBomGeneratorAdapter(BuiltinAnalyzerBase):
    """#102 AI-BOM / CycloneDX ML-BOM Governance Analyzer."""

    tool_name = "ai-bom"
    display_name = "AI-BOM / CycloneDX ML-BOM Generator"
    tier = "QUICK"
    category = "ai_security"

    _MODEL_EXTS = {".safetensors", ".onnx", ".gguf", ".pt", ".pth", ".pkl", ".h5", ".tflite"}

    def is_applicable(self, worktree_dir: Path, context: dict[str, Any]) -> bool:
        for p in _walk_repo_files(worktree_dir, context):
            if p.suffix.lower() in self._MODEL_EXTS:
                return True
            if p.name.lower() in ("requirements.txt", "pyproject.toml", "package.json"):
                try:
                    t = p.read_text(encoding="utf-8", errors="ignore")[:4000].lower()
                    if any(k in t for k in ("openai", "anthropic", "transformers", "torch", "onnxruntime", "langchain")):
                        return True
                except Exception:
                    continue
        return False

    def analyze(self, worktree_dir: Path, context: dict[str, Any]) -> list[RawFinding]:
        findings: list[RawFinding] = []
        for path in _walk_repo_files(worktree_dir, context):
            ext = path.suffix.lower()
            rel = _repo_rel(path, worktree_dir)
            if ext in {".pkl", ".pickle", ".pt", ".pth"}:
                findings.append(RawFinding(
                    rule_id="ai-bom.unsafe-pickle-model-format",
                    title=f"ML Artifact Stored in Pickle-Backed Format (`{path.name}`)",
                    description=f"AI-BOM discovered `{rel}` (`{ext}`), which uses Python pickle deserialization rather than `safetensors`.",
                    category="ai_security",
                    severity=Severity.HIGH,
                    confidence=Confidence.CONFIRMED,
                    file_path=rel,
                    start_line=1,
                    end_line=1,
                    raw_snippet=f"ML weight artifact: {rel}",
                    cwe_ids=["CWE-502"],
                    owasp_refs=["LLM05:2025"],
                    technical_fix="Convert model checkpoints to `.safetensors` or `.onnx` and record model card provenance in CycloneDX ML-BOM.",
                    validation_steps="Confirm weights load via `safetensors.safe_open` or `torch.load(..., weights_only=True)`.",
                ))
        return findings


# ============================================================================
# PART B: WAVE 1 REAL SANDBOX CLI ADAPTERS (24 LIVE SANDBOX BINARIES)
# ============================================================================


class BearerAdapter(_CliScannerBase):
    VERSION = "2.1.3"
    tool_name = "bearer"
    display_name = "Bearer Privacy & Dataflow SAST"
    binary_name = "bearer"
    tier = "STANDARD"
    category = "dpdp"
    timeout_seconds = 180
    acceptable_exit_codes = (0, 1)

    _EXTS = {".py", ".js", ".ts", ".jsx", ".tsx", ".rb", ".go", ".java", ".php"}

    def is_applicable(self, worktree_dir: Path, context: dict[str, Any]) -> bool:
        return any(p.suffix.lower() in self._EXTS for p in _walk_repo_files(worktree_dir, context))

    def build_command(self, cli_bin: str, in_docker: bool, worktree_dir: Path, context: dict[str, Any]) -> list[str]:
        target = "/repo" if in_docker else str(worktree_dir)
        return [
            cli_bin, "scan", target,
            "--format", "json",
            "--quiet",
            "--disable-version-check",
            "--skip-path", "node_modules,.venv,venv,.git,dist,build,tests",
        ]

    def parse_output(self, stdout: str, stderr: str, worktree_dir: Path, context: dict[str, Any]) -> list[RawFinding]:
        findings: list[RawFinding] = []
        try:
            data = _extract_json_blob(stdout, "{") or {}
        except Exception:
            return findings
        for sev_key in ("critical", "high", "medium", "low", "warning"):
            for item in data.get(sev_key, []) or []:
                if not isinstance(item, dict):
                    continue
                rid = str(item.get("id") or "rule")
                fpath = _strip_repo_prefix(item.get("filename") or item.get("full_filename") or ".", worktree_dir)
                line = int(item.get("line_number") or 1)
                title = str(item.get("title") or rid)
                desc = str(item.get("description") or title)[:900]
                cwes = [f"CWE-{c}" if not str(c).startswith("CWE-") else str(c) for c in (item.get("cwe_ids") or [])]
                findings.append(RawFinding(
                    rule_id=f"bearer.{rid}",
                    title=f"Bearer: {title}"[:220],
                    description=desc,
                    category="dpdp" if "privacy" in desc.lower() or "pii" in desc.lower() else "sast",
                    severity=_SEVERITY_MAP.get(sev_key, Severity.MEDIUM),
                    confidence=Confidence.HIGH,
                    file_path=fpath,
                    start_line=line,
                    end_line=line,
                    raw_snippet=str((item.get("sink") or {}).get("content") or title)[:300],
                    cwe_ids=cwes,
                    owasp_refs=["A03:2025"],
                    technical_fix=title,
                    validation_steps=f"Re-run `bearer scan {fpath}`.",
                ))
        return findings[:60]


class EslintSecurityAdapter(_CliScannerBase):
    VERSION = "8.57.1"
    tool_name = "eslint-security"
    display_name = "ESLint Security"
    binary_name = "eslint"
    tier = "STANDARD"
    category = "sast"
    timeout_seconds = 120
    acceptable_exit_codes = (0, 1)

    _EXTS = {".js", ".jsx", ".ts", ".tsx", ".mjs"}

    def is_applicable(self, worktree_dir: Path, context: dict[str, Any]) -> bool:
        files = [
            _repo_rel(p, worktree_dir)
            for p in _walk_repo_files(worktree_dir, context)
            if p.suffix.lower() in self._EXTS and not p.name.endswith(".d.ts")
        ][:40]
        context["eslint_files"] = files
        return bool(files)

    def build_command(self, cli_bin: str, in_docker: bool, worktree_dir: Path, context: dict[str, Any]) -> list[str]:
        targets = [f"/repo/{f}" if in_docker else str(worktree_dir / f) for f in context["eslint_files"]]
        if in_docker:
            return [
                cli_bin,
                "--no-eslintrc",
                "-c", "/opt/eslint-sec/eslintrc.security.json",
                "--resolve-plugins-relative-to", "/opt/eslint-sec",
                "--no-inline-config",
                "--no-error-on-unmatched-pattern",
                "-f", "json",
                *targets,
            ]
        return [cli_bin, "--no-eslintrc", "--no-inline-config", "-f", "json", *targets]

    def parse_output(self, stdout: str, stderr: str, worktree_dir: Path, context: dict[str, Any]) -> list[RawFinding]:
        findings: list[RawFinding] = []
        try:
            items = _extract_json_blob(stdout, "[") or []
        except Exception:
            return findings
        for file_res in items:
            if not isinstance(file_res, dict):
                continue
            fpath = _strip_repo_prefix(file_res.get("filePath") or ".", worktree_dir)
            for msg in file_res.get("messages", []) or []:
                rid = str(msg.get("ruleId") or "")
                if not rid:
                    continue
                sev = Severity.HIGH if int(msg.get("severity") or 1) >= 2 else Severity.MEDIUM
                line = int(msg.get("line") or 1)
                text = str(msg.get("message") or rid)
                findings.append(RawFinding(
                    rule_id=f"eslint.{rid}",
                    title=f"ESLint `{rid}`: {text[:130]}",
                    description=text,
                    category="sast",
                    severity=sev,
                    confidence=Confidence.HIGH,
                    file_path=fpath,
                    start_line=line,
                    end_line=int(msg.get("endLine") or line),
                    raw_snippet=text,
                    cwe_ids=["CWE-79"] if "unsanitized" in rid else ["CWE-95"],
                    owasp_refs=["A03:2025"],
                    technical_fix=f"Remediate `{rid}` in `{fpath}` line {line}.",
                    validation_steps=f"Re-run ESLint security rules on `{fpath}`.",
                ))
        return findings[:60]


class CppcheckAdapter(_CliScannerBase):
    VERSION = "2.10"
    tool_name = "cppcheck"
    display_name = "Cppcheck C/C++ Analyzer"
    binary_name = "cppcheck"
    tier = "STANDARD"
    category = "sast"
    timeout_seconds = 120
    acceptable_exit_codes = (0, 1)

    _EXTS = {".c", ".cc", ".cpp", ".cxx", ".h", ".hpp"}

    def is_applicable(self, worktree_dir: Path, context: dict[str, Any]) -> bool:
        files = [_repo_rel(p, worktree_dir) for p in _walk_repo_files(worktree_dir, context) if p.suffix.lower() in self._EXTS][:40]
        context["cpp_files"] = files
        return bool(files)

    def build_command(self, cli_bin: str, in_docker: bool, worktree_dir: Path, context: dict[str, Any]) -> list[str]:
        targets = [f"/repo/{f}" if in_docker else str(worktree_dir / f) for f in context["cpp_files"]]
        return [
            cli_bin,
            "--enable=warning,performance,portability",
            "--quiet",
            "--template={file}|{line}|{severity}|{id}|{message}",
            *targets,
        ]

    def parse_output(self, stdout: str, stderr: str, worktree_dir: Path, context: dict[str, Any]) -> list[RawFinding]:
        findings: list[RawFinding] = []
        combined = "\n".join(filter(None, [stderr, stdout]))
        for raw_ln in combined.splitlines():
            parts = raw_ln.strip().split("|", 4)
            if len(parts) != 5:
                continue
            fpath_raw, line_raw, sev_raw, rid, msg = parts
            if rid in ("missingIncludeSystem", "missingInclude"):
                continue
            try:
                line_no = max(1, int(line_raw or 1))
            except ValueError:
                line_no = 1
            fpath = _strip_repo_prefix(fpath_raw, worktree_dir)
            sev = _SEVERITY_MAP.get(sev_raw.lower(), Severity.MEDIUM)
            findings.append(RawFinding(
                rule_id=f"cppcheck.{rid}",
                title=f"Cppcheck `{rid}`: {msg[:130]}",
                description=msg,
                category="sast",
                severity=sev,
                confidence=Confidence.HIGH,
                file_path=fpath,
                start_line=line_no,
                end_line=line_no,
                raw_snippet=msg,
                cwe_ids=["CWE-119"],
                owasp_refs=["A03:2025"],
                technical_fix=msg,
                validation_steps=f"Re-run `cppcheck {fpath}`.",
            ))
        return findings[:50]


class DetectSecretsAdapter(_CliScannerBase):
    VERSION = "1.5.0"
    tool_name = "detect-secrets"
    display_name = "Detect-Secrets"
    binary_name = "detect-secrets"
    tier = "QUICK"
    category = "secrets"
    timeout_seconds = 90
    acceptable_exit_codes = (0, 1)

    def is_applicable(self, worktree_dir: Path, context: dict[str, Any]) -> bool:
        return bool(_walk_repo_files(worktree_dir, context))

    def build_command(self, cli_bin: str, in_docker: bool, worktree_dir: Path, context: dict[str, Any]) -> list[str]:
        target = "/repo" if in_docker else str(worktree_dir)
        return [
            cli_bin, "scan", "--all-files",
            "--exclude-files", r"(node_modules|\.venv|venv|\.git|package-lock\.json|yarn\.lock)",
            target,
        ]

    def parse_output(self, stdout: str, stderr: str, worktree_dir: Path, context: dict[str, Any]) -> list[RawFinding]:
        findings: list[RawFinding] = []
        try:
            data = _extract_json_blob(stdout, "{") or {}
        except Exception:
            return findings
        for f_raw, items in (data.get("results") or {}).items():
            fpath = _strip_repo_prefix(f_raw, worktree_dir)
            for item in items or []:
                stype = str(item.get("type") or "Secret")
                slug = re.sub(r"[^a-z0-9]+", "-", stype.lower()).strip("-")
                line = int(item.get("line_number") or 1)
                hval = str(item.get("hashed_secret") or "")[:12]
                findings.append(RawFinding(
                    rule_id=f"detect-secrets.{slug}",
                    title=f"Detect-Secrets: {stype} in `{fpath}`",
                    description=f"Yelp detect-secrets identified `{stype}` at `{fpath}:{line}` (sha1 prefix `{hval}`).",
                    category="secrets",
                    severity=Severity.HIGH,
                    confidence=Confidence.HIGH,
                    file_path=fpath,
                    start_line=line,
                    end_line=line,
                    raw_snippet=f"{stype} [REDACTED:hashed:{hval}]",
                    cwe_ids=["CWE-798"],
                    owasp_refs=["A04:2025"],
                    technical_fix="Move credential to secret manager / environment variable and rotate if live.",
                    validation_steps=f"Re-run `detect-secrets scan {fpath}`.",
                ))
        return findings[:60]


class WhispersAdapter(_CliScannerBase):
    VERSION = "2.2.0"
    tool_name = "whispers"
    display_name = "Whispers Structured Secret Scanner"
    binary_name = "whispers"
    tier = "STANDARD"
    category = "secrets"
    timeout_seconds = 90
    acceptable_exit_codes = (0, 1)

    _CONF_EXTS = {".yml", ".yaml", ".json", ".xml", ".properties", ".ini", ".cfg", ".conf", ".npmrc", ".pypirc"}

    def is_applicable(self, worktree_dir: Path, context: dict[str, Any]) -> bool:
        files = [
            _repo_rel(p, worktree_dir)
            for p in _walk_repo_files(worktree_dir, context)
            if (p.suffix.lower() in self._CONF_EXTS or p.name in (".npmrc", ".pypirc"))
            and p.name not in ("package-lock.json", "tsconfig.json")
        ][:35]
        context["whispers_files"] = files
        return bool(files)

    def build_command(self, cli_bin: str, in_docker: bool, worktree_dir: Path, context: dict[str, Any]) -> list[str]:
        targets = [f"/repo/{f}" if in_docker else str(worktree_dir / f) for f in context["whispers_files"]]
        return [cli_bin, *targets]

    def parse_output(self, stdout: str, stderr: str, worktree_dir: Path, context: dict[str, Any]) -> list[RawFinding]:
        findings: list[RawFinding] = []
        try:
            items = _extract_json_blob(stdout, "[") or []
        except Exception:
            return findings
        for item in items:
            if not isinstance(item, dict):
                continue
            key = str(item.get("key") or "secret")
            msg = str(item.get("message") or "Hardcoded structured config credential")
            fpath = _strip_repo_prefix(item.get("file") or ".", worktree_dir)
            line = max(1, int(item.get("line") or 1))
            sev = _SEVERITY_MAP.get(str(item.get("severity") or "HIGH").lower(), Severity.HIGH)
            findings.append(RawFinding(
                rule_id=f"whispers.{re.sub(r'[^a-z0-9]+', '-', msg.lower()).strip('-') or 'secret'}",
                title=f"Whispers: {msg} (`{key}`)",
                description=f"Structured configuration secret `{key}` detected in `{fpath}:{line}`.",
                category="secrets",
                severity=sev,
                confidence=Confidence.HIGH,
                file_path=fpath,
                start_line=line,
                end_line=line,
                raw_snippet=f"{key}: [REDACTED:secret]",
                cwe_ids=["CWE-798"],
                owasp_refs=["A04:2025"],
                technical_fix=f"Externalize `{key}` from `{fpath}` into runtime secret injection.",
                validation_steps=f"Re-run `whispers {fpath}`.",
            ))
        return findings[:50]


class KingfisherAdapter(_CliScannerBase):
    VERSION = "2.22.0"
    tool_name = "kingfisher"
    display_name = "MongoDB Kingfisher"
    binary_name = "kingfisher"
    tier = "STANDARD"
    category = "secrets"
    timeout_seconds = 120
    acceptable_exit_codes = (0, 1, 200, 205)

    def is_applicable(self, worktree_dir: Path, context: dict[str, Any]) -> bool:
        return bool(_walk_repo_files(worktree_dir, context))

    def build_command(self, cli_bin: str, in_docker: bool, worktree_dir: Path, context: dict[str, Any]) -> list[str]:
        target = "/repo" if in_docker else str(worktree_dir)
        return [cli_bin, "scan", target, "--no-validate", "--no-update-check", "--format", "sarif"]

    def parse_output(self, stdout: str, stderr: str, worktree_dir: Path, context: dict[str, Any]) -> list[RawFinding]:
        findings: list[RawFinding] = []
        try:
            sarif = _extract_json_blob(stdout, "{") or {}
        except Exception:
            return findings
        for run in sarif.get("runs", []) or []:
            for res in run.get("results", []) or []:
                rid = str(res.get("ruleId") or "secret")
                locs = res.get("locations") or []
                phys = (locs[0].get("physicalLocation") or {}) if locs else {}
                uri = str((phys.get("artifactLocation") or {}).get("uri") or ".")
                fpath = _strip_repo_prefix(uri.replace("file://", ""), worktree_dir)
                line = int((phys.get("region") or {}).get("startLine") or 1)
                msg = redact_evidence_text(str((res.get("message") or {}).get("text") or rid))
                findings.append(RawFinding(
                    rule_id=f"kingfisher.{rid}",
                    title=f"Kingfisher Secret Rule `{rid}` in `{fpath}`"[:220],
                    description=msg,
                    category="secrets",
                    severity=Severity.HIGH,
                    confidence=Confidence.HIGH,
                    file_path=fpath,
                    start_line=line,
                    end_line=line,
                    raw_snippet=f"Rule {rid} [REDACTED:secret]",
                    cwe_ids=["CWE-798"],
                    owasp_refs=["A04:2025"],
                    technical_fix="Revoke exposed token and replace with environment/secret-store lookup.",
                    validation_steps=f"Re-run `kingfisher scan {fpath} --no-validate`.",
                ))
        return findings[:50]


class TalismanAdapter(_CliScannerBase):
    VERSION = "1.37.0"
    tool_name = "talisman"
    display_name = "ThoughtWorks Talisman"
    binary_name = "talisman"
    tier = "DEEP"
    category = "secrets"
    timeout_seconds = 120
    acceptable_exit_codes = (0, 1)
    supported_operations = ("secret_detection", "git_history_inspection")
    applicable_artifacts = (".git",)
    output_schema = "json"

    def is_applicable(self, worktree_dir: Path, context: dict[str, Any]) -> bool:
        return (worktree_dir / ".git").exists()

    def build_command(self, cli_bin: str, in_docker: bool, worktree_dir: Path, context: dict[str, Any]) -> list[str]:
        if in_docker:
            return [
                "sh", "-c",
                f"HOME=/tmp git config --global --add safe.directory /repo >/dev/null 2>&1; "
                f"HOME=/tmp {cli_bin} --scan --reportDirectory /tmp/talisman_rep >/dev/null; rc=$?; "
                "if [ -f /tmp/talisman_rep/talisman_reports/data/report.json ]; then "
                "cat /tmp/talisman_rep/talisman_reports/data/report.json; "
                "elif [ -f /tmp/talisman_rep/report.json ]; then "
                "cat /tmp/talisman_rep/report.json; "
                "else exit 2; fi; exit $rc",
            ]
        return [
            cli_bin,
            "--scan",
            "--reportDirectory",
            str(worktree_dir / ".talisman_report"),
        ]

    def parse_output(self, stdout: str, stderr: str, worktree_dir: Path, context: dict[str, Any]) -> list[RawFinding]:
        findings: list[RawFinding] = []
        raw_text = stdout
        rep_candidates = [
            worktree_dir / ".talisman_report" / "talisman_reports" / "data" / "report.json",
            worktree_dir / ".talisman_report" / "report.json",
        ]
        if not raw_text.strip():
            for cand in rep_candidates:
                if cand.is_file():
                    raw_text = cand.read_text(encoding="utf-8", errors="ignore")
                    break
        if not raw_text.strip():
            raise ValueError("Talisman produced empty output; expected JSON report.")
        data = _extract_json_blob(raw_text, "{")
        if not isinstance(data, dict) or "results" not in data:
            raise ValueError("Talisman output is not a valid report.json object with 'results'.")
        for item in data.get("results", []) or []:
            fpath = _strip_repo_prefix(item.get("filename") or ".", worktree_dir)
            for fail in item.get("failure_list", []) or []:
                msg = redact_evidence_text(str(fail.get("message") or "Talisman policy violation"))
                sev_str = str(fail.get("severity") or "medium").lower()
                findings.append(RawFinding(
                    rule_id=f"talisman.{str(fail.get('type') or 'secret').lower()}",
                    title=f"Talisman: {msg[:130]}",
                    description=msg,
                    category="secrets",
                    severity=_SEVERITY_MAP.get(sev_str, Severity.MEDIUM),
                    native_severity=sev_str,
                    confidence=Confidence.HIGH,
                    file_path=fpath,
                    start_line=1,
                    end_line=1,
                    raw_snippet=msg[:200],
                    cwe_ids=["CWE-798"],
                    owasp_refs=["A04:2025"],
                    technical_fix="Remove sensitive artifact from repository history and rotate credentials.",
                    validation_steps="Re-run `talisman --scan`.",
                ))
        return findings[:40]


class NpmAuditAdapter(_CliScannerBase):
    VERSION = "10.8.0"
    tool_name = "npm-audit"
    display_name = "npm audit (Lockfile-Only)"
    binary_name = "npm"
    tier = "STANDARD"
    category = "sca"
    allow_network = False
    timeout_seconds = 120
    acceptable_exit_codes = (0, 1)

    def is_applicable(self, worktree_dir: Path, context: dict[str, Any]) -> bool:
        locks = [
            _repo_rel(p, worktree_dir)
            for p in _walk_repo_files(worktree_dir, context)
            if p.name in ("package-lock.json", "npm-shrinkwrap.json")
        ][:3]
        context["npm_locks"] = locks
        return bool(locks)

    def build_command(self, cli_bin: str, in_docker: bool, worktree_dir: Path, context: dict[str, Any]) -> list[str]:
        lock_rel = context["npm_locks"][0]
        lock_dir_rel = str(Path(lock_rel).parent).replace("\\", "/")
        if lock_dir_rel == ".":
            prefix = "/repo" if in_docker else str(worktree_dir)
        else:
            prefix = f"/repo/{lock_dir_rel}" if in_docker else str(worktree_dir / lock_dir_rel)
        return [
            cli_bin, "audit",
            "--package-lock-only",
            "--ignore-scripts",
            "--json",
            "--cache", "/tmp/npm-cache",
            "--prefix", prefix,
        ]

    def parse_output(self, stdout: str, stderr: str, worktree_dir: Path, context: dict[str, Any]) -> list[RawFinding]:
        findings: list[RawFinding] = []
        lock_rel = (context.get("npm_locks") or ["package-lock.json"])[0]
        try:
            data = _extract_json_blob(stdout, "{") or {}
        except Exception:
            return findings
        for pkg, info in (data.get("vulnerabilities") or {}).items():
            if not isinstance(info, dict):
                continue
            sev = _SEVERITY_MAP.get(str(info.get("severity") or "moderate").lower(), Severity.MEDIUM)
            via_list = info.get("via") or []
            title = f"Vulnerable npm package `{pkg}`"
            adv_url = ""
            for v in via_list:
                if isinstance(v, dict):
                    title = str(v.get("title") or title)
                    adv_url = str(v.get("url") or "")
                    break
            rng = str(info.get("range") or "")
            findings.append(RawFinding(
                rule_id=f"npm-audit.{pkg}",
                title=f"npm: {title} (`{pkg}` {rng})"[:220],
                description=f"npm registry advisory affecting `{pkg}` ({rng}). {adv_url}".strip(),
                category="sca",
                severity=sev,
                confidence=Confidence.CONFIRMED,
                file_path=lock_rel,
                start_line=1,
                end_line=1,
                raw_snippet=f"{pkg} ({rng})",
                owasp_refs=["A06:2025"],
                technical_fix=f"Upgrade `{pkg}` to a non-vulnerable semver release and regenerate `{lock_rel}`.",
                validation_steps=f"Re-run `npm audit --package-lock-only` on `{lock_rel}`.",
            ))
        return findings[:60]


class YarnAuditAdapter(_CliScannerBase):
    VERSION = "1.22.22"
    tool_name = "yarn-audit"
    display_name = "Yarn Audit (Lockfile-Only)"
    binary_name = "yarn"
    tier = "DEEP"
    category = "sca"
    allow_network = False
    timeout_seconds = 120
    acceptable_exit_codes = tuple(range(0, 32))

    def is_applicable(self, worktree_dir: Path, context: dict[str, Any]) -> bool:
        for p in _walk_repo_files(worktree_dir, context):
            if p.name == "yarn.lock" and (p.parent / "package.json").is_file():
                context["yarn_lock_rel"] = _repo_rel(p, worktree_dir)
                context["yarn_pkg_rel"] = _repo_rel(p.parent / "package.json", worktree_dir)
                return True
        return False

    def build_command(self, cli_bin: str, in_docker: bool, worktree_dir: Path, context: dict[str, Any]) -> list[str]:
        lock_p = f"/repo/{context['yarn_lock_rel']}" if in_docker else str(worktree_dir / context["yarn_lock_rel"])
        pkg_p = f"/repo/{context['yarn_pkg_rel']}" if in_docker else str(worktree_dir / context["yarn_pkg_rel"])
        if in_docker:
            return [
                "sh", "-c",
                'mkdir -p /tmp/yw && cp "$1" /tmp/yw/package.json && cp "$2" /tmp/yw/yarn.lock '
                f'&& cd /tmp/yw && {cli_bin} audit --json --cache-folder /tmp/ycache',
                "sh", pkg_p, lock_p,
            ]
        return [cli_bin, "audit", "--json"]

    def parse_output(self, stdout: str, stderr: str, worktree_dir: Path, context: dict[str, Any]) -> list[RawFinding]:
        findings: list[RawFinding] = []
        seen: set[str] = set()
        lock_rel = context.get("yarn_lock_rel") or "yarn.lock"
        for ln in (stdout or "").splitlines():
            s = ln.strip()
            if not s.startswith("{"):
                continue
            try:
                obj = json.loads(s)
            except json.JSONDecodeError:
                continue
            if obj.get("type") != "auditAdvisory":
                continue
            adv = (obj.get("data") or {}).get("advisory") or {}
            aid = str(adv.get("github_advisory_id") or adv.get("id") or "")
            if not aid or aid in seen:
                continue
            seen.add(aid)
            pkg = str(adv.get("module_name") or "package")
            sev = _SEVERITY_MAP.get(str(adv.get("severity") or "moderate").lower(), Severity.MEDIUM)
            findings.append(RawFinding(
                rule_id=f"yarn-audit.{aid}",
                title=f"Yarn Advisory {aid} in `{pkg}`: {str(adv.get('title') or '')[:110]}",
                description=str(adv.get("overview") or adv.get("title") or aid)[:800],
                category="sca",
                severity=sev,
                confidence=Confidence.CONFIRMED,
                file_path=lock_rel,
                start_line=1,
                end_line=1,
                raw_snippet=f"{pkg} -> patched: {adv.get('patched_versions')}",
                cwe_ids=[str(c) for c in (adv.get("cves") or [])][:4],
                owasp_refs=["A06:2025"],
                technical_fix=str(adv.get("recommendation") or f"Upgrade `{pkg}` to `{adv.get('patched_versions')}`."),
                validation_steps="Re-run `yarn audit`.",
            ))
        return findings[:50]


class CargoAuditAdapter(_CliScannerBase):
    VERSION = "0.23.0"
    tool_name = "cargo-audit"
    display_name = "RustSec Cargo-audit"
    binary_name = "cargo-audit"
    tier = "STANDARD"
    category = "sca"
    allow_network = False
    timeout_seconds = 120
    acceptable_exit_codes = (0, 1)
    offline_intel_dataset = "rustsec"
    require_offline_intel = True
    known_limitations = (
        "Offline RustSec CVE scanning requires a verified local rustsec advisory snapshot; "
        "fails closed with NOT_VERIFIED (MISSING_VULN_DB_SNAPSHOT) when absent.",
    )

    def is_applicable(self, worktree_dir: Path, context: dict[str, Any]) -> bool:
        locks = [_repo_rel(p, worktree_dir) for p in _walk_repo_files(worktree_dir, context) if p.name == "Cargo.lock"]
        context["cargo_locks"] = locks[:2]
        return bool(locks)

    def build_command(self, cli_bin: str, in_docker: bool, worktree_dir: Path, context: dict[str, Any]) -> list[str]:
        lock_rel = context["cargo_locks"][0]
        target = f"/repo/{lock_rel}" if in_docker else str(worktree_dir / lock_rel)
        return [cli_bin, "audit", "--json", "--db", "/tmp/rustsec-db", "-f", target]

    def parse_output(self, stdout: str, stderr: str, worktree_dir: Path, context: dict[str, Any]) -> list[RawFinding]:
        findings: list[RawFinding] = []
        lock_rel = (context.get("cargo_locks") or ["Cargo.lock"])[0]
        try:
            data = _extract_json_blob(stdout, "{") or {}
        except Exception:
            return findings
        for item in ((data.get("vulnerabilities") or {}).get("list") or []):
            adv = item.get("advisory") or {}
            rid = str(adv.get("id") or "RUSTSEC")
            pkg = str(adv.get("package") or "crate")
            patched = ((item.get("versions") or {}).get("patched") or ["latest"])
            findings.append(RawFinding(
                rule_id=f"cargo-audit.{rid}",
                title=f"{rid} in Rust crate `{pkg}`: {str(adv.get('title') or '')[:120]}",
                description=str(adv.get("description") or adv.get("title") or rid)[:800],
                category="sca",
                severity=Severity.HIGH,
                confidence=Confidence.CONFIRMED,
                file_path=lock_rel,
                start_line=1,
                end_line=1,
                raw_snippet=f"{pkg} -> patched: {', '.join(str(x) for x in patched)}",
                owasp_refs=["A06:2025"],
                technical_fix=f"Update `{pkg}` in `Cargo.toml`/`Cargo.lock` to `{patched[0]}`.",
                validation_steps=f"Re-run `cargo-audit audit -f {lock_rel}`.",
            ))
        return findings


class GovulncheckAdapter(_CliScannerBase):
    VERSION = "1.1.4"
    tool_name = "govulncheck"
    display_name = "Go Govulncheck"
    binary_name = "govulncheck"
    tier = "STANDARD"
    category = "sca"
    allow_network = False
    timeout_seconds = 180
    acceptable_exit_codes = (0, 3)
    docker_opts = {"tmpfs_size": "256m", "memory": "1024m"}
    offline_intel_dataset = "go_vulndb"
    require_offline_intel = True
    known_limitations = (
        "Offline Go vulnerability scanning requires a verified local go_vulndb snapshot; "
        "fails closed with NOT_VERIFIED (MISSING_VULN_DB_SNAPSHOT) when absent.",
    )

    def is_applicable(self, worktree_dir: Path, context: dict[str, Any]) -> bool:
        mods = [_repo_rel(p, worktree_dir) for p in _walk_repo_files(worktree_dir, context) if p.name == "go.mod"]
        context["go_mods"] = mods[:2]
        return bool(mods)

    def build_command(self, cli_bin: str, in_docker: bool, worktree_dir: Path, context: dict[str, Any]) -> list[str]:
        mod_rel = context["go_mods"][0]
        mod_dir = str(Path(mod_rel).parent).replace("\\", "/")
        c_dir = "/repo" if mod_dir == "." else f"/repo/{mod_dir}"
        if not in_docker:
            c_dir = str(worktree_dir if mod_dir == "." else (worktree_dir / mod_dir))
            return [cli_bin, "-C", c_dir, "-format", "json", "./..."]
        return [
            "sh", "-c",
            f'GOPATH=/tmp/go GOCACHE=/tmp/gocache GOMODCACHE=/tmp/gomod {cli_bin} -C "$1" -format json ./...',
            "sh", c_dir,
        ]

    def parse_output(self, stdout: str, stderr: str, worktree_dir: Path, context: dict[str, Any]) -> list[RawFinding]:
        osv_map: dict[str, dict[str, Any]] = {}
        found_ids: list[str] = []
        dec = json.JSONDecoder()
        text = stdout or ""
        pos = 0
        while pos < len(text):
            idx = text.find("{", pos)
            if idx < 0:
                break
            try:
                obj, end = dec.raw_decode(text, idx)
                pos = end
            except json.JSONDecodeError:
                pos = idx + 1
                continue
            if not isinstance(obj, dict):
                continue
            if "osv" in obj and isinstance(obj["osv"], dict):
                oid = str(obj["osv"].get("id") or "")
                if oid:
                    osv_map[oid] = obj["osv"]
            if "finding" in obj and isinstance(obj["finding"], dict):
                oid = str(obj["finding"].get("osv") or "")
                if oid and oid not in found_ids:
                    found_ids.append(oid)
        mod_rel = (context.get("go_mods") or ["go.mod"])[0]
        findings: list[RawFinding] = []
        for oid in found_ids:
            meta = osv_map.get(oid, {})
            summary = str(meta.get("summary") or meta.get("details") or oid)
            findings.append(RawFinding(
                rule_id=f"govulncheck.{oid}",
                title=f"Go Vulnerability {oid}: {summary[:130]}",
                description=str(meta.get("details") or summary)[:800],
                category="sca",
                severity=Severity.HIGH,
                confidence=Confidence.CONFIRMED,
                file_path=mod_rel,
                start_line=1,
                end_line=1,
                raw_snippet=oid,
                owasp_refs=["A06:2025"],
                technical_fix=f"Upgrade affected Go module in `{mod_rel}` and run `govulncheck ./...`.",
                validation_steps="Re-run `govulncheck ./...`.",
            ))
        return findings


class CosignSlsaAdapter(_CliScannerBase):
    VERSION = "3.1.6"
    tool_name = "cosign-slsa"
    display_name = "Sigstore Cosign + SLSA Verifier"
    binary_name = "cosign"
    tier = "STANDARD"
    category = "supply_chain"
    timeout_seconds = 60
    acceptable_exit_codes = (0,)

    _FROM_RE = re.compile(r"^\s*FROM\s+(--platform=\S+\s+)?([^\s#]+)", re.IGNORECASE)

    def is_applicable(self, worktree_dir: Path, context: dict[str, Any]) -> bool:
        dfiles = [
            _repo_rel(p, worktree_dir)
            for p in _walk_repo_files(worktree_dir, context)
            if p.name == "Dockerfile" or p.name.endswith(".Dockerfile") or p.name.startswith("Dockerfile.")
        ]
        context["cosign_dockerfiles"] = dfiles[:20]
        return bool(dfiles)

    def build_command(self, cli_bin: str, in_docker: bool, worktree_dir: Path, context: dict[str, Any]) -> list[str]:
        return [cli_bin, "version", "--json"]

    def parse_output(self, stdout: str, stderr: str, worktree_dir: Path, context: dict[str, Any]) -> list[RawFinding]:
        findings: list[RawFinding] = []
        stages: set[str] = set()
        for rel in context.get("cosign_dockerfiles") or []:
            p = worktree_dir / rel
            try:
                lines = p.read_text(encoding="utf-8", errors="ignore").splitlines()
            except Exception:
                continue
            for idx, ln in enumerate(lines, start=1):
                m = self._FROM_RE.match(ln)
                if not m:
                    continue
                img = m.group(2)
                low_ln = ln.lower()
                if " as " in low_ln:
                    alias = ln.split()[-1].strip()
                    stages.add(alias)
                if img in stages or img == "scratch" or img.startswith("$"):
                    continue
                if "@sha256:" not in img:
                    findings.append(RawFinding(
                        rule_id="cosign-slsa.unpinned-base-image-digest",
                        title=f"Base Image `{img}` Not Pinned by Immutable `@sha256:` Digest",
                        description=f"`{rel}` line {idx} pulls `{img}` by mutable tag without `@sha256:` digest or Cosign signature verification.",
                        category="supply_chain",
                        severity=Severity.MEDIUM if ":latest" not in img else Severity.HIGH,
                        confidence=Confidence.CONFIRMED,
                        file_path=rel,
                        start_line=idx,
                        end_line=idx,
                        raw_snippet=ln.strip()[:180],
                        cwe_ids=["CWE-829"],
                        owasp_refs=["A08:2025"],
                        technical_fix=f"Pin `{img}` to `image@sha256:<digest>` and verify OCI attestations with `cosign verify`.",
                        validation_steps=f"Run `cosign verify {img}` and pin the verified `@sha256:` digest.",
                    ))
        return findings[:40]


class GuardDogAdapter(_CliScannerBase):
    VERSION = "2.2.0"
    tool_name = "guarddog"
    display_name = "Datadog GuardDog Malicious Package Scanner"
    binary_name = "guarddog"
    tier = "STANDARD"
    category = "supply_chain"
    allow_network = False
    timeout_seconds = 120
    acceptable_exit_codes = (0, 1)

    def is_applicable(self, worktree_dir: Path, context: dict[str, Any]) -> bool:
        reqs = [_repo_rel(p, worktree_dir) for p in _walk_repo_files(worktree_dir, context) if p.name == "requirements.txt"]
        context["guarddog_reqs"] = reqs[:2]
        return bool(reqs)

    def build_command(self, cli_bin: str, in_docker: bool, worktree_dir: Path, context: dict[str, Any]) -> list[str]:
        req = context["guarddog_reqs"][0]
        target = f"/repo/{req}" if in_docker else str(worktree_dir / req)
        return [cli_bin, "pypi", "verify", target, "--output-format=json"]

    def parse_output(self, stdout: str, stderr: str, worktree_dir: Path, context: dict[str, Any]) -> list[RawFinding]:
        findings: list[RawFinding] = []
        req = (context.get("guarddog_reqs") or ["requirements.txt"])[0]
        text = (stdout or "").strip()
        i_obj = text.find("{")
        i_arr = text.find("[")
        opener = "[" if (i_arr != -1 and (i_obj == -1 or i_arr < i_obj)) else "{"
        try:
            data = _extract_json_blob(text, opener) or []
        except Exception:
            return findings
        entries = data if isinstance(data, list) else (data.get("results") or [])
        for entry in entries:
            if not isinstance(entry, dict):
                continue
            dep = str(entry.get("dependency") or entry.get("package") or "package")
            res = entry.get("result") or {}
            issues = res.get("issues") if isinstance(res, dict) else None
            if not isinstance(issues, dict):
                continue
            for rule_name, hits in issues.items():
                if not hits:
                    continue
                findings.append(RawFinding(
                    rule_id=f"guarddog.{rule_name}",
                    title=f"GuardDog Malicious Package Signal `{rule_name}` in `{dep}`",
                    description=f"Datadog GuardDog flagged `{dep}` for supply-chain risk `{rule_name}`.",
                    category="supply_chain",
                    severity=Severity.CRITICAL,
                    confidence=Confidence.HIGH,
                    file_path=req,
                    start_line=1,
                    end_line=1,
                    raw_snippet=f"{dep}: {rule_name}",
                    cwe_ids=["CWE-506"],
                    owasp_refs=["A08:2025"],
                    technical_fix=f"Inspect `{dep}` release provenance immediately and remove typosquatted/compromised package.",
                    validation_steps=f"Re-run `guarddog pypi verify {req}`.",
                ))
        return findings


class LicensePolicyAdapter(BuiltinAnalyzerBase):
    VERSION = "5.0.0"
    tool_name = "license-checker"
    display_name = "License Policy Compliance Checker"
    tier = "DEEP"
    category = "supply_chain"
    timeout_seconds = 60
    supported_operations = ("license_inventory", "spdx_policy_evaluation")
    applicable_artifacts = ("package.json", "package-lock.json", "pyproject.toml", "Cargo.toml", "LICENSE")

    _COPYLEFT_RE = re.compile(r"\b(AGPL|GPL-2|GPL-3|GPLv2|GPLv3|SSPL|CC-BY-NC|UNLICENSED)\b", re.IGNORECASE)
    _TOML_LIC_RE = re.compile(r'^\s*license\s*=\s*(?:\{\s*text\s*=\s*)?["\']([^"\']+)["\']', re.MULTILINE)

    def is_applicable(self, worktree_dir: Path, context: dict[str, Any]) -> bool:
        return any(
            p.name.lower() in ("package.json", "package-lock.json", "pyproject.toml", "cargo.toml", "license", "license.md", "license.txt")
            for p in _walk_repo_files(worktree_dir, context)
        )

    def analyze(self, worktree_dir: Path, context: dict[str, Any]) -> list[RawFinding]:
        findings: list[RawFinding] = []
        inventory: list[dict[str, str]] = []
        has_root_license = any((worktree_dir / n).is_file() for n in ("LICENSE", "LICENSE.md", "LICENSE.txt", "COPYING"))
        if not has_root_license:
            findings.append(RawFinding(
                rule_id="license-checker.missing-root-license",
                title="Repository Missing Top-Level `LICENSE` File",
                description="No top-level `LICENSE` file found; default copyright restricts downstream usage/compliance.",
                category="supply_chain",
                severity=Severity.LOW,
                native_severity="LOW",
                confidence=Confidence.CONFIRMED,
                file_path="LICENSE",
                start_line=1,
                end_line=1,
                raw_snippet="Missing LICENSE file",
                owasp_refs=["A06:2025"],
                technical_fix="Add an explicit SPDX-compliant `LICENSE` file at the repository root.",
                validation_steps="Verify `LICENSE` file exists.",
            ))
        for p in _walk_repo_files(worktree_dir, context):
            rel = _repo_rel(p, worktree_dir)
            if p.name == "package.json":
                try:
                    data = json.loads(p.read_text(encoding="utf-8", errors="ignore"))
                except Exception:
                    continue
                pkg_name = str(data.get("name") or rel)
                lic = str(data.get("license") or "").strip()
                inventory.append({"component": pkg_name, "file": rel, "license": lic or "UNDECLARED"})
                if not lic:
                    findings.append(RawFinding(
                        rule_id="license-checker.undeclared-package-license",
                        title=f"Undeclared License in `{rel}`",
                        description=f"Package manifest `{rel}` does not declare an SPDX `license` field.",
                        category="supply_chain",
                        severity=Severity.LOW,
                        native_severity="LOW",
                        confidence=Confidence.CONFIRMED,
                        file_path=rel,
                        start_line=1,
                        end_line=1,
                        raw_snippet=f'"name": "{pkg_name}" (missing license)',
                        owasp_refs=["A06:2025"],
                        technical_fix="Add an approved SPDX `license` identifier to `package.json`.",
                        validation_steps="Verify `license` field in `package.json`.",
                    ))
                    continue
                m = self._COPYLEFT_RE.search(lic)
                if m:
                    findings.append(RawFinding(
                        rule_id=f"license-checker.restrictive-{m.group(1).lower()}",
                        title=f"Restrictive / Copyleft License `{lic}` Declared in `{rel}`",
                        description=f"`{rel}` declares license `{lic}`, requiring legal/compliance review for proprietary distribution.",
                        category="supply_chain",
                        severity=Severity.MEDIUM,
                        native_severity="MEDIUM",
                        confidence=Confidence.CONFIRMED,
                        file_path=rel,
                        start_line=1,
                        end_line=1,
                        raw_snippet=f'"license": "{lic}"',
                        owasp_refs=["A06:2025"],
                        technical_fix="Review copyleft/non-commercial obligations with legal counsel or replace with permissive SPDX alternative.",
                        validation_steps="Confirm approved SPDX license identifier.",
                    ))
            elif p.name == "package-lock.json":
                try:
                    data = json.loads(p.read_text(encoding="utf-8", errors="ignore"))
                except Exception:
                    continue
                for pkg_key, pkg_meta in (data.get("packages") or {}).items():
                    if not isinstance(pkg_meta, dict) or not pkg_key:
                        continue
                    lic = str(pkg_meta.get("license") or "").strip()
                    if lic:
                        inventory.append({"component": pkg_key, "file": rel, "license": lic})
                    m = self._COPYLEFT_RE.search(lic)
                    if m:
                        findings.append(RawFinding(
                            rule_id=f"license-checker.dependency-{m.group(1).lower()}",
                            title=f"Dependency `{pkg_key}` Uses Restrictive License `{lic}`",
                            description=f"Lockfile `{rel}` includes `{pkg_key}` under `{lic}`.",
                            category="supply_chain",
                            severity=Severity.MEDIUM,
                            native_severity="MEDIUM",
                            confidence=Confidence.CONFIRMED,
                            file_path=rel,
                            start_line=1,
                            end_line=1,
                            raw_snippet=f"{pkg_key}: {lic}",
                            owasp_refs=["A06:2025"],
                            technical_fix="Review copyleft obligations or replace dependency with a permissive alternative.",
                            validation_steps="Verify dependency license inventory in `package-lock.json`.",
                        ))
            elif p.name.lower() in ("pyproject.toml", "cargo.toml"):
                text = p.read_text(encoding="utf-8", errors="ignore")
                tm = self._TOML_LIC_RE.search(text)
                if tm:
                    lic = tm.group(1).strip()
                    inventory.append({"component": rel, "file": rel, "license": lic})
                    cm = self._COPYLEFT_RE.search(lic)
                    if cm:
                        findings.append(RawFinding(
                            rule_id=f"license-checker.restrictive-{cm.group(1).lower()}",
                            title=f"Restrictive / Copyleft License `{lic}` Declared in `{rel}`",
                            description=f"`{rel}` declares license `{lic}`, requiring legal/compliance review.",
                            category="supply_chain",
                            severity=Severity.MEDIUM,
                            native_severity="MEDIUM",
                            confidence=Confidence.CONFIRMED,
                            file_path=rel,
                            start_line=1,
                            end_line=1,
                            raw_snippet=f'license = "{lic}"',
                            owasp_refs=["A06:2025"],
                            technical_fix="Review copyleft obligations with legal counsel or select an approved SPDX license.",
                            validation_steps=f"Verify `license` declaration in `{rel}`.",
                        ))
        context["license_inventory"] = inventory[:200]
        return findings[:30]


class BomctlAdapter(BuiltinAnalyzerBase):
    VERSION = "0.4.3"
    tool_name = "bomctl"
    display_name = "OpenSSF BOMCTL SBOM Validator"
    tier = "DEEP"
    category = "supply_chain"
    timeout_seconds = 90
    supported_operations = ("sbom_validation", "sbom_inventory")
    applicable_artifacts = ("*.cdx.json", "*.spdx.json", "bom.json", "sbom.json")
    known_limitations = (
        "Performs CycloneDX/SPDX SBOM schema, component PURL, and metadata validation only; "
        "does NOT perform CVE vulnerability detection.",
    )

    def is_applicable(self, worktree_dir: Path, context: dict[str, Any]) -> bool:
        sboms = [
            _repo_rel(p, worktree_dir)
            for p in _walk_repo_files(worktree_dir, context)
            if p.name.endswith((".cdx.json", ".spdx.json", "bom.json", "sbom.json"))
        ]
        context["sbom_files"] = sboms[:5]
        return bool(sboms)

    def analyze(self, worktree_dir: Path, context: dict[str, Any]) -> list[RawFinding]:
        findings: list[RawFinding] = []
        validated_components = 0
        for rel in context.get("sbom_files") or []:
            try:
                doc = json.loads((worktree_dir / rel).read_text(encoding="utf-8", errors="ignore"))
            except Exception:
                findings.append(RawFinding(
                    rule_id="bomctl.malformed-sbom-json",
                    title=f"Malformed SBOM Document (`{rel}`)",
                    description=f"`{rel}` is not valid JSON and cannot be ingested as a CycloneDX or SPDX SBOM.",
                    category="supply_chain",
                    severity=Severity.MEDIUM,
                    native_severity="MEDIUM",
                    confidence=Confidence.CONFIRMED,
                    file_path=rel,
                    start_line=1,
                    end_line=1,
                    raw_snippet="Invalid JSON SBOM",
                    owasp_refs=["A08:2025"],
                    technical_fix="Regenerate CycloneDX 1.5+ or SPDX 2.3 SBOM using `syft`.",
                    validation_steps=f"Validate `{rel}` schema.",
                ))
                continue
            if not isinstance(doc, dict) or not (doc.get("bomFormat") == "CycloneDX" or "spdxVersion" in doc):
                findings.append(RawFinding(
                    rule_id="bomctl.unrecognized-sbom-schema",
                    title=f"SBOM Missing `bomFormat`/`spdxVersion` Header (`{rel}`)",
                    description=f"`{rel}` lacks standard CycloneDX or SPDX top-level format fields.",
                    category="supply_chain",
                    severity=Severity.LOW,
                    native_severity="LOW",
                    confidence=Confidence.HIGH,
                    file_path=rel,
                    start_line=1,
                    end_line=1,
                    raw_snippet="Missing bomFormat/spdxVersion",
                    owasp_refs=["A08:2025"],
                    technical_fix="Export compliant CycloneDX (`bomFormat: CycloneDX`) or SPDX (`spdxVersion`) JSON.",
                    validation_steps="Re-validate SBOM schema.",
                ))
                continue

            if doc.get("bomFormat") == "CycloneDX":
                if not doc.get("specVersion"):
                    findings.append(RawFinding(
                        rule_id="bomctl.missing-spec-version",
                        title=f"CycloneDX SBOM Missing `specVersion` (`{rel}`)",
                        description=f"CycloneDX document `{rel}` omits required `specVersion` field.",
                        category="supply_chain",
                        severity=Severity.LOW,
                        native_severity="LOW",
                        confidence=Confidence.CONFIRMED,
                        file_path=rel,
                        start_line=1,
                        end_line=1,
                        raw_snippet="Missing specVersion",
                        owasp_refs=["A08:2025"],
                        technical_fix="Set `specVersion` (e.g. `1.6`) in CycloneDX SBOM.",
                        validation_steps="Re-validate CycloneDX document.",
                    ))
                comps = doc.get("components") or []
                validated_components += len(comps)
                missing_purl = [
                    str(c.get("name") or "unnamed")
                    for c in comps
                    if isinstance(c, dict) and not str(c.get("purl") or "").strip()
                ]
                if missing_purl:
                    findings.append(RawFinding(
                        rule_id="bomctl.components-missing-purl",
                        title=f"SBOM Components Missing Package URL (`purl`) in `{rel}`",
                        description=(
                            f"{len(missing_purl)} component(s) in `{rel}` lack a `purl` identifier "
                            f"(examples: {', '.join(missing_purl[:5])}), preventing reliable supply-chain matching."
                        ),
                        category="supply_chain",
                        severity=Severity.LOW,
                        native_severity="LOW",
                        confidence=Confidence.CONFIRMED,
                        file_path=rel,
                        start_line=1,
                        end_line=1,
                        raw_snippet=f"Missing purl: {', '.join(missing_purl[:5])}",
                        owasp_refs=["A08:2025"],
                        technical_fix="Populate standard `pkg:` PURLs for every SBOM component.",
                        validation_steps="Verify all components include valid `purl` entries.",
                    ))
            else:
                pkgs = doc.get("packages") or []
                validated_components += len(pkgs)
                if not doc.get("SPDXID") or not doc.get("documentNamespace"):
                    findings.append(RawFinding(
                        rule_id="bomctl.incomplete-spdx-header",
                        title=f"SPDX SBOM Missing Required Metadata (`{rel}`)",
                        description=f"SPDX document `{rel}` is missing `SPDXID` or `documentNamespace`.",
                        category="supply_chain",
                        severity=Severity.LOW,
                        native_severity="LOW",
                        confidence=Confidence.CONFIRMED,
                        file_path=rel,
                        start_line=1,
                        end_line=1,
                        raw_snippet="Missing SPDXID/documentNamespace",
                        owasp_refs=["A08:2025"],
                        technical_fix="Include `SPDXID` and `documentNamespace` per SPDX 2.3 specification.",
                        validation_steps="Re-validate SPDX header fields.",
                    ))
        context["sbom_validated_components"] = validated_components
        return findings


class ConftestAdapter(_CliScannerBase):
    VERSION = "0.71.1"
    tool_name = "conftest"
    display_name = "OPA Conftest Rego Policy Engine"
    binary_name = "conftest"
    tier = "QUICK"
    category = "iac"
    timeout_seconds = 60
    acceptable_exit_codes = (0, 1, 2)

    def is_applicable(self, worktree_dir: Path, context: dict[str, Any]) -> bool:
        k8s = _find_k8s_manifests(worktree_dir, context)
        compose = [
            _repo_rel(p, worktree_dir)
            for p in _walk_repo_files(worktree_dir, context)
            if p.name.lower() in ("compose.yaml", "compose.yml", "docker-compose.yml", "docker-compose.yaml")
        ]
        targets = (k8s + compose)[:25]
        context["conftest_targets"] = targets
        context["has_local_policy"] = (worktree_dir / "policy").is_dir() and any((worktree_dir / "policy").glob("*.rego"))
        return bool(targets)

    def build_command(self, cli_bin: str, in_docker: bool, worktree_dir: Path, context: dict[str, Any]) -> list[str]:
        targets = [f"/repo/{t}" if in_docker else str(worktree_dir / t) for t in context["conftest_targets"]]
        if context.get("has_local_policy"):
            pol = "/repo/policy" if in_docker else str(worktree_dir / "policy")
        else:
            pol = "/opt/securescan-rego" if in_docker else str(Path(__file__).resolve().parents[3] / "infrastructure" / "docker" / "rego")
        return [cli_bin, "test", *targets, "--policy", pol, "--output", "json", "--no-color"]

    def parse_output(self, stdout: str, stderr: str, worktree_dir: Path, context: dict[str, Any]) -> list[RawFinding]:
        findings: list[RawFinding] = []
        try:
            items = _extract_json_blob(stdout, "[") or []
        except Exception:
            return findings
        for entry in items:
            if not isinstance(entry, dict):
                continue
            fpath = _strip_repo_prefix(entry.get("filename") or ".", worktree_dir)
            for fail in entry.get("failures", []) or []:
                msg = str(fail.get("msg") or "OPA policy violation")
                findings.append(RawFinding(
                    rule_id="conftest.rego-deny",
                    title=f"OPA Conftest Policy Deny: {msg[:130]}",
                    description=f"OPA Rego policy denied `{fpath}`: {msg}",
                    category="iac",
                    severity=Severity.HIGH,
                    confidence=Confidence.CONFIRMED,
                    file_path=fpath,
                    start_line=1,
                    end_line=1,
                    raw_snippet=msg,
                    cwe_ids=["CWE-250"],
                    owasp_refs=["A02:2025"],
                    technical_fix=msg,
                    validation_steps=f"Re-run `conftest test {fpath}`.",
                ))
        return findings[:40]


class TfsecAdapter(_CliScannerBase):
    VERSION = "1.28.14"
    tool_name = "tfsec"
    display_name = "Aqua tfsec Terraform Scanner"
    binary_name = "tfsec"
    tier = "STANDARD"
    category = "iac"
    timeout_seconds = 120
    acceptable_exit_codes = (0, 1)

    def is_applicable(self, worktree_dir: Path, context: dict[str, Any]) -> bool:
        return any(p.suffix.lower() in (".tf", ".tfvars") for p in _walk_repo_files(worktree_dir, context))

    def build_command(self, cli_bin: str, in_docker: bool, worktree_dir: Path, context: dict[str, Any]) -> list[str]:
        target = "/repo" if in_docker else str(worktree_dir)
        return [cli_bin, target, "--format", "json", "--soft-fail", "--no-color"]

    def parse_output(self, stdout: str, stderr: str, worktree_dir: Path, context: dict[str, Any]) -> list[RawFinding]:
        findings: list[RawFinding] = []
        try:
            data = _extract_json_blob(stdout, "{") or {}
        except Exception:
            return findings
        for r in data.get("results", []) or []:
            rid = str(r.get("long_id") or r.get("rule_id") or "tfsec-rule")
            loc = r.get("location") or {}
            fpath = _strip_repo_prefix(loc.get("filename") or ".", worktree_dir)
            s_line = int(loc.get("start_line") or 1)
            e_line = int(loc.get("end_line") or s_line)
            desc = str(r.get("description") or r.get("rule_description") or rid)
            sev = _SEVERITY_MAP.get(str(r.get("severity") or "MEDIUM").lower(), Severity.MEDIUM)
            findings.append(RawFinding(
                rule_id=f"tfsec.{rid}",
                title=f"tfsec `{rid}`: {desc[:130]}",
                description=desc,
                category="iac",
                severity=sev,
                confidence=Confidence.CONFIRMED,
                file_path=fpath,
                start_line=s_line,
                end_line=max(s_line, e_line),
                raw_snippet=desc,
                owasp_refs=["A02:2025"],
                technical_fix=str(r.get("resolution") or desc),
                validation_steps=f"Re-run `tfsec` against `{fpath}`.",
            ))
        return findings[:50]


class TerrascanAdapter(_CliScannerBase):
    VERSION = "1.19.9"
    tool_name = "terrascan"
    display_name = "Tenable Terrascan"
    binary_name = "terrascan"
    tier = "STANDARD"
    category = "iac"
    timeout_seconds = 150
    acceptable_exit_codes = (0, 3, 4, 5)

    def is_applicable(self, worktree_dir: Path, context: dict[str, Any]) -> bool:
        return any(p.name == "Dockerfile" for p in _walk_repo_files(worktree_dir, context)) or bool(
            _find_k8s_manifests(worktree_dir, context)
        )

    def build_command(self, cli_bin: str, in_docker: bool, worktree_dir: Path, context: dict[str, Any]) -> list[str]:
        target = "/repo" if in_docker else str(worktree_dir)
        has_docker = any(p.name == "Dockerfile" for p in _walk_repo_files(worktree_dir, context))
        has_k8s = bool(_find_k8s_manifests(worktree_dir, context))
        if in_docker:
            parts: list[str] = []
            if has_k8s:
                parts.append(
                    f'(HOME=/opt/terrascan {cli_bin} scan -d "{target}" -p /opt/terrascan/.terrascan/pkg/policies/opa/rego -i k8s -o json 2>/dev/null || true)'
                )
            if has_docker:
                parts.append(
                    f'(HOME=/opt/terrascan {cli_bin} scan -d "{target}" -p /opt/terrascan/.terrascan/pkg/policies/opa/rego -i docker -o json 2>/dev/null || true)'
                )
            cmd = "; ".join(parts) if parts else f'HOME=/opt/terrascan {cli_bin} scan -d "{target}" -p /opt/terrascan/.terrascan/pkg/policies/opa/rego -o json'
            return ["sh", "-c", cmd]
        return [cli_bin, "scan", "-d", target, "-o", "json"]

    def parse_output(self, stdout: str, stderr: str, worktree_dir: Path, context: dict[str, Any]) -> list[RawFinding]:
        findings: list[RawFinding] = []
        dec = json.JSONDecoder()
        blobs: list[dict[str, Any]] = []
        pos = 0
        text = stdout or ""
        while pos < len(text):
            idx = text.find("{", pos)
            if idx < 0:
                break
            try:
                obj, end = dec.raw_decode(text, idx)
                if isinstance(obj, dict):
                    blobs.append(obj)
                pos = end
            except json.JSONDecodeError:
                pos = idx + 1
        for data in blobs:
            for v in ((data.get("results") or {}).get("violations") or []):
                rid = str(v.get("rule_id") or v.get("rule_name") or "rule")
                desc = str(v.get("description") or rid)
                fpath = _strip_repo_prefix(v.get("file") or ".", worktree_dir)
                line = max(1, int(v.get("line") or 1))
                sev = _SEVERITY_MAP.get(str(v.get("severity") or "MEDIUM").lower(), Severity.MEDIUM)
                findings.append(RawFinding(
                    rule_id=f"terrascan.{rid}",
                    title=f"Terrascan `{rid}`: {desc[:130]}",
                    description=desc,
                    category="iac",
                    severity=sev,
                    confidence=Confidence.CONFIRMED,
                    file_path=fpath,
                    start_line=line,
                    end_line=line,
                    raw_snippet=desc,
                    owasp_refs=["A02:2025"],
                    technical_fix=desc,
                    validation_steps=f"Re-run `terrascan scan -f {fpath}`.",
                ))
        return findings[:50]


class PolarisAdapter(_CliScannerBase):
    VERSION = "10.2.8"
    tool_name = "polaris"
    display_name = "Fairwinds Polaris K8s Auditor"
    binary_name = "polaris"
    tier = "STANDARD"
    category = "iac"
    timeout_seconds = 90
    acceptable_exit_codes = (0, 1, 3, 4)

    def is_applicable(self, worktree_dir: Path, context: dict[str, Any]) -> bool:
        manifests = _find_k8s_manifests(worktree_dir, context)
        context["polaris_manifests"] = manifests
        return bool(manifests)

    def build_command(self, cli_bin: str, in_docker: bool, worktree_dir: Path, context: dict[str, Any]) -> list[str]:
        m = context["polaris_manifests"][0]
        target = f"/repo/{m}" if in_docker else str(worktree_dir / m)
        return [cli_bin, "audit", "--audit-path", target, "--format", "json"]

    def parse_output(self, stdout: str, stderr: str, worktree_dir: Path, context: dict[str, Any]) -> list[RawFinding]:
        findings: list[RawFinding] = []
        try:
            data = _extract_json_blob(stdout, "{") or {}
        except Exception:
            return findings
        default_file = (context.get("polaris_manifests") or ["k8s.yaml"])[0]
        for res in data.get("Results", []) or []:
            fpath = _strip_repo_prefix(res.get("SourceName") or default_file, worktree_dir)
            pod_res = res.get("PodResult") or {}
            buckets = [res.get("Results") or {}, pod_res.get("Results") or {}]
            for c_res in pod_res.get("ContainerResults", []) or []:
                buckets.append(c_res.get("Results") or {})
            for b in buckets:
                for cid, check in (b or {}).items():
                    if not isinstance(check, dict) or check.get("Success", True):
                        continue
                    sev_raw = str(check.get("Severity") or "warning").lower()
                    if sev_raw == "ignore":
                        continue
                    sev = Severity.HIGH if sev_raw in ("danger", "error", "high") else Severity.MEDIUM
                    msg = str(check.get("Message") or cid)
                    findings.append(RawFinding(
                        rule_id=f"polaris.{cid}",
                        title=f"Polaris K8s `{cid}`: {msg[:130]}",
                        description=msg,
                        category="iac",
                        severity=sev,
                        confidence=Confidence.CONFIRMED,
                        file_path=fpath,
                        start_line=1,
                        end_line=1,
                        raw_snippet=msg,
                        owasp_refs=["A02:2025"],
                        technical_fix=msg,
                        validation_steps=f"Re-run `polaris audit --audit-path {fpath}`.",
                    ))
        return findings[:45]


class PlutoAdapter(_CliScannerBase):
    VERSION = "5.24.7"
    tool_name = "pluto"
    display_name = "Fairwinds Pluto Deprecated K8s API Detector"
    binary_name = "pluto"
    tier = "QUICK"
    category = "iac"
    timeout_seconds = 60
    acceptable_exit_codes = (0, 2, 3)

    def is_applicable(self, worktree_dir: Path, context: dict[str, Any]) -> bool:
        return bool(_find_k8s_manifests(worktree_dir, context))

    def build_command(self, cli_bin: str, in_docker: bool, worktree_dir: Path, context: dict[str, Any]) -> list[str]:
        target = "/repo" if in_docker else str(worktree_dir)
        return [cli_bin, "detect-files", "-d", target, "-o", "json"]

    def parse_output(self, stdout: str, stderr: str, worktree_dir: Path, context: dict[str, Any]) -> list[RawFinding]:
        findings: list[RawFinding] = []
        try:
            data = _extract_json_blob(stdout, "{") or {}
        except Exception:
            return findings
        for item in data.get("items", []) or []:
            api = item.get("api") or {}
            ver = str(api.get("version") or "deprecated-api")
            kind = str(api.get("kind") or "Resource")
            repl = str(api.get("replacementAPI") or "current stable API")
            fpath = _strip_repo_prefix(item.get("filePath") or ".", worktree_dir)
            removed = bool(item.get("removed"))
            findings.append(RawFinding(
                rule_id=f"pluto.deprecated-{kind.lower()}",
                title=f"Deprecated Kubernetes API `{ver}` (`{kind}`) in `{fpath}`",
                description=f"Resource `{item.get('name')}` uses deprecated/removed API `{ver}`; migrate to `{repl}`.",
                category="iac",
                severity=Severity.HIGH if removed else Severity.MEDIUM,
                confidence=Confidence.CONFIRMED,
                file_path=fpath,
                start_line=1,
                end_line=1,
                raw_snippet=f"apiVersion: {ver} (kind: {kind}) -> {repl}",
                owasp_refs=["A02:2025"],
                technical_fix=f"Update `apiVersion` from `{ver}` to `{repl}`.",
                validation_steps=f"Re-run `pluto detect-files -d {fpath}`.",
            ))
        return findings


class PinactAdapter(_CliScannerBase):
    VERSION = "5.0.2"
    tool_name = "pinact"
    display_name = "Pinact GitHub Action SHA Pinning Checker"
    binary_name = "pinact"
    tier = "QUICK"
    category = "cicd"
    allow_network = False
    env_passthrough = ("GITHUB_TOKEN",)
    timeout_seconds = 60
    acceptable_exit_codes = (0, 1)

    _UNPINNED_RE = re.compile(r"^\s*-?\s*uses:\s*([A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+)@([^\s#]+)")

    def is_applicable(self, worktree_dir: Path, context: dict[str, Any]) -> bool:
        wf_dir = worktree_dir / ".github" / "workflows"
        wfs = [_repo_rel(p, worktree_dir) for p in wf_dir.glob("*.y*ml")] if wf_dir.is_dir() else []
        context["pinact_wfs"] = wfs
        return bool(wfs)

    def build_command(self, cli_bin: str, in_docker: bool, worktree_dir: Path, context: dict[str, Any]) -> list[str]:
        targets = [f"/repo/{w}" if in_docker else str(worktree_dir / w) for w in context["pinact_wfs"]]
        return [cli_bin, "run", "--check", *targets]

    def parse_output(self, stdout: str, stderr: str, worktree_dir: Path, context: dict[str, Any]) -> list[RawFinding]:
        findings: list[RawFinding] = []
        for rel in context.get("pinact_wfs") or []:
            try:
                lines = (worktree_dir / rel).read_text(encoding="utf-8", errors="ignore").splitlines()
            except Exception:
                continue
            for idx, ln in enumerate(lines, start=1):
                m = self._UNPINNED_RE.match(ln)
                if not m:
                    continue
                action, ref = m.group(1), m.group(2)
                if not re.fullmatch(r"[0-9a-fA-F]{40}", ref):
                    findings.append(RawFinding(
                        rule_id="pinact.unpinned-github-action",
                        title=f"Unpinned GitHub Action `{action}@{ref}`",
                        description=f"`{rel}` line {idx} references mutable tag/branch `{ref}` instead of an immutable 40-char commit SHA.",
                        category="cicd",
                        severity=Severity.MEDIUM,
                        confidence=Confidence.CONFIRMED,
                        file_path=rel,
                        start_line=idx,
                        end_line=idx,
                        raw_snippet=ln.strip()[:180],
                        cwe_ids=["CWE-829"],
                        owasp_refs=["A08:2025"],
                        technical_fix=f"Run `pinact run` to pin `{action}` to a full 40-character commit SHA.",
                        validation_steps=f"Re-run `pinact run --check {rel}`.",
                    ))
        return findings[:40]


class CheckmakeAdapter(_CliScannerBase):
    VERSION = "0.3.2"
    tool_name = "checkmake"
    display_name = "Checkmake Makefile Linter"
    binary_name = "checkmake"
    tier = "QUICK"
    category = "cicd"
    timeout_seconds = 45
    acceptable_exit_codes = (0, 1, 2)

    def is_applicable(self, worktree_dir: Path, context: dict[str, Any]) -> bool:
        mfs = [_repo_rel(p, worktree_dir) for p in _walk_repo_files(worktree_dir, context) if p.name == "Makefile"]
        context["makefiles"] = mfs[:10]
        return bool(mfs)

    def build_command(self, cli_bin: str, in_docker: bool, worktree_dir: Path, context: dict[str, Any]) -> list[str]:
        mf = context["makefiles"][0]
        target = f"/repo/{mf}" if in_docker else str(worktree_dir / mf)
        return [cli_bin, "--format={{.Rule}}|{{.LineNumber}}|{{.Violation}}\n", target]

    def parse_output(self, stdout: str, stderr: str, worktree_dir: Path, context: dict[str, Any]) -> list[RawFinding]:
        findings: list[RawFinding] = []
        mf = (context.get("makefiles") or ["Makefile"])[0]
        for ln in (stdout or "").splitlines():
            parts = ln.strip().split("|", 2)
            if len(parts) != 3:
                continue
            rule, line_s, msg = parts
            try:
                line_no = max(1, int(line_s))
            except ValueError:
                line_no = 1
            findings.append(RawFinding(
                rule_id=f"checkmake.{rule}",
                title=f"Makefile `{rule}`: {msg[:130]}",
                description=msg,
                category="cicd",
                severity=Severity.LOW,
                confidence=Confidence.CONFIRMED,
                file_path=mf,
                start_line=line_no,
                end_line=line_no,
                raw_snippet=msg,
                owasp_refs=["A08:2025"],
                technical_fix=msg,
                validation_steps=f"Re-run `checkmake {mf}`.",
            ))
        return findings


class PicklescanAdapter(_CliScannerBase):
    VERSION = "0.0.21"
    tool_name = "picklescan"
    display_name = "Picklescan ML Deserialization Scanner"
    binary_name = "picklescan"
    tier = "QUICK"
    category = "ai_security"
    timeout_seconds = 90
    acceptable_exit_codes = (0, 1)

    _EXTS = {".pkl", ".pickle", ".pt", ".pth", ".bin", ".joblib"}

    def is_applicable(self, worktree_dir: Path, context: dict[str, Any]) -> bool:
        files = [_repo_rel(p, worktree_dir) for p in _walk_repo_files(worktree_dir, context) if p.suffix.lower() in self._EXTS]
        context["pickle_files"] = files[:20]
        return bool(files)

    def build_command(self, cli_bin: str, in_docker: bool, worktree_dir: Path, context: dict[str, Any]) -> list[str]:
        p = context["pickle_files"][0]
        target = f"/repo/{p}" if in_docker else str(worktree_dir / p)
        return [cli_bin, "--path", target]

    def parse_output(self, stdout: str, stderr: str, worktree_dir: Path, context: dict[str, Any]) -> list[RawFinding]:
        findings: list[RawFinding] = []
        p = (context.get("pickle_files") or ["model.pkl"])[0]
        combined = "\n".join(filter(None, [stdout, stderr]))
        for ln in combined.splitlines():
            low = ln.lower()
            if "dangerous import" in low or "infected" in low:
                findings.append(RawFinding(
                    rule_id="picklescan.malicious-opcode",
                    title=f"Malicious Pickle Deserialization Opcode in `{p}`",
                    description=ln.strip(),
                    category="ai_security",
                    severity=Severity.CRITICAL,
                    confidence=Confidence.CONFIRMED,
                    file_path=p,
                    start_line=1,
                    end_line=1,
                    raw_snippet=ln.strip()[:240],
                    cwe_ids=["CWE-502"],
                    owasp_refs=["LLM05:2025", "A08:2025"],
                    technical_fix="Quarantine the infected checkpoint and replace with `safetensors` weights.",
                    validation_steps=f"Re-run `picklescan --path {p}`.",
                ))
        return findings


class RuffSecurityAdapter(_CliScannerBase):
    VERSION = "0.8.0"
    tool_name = "ruff-security"
    display_name = "Ruff Security Rules (S/B/BLE)"
    binary_name = "ruff"
    tier = "QUICK"
    category = "sast"
    timeout_seconds = 60
    acceptable_exit_codes = (0, 1)

    def is_applicable(self, worktree_dir: Path, context: dict[str, Any]) -> bool:
        return any(p.suffix.lower() == ".py" for p in _walk_repo_files(worktree_dir, context))

    def build_command(self, cli_bin: str, in_docker: bool, worktree_dir: Path, context: dict[str, Any]) -> list[str]:
        target = "/repo" if in_docker else str(worktree_dir)
        return [
            cli_bin, "check", target,
            "--select", "S,B,BLE",
            "--output-format", "json",
            "--no-cache",
            "--exit-zero",
            "--exclude", "tests,node_modules,.venv,venv",
        ]

    def parse_output(self, stdout: str, stderr: str, worktree_dir: Path, context: dict[str, Any]) -> list[RawFinding]:
        findings: list[RawFinding] = []
        try:
            items = _extract_json_blob(stdout, "[") or []
        except Exception:
            return findings
        for item in items:
            if not isinstance(item, dict):
                continue
            code = str(item.get("code") or "S000")
            msg = str(item.get("message") or code)
            fpath = _strip_repo_prefix(item.get("filename") or ".", worktree_dir)
            loc = item.get("location") or {}
            end_loc = item.get("end_location") or loc
            line = max(1, int(loc.get("row") or 1))
            end_line = max(line, int(end_loc.get("row") or line))
            sev = Severity.HIGH if code in {"S102", "S301", "S307", "S324", "S501", "S506", "S602", "S605", "S608"} else Severity.MEDIUM if code.startswith("S") else Severity.LOW
            findings.append(RawFinding(
                rule_id=f"ruff.{code}",
                title=f"Ruff `{code}`: {msg[:135]}",
                description=msg,
                category="sast",
                severity=sev,
                confidence=Confidence.HIGH,
                file_path=fpath,
                start_line=line,
                end_line=end_line,
                raw_snippet=msg,
                owasp_refs=["A03:2025"],
                technical_fix=msg,
                validation_steps=f"Re-run `ruff check --select {code} {fpath}`.",
            ))
        return findings[:60]
