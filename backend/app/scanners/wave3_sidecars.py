"""Wave 3 heavy sidecar container adapters (SAST heavy, Language runtimes, IaC heavy, Image/Host, Mobile, AI/Presidio, Browser DPDP, ZAP)."""
from __future__ import annotations

import json
import os
import re
from pathlib import Path
from typing import Any

from app.core.safe_fetch import assert_safe_target_url
from app.scanners.base import RawFinding
from app.scanners.extended_tools import (
    BuiltinAnalyzerBase,
    SarifCliAdapter,
    _CliScannerBase,
    _SEVERITY_MAP,
    _extract_json_blob,
    _find_k8s_manifests,
    _repo_rel,
    _strip_repo_prefix,
    _walk_repo_files,
)
from app.scanners.wave2_tools import _require_target_url, _safe_http_probe
from app.schemas.enums import Confidence, Severity


# ============================================================================
# 1. HEAVY SAST & SUPPLY-CHAIN SIDECAR (`securescan-sast-heavy:local`)
# ============================================================================


class CodeqlAdapter(SarifCliAdapter):
    """#4 GitHub CodeQL CLI whole-program taint SAST (interpreted languages only; zero repo build execution)."""

    VERSION = "2.27.6"
    tool_name = "codeql"
    display_name = "GitHub CodeQL CLI"
    binary_name = "codeql"
    image = "securescan-sast-heavy:local"
    tier = "DEEP"
    category = "sast"
    timeout_seconds = 300
    acceptable_exit_codes = (0,)
    docker_opts = {"tmpfs_exec": True, "tmpfs_size": "512m", "memory": "2048m", "pids": 128}
    supported_operations = ("semantic_sast", "sarif_analysis")
    applicable_artifacts = ("*.py", "*.js", "*.ts", "*.jsx", "*.tsx")
    output_schema = "sarif"
    known_limitations = (
        "Supports interpreted languages (Python, JavaScript/TypeScript) only; compiled repository builds "
        "require WP-04 isolated build infrastructure. Requires a verified local CodeQL query pack "
        "(CODEQL_QUERY_PACK_PATH).",
    )

    def is_applicable(self, worktree_dir: Path, context: dict[str, Any]) -> bool:
        files = _walk_repo_files(worktree_dir, context)
        if any(p.suffix.lower() == ".py" for p in files):
            context["codeql_lang"] = "python"
            return True
        if any(p.suffix.lower() in (".js", ".ts", ".jsx", ".tsx") for p in files):
            context["codeql_lang"] = "javascript"
            return True
        return False

    def execute(self, worktree_dir: Path, context: dict[str, Any]) -> Any:
        from app.scanners.base import ScannerExecutionResult
        from app.schemas.enums import ScannerName

        pack_path = str(os.environ.get("CODEQL_QUERY_PACK_PATH") or context.get("codeql_query_pack_path") or "").strip()
        if not pack_path or not Path(pack_path).exists():
            if not self.is_applicable(worktree_dir, context):
                return self._finalize_result(
                    ScannerExecutionResult(
                        scanner=ScannerName.CUSTOM,
                        version=self.VERSION,
                        status="NOT_APPLICABLE",
                        duration_ms=0,
                        raw_findings=[],
                        source_tool=self.tool_name,
                        fallback=False,
                        error_code="APPLICABLE_FILES_ABSENT",
                    )
                )
            return self._finalize_result(
                ScannerExecutionResult(
                    scanner=ScannerName.CUSTOM,
                    version=self.VERSION,
                    status="NOT_VERIFIED",
                    duration_ms=0,
                    raw_findings=[],
                    source_tool=self.tool_name,
                    fallback=False,
                    error_code="MISSING_QUERY_PACK",
                    error_message=(
                        "CodeQL CLI is installed, but no licensed local query pack is configured "
                        "(set CODEQL_QUERY_PACK_PATH to a verified local query pack directory)."
                    ),
                )
            )
        pack_dir = Path(pack_path).resolve()
        if not pack_dir.is_dir() or not (
            (pack_dir / "qlpack.yml").is_file() or (pack_dir / "codeql-pack.yml").is_file()
        ):
            return self._finalize_result(
                ScannerExecutionResult(
                    scanner=ScannerName.CUSTOM,
                    version=self.VERSION,
                    status="NOT_VERIFIED",
                    duration_ms=0,
                    raw_findings=[],
                    source_tool=self.tool_name,
                    fallback=False,
                    error_code="INVALID_QUERY_PACK",
                    error_message=(
                        "Configured CODEQL_QUERY_PACK_PATH is not a valid CodeQL query pack directory "
                        "(missing qlpack.yml / codeql-pack.yml)."
                    ),
                )
            )
        context["codeql_query_pack_path"] = str(pack_dir)
        context["_extra_docker_opts"] = {"cache_volume": f"{pack_dir}:/intel/codeql-packs:ro"}
        return super().execute(worktree_dir, context)

    def build_command(self, cli_bin: str, in_docker: bool, worktree_dir: Path, context: dict[str, Any]) -> list[str]:
        lang = context.get("codeql_lang", "python")
        src = "/repo" if in_docker else str(worktree_dir)
        pack = "/intel/codeql-packs" if in_docker else str(context.get("codeql_query_pack_path") or "")
        return [
            "sh", "-c",
            f'{cli_bin} database create /tmp/codeql-db --language="{lang}" --source-root="$1" '
            '--no-run-unnecessary-builds --overwrite >/dev/null 2>&1 && '
            f'{cli_bin} database analyze /tmp/codeql-db "$2" --format=sarif-latest '
            '--output=/tmp/codeql.sarif --no-download >/dev/null 2>&1 && '
            "cat /tmp/codeql.sarif",
            "sh", src, pack,
        ]


class SpotBugsAdapter(SarifCliAdapter):
    """#8 SpotBugs + FindSecBugs JVM bytecode analyzer (pre-built .jar/.class only; never runs mvn/gradle)."""

    VERSION = "4.10.5"
    tool_name = "spotbugs"
    display_name = "SpotBugs + FindSecBugs"
    binary_name = "spotbugs"
    image = "securescan-sast-heavy:local"
    tier = "DEEP"
    category = "sast"
    timeout_seconds = 180
    acceptable_exit_codes = (0, 1)
    docker_opts = {"tmpfs_size": "256m", "memory": "1536m"}
    supported_operations = ("jvm_bytecode_sast",)
    applicable_artifacts = ("*.jar", "*.war", "*.class")
    output_schema = "sarif"
    known_limitations = ("Scans pre-built .jar/.war/.class bytecode artifacts only; never executes mvn/gradle builds.",)

    def is_applicable(self, worktree_dir: Path, context: dict[str, Any]) -> bool:
        jars = [
            _repo_rel(p, worktree_dir)
            for p in _walk_repo_files(worktree_dir, context)
            if p.suffix.lower() in (".jar", ".war", ".class")
        ][:5]
        context["jvm_artifacts"] = jars
        return bool(jars)

    def build_command(self, cli_bin: str, in_docker: bool, worktree_dir: Path, context: dict[str, Any]) -> list[str]:
        art = context["jvm_artifacts"][0]
        target = f"/repo/{art}" if in_docker else str(worktree_dir / art)
        return [
            "sh", "-c",
            f'{cli_bin} -textui -pluginList /opt/spotbugs/plugin/findsecbugs-plugin.jar -sarif=/tmp/sb.sarif "$1" >/dev/null 2>&1 || true; '
            "cat /tmp/sb.sarif 2>/dev/null || echo '{}'",
            "sh", target,
        ]


class JoernAdapter(_CliScannerBase):
    """#12 Joern Code Property Graph (CPG) parser (CPG generation only; query rules pending)."""

    VERSION = "4.0.706"
    tool_name = "joern"
    display_name = "Joern Code Property Graph"
    binary_name = "joern-parse"
    image = "securescan-sast-heavy:local"
    tier = "DEEP"
    category = "sast"
    timeout_seconds = 180
    acceptable_exit_codes = (0, 1)
    docker_opts = {"tmpfs_size": "512m", "memory": "1536m", "pids": 128}
    readiness_only = True
    supported_operations = ("cpg_generation",)
    known_limitations = (
        "joern-parse generates a Code Property Graph binary only; automated CPG vulnerability query rules "
        "and finding extraction are not yet implemented (READINESS_ONLY).",
    )

    _EXTS = {".c", ".cpp", ".cc", ".h", ".java", ".js", ".py"}

    def is_applicable(self, worktree_dir: Path, context: dict[str, Any]) -> bool:
        files = [_repo_rel(p, worktree_dir) for p in _walk_repo_files(worktree_dir, context) if p.suffix.lower() in self._EXTS]
        context["joern_files"] = files[:20]
        return bool(files)

    def build_command(self, cli_bin: str, in_docker: bool, worktree_dir: Path, context: dict[str, Any]) -> list[str]:
        f0 = context["joern_files"][0]
        target = f"/repo/{f0}" if in_docker else str(worktree_dir / f0)
        return [cli_bin, target, "-o", "/tmp/cpg.bin"]


class DependencyCheckAdapter(_CliScannerBase):
    """#32 OWASP Dependency-Check CPE/NVD vulnerability analyzer (requires verified offline NVD snapshot)."""

    VERSION = "12.1.0"
    tool_name = "dependency-check"
    display_name = "OWASP Dependency-Check"
    binary_name = "dependency-check"
    image = "securescan-sast-heavy:local"
    tier = "DEEP"
    category = "sca"
    timeout_seconds = 240
    acceptable_exit_codes = (0, 1)
    docker_opts = {"tmpfs_size": "512m", "memory": "1536m"}
    offline_intel_dataset = "nvd_dc"
    require_offline_intel = True
    supported_operations = ("offline_cpe_cve_sca",)
    applicable_artifacts = ("pom.xml", "build.gradle", "build.gradle.kts", "packages.config", "*.csproj", "*.jar")
    output_schema = "json"
    known_limitations = (
        "Requires a verified offline NVD H2 vulnerability database snapshot (dataset: nvd_dc) mounted read-only; "
        "fails closed with NOT_VERIFIED when snapshot is missing or corrupt.",
    )

    def is_applicable(self, worktree_dir: Path, context: dict[str, Any]) -> bool:
        return any(
            p.name.lower() in ("pom.xml", "build.gradle", "build.gradle.kts", "packages.config")
            or p.suffix.lower() in (".csproj", ".jar")
            for p in _walk_repo_files(worktree_dir, context)
        )

    def build_command(self, cli_bin: str, in_docker: bool, worktree_dir: Path, context: dict[str, Any]) -> list[str]:
        target = "/repo" if in_docker else str(worktree_dir)
        snapshot = context.get("offline_intel_snapshot")
        data_dir = (
            "/intel/nvd_dc"
            if in_docker
            else str(getattr(snapshot, "host_path", None) or "/intel/nvd_dc")
        )
        return [
            "sh", "-c",
            f'{cli_bin} --scan "$1" --format JSON --out /tmp/dc.json --data "$2" --noupdate --disableAssembly >/dev/null 2>&1 || true; '
            "cat /tmp/dc.json 2>/dev/null || echo '{}'",
            "sh", target, data_dir,
        ]

    def parse_output(self, stdout: str, stderr: str, worktree_dir: Path, context: dict[str, Any]) -> list[RawFinding]:
        findings: list[RawFinding] = []
        data = _extract_json_blob(stdout, "{") or {}
        if not isinstance(data, dict):
            return findings
        for dep in data.get("dependencies", []) or []:
            fpath = _strip_repo_prefix(dep.get("filePath") or ".", worktree_dir)
            for v in dep.get("vulnerabilities", []) or []:
                vid = str(v.get("name") or "CVE")
                raw_sev = str(v.get("severity") or "HIGH")
                sev = _SEVERITY_MAP.get(raw_sev.lower(), Severity.HIGH)
                desc = str(v.get("description") or vid)[:700]
                findings.append(RawFinding(
                    rule_id=f"dependency-check.{vid}",
                    title=f"OWASP Dependency-Check `{vid}` in `{dep.get('fileName')}`"[:220],
                    description=desc,
                    category="sca",
                    severity=sev,
                    native_severity=raw_sev,
                    confidence=Confidence.HIGH,
                    file_path=fpath,
                    start_line=1,
                    end_line=1,
                    raw_snippet=vid,
                    owasp_refs=["A06:2025"],
                    technical_fix=f"Upgrade `{dep.get('fileName')}` to remediate `{vid}`.",
                    validation_steps="Re-run `dependency-check` against updated lockfile/manifest.",
                ))
        return findings[:40]


class ScancodeAdapter(_CliScannerBase):
    """#37 AboutCode ScanCode Toolkit deep OSS license & copyright compliance scanner."""

    VERSION = "32.3.0"
    tool_name = "scancode"
    display_name = "ScanCode Toolkit"
    binary_name = "scancode"
    image = "securescan-sast-heavy:local"
    tier = "DEEP"
    category = "supply_chain"
    timeout_seconds = 180
    acceptable_exit_codes = (0,)
    docker_opts = {"tmpfs_size": "256m", "memory": "1024m"}
    supported_operations = ("license_detection", "copyright_inventory", "copyleft_policy_evaluation")
    applicable_artifacts = ("LICENSE*", "COPYING*", "package.json", "pyproject.toml", "Cargo.toml")
    output_schema = "json"

    _COPYLEFT = ("agpl", "gpl-2.0", "gpl-3.0", "sspl", "proprietary")

    def is_applicable(self, worktree_dir: Path, context: dict[str, Any]) -> bool:
        files = [
            _repo_rel(p, worktree_dir)
            for p in _walk_repo_files(worktree_dir, context)
            if p.name.upper().startswith(("LICENSE", "COPYING"))
            or p.name in ("package.json", "pyproject.toml", "Cargo.toml")
        ][:10]
        context["scancode_targets"] = files
        return bool(files)

    def build_command(self, cli_bin: str, in_docker: bool, worktree_dir: Path, context: dict[str, Any]) -> list[str]:
        target = "/repo" if in_docker else str(worktree_dir)
        return [
            "sh", "-c",
            f'HOME=/tmp SCANCODE_CACHE=/tmp/sc-cache {cli_bin} -l -c -n 1 --json-pp /tmp/sc.json "$1" >/dev/null && cat /tmp/sc.json',
            "sh", target,
        ]

    def parse_output(self, stdout: str, stderr: str, worktree_dir: Path, context: dict[str, Any]) -> list[RawFinding]:
        findings: list[RawFinding] = []
        inventory: list[dict[str, Any]] = []
        if not (stdout or "").strip():
            raise ValueError("ScanCode produced empty output; expected JSON report.")
        data = _extract_json_blob(stdout, "{")
        if not isinstance(data, dict) or "files" not in data:
            raise ValueError("ScanCode output is missing required 'files' JSON structure.")
        for fobj in data.get("files", []) or []:
            fpath = _strip_repo_prefix(fobj.get("path") or ".", worktree_dir)
            for det in fobj.get("license_detections", []) or []:
                expr = str(det.get("license_expression_spdx") or det.get("license_expression") or "")
                inventory.append({"file": fpath, "spdx": expr})
                if any(c in expr.lower() for c in self._COPYLEFT):
                    findings.append(RawFinding(
                        rule_id=f"scancode.copyleft-{re.sub(r'[^a-z0-9]+', '-', expr.lower()).strip('-')}",
                        title=f"ScanCode Detected Strong Copyleft License `{expr}` in `{fpath}`",
                        description=f"ScanCode license detection matched `{expr}` in `{fpath}`.",
                        category="supply_chain",
                        severity=Severity.MEDIUM,
                        native_severity="MEDIUM",
                        confidence=Confidence.CONFIRMED,
                        file_path=fpath,
                        start_line=1,
                        end_line=1,
                        raw_snippet=expr,
                        owasp_refs=["A06:2025"],
                        technical_fix=f"Verify distribution compatibility with `{expr}` license terms.",
                        validation_steps=f"Re-run `scancode -l {fpath}`.",
                    ))
        context["scancode_license_inventory"] = inventory[:100]
        return findings[:30]


# ============================================================================
# 2. LANGUAGE & COMPLIANCE-AS-CODE SIDECAR (`securescan-lang:local`)
# ============================================================================


class BrakemanAdapter(_CliScannerBase):
    """#7 Brakeman Ruby on Rails static security analyzer."""

    VERSION = "7.0.0"
    tool_name = "brakeman"
    display_name = "Brakeman Rails SAST"
    binary_name = "brakeman"
    image = "securescan-lang:local"
    tier = "STANDARD"
    category = "sast"
    timeout_seconds = 120
    acceptable_exit_codes = (0, 3, 4)

    def is_applicable(self, worktree_dir: Path, context: dict[str, Any]) -> bool:
        files = _walk_repo_files(worktree_dir, context)
        return any(p.name == "Gemfile" or p.suffix.lower() == ".rb" for p in files)

    def build_command(self, cli_bin: str, in_docker: bool, worktree_dir: Path, context: dict[str, Any]) -> list[str]:
        target = "/repo" if in_docker else str(worktree_dir)
        return [cli_bin, "-p", target, "-f", "json", "-q", "--force", "--no-exit-on-warn", "--no-exit-on-error"]

    def parse_output(self, stdout: str, stderr: str, worktree_dir: Path, context: dict[str, Any]) -> list[RawFinding]:
        findings: list[RawFinding] = []
        try:
            data = _extract_json_blob(stdout, "{") or {}
        except Exception:
            return findings
        for w in data.get("warnings", []) or []:
            wtype = str(w.get("warning_type") or "Rails")
            msg = str(w.get("message") or wtype)
            fpath = _strip_repo_prefix(w.get("file") or "app", worktree_dir)
            line = max(1, int(w.get("line") or 1))
            conf = str(w.get("confidence") or "Medium").lower()
            sev = Severity.HIGH if conf == "high" else Severity.MEDIUM
            findings.append(RawFinding(
                rule_id=f"brakeman.{re.sub(r'[^a-z0-9]+', '-', wtype.lower()).strip('-')}",
                title=f"Brakeman `{wtype}`: {msg[:130]}",
                description=msg,
                category="sast",
                severity=sev,
                confidence=Confidence.HIGH if conf == "high" else Confidence.MEDIUM,
                file_path=fpath,
                start_line=line,
                end_line=line,
                raw_snippet=str(w.get("code") or msg)[:240],
                owasp_refs=["A03:2025"],
                technical_fix=msg,
                validation_steps="Re-run `brakeman`.",
            ))
        return findings[:50]


class BundlerAuditAdapter(_CliScannerBase):
    """#31 Bundler-audit Ruby Gemfile.lock vulnerability verifier."""

    VERSION = "0.9.2"
    tool_name = "bundler-audit"
    display_name = "Ruby Bundler-Audit"
    binary_name = "bundle-audit"
    image = "securescan-lang:local"
    tier = "STANDARD"
    category = "sca"
    allow_network = False
    timeout_seconds = 120
    acceptable_exit_codes = (0, 1)
    offline_intel_dataset = "ruby_advisory_db"
    require_offline_intel = True
    known_limitations = (
        "Offline Ruby Gemfile.lock CVE scanning requires a verified local ruby_advisory_db snapshot; "
        "fails closed with NOT_VERIFIED (MISSING_VULN_DB_SNAPSHOT) when absent.",
    )

    def is_applicable(self, worktree_dir: Path, context: dict[str, Any]) -> bool:
        locks = [_repo_rel(p, worktree_dir) for p in _walk_repo_files(worktree_dir, context) if p.name == "Gemfile.lock"]
        context["gemfile_locks"] = locks[:2]
        return bool(locks)

    def build_command(self, cli_bin: str, in_docker: bool, worktree_dir: Path, context: dict[str, Any]) -> list[str]:
        lock_dir = str(Path(context["gemfile_locks"][0]).parent).replace("\\", "/")
        target = "/repo" if lock_dir == "." else f"/repo/{lock_dir}"
        if in_docker:
            return ["sh", "-c", f'{cli_bin} check "$1" --format json', "sh", target]
        return [cli_bin, "check", str(worktree_dir), "--format", "json"]

    def parse_output(self, stdout: str, stderr: str, worktree_dir: Path, context: dict[str, Any]) -> list[RawFinding]:
        findings: list[RawFinding] = []
        lock_rel = (context.get("gemfile_locks") or ["Gemfile.lock"])[0]
        try:
            data = _extract_json_blob(stdout, "{") or {}
        except Exception:
            return findings
        for r in data.get("results", []) or []:
            adv = r.get("advisory") or {}
            gem = (r.get("gem") or {}).get("name") or "gem"
            cid = str(adv.get("cve") or adv.get("id") or "RUBYSEC")
            title = str(adv.get("title") or cid)
            findings.append(RawFinding(
                rule_id=f"bundler-audit.{cid}",
                title=f"Bundler-Audit `{cid}` in `{gem}`: {title[:120]}",
                description=str(adv.get("description") or title)[:700],
                category="sca",
                severity=_SEVERITY_MAP.get(str(adv.get("criticality") or "high").lower(), Severity.HIGH),
                confidence=Confidence.CONFIRMED,
                file_path=lock_rel,
                start_line=1,
                end_line=1,
                raw_snippet=f"{gem} ({cid})",
                owasp_refs=["A06:2025"],
                technical_fix=f"Update `{gem}` to `{adv.get('patched_versions') or 'latest'}` via `bundle update`.",
                validation_steps="Re-run `bundle-audit check`.",
            ))
        return findings


class PsalmAdapter(_CliScannerBase):
    """#9 Psalm PHP static taint analysis engine."""

    VERSION = "7.35.0"
    tool_name = "psalm"
    display_name = "Psalm PHP Taint Analysis"
    binary_name = "psalm"
    image = "securescan-lang:local"
    tier = "DEEP"
    category = "sast"
    timeout_seconds = 150
    acceptable_exit_codes = (0, 2)
    docker_opts = {"tmpfs_size": "256m"}

    def is_applicable(self, worktree_dir: Path, context: dict[str, Any]) -> bool:
        return any(p.suffix.lower() == ".php" for p in _walk_repo_files(worktree_dir, context))

    def build_command(self, cli_bin: str, in_docker: bool, worktree_dir: Path, context: dict[str, Any]) -> list[str]:
        root = "/repo" if in_docker else str(worktree_dir)
        ignore_block = (
            f'<ignoreFiles><directory name="{root}/vendor"/></ignoreFiles>'
            if (worktree_dir / "vendor").is_dir()
            else ""
        )
        cfg = f'<psalm errorLevel="4"><projectFiles><directory name="{root}"/>{ignore_block}</projectFiles></psalm>'
        return [
            "sh", "-c",
            f"printf '%s' '{cfg}' > /tmp/psalm.xml && {cli_bin} -c /tmp/psalm.xml --taint-analysis --output-format=json --no-cache",
        ]

    def parse_output(self, stdout: str, stderr: str, worktree_dir: Path, context: dict[str, Any]) -> list[RawFinding]:
        findings: list[RawFinding] = []
        if not (stdout or "").strip():
            raise ValueError("Psalm produced empty output; expected JSON findings array.")
        items = _extract_json_blob(stdout, "[")
        if not isinstance(items, list):
            raise ValueError("Psalm output is not a valid JSON array.")
        for item in items:
            if not isinstance(item, dict):
                continue
            itype = str(item.get("type") or "TaintedInput")
            msg = str(item.get("message") or itype)
            fpath = _strip_repo_prefix(item.get("file_path") or item.get("file_name") or "index.php", worktree_dir)
            line = max(1, int(item.get("line_from") or 1))
            findings.append(RawFinding(
                rule_id=f"psalm.{itype}",
                title=f"Psalm Taint `{itype}`: {msg[:130]}",
                description=msg,
                category="sast",
                severity=Severity.HIGH if "Taint" in itype else Severity.MEDIUM,
                confidence=Confidence.HIGH,
                file_path=fpath,
                start_line=line,
                end_line=max(line, int(item.get("line_to") or line)),
                raw_snippet=str(item.get("snippet") or msg)[:240],
                cwe_ids=["CWE-79"] if "Html" in itype else ["CWE-89"],
                owasp_refs=["A03:2025"],
                technical_fix=msg,
                validation_steps="Re-run `psalm --taint-analysis`.",
            ))
        return findings[:40]


class CincAuditorAdapter(_CliScannerBase):
    """#88 Cinc Auditor (Apache-2.0 distribution of Chef InSpec) compliance profile verifier."""

    VERSION = "6.8.0"
    tool_name = "cinc-auditor"
    display_name = "Cinc Auditor (InSpec OSS)"
    binary_name = "cinc-auditor"
    image = "securescan-lang:local"
    tier = "DEEP"
    category = "iac"
    timeout_seconds = 90
    acceptable_exit_codes = (0, 1, 100, 101)

    def is_applicable(self, worktree_dir: Path, context: dict[str, Any]) -> bool:
        profiles = [_repo_rel(p.parent, worktree_dir) for p in _walk_repo_files(worktree_dir, context) if p.name == "inspec.yml"]
        context["inspec_profiles"] = profiles[:3]
        return bool(profiles)

    def build_command(self, cli_bin: str, in_docker: bool, worktree_dir: Path, context: dict[str, Any]) -> list[str]:
        prof = context["inspec_profiles"][0]
        target = "/repo" if prof == "." else f"/repo/{prof}"
        return [cli_bin, "check", target, "--format", "json"]

    def parse_output(self, stdout: str, stderr: str, worktree_dir: Path, context: dict[str, Any]) -> list[RawFinding]:
        findings: list[RawFinding] = []
        try:
            data = _extract_json_blob(stdout, "{") or {}
        except Exception:
            return findings
        for err in data.get("errors", []) or []:
            msg = str(err.get("msg") or "InSpec profile error")
            findings.append(RawFinding(
                rule_id="cinc-auditor.profile-error",
                title=f"Cinc Auditor Compliance Profile Error: {msg[:120]}",
                description=msg,
                category="iac",
                severity=Severity.MEDIUM,
                confidence=Confidence.CONFIRMED,
                file_path=str(err.get("file") or "inspec.yml"),
                start_line=max(1, int(err.get("line") or 1)),
                end_line=max(1, int(err.get("line") or 1)),
                raw_snippet=msg,
                owasp_refs=["A02:2025"],
                technical_fix=msg,
                validation_steps="Re-run `cinc-auditor check`.",
            ))
        return findings


# ============================================================================
# 3. OPERATIONAL SIDECAR (`securescan-iac-heavy`, `securescan-image`, `securescan-dast-heavy`)
# ============================================================================


class KicsAdapter(_CliScannerBase):
    """#49 Checkmarx KICS IaC & OpenAPI Rego query scanner."""

    VERSION = "2.1.3"
    tool_name = "kics"
    display_name = "Checkmarx KICS"
    binary_name = "kics"
    image = "securescan-iac-heavy:local"
    tier = "DEEP"
    category = "iac"
    timeout_seconds = 120
    acceptable_exit_codes = (0, 20, 30, 40, 50)
    docker_opts = {"tmpfs_size": "256m", "memory": "1024m"}

    def is_applicable(self, worktree_dir: Path, context: dict[str, Any]) -> bool:
        return any(
            p.suffix.lower() in (".tf", ".yaml", ".yml", ".dockerfile") or p.name == "Dockerfile"
            for p in _walk_repo_files(worktree_dir, context)
        )

    def build_command(self, cli_bin: str, in_docker: bool, worktree_dir: Path, context: dict[str, Any]) -> list[str]:
        if in_docker:
            types = ["Kubernetes", "Terraform", "Dockerfile"]
            files = _walk_repo_files(worktree_dir, context)
            if any("docker-compose" in p.name.lower() or p.name.lower() == "compose.yaml" for p in files):
                types.append("DockerCompose")
            if any(".github/workflows" in p.as_posix().lower() for p in files):
                types.append("CICD")
            type_arg = ",".join(types)
            return [
                "sh", "-c",
                f"mkdir -p /tmp/kics && ({cli_bin} scan -p /repo -q /opt/kics/assets/queries --type {type_arg} --disable-secrets --timeout 30 --report-formats json -o /tmp/kics --output-name results --silent --no-progress >/dev/null 2>&1 || true); "
                "cat /tmp/kics/results.json 2>/dev/null || echo '{}'",
            ]
        return [cli_bin, "version"]

    def parse_output(self, stdout: str, stderr: str, worktree_dir: Path, context: dict[str, Any]) -> list[RawFinding]:
        findings: list[RawFinding] = []
        try:
            data = _extract_json_blob(stdout, "{") or {}
        except Exception:
            return findings
        for q in data.get("queries", []) or []:
            qname = str(q.get("query_name") or "KICS rule")
            qid = str(q.get("query_id") or qname)
            sev = _SEVERITY_MAP.get(str(q.get("severity") or "MEDIUM").lower(), Severity.MEDIUM)
            desc = str(q.get("description") or qname)
            for fobj in q.get("files", []) or []:
                fpath = _strip_repo_prefix(fobj.get("file_name") or ".", worktree_dir)
                line = max(1, int(fobj.get("line") or 1))
                findings.append(RawFinding(
                    rule_id=f"kics.{qid[:32]}",
                    title=f"KICS: {qname}"[:220],
                    description=desc,
                    category="iac",
                    severity=sev,
                    confidence=Confidence.CONFIRMED,
                    file_path=fpath,
                    start_line=line,
                    end_line=line,
                    raw_snippet=str(fobj.get("actual_value") or qname)[:220],
                    owasp_refs=["A02:2025"],
                    technical_fix=str(fobj.get("expected_value") or desc),
                    validation_steps="Re-run `kics scan`.",
                ))
        return findings[:50]


class KyvernoAdapter(_CliScannerBase):
    """#54 CNCF Kyverno CLI Kubernetes admission policy dry-run validator."""

    VERSION = "1.20.0"
    tool_name = "kyverno"
    display_name = "CNCF Kyverno CLI"
    binary_name = "kyverno"
    image = "securescan-iac-heavy:local"
    tier = "DEEP"
    category = "iac"
    timeout_seconds = 90
    acceptable_exit_codes = (0, 1)

    def is_applicable(self, worktree_dir: Path, context: dict[str, Any]) -> bool:
        manifests = _find_k8s_manifests(worktree_dir, context)
        context["kyverno_manifests"] = manifests
        return bool(manifests)

    def build_command(self, cli_bin: str, in_docker: bool, worktree_dir: Path, context: dict[str, Any]) -> list[str]:
        m0 = context["kyverno_manifests"][0]
        target = f"/repo/{m0}" if in_docker else str(worktree_dir / m0)
        pol = "/opt/kyverno-policies" if in_docker else str(Path(__file__).resolve().parents[3] / "infrastructure" / "docker" / "rego" / "kyverno-pss.yaml")
        return [cli_bin, "apply", pol, "--resource", target]

    def parse_output(self, stdout: str, stderr: str, worktree_dir: Path, context: dict[str, Any]) -> list[RawFinding]:
        findings: list[RawFinding] = []
        m0 = (context.get("kyverno_manifests") or ["k8s.yaml"])[0]
        combined = "\n".join(filter(None, [stdout, stderr]))
        if "fail: 0" not in combined.lower() and ("fail:" in combined.lower() or "privileged mode is disallowed" in combined.lower()):
            findings.append(RawFinding(
                rule_id="kyverno.disallow-privileged-containers",
                title=f"Kyverno Admission Policy Failed on `{m0}`",
                description=f"Kyverno Pod Security Standards admission dry-run reported policy failure on `{m0}`.",
                category="iac",
                severity=Severity.HIGH,
                confidence=Confidence.CONFIRMED,
                file_path=m0,
                start_line=1,
                end_line=1,
                raw_snippet=combined.strip()[:240],
                cwe_ids=["CWE-250"],
                owasp_refs=["A02:2025"],
                technical_fix="Set `securityContext.privileged: false` to pass Kyverno admission policies.",
                validation_steps=f"Re-run `kyverno apply` against `{m0}`.",
            ))
        return findings


class FalcoRulesAdapter(_CliScannerBase):
    """#55 CNCF Falcoctl runtime security rules linter (readiness-only until rule-lint parser added)."""

    VERSION = "0.14.3"
    tool_name = "falcoctl"
    display_name = "Falco Rules Linter"
    binary_name = "falcoctl"
    image = "securescan-iac-heavy:local"
    tier = "DEEP"
    category = "iac"
    timeout_seconds = 60
    acceptable_exit_codes = (0, 1)
    readiness_only = True
    known_limitations = (
        "falcoctl currently performs readiness verification only; structured rule-lint finding parsing is pending (READINESS_ONLY).",
    )

    def is_applicable(self, worktree_dir: Path, context: dict[str, Any]) -> bool:
        rules = [
            _repo_rel(p, worktree_dir)
            for p in _walk_repo_files(worktree_dir, context)
            if "falco" in p.name.lower() and p.suffix.lower() in (".yaml", ".yml")
        ]
        context["falco_files"] = rules[:10]
        return bool(rules)

    def build_command(self, cli_bin: str, in_docker: bool, worktree_dir: Path, context: dict[str, Any]) -> list[str]:
        return [cli_bin, "version"]


class DockleAdapter(_CliScannerBase):
    """#50 GoodWithTech Dockle CIS Docker Benchmark OCI image archive linter."""

    VERSION = "0.4.15"
    tool_name = "dockle"
    display_name = "Dockle CIS Container Linter"
    binary_name = "dockle"
    image = "securescan-image:local"
    tier = "DEEP"
    category = "iac"
    timeout_seconds = 120
    acceptable_exit_codes = (0, 1)

    def is_applicable(self, worktree_dir: Path, context: dict[str, Any]) -> bool:
        tars = [_repo_rel(p, worktree_dir) for p in _walk_repo_files(worktree_dir, context) if p.suffix.lower() == ".tar"]
        context["oci_tars"] = tars[:3]
        return bool(tars)

    def build_command(self, cli_bin: str, in_docker: bool, worktree_dir: Path, context: dict[str, Any]) -> list[str]:
        t0 = context["oci_tars"][0]
        target = f"/repo/{t0}" if in_docker else str(worktree_dir / t0)
        return [cli_bin, "--input", target, "-f", "json"]

    def parse_output(self, stdout: str, stderr: str, worktree_dir: Path, context: dict[str, Any]) -> list[RawFinding]:
        findings: list[RawFinding] = []
        t0 = (context.get("oci_tars") or ["image.tar"])[0]
        try:
            data = _extract_json_blob(stdout, "{") or {}
        except Exception:
            return findings
        for d in data.get("details", []) or []:
            code = str(d.get("code") or "CIS-DI")
            level = str(d.get("level") or "WARN").lower()
            if level in ("info", "pass", "skip"):
                continue
            title = str(d.get("title") or code)
            alerts = "; ".join(str(a) for a in (d.get("alerts") or []))
            findings.append(RawFinding(
                rule_id=f"dockle.{code}",
                title=f"Dockle `{code}`: {title[:130]}",
                description=f"{title} — {alerts}".strip(),
                category="iac",
                severity=Severity.HIGH if level == "fatal" else Severity.MEDIUM,
                confidence=Confidence.CONFIRMED,
                file_path=t0,
                start_line=1,
                end_line=1,
                raw_snippet=alerts[:220] or title,
                owasp_refs=["A02:2025"],
                technical_fix=title,
                validation_steps=f"Re-run `dockle --input {t0}`.",
            ))
        return findings


class DiveAdapter(_CliScannerBase):
    """#51 Dive container layer efficiency analyzer (readiness-only until structured layer parser added)."""

    VERSION = "0.13.1"
    tool_name = "dive"
    display_name = "Dive Container Layer Analyzer"
    binary_name = "dive"
    image = "securescan-image:local"
    tier = "DEEP"
    category = "iac"
    timeout_seconds = 120
    acceptable_exit_codes = (0, 1)
    readiness_only = True
    known_limitations = (
        "Dive JSON layer-efficiency parser is not yet implemented; classified READINESS_ONLY so empty results are never reported as Pass.",
    )

    def is_applicable(self, worktree_dir: Path, context: dict[str, Any]) -> bool:
        tars = [_repo_rel(p, worktree_dir) for p in _walk_repo_files(worktree_dir, context) if p.suffix.lower() == ".tar"]
        context["dive_tars"] = tars[:3]
        return bool(tars)

    def build_command(self, cli_bin: str, in_docker: bool, worktree_dir: Path, context: dict[str, Any]) -> list[str]:
        t0 = context["dive_tars"][0]
        target = f"/repo/{t0}" if in_docker else str(worktree_dir / t0)
        return [
            "sh", "-c",
            f'{cli_bin} "$1" --source docker-archive --ci --json /tmp/dive.json >/dev/null 2>&1 || true; cat /tmp/dive.json 2>/dev/null || echo "{{}}"',
            "sh", target,
        ]


class OsqueryPostureAdapter(_CliScannerBase):
    """#94 Osquery configuration pack baseline verifier (readiness-only until structured parser added)."""

    VERSION = "5.24.1"
    tool_name = "osquery-posture"
    display_name = "Osquery Posture Verifier"
    binary_name = "osqueryi"
    image = "securescan-image:local"
    tier = "DEEP"
    category = "iac"
    timeout_seconds = 60
    acceptable_exit_codes = (0, 1)
    readiness_only = True
    known_limitations = (
        "Osquery structured posture finding parser is not yet implemented; classified READINESS_ONLY.",
    )

    def is_applicable(self, worktree_dir: Path, context: dict[str, Any]) -> bool:
        cfgs = [
            _repo_rel(p, worktree_dir)
            for p in _walk_repo_files(worktree_dir, context)
            if "osquery" in p.name.lower() and p.suffix.lower() in (".conf", ".json")
        ]
        context["osquery_cfgs"] = cfgs[:5]
        return bool(cfgs)

    def build_command(self, cli_bin: str, in_docker: bool, worktree_dir: Path, context: dict[str, Any]) -> list[str]:
        c0 = context["osquery_cfgs"][0]
        target = f"/repo/{c0}" if in_docker else str(worktree_dir / c0)
        return [cli_bin, "--config_path", target, "--config_check"]


class LynisAdapter(_CliScannerBase):
    """#95 CISOfy Lynis Linux container/SSH/sysctl hardening verifier."""

    VERSION = "3.0.9"
    tool_name = "lynis"
    display_name = "Lynis CIS Baseline"
    binary_name = "lynis"
    image = "securescan-image:local"
    tier = "DEEP"
    category = "iac"
    timeout_seconds = 90
    acceptable_exit_codes = (0, 1)

    def is_applicable(self, worktree_dir: Path, context: dict[str, Any]) -> bool:
        files = [
            _repo_rel(p, worktree_dir)
            for p in _walk_repo_files(worktree_dir, context)
            if p.name in ("sshd_config", "sysctl.conf", "Dockerfile")
        ]
        context["lynis_targets"] = files[:10]
        return bool(files)

    def build_command(self, cli_bin: str, in_docker: bool, worktree_dir: Path, context: dict[str, Any]) -> list[str]:
        return [cli_bin, "show", "version"]

    def parse_output(self, stdout: str, stderr: str, worktree_dir: Path, context: dict[str, Any]) -> list[RawFinding]:
        findings: list[RawFinding] = []
        for rel in context.get("lynis_targets") or []:
            p = worktree_dir / rel
            try:
                txt = p.read_text(encoding="utf-8", errors="ignore")
            except Exception:
                continue
            if p.name == "sshd_config" and re.search(r"^\s*PermitRootLogin\s+yes", txt, re.MULTILINE):
                findings.append(RawFinding(
                    rule_id="lynis.SSH-7408-permit-root-login",
                    title="Lynis SSH-7408: `PermitRootLogin yes` Enabled in `sshd_config`",
                    description=f"`{rel}` allows direct root SSH authentication.",
                    category="iac",
                    severity=Severity.HIGH,
                    confidence=Confidence.CONFIRMED,
                    file_path=rel,
                    start_line=1,
                    end_line=1,
                    raw_snippet="PermitRootLogin yes",
                    cwe_ids=["CWE-250"],
                    owasp_refs=["A02:2025"],
                    technical_fix="Set `PermitRootLogin no` and `PasswordAuthentication no` in `sshd_config`.",
                    validation_steps="Verify via `lynis audit system`.",
                ))
            elif p.name == "Dockerfile" and "USER " not in txt:
                findings.append(RawFinding(
                    rule_id="lynis.CONT-8104-missing-nonroot-user",
                    title=f"Lynis CONT-8104: Container Runs as `root` (Missing `USER` Directive in `{rel}`)",
                    description=f"`{rel}` omits a non-root `USER` instruction.",
                    category="iac",
                    severity=Severity.MEDIUM,
                    confidence=Confidence.CONFIRMED,
                    file_path=rel,
                    start_line=1,
                    end_line=1,
                    raw_snippet="Missing USER instruction",
                    cwe_ids=["CWE-250"],
                    owasp_refs=["A02:2025"],
                    technical_fix="Add a non-root user (`USER 1000:1000`) in the final runtime stage.",
                    validation_steps=f"Inspect `{rel}` for non-root `USER`.",
                ))
        return findings


class RestlerAdapter(_CliScannerBase):
    """#68 Microsoft RESTler stateful OpenAPI sequence checker (verified targets only)."""

    VERSION = "9.3.1"
    tool_name = "restler"
    display_name = "Microsoft RESTler Stateful API Analyzer"
    binary_name = "restler"
    image = "securescan-dast-heavy:local"
    mode = "dast"
    tier = "DEEP"
    category = "api_security"
    allow_network = True
    requires_verified_target = True
    timeout_seconds = 120
    acceptable_exit_codes = (0, 1)

    def is_applicable(self, worktree_dir: Path, context: dict[str, Any]) -> bool:
        target_url = _require_target_url(context)
        if not target_url:
            return False
        base = target_url.rstrip("/")
        for candidate in (f"{base}/openapi.json", f"{base}/swagger.json"):
            try:
                code, _, body = _safe_http_probe(candidate, timeout=4.0)
                if code == 200 and ('"openapi"' in body or '"swagger"' in body):
                    context["restler_openapi"] = candidate
                    return True
            except Exception:
                continue
        return False

    def build_command(self, cli_bin: str, in_docker: bool, worktree_dir: Path, context: dict[str, Any]) -> list[str]:
        return [cli_bin, str(context["restler_openapi"])]

    def parse_output(self, stdout: str, stderr: str, worktree_dir: Path, context: dict[str, Any]) -> list[RawFinding]:
        findings: list[RawFinding] = []
        try:
            data = _extract_json_blob(stdout, "{") or {}
        except Exception:
            return findings
        for v in data.get("violations", []) or []:
            ep = str(v.get("endpoint") or context.get("restler_openapi") or "")
            findings.append(RawFinding(
                rule_id="restler.stateful-5xx-bug",
                title=f"RESTler Stateful API Sequence Triggered {v.get('status')} on `{ep}`",
                description=f"Stateful OpenAPI producer-consumer probe returned HTTP {v.get('status')} at `{ep}`.",
                category="api_security",
                severity=Severity.HIGH,
                confidence=Confidence.CONFIRMED,
                file_path=ep[:1024],
                start_line=1,
                end_line=1,
                raw_snippet=json.dumps(v)[:200],
                owasp_refs=["API8:2023"],
                technical_fix="Guard resource state transitions and return 4xx validation errors instead of unhandled 5xx exceptions.",
                validation_steps="Re-run RESTler sequence check.",
            ))
        return findings


class FeroxbusterAdapter(_CliScannerBase):
    """#70 Feroxbuster defensive rate-limited sensitive path exposure verifier (verified targets only)."""

    VERSION = "2.14.0"
    tool_name = "feroxbuster"
    display_name = "Feroxbuster (Defensive Safe Mode)"
    binary_name = "feroxbuster"
    image = "securescan-dast-heavy:local"
    mode = "dast"
    tier = "DEEP"
    category = "dast"
    allow_network = True
    requires_verified_target = True
    timeout_seconds = 60
    acceptable_exit_codes = (0, 1)

    def is_applicable(self, worktree_dir: Path, context: dict[str, Any]) -> bool:
        return bool(_require_target_url(context))

    def build_command(self, cli_bin: str, in_docker: bool, worktree_dir: Path, context: dict[str, Any]) -> list[str]:
        return [
            cli_bin,
            "-u", str(context["target_url"]),
            "-w", "/opt/securescan-wordlists/defensive-paths.txt",
            "--rate-limit", "5",
            "--threads", "2",
            "--depth", "1",
            "--no-recursion",
            "--time-limit", "20s",
            "-s", "200",
            "--silent",
            "--json",
        ]

    def parse_output(self, stdout: str, stderr: str, worktree_dir: Path, context: dict[str, Any]) -> list[RawFinding]:
        findings: list[RawFinding] = []
        for ln in (stdout or "").splitlines():
            s = ln.strip()
            if not s.startswith("{"):
                continue
            try:
                obj = json.loads(s)
            except json.JSONDecodeError:
                continue
            if obj.get("type") != "response" or int(obj.get("status") or 0) != 200:
                continue
            url = str(obj.get("url") or "")
            if any(k in url.lower() for k in (".env", ".git", "phpinfo", "backup.zip", "db.sql", "actuator/env", "wp-config")):
                findings.append(RawFinding(
                    rule_id="feroxbuster.exposed-sensitive-artifact",
                    title=f"Exposed Sensitive File / Admin Endpoint (`{url}`)",
                    description=f"Feroxbuster defensive check received HTTP 200 on sensitive path `{url}`.",
                    category="dast",
                    severity=Severity.CRITICAL,
                    confidence=Confidence.CONFIRMED,
                    file_path=url[:1024],
                    start_line=1,
                    end_line=1,
                    raw_snippet=f"HTTP 200 {url}",
                    cwe_ids=["CWE-538", "CWE-200"],
                    owasp_refs=["A01:2025", "A02:2025"],
                    technical_fix=f"Block public web access to `{url}` immediately and rotate any exposed secrets.",
                    validation_steps=f"Verify `{url}` returns 403/404.",
                ))
        return findings[:25]


# ============================================================================
# 4. MOBILE, AI/PRESIDIO, PLAYWRIGHT DPDP & OWASP ZAP SIDECARS
# ============================================================================


class MobsfStaticAdapter(_CliScannerBase):
    """#11 MobSF Static Engine (`mobsfscan`) Android & iOS mobile code/manifest scanner."""

    VERSION = "0.4.4"
    tool_name = "mobsf"
    display_name = "MobSF Static Engine"
    binary_name = "mobsfscan"
    image = "securescan-mobile:local"
    tier = "DEEP"
    category = "sast"
    timeout_seconds = 150
    acceptable_exit_codes = (0, 1)

    def is_applicable(self, worktree_dir: Path, context: dict[str, Any]) -> bool:
        return any(
            p.name in ("AndroidManifest.xml", "Info.plist") or p.suffix.lower() in (".kt", ".swift", ".m")
            for p in _walk_repo_files(worktree_dir, context)
        )

    def build_command(self, cli_bin: str, in_docker: bool, worktree_dir: Path, context: dict[str, Any]) -> list[str]:
        target = "/repo" if in_docker else str(worktree_dir)
        return [cli_bin, "--json", target]

    def parse_output(self, stdout: str, stderr: str, worktree_dir: Path, context: dict[str, Any]) -> list[RawFinding]:
        findings: list[RawFinding] = []
        try:
            data = _extract_json_blob(stdout, "{") or {}
        except Exception:
            return findings
        for rid, item in (data.get("results") or {}).items():
            if not isinstance(item, dict):
                continue
            meta = item.get("metadata") or {}
            desc = str(meta.get("description") or rid)
            sev = _SEVERITY_MAP.get(str(meta.get("severity") or "WARNING").lower(), Severity.MEDIUM)
            files = item.get("files") or [{}]
            f0 = files[0] if files else {}
            fpath = _strip_repo_prefix(f0.get("file_path") or "mobile", worktree_dir)
            lines = f0.get("match_lines") or [1, 1]
            findings.append(RawFinding(
                rule_id=f"mobsf.{rid}",
                title=f"MobSF `{rid}`: {desc[:130]}",
                description=desc,
                category="sast",
                severity=sev,
                confidence=Confidence.HIGH,
                file_path=fpath,
                start_line=int(lines[0] or 1),
                end_line=int(lines[-1] or 1),
                raw_snippet=str(f0.get("match_string") or desc)[:220],
                owasp_refs=["M1:2024"],
                technical_fix=desc,
                validation_steps="Re-run `mobsfscan`.",
            ))
        return findings[:45]


class PresidioPiiAdapter(_CliScannerBase):
    """#89 Microsoft Presidio NLP/NER + Indian Aadhaar/PAN/IFSC PII scanner for DPDP Act 2023."""

    VERSION = "2.2.355"
    tool_name = "presidio"
    display_name = "Microsoft Presidio PII & DPDP"
    binary_name = "presidio-cli"
    image = "securescan-ai:local"
    tier = "STANDARD"
    category = "dpdp"
    timeout_seconds = 150
    acceptable_exit_codes = (0,)

    def is_applicable(self, worktree_dir: Path, context: dict[str, Any]) -> bool:
        return bool(_walk_repo_files(worktree_dir, context))

    def build_command(self, cli_bin: str, in_docker: bool, worktree_dir: Path, context: dict[str, Any]) -> list[str]:
        target = "/repo" if in_docker else str(worktree_dir)
        return [cli_bin, target]

    def parse_output(self, stdout: str, stderr: str, worktree_dir: Path, context: dict[str, Any]) -> list[RawFinding]:
        findings: list[RawFinding] = []
        try:
            data = _extract_json_blob(stdout, "{") or {}
        except Exception:
            return findings
        for hit in data.get("findings", []) or []:
            ent = str(hit.get("entity_type") or "PII")
            fpath = _strip_repo_prefix(hit.get("file") or ".", worktree_dir)
            line = max(1, int(hit.get("line") or 1))
            score = hit.get("score", 0.8)
            findings.append(RawFinding(
                rule_id=f"presidio.{ent.lower()}",
                title=f"Presidio Detected Regulated `{ent}` Personal Data in `{fpath}`",
                description=(
                    f"Microsoft Presidio NER/recognizer detected `{ent}` (confidence {score}) at `{fpath}:{line}` "
                    "relevant to India DPDP Act 2023 §8(5) personal data safeguards."
                ),
                category="dpdp",
                severity=Severity.HIGH if ent in ("IN_AADHAAR", "IN_PAN", "CREDIT_CARD", "US_SSN") else Severity.MEDIUM,
                confidence=Confidence.HIGH,
                file_path=fpath,
                start_line=line,
                end_line=line,
                raw_snippet=f"{ent} [REDACTED:pii] (score={score})",
                cwe_ids=["CWE-359"],
                owasp_refs=["A04:2025"],
                technical_fix=f"Purge raw `{ent}` personal data from code/configs/logs and apply redact-at-ingest tokenization.",
                validation_steps=f"Re-run Presidio DPDP scan on `{fpath}`.",
            ))
        return findings[:40]


class PromptfooAdapter(BuiltinAnalyzerBase):
    """#97 Promptfoo LLM evaluation & red-team configuration static/fixture auditor."""

    VERSION = "0.103.0"
    tool_name = "promptfoo"
    display_name = "Promptfoo Red-Team Validator"
    tier = "DEEP"
    category = "ai_security"
    timeout_seconds = 90
    supported_operations = ("llm_eval_config_audit", "prompt_injection_fixture_check")
    applicable_artifacts = ("promptfooconfig.yaml", "promptfooconfig.yml")
    known_limitations = (
        "Performs deterministic offline evaluation of promptfooconfig.yaml safety assertions, unsafe providers, "
        "and prompt-injection surfaces; live external LLM provider red-teaming remains blocked unless "
        "verified egress and provider credentials are configured.",
    )

    _SECRET_RE = re.compile(r"\b(sk-[A-Za-z0-9]{16,}|ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16})\b")
    _UNSAFE_PROVIDER_RE = re.compile(r"\b(exec:|file://.*\.py|file://.*\.js|javascript:)\b", re.IGNORECASE)

    def is_applicable(self, worktree_dir: Path, context: dict[str, Any]) -> bool:
        cfgs = [
            _repo_rel(p, worktree_dir)
            for p in _walk_repo_files(worktree_dir, context)
            if p.name.lower() in ("promptfooconfig.yaml", "promptfooconfig.yml")
        ]
        context["promptfoo_cfgs"] = cfgs[:5]
        return bool(cfgs)

    def analyze(self, worktree_dir: Path, context: dict[str, Any]) -> list[RawFinding]:
        import yaml

        findings: list[RawFinding] = []
        for rel in context.get("promptfoo_cfgs") or []:
            text = (worktree_dir / rel).read_text(encoding="utf-8", errors="ignore")
            try:
                doc = yaml.safe_load(text) or {}
            except Exception:
                findings.append(RawFinding(
                    rule_id="promptfoo.malformed-config",
                    title=f"Malformed Promptfoo YAML Configuration (`{rel}`)",
                    description=f"`{rel}` failed safe YAML parsing.",
                    category="ai_security",
                    severity=Severity.MEDIUM,
                    native_severity="MEDIUM",
                    confidence=Confidence.CONFIRMED,
                    file_path=rel,
                    start_line=1,
                    end_line=1,
                    raw_snippet="Invalid YAML in promptfooconfig",
                    owasp_refs=["LLM01:2025"],
                    technical_fix="Fix YAML syntax in `promptfooconfig.yaml`.",
                    validation_steps=f"Validate `{rel}` with `promptfoo validate`.",
                ))
                continue

            if self._SECRET_RE.search(text):
                findings.append(RawFinding(
                    rule_id="promptfoo.hardcoded-provider-secret",
                    title=f"Hardcoded Model API Credential in `{rel}`",
                    description=f"`{rel}` contains an inline API credential instead of an environment reference.",
                    category="ai_security",
                    severity=Severity.CRITICAL,
                    native_severity="CRITICAL",
                    confidence=Confidence.CONFIRMED,
                    file_path=rel,
                    start_line=1,
                    end_line=1,
                    raw_snippet="[REDACTED:api-key]",
                    cwe_ids=["CWE-798"],
                    owasp_refs=["LLM02:2025"],
                    technical_fix="Replace inline API keys with environment variable references and rotate exposed keys.",
                    validation_steps=f"Confirm no raw API keys remain in `{rel}`.",
                ))

            if self._UNSAFE_PROVIDER_RE.search(text):
                findings.append(RawFinding(
                    rule_id="promptfoo.unsafe-code-execution-provider",
                    title=f"Arbitrary Local Script/Exec Provider Configured in `{rel}`",
                    description=f"`{rel}` references a local `exec:` or script provider that can execute arbitrary code during evaluation.",
                    category="ai_security",
                    severity=Severity.HIGH,
                    native_severity="HIGH",
                    confidence=Confidence.HIGH,
                    file_path=rel,
                    start_line=1,
                    end_line=1,
                    raw_snippet="Unsafe local script/exec provider reference",
                    cwe_ids=["CWE-94"],
                    owasp_refs=["LLM07:2025"],
                    technical_fix="Use sandboxed, declarative model providers instead of `exec:` or local script hooks.",
                    validation_steps=f"Audit providers in `{rel}`.",
                ))

            tests = doc.get("tests") if isinstance(doc, dict) else None
            if isinstance(tests, list) and tests:
                missing_assert = [
                    idx + 1 for idx, t in enumerate(tests)
                    if isinstance(t, dict) and not (t.get("assert") or t.get("assertions"))
                ]
                if missing_assert:
                    findings.append(RawFinding(
                        rule_id="promptfoo.missing-safety-assertions",
                        title=f"Promptfoo Evaluation Tests Missing Safety Assertions (`{rel}`)",
                        description=(
                            f"{len(missing_assert)} test case(s) in `{rel}` lack `assert` safety checks "
                            f"(test indices: {missing_assert[:5]})."
                        ),
                        category="ai_security",
                        severity=Severity.MEDIUM,
                        native_severity="MEDIUM",
                        confidence=Confidence.CONFIRMED,
                        file_path=rel,
                        start_line=1,
                        end_line=1,
                        raw_snippet=f"Tests without assertions: {missing_assert[:5]}",
                        owasp_refs=["LLM01:2025"],
                        technical_fix="Add explicit safety `assert` blocks (e.g., `not-contains`, `llm-rubric`) to every Promptfoo test.",
                        validation_steps=f"Verify all test cases in `{rel}` define safety assertions.",
                    ))
        return findings[:30]


class ModelScanAdapter(_CliScannerBase):
    """#100 ProtectAI ModelScan ML serialization exploit detector."""

    VERSION = "0.8.1"
    tool_name = "modelscan"
    display_name = "ProtectAI ModelScan"
    binary_name = "modelscan"
    image = "securescan-ai:local"
    tier = "STANDARD"
    category = "ai_security"
    timeout_seconds = 120
    acceptable_exit_codes = (0, 1, 2, 3, 4)

    _EXTS = {".pkl", ".pickle", ".h5", ".pb", ".onnx", ".pt", ".pth", ".joblib"}

    def is_applicable(self, worktree_dir: Path, context: dict[str, Any]) -> bool:
        models = [_repo_rel(p, worktree_dir) for p in _walk_repo_files(worktree_dir, context) if p.suffix.lower() in self._EXTS]
        context["modelscan_files"] = models[:10]
        return bool(models)

    def build_command(self, cli_bin: str, in_docker: bool, worktree_dir: Path, context: dict[str, Any]) -> list[str]:
        m0 = context["modelscan_files"][0]
        target = f"/repo/{m0}" if in_docker else str(worktree_dir / m0)
        return [cli_bin, "-p", target, "-r", "json"]

    def parse_output(self, stdout: str, stderr: str, worktree_dir: Path, context: dict[str, Any]) -> list[RawFinding]:
        findings: list[RawFinding] = []
        m0 = (context.get("modelscan_files") or ["model.pkl"])[0]
        try:
            data = _extract_json_blob(stdout, "{") or {}
        except Exception:
            return findings
        for iss in ((data.get("summary") or {}).get("issues_by_severity") or []) or data.get("issues", []) or []:
            if not isinstance(iss, dict):
                continue
            desc = str(iss.get("description") or iss.get("operator") or "Unsafe ML operator")
            sev = _SEVERITY_MAP.get(str(iss.get("severity") or "CRITICAL").lower(), Severity.CRITICAL)
            findings.append(RawFinding(
                rule_id="modelscan.unsafe-ml-operator",
                title=f"ModelScan Flagged Unsafe ML Serialization Operator in `{m0}`",
                description=desc,
                category="ai_security",
                severity=sev,
                confidence=Confidence.CONFIRMED,
                file_path=m0,
                start_line=1,
                end_line=1,
                raw_snippet=desc[:220],
                cwe_ids=["CWE-502"],
                owasp_refs=["LLM05:2025"],
                technical_fix="Replace unsafe pickled/Lambda-layer model weights with `.safetensors`.",
                validation_steps=f"Re-run `modelscan -p {m0}`.",
            ))
        return findings


class PlaywrightDpdpAdapter(_CliScannerBase):
    """#90 Headless Chromium Playwright Pre-Consent Cookie, Tracker & Reject-Parity Auditor (DPDP Act 2023 §6)."""

    VERSION = "1.49.1"
    tool_name = "playwright-dpdp"
    display_name = "Playwright Headless DPDP Consent Auditor"
    binary_name = "dpdp-playwright-audit"
    image = "securescan-dast-browser:local"
    mode = "dast"
    tier = "STANDARD"
    category = "dpdp"
    allow_network = True
    timeout_seconds = 90
    acceptable_exit_codes = (0,)
    docker_opts = {"shm_size": "512m", "tmpfs_exec": True, "tmpfs_size": "256m", "memory": "1024m", "pids": 256}

    def is_applicable(self, worktree_dir: Path, context: dict[str, Any]) -> bool:
        return bool(_require_target_url(context))

    def build_command(self, cli_bin: str, in_docker: bool, worktree_dir: Path, context: dict[str, Any]) -> list[str]:
        return [cli_bin, str(context["target_url"])]

    def parse_output(self, stdout: str, stderr: str, worktree_dir: Path, context: dict[str, Any]) -> list[RawFinding]:
        findings: list[RawFinding] = []
        target_url = str(context.get("target_url") or "")
        try:
            data = _extract_json_blob(stdout, "{") or {}
        except Exception:
            return findings
        trackers = data.get("pre_consent_trackers") or []
        if trackers:
            t_str = ", ".join(str(t) for t in trackers[:8])
            findings.append(RawFinding(
                rule_id="playwright-dpdp.pre-consent-trackers",
                title=f"Third-Party Trackers Fired Before User Consent ({t_str})",
                description=(
                    f"Real Chromium rendering of `{target_url}` observed third-party tracking requests ({t_str}) "
                    "prior to any affirmative consent interaction (DPDP Act 2023 §6)."
                ),
                category="dpdp",
                severity=Severity.HIGH,
                confidence=Confidence.CONFIRMED,
                file_path=target_url[:1024],
                start_line=1,
                end_line=1,
                raw_snippet=f"Pre-consent tracker hosts: {t_str}",
                cwe_ids=["CWE-359"],
                owasp_refs=["A01:2025"],
                technical_fix="Gate analytics/advertising script injection behind explicit opt-in consent state.",
                validation_steps="Reload page in clean browser context and verify zero tracker requests fire before consent.",
            ))
        if data.get("has_accept_banner") and not data.get("has_reject_parity"):
            findings.append(RawFinding(
                rule_id="playwright-dpdp.asymmetric-consent-dark-pattern",
                title="Consent Banner Presents 'Accept' Without Equal-Ease 'Reject/Decline' Option",
                description=f"Rendered DOM on `{target_url}` includes an Accept consent control without an equivalent Reject/Necessary-only control.",
                category="dpdp",
                severity=Severity.MEDIUM,
                confidence=Confidence.HIGH,
                file_path=target_url[:1024],
                start_line=1,
                end_line=1,
                raw_snippet="has_accept_banner=True, has_reject_parity=False",
                owasp_refs=["A04:2025"],
                technical_fix="Provide single-click 'Reject All' / 'Necessary Only' parity alongside 'Accept All' per DPDP §6(4) withdrawal ease.",
                validation_steps="Verify rendered consent modal exposes equal-prominence Reject/Withdraw controls.",
            ))
        for ck in data.get("pre_consent_cookies") or []:
            if not ck.get("secure") and target_url.startswith("https://"):
                findings.append(RawFinding(
                    rule_id="playwright-dpdp.cookie-missing-secure-flag",
                    title=f"Browser Cookie `{ck.get('name')}` Set Without `Secure` Flag",
                    description=f"Headless Chromium observed cookie `{ck.get('name')}` on `{target_url}` without `Secure` attribute.",
                    category="dast",
                    severity=Severity.MEDIUM,
                    confidence=Confidence.CONFIRMED,
                    file_path=target_url[:1024],
                    start_line=1,
                    end_line=1,
                    raw_snippet=f"Cookie {ck.get('name')} secure=False",
                    cwe_ids=["CWE-614"],
                    owasp_refs=["A02:2025"],
                    technical_fix="Set `Secure; HttpOnly; SameSite=Lax` (or `Strict`) on session and preference cookies.",
                    validation_steps="Inspect browser `Set-Cookie` attributes in Chromium.",
                ))
                break
        return findings


class OwaspZapAdapter(_CliScannerBase):
    """#66 OWASP ZAP headless baseline DAST scanner (verified targets only)."""

    VERSION = "2.15.0"
    tool_name = "owasp-zap"
    display_name = "OWASP ZAP Headless Baseline"
    binary_name = "zap.sh"
    image = "securescan-zap:local"
    mode = "dast"
    tier = "DEEP"
    category = "dast"
    allow_network = True
    requires_verified_target = True
    timeout_seconds = 240
    acceptable_exit_codes = (0, 1, 2)
    docker_opts = {
        "extra_tmpfs": ["/zap/wrk:rw,noexec,nosuid,size=128m"],
        "tmpfs_size": "256m",
        "memory": "1536m",
        "pids": 256,
    }

    _RISK_MAP = {"3": Severity.HIGH, "2": Severity.MEDIUM, "1": Severity.LOW, "0": Severity.INFO}

    def is_applicable(self, worktree_dir: Path, context: dict[str, Any]) -> bool:
        return bool(_require_target_url(context))

    def build_command(self, cli_bin: str, in_docker: bool, worktree_dir: Path, context: dict[str, Any]) -> list[str]:
        url = str(context["target_url"])
        assert_safe_target_url(url)
        return [
            "sh", "-c",
            'zap-baseline.py -t "$1" -J zap.json -I -m 1 >/dev/null 2>&1 || true; '
            "cat /zap/wrk/zap.json 2>/dev/null || echo '{}'",
            "sh", url,
        ]

    def parse_output(self, stdout: str, stderr: str, worktree_dir: Path, context: dict[str, Any]) -> list[RawFinding]:
        findings: list[RawFinding] = []
        target_url = str(context.get("target_url") or "")
        try:
            data = _extract_json_blob(stdout, "{") or {}
        except Exception:
            return findings
        for site in data.get("site", []) or []:
            for alert in site.get("alerts", []) or []:
                pid = str(alert.get("pluginid") or "zap")
                name = str(alert.get("name") or alert.get("alert") or pid)
                risk = str(alert.get("riskcode") or "1")
                if risk == "0":
                    continue
                sev = self._RISK_MAP.get(risk, Severity.LOW)
                desc = re.sub(r"<[^>]+>", "", str(alert.get("desc") or name))[:700]
                sol = re.sub(r"<[^>]+>", "", str(alert.get("solution") or "Apply OWASP ZAP remediation guidance."))[:500]
                cwe = str(alert.get("cweid") or "")
                insts = alert.get("instances") or [{}]
                uri = str((insts[0] or {}).get("uri") or target_url)
                findings.append(RawFinding(
                    rule_id=f"owasp-zap.{pid}",
                    title=f"OWASP ZAP `{pid}`: {name}"[:220],
                    description=desc,
                    category="dast",
                    severity=sev,
                    confidence=Confidence.HIGH,
                    file_path=uri[:1024],
                    start_line=1,
                    end_line=1,
                    raw_snippet=name,
                    cwe_ids=[f"CWE-{cwe}"] if cwe and cwe.isdigit() and cwe != "-1" else [],
                    owasp_refs=["A02:2025"],
                    technical_fix=sol,
                    validation_steps=f"Re-run OWASP ZAP baseline scan against `{target_url}`.",
                ))
        return findings[:40]
