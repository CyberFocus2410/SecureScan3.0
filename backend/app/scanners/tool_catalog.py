"""Unified 105-tool SecureScan 3.0 security & compliance catalog and tier router."""
from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Any, Callable

from app.core.config import settings
from app.core.tools import find_cli_tool
from app.scanners.extended_tools import (
    ActionlintAdapter,
    CheckovAdapter,
    GosecAdapter,
    GrypeAdapter,
    HadolintAdapter,
    KatanaCrawlerAdapter,
    KubeLinterAdapter,
    KubescapeAdapter,
    PipAuditAdapter,
    SqlfluffAdapter,
    SyftSbomAdapter,
    TestsslAdapter,
    TrivyAdapter,
    ZizmorAdapter,
)
from app.scanners.wave1_tools import (
    AiBomGeneratorAdapter,
    BearerAdapter,
    BomctlAdapter,
    CargoAuditAdapter,
    CbomCryptoInventoryAdapter,
    CheckmakeAdapter,
    ConftestAdapter,
    CosignSlsaAdapter,
    CppcheckAdapter,
    DetectSecretsAdapter,
    EslintSecurityAdapter,
    GovulncheckAdapter,
    GuardDogAdapter,
    HardenRunnerWorkflowAdapter,
    KeyEntropyCheckerAdapter,
    KingfisherAdapter,
    LicensePolicyAdapter,
    LlmGuardPromptAuditAdapter,
    NoSqlHardeningAdapter,
    NpmAuditAdapter,
    OmniBorLineageAdapter,
    PicklescanAdapter,
    PinactAdapter,
    PlutoAdapter,
    PolarisAdapter,
    PreCommitPostureAdapter,
    QuantumSafePqcAdapter,
    RuffSecurityAdapter,
    SchemaPiiClassifierAdapter,
    SopsPlaintextValidatorAdapter,
    TalismanAdapter,
    TerrascanAdapter,
    TfsecAdapter,
    WhispersAdapter,
    YarnAuditAdapter,
)
from app.scanners.wave2_tools import (
    ArjunAdapter,
    CheckDmarcAdapter,
    CorsyOriginProbeAdapter,
    CrtShWatcherAdapter,
    CryptolyzerAdapter,
    CspEvaluatorAdapter,
    GraphqlCopAdapter,
    SchemathesisAdapter,
    SslyzeAdapter,
    SubdomainTakeoverAdapter,
    WebanalyzeAdapter,
)
from app.scanners.wave3_sidecars import (
    BrakemanAdapter,
    BundlerAuditAdapter,
    CincAuditorAdapter,
    CodeqlAdapter,
    DependencyCheckAdapter,
    DiveAdapter,
    DockleAdapter,
    FalcoRulesAdapter,
    FeroxbusterAdapter,
    JoernAdapter,
    KicsAdapter,
    KyvernoAdapter,
    LynisAdapter,
    MobsfStaticAdapter,
    ModelScanAdapter,
    OsqueryPostureAdapter,
    OwaspZapAdapter,
    PlaywrightDpdpAdapter,
    PresidioPiiAdapter,
    PromptfooAdapter,
    PsalmAdapter,
    RestlerAdapter,
    ScancodeAdapter,
    SpotBugsAdapter,
)
from app.scanners.wave4_integrations import (
    CartographyAdapter,
    DependencyTrackVexEnricher,
    EpssKevAttackEnricher,
    GarakAdapter,
    GgshieldAdapter,
    OpenVexCollectorEnricher,
    PgAuditRlsVerifierAdapter,
    ProwlerAdapter,
    PyritAdapter,
    ScorecardAdapter,
    ScorecardGateAdapter,
    ScoutSuiteAdapter,
    SocketCliAdapter,
    SteampipeAdapter,
)
from app.scanners.runner import (
    batch_check_tools_in_image,
    image_available,
    is_docker_sandbox_active,
    sandbox_tool_available,
)

TIER_ORDER: dict[str, int] = {
    "QUICK": 1,
    "STANDARD": 2,
    "DEEP": 3,
}


def normalize_intensity(intensity: str | None) -> str:
    val = str(intensity or "STANDARD").strip().upper()
    return val if val in TIER_ORDER else "STANDARD"


@dataclass(frozen=True)
class ToolCatalogEntry:
    roadmap_number: int
    id: str
    display_name: str
    category: str
    mode: str                         # static | dast | builtin | credentialed | enrichment
    tier: str = "STANDARD"            # QUICK | STANDARD | DEEP
    binary_name: str | None = None
    image: str | None = None
    required_env: tuple[str, ...] = ()
    requires_verified_target: bool = False
    managed_by_core: bool = False
    adapter_factory: Callable[[], Any] | None = None
    notes: str = ""


def _build_catalog() -> tuple[ToolCatalogEntry, ...]:
    """Construct the canonical 1..105 roadmap registry aligned with README.md."""
    entries: list[ToolCatalogEntry] = [
        # 1. SAST & Deep Code Analysis (1-12)
        ToolCatalogEntry(1, "semgrep", "Semgrep CLI", "SAST", "static", "QUICK", binary_name="semgrep", managed_by_core=True),
        ToolCatalogEntry(2, "bandit", "Bandit", "SAST", "static", "QUICK", binary_name="bandit", managed_by_core=True),
        ToolCatalogEntry(3, "gosec", "Gosec", "SAST", "static", "STANDARD", binary_name="gosec", adapter_factory=GosecAdapter),
        ToolCatalogEntry(4, "codeql", "CodeQL CLI", "SAST", "static", "DEEP", binary_name="codeql", image="securescan-sast-heavy:local", adapter_factory=CodeqlAdapter),
        ToolCatalogEntry(5, "bearer", "Bearer CLI", "SAST", "static", "STANDARD", binary_name="bearer", adapter_factory=BearerAdapter),
        ToolCatalogEntry(6, "eslint-security", "ESLint Security", "SAST", "static", "STANDARD", binary_name="eslint", adapter_factory=EslintSecurityAdapter),
        ToolCatalogEntry(7, "brakeman", "Brakeman", "SAST", "static", "STANDARD", binary_name="brakeman", image="securescan-lang:local", adapter_factory=BrakemanAdapter),
        ToolCatalogEntry(8, "spotbugs", "SpotBugs + FindSecBugs", "SAST", "static", "DEEP", binary_name="spotbugs", image="securescan-sast-heavy:local", adapter_factory=SpotBugsAdapter),
        ToolCatalogEntry(9, "psalm", "Psalm Taint Analysis", "SAST", "static", "DEEP", binary_name="psalm", image="securescan-lang:local", adapter_factory=PsalmAdapter),
        ToolCatalogEntry(10, "cppcheck", "Cppcheck / Flawfinder", "SAST", "static", "STANDARD", binary_name="cppcheck", adapter_factory=CppcheckAdapter),
        ToolCatalogEntry(11, "mobsf", "MobSF Static Engine", "SAST", "static", "DEEP", binary_name="mobsfscan", image="securescan-mobile:local", adapter_factory=MobsfStaticAdapter),
        ToolCatalogEntry(12, "joern", "Joern CPG", "SAST", "static", "DEEP", binary_name="joern-parse", image="securescan-sast-heavy:local", adapter_factory=JoernAdapter),

        # 2. Secrets, Credentials & Entropy (13-21)
        ToolCatalogEntry(13, "gitleaks", "Gitleaks", "Secrets", "static", "QUICK", binary_name="gitleaks", managed_by_core=True),
        ToolCatalogEntry(14, "trufflehog", "TruffleHog", "Secrets", "static", "QUICK", binary_name="trufflehog", managed_by_core=True),
        ToolCatalogEntry(15, "detect-secrets", "Detect-Secrets", "Secrets", "static", "QUICK", binary_name="detect-secrets", adapter_factory=DetectSecretsAdapter),
        ToolCatalogEntry(16, "ggshield", "GitGuardian ggshield", "Secrets", "credentialed", "DEEP", binary_name="ggshield", required_env=("GITGUARDIAN_API_KEY",), adapter_factory=GgshieldAdapter),
        ToolCatalogEntry(17, "whispers", "Whispers", "Secrets", "static", "STANDARD", binary_name="whispers", adapter_factory=WhispersAdapter),
        ToolCatalogEntry(18, "kingfisher", "Kingfisher", "Secrets", "static", "STANDARD", binary_name="kingfisher", adapter_factory=KingfisherAdapter),
        ToolCatalogEntry(19, "talisman", "Talisman", "Secrets", "static", "DEEP", binary_name="talisman", adapter_factory=TalismanAdapter),
        ToolCatalogEntry(20, "sops-validator", "SOPS / Plaintext Secret Validator", "Secrets", "builtin", "QUICK", adapter_factory=SopsPlaintextValidatorAdapter, notes="Built-in Python validator"),
        ToolCatalogEntry(21, "key-entropy", "Key-Entropy / PEM Checker", "Secrets", "builtin", "QUICK", adapter_factory=KeyEntropyCheckerAdapter, notes="Built-in cryptographic key checker"),

        # 3. SCA, SBOM, License & Supply Chain Integrity (22-34)
        ToolCatalogEntry(22, "osv-scanner", "OSV-Scanner", "SCA & SBOM", "static", "QUICK", binary_name="osv-scanner", managed_by_core=True),
        ToolCatalogEntry(23, "trivy", "Trivy", "SCA & SBOM", "static", "QUICK", binary_name="trivy", adapter_factory=TrivyAdapter),
        ToolCatalogEntry(24, "syft", "Syft SBOM", "SCA & SBOM", "static", "QUICK", binary_name="syft", adapter_factory=SyftSbomAdapter),
        ToolCatalogEntry(25, "grype", "Grype", "SCA & SBOM", "static", "STANDARD", binary_name="grype", adapter_factory=GrypeAdapter),
        ToolCatalogEntry(26, "pip-audit", "pip-audit", "SCA & SBOM", "static", "QUICK", binary_name="pip-audit", adapter_factory=PipAuditAdapter),
        ToolCatalogEntry(27, "npm-audit", "npm / pnpm audit", "SCA & SBOM", "static", "STANDARD", binary_name="npm", adapter_factory=NpmAuditAdapter),
        ToolCatalogEntry(28, "yarn-audit", "Yarn Audit", "SCA & SBOM", "static", "DEEP", binary_name="yarn", adapter_factory=YarnAuditAdapter),
        ToolCatalogEntry(29, "cargo-audit", "Cargo-audit", "SCA & SBOM", "static", "STANDARD", binary_name="cargo-audit", adapter_factory=CargoAuditAdapter),
        ToolCatalogEntry(30, "govulncheck", "Govulncheck", "SCA & SBOM", "static", "STANDARD", binary_name="govulncheck", adapter_factory=GovulncheckAdapter),
        ToolCatalogEntry(31, "bundler-audit", "Bundler-audit", "SCA & SBOM", "static", "STANDARD", binary_name="bundle-audit", image="securescan-lang:local", adapter_factory=BundlerAuditAdapter),
        ToolCatalogEntry(32, "dependency-check", "OWASP Dependency-Check", "SCA & SBOM", "static", "DEEP", binary_name="dependency-check", image="securescan-sast-heavy:local", adapter_factory=DependencyCheckAdapter),
        ToolCatalogEntry(33, "scorecard", "OpenSSF Scorecard", "SCA & SBOM", "credentialed", "DEEP", binary_name="scorecard", required_env=("GITHUB_AUTH_TOKEN",), adapter_factory=ScorecardAdapter),
        ToolCatalogEntry(34, "cosign-slsa", "Sigstore Cosign + SLSA Verifier", "SCA & SBOM", "static", "STANDARD", binary_name="cosign", adapter_factory=CosignSlsaAdapter),

        # 4. Malicious Package, License & Code Provenance (35-41)
        ToolCatalogEntry(35, "guarddog", "GuardDog", "Supply Chain", "static", "STANDARD", binary_name="guarddog", adapter_factory=GuardDogAdapter),
        ToolCatalogEntry(36, "socket-cli", "Socket.dev CLI", "Supply Chain", "credentialed", "DEEP", binary_name="socket", required_env=("SOCKET_CLI_API_TOKEN",), adapter_factory=SocketCliAdapter),
        ToolCatalogEntry(37, "scancode", "ScanCode Toolkit", "Supply Chain", "static", "DEEP", binary_name="scancode", image="securescan-sast-heavy:local", adapter_factory=ScancodeAdapter),
        ToolCatalogEntry(38, "license-checker", "Licensee / License Policy Checker", "Supply Chain", "builtin", "DEEP", adapter_factory=LicensePolicyAdapter),
        ToolCatalogEntry(39, "dependency-track", "Dependency-Track / OpenVEX Collector", "Supply Chain", "enrichment", "STANDARD", adapter_factory=DependencyTrackVexEnricher),
        ToolCatalogEntry(40, "bomctl", "BOMCTL / Protobom", "Supply Chain", "builtin", "DEEP", adapter_factory=BomctlAdapter),
        ToolCatalogEntry(41, "omnibor", "OmniBOR / Artifact Traceability", "Supply Chain", "builtin", "DEEP", adapter_factory=OmniBorLineageAdapter, notes="Built-in artifact lineage generator"),

        # 5. Containers, Kubernetes, IaC & GitOps (42-55)
        ToolCatalogEntry(42, "hadolint", "Hadolint", "IaC & Containers", "static", "QUICK", binary_name="hadolint", adapter_factory=HadolintAdapter),
        ToolCatalogEntry(43, "checkov", "Checkov", "IaC & Containers", "static", "STANDARD", binary_name="checkov", adapter_factory=CheckovAdapter),
        ToolCatalogEntry(44, "kubescape", "Kubescape", "IaC & Containers", "static", "STANDARD", binary_name="kubescape", adapter_factory=KubescapeAdapter),
        ToolCatalogEntry(45, "kube-linter", "KubeLinter", "IaC & Containers", "static", "QUICK", binary_name="kube-linter", adapter_factory=KubeLinterAdapter),
        ToolCatalogEntry(46, "conftest", "OPA Conftest", "IaC & Containers", "static", "QUICK", binary_name="conftest", adapter_factory=ConftestAdapter),
        ToolCatalogEntry(47, "tfsec", "tfsec", "IaC & Containers", "static", "STANDARD", binary_name="tfsec", adapter_factory=TfsecAdapter),
        ToolCatalogEntry(48, "terrascan", "Terrascan", "IaC & Containers", "static", "STANDARD", binary_name="terrascan", adapter_factory=TerrascanAdapter),
        ToolCatalogEntry(49, "kics", "Checkmarx KICS", "IaC & Containers", "static", "DEEP", binary_name="kics", image="securescan-iac-heavy:local", adapter_factory=KicsAdapter),
        ToolCatalogEntry(50, "dockle", "Dockle", "IaC & Containers", "static", "DEEP", binary_name="dockle", image="securescan-image:local", adapter_factory=DockleAdapter),
        ToolCatalogEntry(51, "dive", "Dive", "IaC & Containers", "static", "DEEP", binary_name="dive", image="securescan-image:local", adapter_factory=DiveAdapter),
        ToolCatalogEntry(52, "polaris", "Fairwinds Polaris", "IaC & Containers", "static", "STANDARD", binary_name="polaris", adapter_factory=PolarisAdapter),
        ToolCatalogEntry(53, "pluto", "Fairwinds Pluto", "IaC & Containers", "static", "QUICK", binary_name="pluto", adapter_factory=PlutoAdapter),
        ToolCatalogEntry(54, "kyverno", "Kyverno CLI", "IaC & Containers", "static", "DEEP", binary_name="kyverno", image="securescan-iac-heavy:local", adapter_factory=KyvernoAdapter),
        ToolCatalogEntry(55, "falcoctl", "Falco Rules Linter", "IaC & Containers", "static", "DEEP", binary_name="falcoctl", image="securescan-iac-heavy:local", adapter_factory=FalcoRulesAdapter),

        # 6. CI/CD Pipeline & Supply-Chain Hardening (56-62)
        ToolCatalogEntry(56, "zizmor", "Zizmor", "CI/CD Security", "static", "QUICK", binary_name="zizmor", adapter_factory=ZizmorAdapter),
        ToolCatalogEntry(57, "actionlint", "Actionlint", "CI/CD Security", "static", "QUICK", binary_name="actionlint", adapter_factory=ActionlintAdapter),
        ToolCatalogEntry(58, "harden-runner", "Harden-Runner Workflow Permissions", "CI/CD Security", "builtin", "QUICK", adapter_factory=HardenRunnerWorkflowAdapter, notes="Built-in workflow permissions analyzer"),
        ToolCatalogEntry(59, "pinact", "Pinact", "CI/CD Security", "static", "QUICK", binary_name="pinact", adapter_factory=PinactAdapter),
        ToolCatalogEntry(60, "checkmake", "Checkmake", "CI/CD Security", "static", "QUICK", binary_name="checkmake", adapter_factory=CheckmakeAdapter),
        ToolCatalogEntry(61, "pre-commit-posture", "Pre-commit Security Posture", "CI/CD Security", "builtin", "QUICK", adapter_factory=PreCommitPostureAdapter, notes="Built-in .pre-commit-config.yaml analyzer"),
        ToolCatalogEntry(62, "scorecard-gate", "Scorecard CI Gate Evaluator", "CI/CD Security", "credentialed", "DEEP", binary_name="scorecard", required_env=("GITHUB_AUTH_TOKEN",), adapter_factory=ScorecardGateAdapter),

        # 7. Live Web, API Discovery & Active/Passive DAST (63-75)
        ToolCatalogEntry(63, "httpx", "ProjectDiscovery httpx", "Live Web & DAST", "dast", "QUICK", binary_name="httpx", managed_by_core=True),
        ToolCatalogEntry(64, "nuclei", "ProjectDiscovery Nuclei", "Live Web & DAST", "dast", "STANDARD", binary_name="nuclei", managed_by_core=True),
        ToolCatalogEntry(65, "katana", "ProjectDiscovery Katana", "Live Web & DAST", "dast", "STANDARD", binary_name="katana", adapter_factory=KatanaCrawlerAdapter),
        ToolCatalogEntry(66, "owasp-zap", "OWASP ZAP", "Live Web & DAST", "dast", "DEEP", binary_name="zap.sh", image="securescan-zap:local", requires_verified_target=True, adapter_factory=OwaspZapAdapter),
        ToolCatalogEntry(67, "schemathesis", "Schemathesis", "Live Web & DAST", "dast", "DEEP", binary_name="schemathesis", requires_verified_target=True, adapter_factory=SchemathesisAdapter),
        ToolCatalogEntry(68, "restler", "Microsoft RESTler", "Live Web & DAST", "dast", "DEEP", binary_name="restler", image="securescan-dast-heavy:local", requires_verified_target=True, adapter_factory=RestlerAdapter),
        ToolCatalogEntry(69, "graphql-cop", "GraphQL-Cop", "Live Web & DAST", "dast", "STANDARD", binary_name="graphql-cop", adapter_factory=GraphqlCopAdapter),
        ToolCatalogEntry(70, "feroxbuster", "Feroxbuster Safe Mode", "Live Web & DAST", "dast", "DEEP", binary_name="feroxbuster", image="securescan-dast-heavy:local", requires_verified_target=True, adapter_factory=FeroxbusterAdapter),
        ToolCatalogEntry(71, "arjun", "Arjun Safe Mode", "Live Web & DAST", "dast", "DEEP", binary_name="arjun", requires_verified_target=True, adapter_factory=ArjunAdapter),
        ToolCatalogEntry(72, "csp-evaluator", "Google CSP Evaluator", "Live Web & DAST", "dast", "QUICK", adapter_factory=CspEvaluatorAdapter),
        ToolCatalogEntry(73, "corsy", "CORSy Safe Origin Probe", "Live Web & DAST", "dast", "QUICK", adapter_factory=CorsyOriginProbeAdapter),
        ToolCatalogEntry(74, "webanalyze", "Webanalyze Technology Fingerprinter", "Live Web & DAST", "dast", "QUICK", binary_name="webanalyze", adapter_factory=WebanalyzeAdapter),
        ToolCatalogEntry(75, "subjack", "DNS / Subdomain Takeover Checker", "Live Web & DAST", "dast", "STANDARD", requires_verified_target=True, adapter_factory=SubdomainTakeoverAdapter),

        # 8. TLS, Cryptography, DNS & Network Posture (76-82)
        ToolCatalogEntry(76, "testssl", "testssl.sh", "TLS & Crypto", "dast", "STANDARD", binary_name="testssl.sh", adapter_factory=TestsslAdapter),
        ToolCatalogEntry(77, "sslyze", "SSLyze", "TLS & Crypto", "dast", "STANDARD", binary_name="sslyze", adapter_factory=SslyzeAdapter),
        ToolCatalogEntry(78, "checkdmarc", "CheckDMARC / DNS Posture", "TLS & Crypto", "dast", "QUICK", binary_name="checkdmarc", adapter_factory=CheckDmarcAdapter),
        ToolCatalogEntry(79, "cryptolyzer", "Cryptolyzer", "TLS & Crypto", "dast", "DEEP", binary_name="cryptolyze", adapter_factory=CryptolyzerAdapter),
        ToolCatalogEntry(80, "cbomkit", "CBOMkit / Crypto Asset Discovery", "TLS & Crypto", "builtin", "STANDARD", adapter_factory=CbomCryptoInventoryAdapter, notes="Built-in cryptographic algorithm inventory"),
        ToolCatalogEntry(81, "quantum-safe", "Quantum-Safe PQC Scanner", "TLS & Crypto", "builtin", "STANDARD", adapter_factory=QuantumSafePqcAdapter, notes="Built-in weak-crypto / PQC deprecation scanner"),
        ToolCatalogEntry(82, "crtsh", "Certificate Transparency Watcher", "TLS & Crypto", "dast", "STANDARD", adapter_factory=CrtShWatcherAdapter),

        # 9. Cloud Posture (CSPM), Database Security & Privacy/DPDP (83-95)
        ToolCatalogEntry(83, "sqlfluff", "SQLFluff", "Cloud, DB & DPDP", "static", "STANDARD", binary_name="sqlfluff", adapter_factory=SqlfluffAdapter),
        ToolCatalogEntry(84, "prowler", "Prowler CSPM", "Cloud, DB & DPDP", "credentialed", "DEEP", binary_name="prowler", image="securescan-cloud:local", required_env=("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY"), adapter_factory=ProwlerAdapter),
        ToolCatalogEntry(85, "scoutsuite", "ScoutSuite", "Cloud, DB & DPDP", "credentialed", "DEEP", binary_name="scout", image="securescan-cloud:local", required_env=("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY"), adapter_factory=ScoutSuiteAdapter),
        ToolCatalogEntry(86, "steampipe", "Steampipe / Powerpipe", "Cloud, DB & DPDP", "credentialed", "DEEP", binary_name="steampipe", image="securescan-cloud:local", required_env=("STEAMPIPE_CLOUD_TOKEN",), adapter_factory=SteampipeAdapter),
        ToolCatalogEntry(87, "cartography", "Cartography Asset Graph", "Cloud, DB & DPDP", "credentialed", "DEEP", binary_name="cartography", image="securescan-cloud:local", required_env=("CARTOGRAPHY_NEO4J_URI",), adapter_factory=CartographyAdapter),
        ToolCatalogEntry(88, "cinc-auditor", "Cinc Auditor (InSpec OSS)", "Cloud, DB & DPDP", "static", "DEEP", binary_name="cinc-auditor", image="securescan-lang:local", adapter_factory=CincAuditorAdapter),
        ToolCatalogEntry(89, "presidio", "Microsoft Presidio PII & DPDP", "Cloud, DB & DPDP", "static", "STANDARD", binary_name="presidio-cli", image="securescan-ai:local", adapter_factory=PresidioPiiAdapter),
        ToolCatalogEntry(90, "playwright-dpdp", "Playwright Headless DPDP Consent Auditor", "Cloud, DB & DPDP", "dast", "STANDARD", binary_name="dpdp-playwright-audit", image="securescan-dast-browser:local", adapter_factory=PlaywrightDpdpAdapter),
        ToolCatalogEntry(91, "openpii-classifier", "Schema PII Data Classifier", "Cloud, DB & DPDP", "builtin", "QUICK", adapter_factory=SchemaPiiClassifierAdapter, notes="Built-in ORM/SQL PII classifier"),
        ToolCatalogEntry(92, "pgaudit-rls", "PostgreSQL RLS & SSL Verifier", "Cloud, DB & DPDP", "builtin", "STANDARD", adapter_factory=PgAuditRlsVerifierAdapter, notes="Built-in SQL RLS policy + optional read-only Postgres catalog verifier"),
        ToolCatalogEntry(93, "nosql-hardening", "MongoDB / Redis Hardening Checker", "Cloud, DB & DPDP", "builtin", "STANDARD", adapter_factory=NoSqlHardeningAdapter, notes="Built-in MongoDB/Redis hardening analyzer"),
        ToolCatalogEntry(94, "osquery-posture", "Host/Container Baseline Posture", "Cloud, DB & DPDP", "static", "DEEP", binary_name="osqueryi", image="securescan-image:local", adapter_factory=OsqueryPostureAdapter),
        ToolCatalogEntry(95, "lynis", "Lynis CIS Baseline", "Cloud, DB & DPDP", "static", "DEEP", binary_name="lynis", image="securescan-image:local", adapter_factory=LynisAdapter),

        # 10. AI / LLM Security, Autonomous Remediation & Threat Intelligence (96-105)
        ToolCatalogEntry(96, "garak", "NVIDIA Garak", "AI & Threat Intel", "credentialed", "DEEP", binary_name="garak", image="securescan-ai:local", required_env=("GARAK_TARGET_ENDPOINT",), adapter_factory=GarakAdapter),
        ToolCatalogEntry(97, "promptfoo", "Promptfoo Red-Team", "AI & Threat Intel", "builtin", "DEEP", adapter_factory=PromptfooAdapter),
        ToolCatalogEntry(98, "pyrit", "Microsoft PyRIT", "AI & Threat Intel", "credentialed", "DEEP", binary_name="pyrit-cli", image="securescan-ai:local", required_env=("PYRIT_TARGET_ENDPOINT",), adapter_factory=PyritAdapter),
        ToolCatalogEntry(99, "llm-guard", "LLM Guard Static Prompt Audit", "AI & Threat Intel", "builtin", "STANDARD", adapter_factory=LlmGuardPromptAuditAdapter, notes="Built-in + optional AI sidecar scanner"),
        ToolCatalogEntry(100, "modelscan", "ProtectAI ModelScan", "AI & Threat Intel", "static", "STANDARD", binary_name="modelscan", image="securescan-ai:local", adapter_factory=ModelScanAdapter),
        ToolCatalogEntry(101, "picklescan", "Picklescan", "AI & Threat Intel", "static", "QUICK", binary_name="picklescan", adapter_factory=PicklescanAdapter),
        ToolCatalogEntry(102, "ai-bom", "AI-BOM / CycloneDX ML-BOM Generator", "AI & Threat Intel", "builtin", "QUICK", adapter_factory=AiBomGeneratorAdapter, notes="Built-in ML model/dataset BOM generator"),
        ToolCatalogEntry(103, "ruff-security", "Ruff Security Rules (S/BLE/B)", "AI & Threat Intel", "static", "QUICK", binary_name="ruff", adapter_factory=RuffSecurityAdapter),
        ToolCatalogEntry(104, "openvex", "OpenVEX / DefectDojo Collector", "AI & Threat Intel", "enrichment", "STANDARD", adapter_factory=OpenVexCollectorEnricher),
        ToolCatalogEntry(105, "epss-kev-attack", "EPSS + CISA KEV + MITRE ATT&CK Enricher", "AI & Threat Intel", "enrichment", "QUICK", adapter_factory=EpssKevAttackEnricher),
    ]
    return tuple(entries)


TOOL_CATALOG: tuple[ToolCatalogEntry, ...] = _build_catalog()
_CATALOG_BY_ID: dict[str, ToolCatalogEntry] = {entry.id: entry for entry in TOOL_CATALOG}


def get_catalog_entry(tool_id: str) -> ToolCatalogEntry | None:
    return _CATALOG_BY_ID.get(tool_id)


def _instantiate_for(
    modes: tuple[str, ...],
    intensity: str | None = "STANDARD",
    *,
    include_core: bool = False,
) -> list[Any]:
    target_rank = TIER_ORDER[normalize_intensity(intensity)]
    adapters: list[Any] = []
    for entry in TOOL_CATALOG:
        if entry.mode not in modes:
            continue
        if not include_core and entry.managed_by_core:
            continue
        if entry.adapter_factory is None:
            continue
        if TIER_ORDER.get(entry.tier, 2) > target_rank:
            continue
        adapters.append(entry.adapter_factory())
    return adapters


def get_static_adapters(intensity: str | None = "STANDARD") -> list[Any]:
    """Instantiate non-core static & built-in adapters up to the requested intensity tier."""
    return _instantiate_for(("static", "builtin"), intensity, include_core=False)


def get_dast_adapters(intensity: str | None = "STANDARD") -> list[Any]:
    """Instantiate non-core live-web / DAST adapters up to the requested intensity tier."""
    return _instantiate_for(("dast",), intensity, include_core=False)


def get_credentialed_adapters(intensity: str | None = "STANDARD") -> list[Any]:
    """Instantiate credentialed cloud/AI/GitHub adapters up to the requested intensity tier."""
    return _instantiate_for(("credentialed",), intensity, include_core=False)


def get_enrichers(intensity: str | None = "STANDARD") -> list[Any]:
    """Instantiate post-scan finding/SBOM enrichers up to the requested intensity tier."""
    return _instantiate_for(("enrichment",), intensity, include_core=False)


def evaluate_entry_status(
    entry: ToolCatalogEntry,
    *,
    prewarmed: dict[tuple[str, str], bool] | None = None,
) -> dict[str, Any]:
    """Compute authoritative multi-dimensional capability status for a single catalog entry.

    Separates 8 independent dimensions (registration, installation, implementation
    completeness, infrastructure readiness, credential readiness, target applicability,
    execution status, and verification coverage) and NEVER collapses version-only or
    blocked tools into ``LIVE``.
    """
    from app.scanners.capabilities import (
        CapabilityState,
        FIXTURE_VERIFIED_TOOLS,
        OFFLINE_INTEL_DATASET_BY_TOOL,
        ToolCapabilityDimensions,
        get_valid_verification_record,
        resolve_engine_id,
    )
    from app.scanners.offline_intel import inspect_snapshot

    docker_active = is_docker_sandbox_active()
    missing_env = [var for var in entry.required_env if not str(os.environ.get(var) or "").strip()]
    default_img = getattr(settings, "SANDBOX_IMAGE", "python:3.11-slim")
    net_mode = str(getattr(settings, "SCANNER_NETWORK_POLICY_MODE", "deny") or "deny").strip().lower()
    proxy_url = str(getattr(settings, "SCANNER_EGRESS_PROXY_URL", "") or "").strip()
    egress_network = str(getattr(settings, "SCANNER_EGRESS_NETWORK", "") or "").strip()
    egress_ready = net_mode == "proxy" and bool(proxy_url) and bool(egress_network)

    # Inspect actual adapter contract if available
    adapter_instance = None
    contract = None
    if entry.adapter_factory is not None:
        try:
            adapter_instance = entry.adapter_factory()
            if hasattr(adapter_instance, "contract"):
                contract = adapter_instance.contract()
        except Exception:
            adapter_instance = None

    engine_id = contract.engine_id if contract else resolve_engine_id(entry.id, entry.category.lower().replace(" ", "_"))
    version = contract.version if contract else ("core-managed" if entry.managed_by_core else "unknown")
    allow_network = bool(getattr(adapter_instance, "allow_network", False))
    readiness_only = bool(getattr(adapter_instance, "readiness_only", False))
    require_offline_intel = bool(getattr(adapter_instance, "require_offline_intel", False))
    offline_dataset = (
        getattr(adapter_instance, "offline_intel_dataset", None)
        or OFFLINE_INTEL_DATASET_BY_TOOL.get(entry.id)
    )
    parser_available = contract.parser_available if contract else True
    limitations: list[str] = list(contract.known_limitations) if contract else []

    # 1. Registration
    if entry.adapter_factory is None and not entry.managed_by_core:
        registration = "NOT_IMPLEMENTED"
    else:
        registration = "REGISTERED"

    # 2. Implementation completeness
    if registration == "NOT_IMPLEMENTED":
        impl_completeness = "NOT_IMPLEMENTED"
    elif readiness_only:
        impl_completeness = "READINESS_ONLY"
    elif not parser_available and entry.mode not in ("builtin", "enrichment"):
        impl_completeness = "PARTIAL_PARSER"
    else:
        impl_completeness = "FULL_ASSESSMENT"

    # 3. Installation
    has_bin = False
    if entry.mode == "builtin":
        installation = "BUILTIN"
        execution_backend = "builtin_python"
    elif entry.mode == "enrichment":
        installation = "BUILTIN"
        execution_backend = "enrichment_pipeline"
    elif entry.binary_name:
        target_img = entry.image or default_img
        execution_backend = "docker_sidecar" if entry.image else "docker_sandbox"
        if prewarmed is not None and (target_img, entry.binary_name) in prewarmed:
            has_bin = prewarmed[(target_img, entry.binary_name)]
        elif docker_active and (not entry.image or image_available(entry.image)):
            has_bin = sandbox_tool_available(entry.binary_name, image=entry.image)
        elif not docker_active and not entry.image and find_cli_tool(entry.binary_name):
            has_bin = True
        installation = "INSTALLED" if has_bin else "NOT_INSTALLED"
    else:
        installation = "BUILTIN"
        execution_backend = "builtin_python"

    # 4. Credential readiness
    if not entry.required_env:
        cred_readiness = "NOT_REQUIRED"
    elif missing_env:
        cred_readiness = "CREDENTIALS_REQUIRED"
    else:
        cred_readiness = "CONFIGURED"

    # 5. Target applicability
    if entry.requires_verified_target:
        target_app = "REQUIRES_VERIFIED_TARGET"
    elif entry.mode == "dast":
        target_app = "TARGET_DEPENDENT"
    else:
        target_app = "APPLICABLE"

    # 6. Verification coverage (traceable record + version match required for VERIFIED)
    ver_record = get_valid_verification_record(entry.id, version)
    if ver_record is not None:
        verification_coverage = "VERIFIED"
    elif entry.id in FIXTURE_VERIFIED_TOOLS:
        verification_coverage = "FIXTURE_VERIFIED"
    else:
        verification_coverage = "UNVERIFIED"

    # 7. Infrastructure readiness & 8. Authoritative CapabilityState
    infra_readiness = "READY"
    cap_state: CapabilityState
    reason: str

    if registration == "NOT_IMPLEMENTED":
        infra_readiness = "UNAVAILABLE"
        cap_state = CapabilityState.NOT_IMPLEMENTED
        reason = "Adapter implementation pending."
    elif impl_completeness in ("READINESS_ONLY", "PARTIAL_PARSER"):
        infra_readiness = "READY" if installation in ("INSTALLED", "BUILTIN") else "UNAVAILABLE"
        cap_state = CapabilityState.READINESS_ONLY
        reason = (
            "Adapter performs readiness/probe only without structured finding parser; "
            "cannot be classified OPERATIONAL (READINESS_ONLY)."
        )
    elif cred_readiness == "CREDENTIALS_REQUIRED":
        infra_readiness = "BLOCKED" if (allow_network and not egress_ready) else "READY"
        cap_state = CapabilityState.CREDENTIALS_REQUIRED
        reason = f"CREDENTIALS_NOT_CONFIGURED ({', '.join(missing_env)})"
    elif entry.id == "codeql" and not str(os.environ.get("CODEQL_QUERY_PACK_PATH") or "").strip():
        infra_readiness = "CONFIGURATION_REQUIRED"
        cap_state = CapabilityState.CONFIGURATION_REQUIRED
        reason = "MISSING_QUERY_PACK (set CODEQL_QUERY_PACK_PATH to a verified local query pack)"
    elif require_offline_intel and offline_dataset:
        snap = inspect_snapshot(offline_dataset)
        if not snap.usable:
            infra_readiness = "CONFIGURATION_REQUIRED"
            cap_state = CapabilityState.CONFIGURATION_REQUIRED
            reason = snap.reason or f"MISSING_VULN_DB_SNAPSHOT ({offline_dataset})"
        elif installation != "INSTALLED":
            infra_readiness = "UNAVAILABLE"
            cap_state = CapabilityState.CONFIGURATION_REQUIRED
            reason = f"MISSING_CLI ({entry.binary_name})"
        else:
            cap_state = CapabilityState.VERIFIED if verification_coverage == "VERIFIED" else CapabilityState.OPERATIONAL
            reason = f"Offline snapshot `{offline_dataset}` ({snap.version}) and binary `{entry.binary_name}` ready."
    elif allow_network and not egress_ready:
        infra_readiness = "BLOCKED"
        cap_state = CapabilityState.BLOCKED
        reason = "NETWORK_POLICY_BLOCKED (verified internal egress proxy required for network-dependent scanner)"
    elif entry.mode in ("builtin", "enrichment") or not entry.binary_name:
        cap_state = CapabilityState.VERIFIED if verification_coverage == "VERIFIED" else CapabilityState.OPERATIONAL
        reason = (
            "Built-in deterministic analyzer operational."
            if entry.mode == "builtin"
            else ("Post-scan enrichment pipeline operational." if entry.mode == "enrichment" else "SSRF-guarded in-sandbox verifier operational.")
        )
    elif installation == "INSTALLED":
        if not docker_active:
            infra_readiness = "CONFIGURATION_REQUIRED"
            cap_state = CapabilityState.INSTALLED
            reason = f"Binary `{entry.binary_name}` installed; enable isolated Docker execution (EXECUTION_ENABLED=true) to run."
        else:
            cap_state = CapabilityState.VERIFIED if verification_coverage == "VERIFIED" else CapabilityState.OPERATIONAL
            reason = (
                f"Operational binary `{entry.binary_name}` in sidecar `{entry.image}`."
                if entry.image
                else f"Operational binary `{entry.binary_name}` in Docker sandbox."
            )
    else:
        infra_readiness = "UNAVAILABLE"
        cap_state = CapabilityState.CONFIGURATION_REQUIRED
        if entry.image and docker_active and not image_available(entry.image):
            reason = f"MISSING_IMAGE ({entry.image})"
        else:
            reason = f"MISSING_CLI ({entry.binary_name}{f' in {entry.image}' if entry.image else ''})"

    # Legacy status field: strictly honest — LIVE ONLY when genuinely OPERATIONAL or VERIFIED.
    if cap_state in (CapabilityState.OPERATIONAL, CapabilityState.VERIFIED):
        legacy_status = "LIVE"
    elif cap_state == CapabilityState.NOT_IMPLEMENTED:
        legacy_status = "NOT_IMPLEMENTED"
    else:
        legacy_status = "NOT_VERIFIED"

    dimensions = ToolCapabilityDimensions(
        registration=registration,
        installation=installation,
        implementation_completeness=impl_completeness,
        infrastructure_readiness=infra_readiness,
        credential_readiness=cred_readiness,
        target_applicability=target_app,
        execution_status=cap_state.value,
        verification_coverage=verification_coverage,
    )

    return {
        "roadmap_number": entry.roadmap_number,
        "id": entry.id,
        "display_name": entry.display_name,
        "engine_id": engine_id,
        "version": version,
        "category": entry.category,
        "mode": entry.mode,
        "tier": entry.tier,
        "execution_backend": execution_backend,
        "network_policy": "verified_egress_proxy" if allow_network else "none",
        "offline_intel_dataset": offline_dataset,
        "binary_name": entry.binary_name,
        "image": entry.image,
        "required_env": list(entry.required_env),
        "requires_verified_target": entry.requires_verified_target,
        "managed_by_core": entry.managed_by_core,
        "capability_state": cap_state.value,
        "dimensions": dimensions.to_dict(),
        "verification_coverage": verification_coverage,
        "verification_record": ver_record.to_dict() if ver_record is not None else None,
        "limitations": limitations,
        "status": legacy_status,
        "reason": reason,
    }


INTENSITY_TIER_POLICY: dict[str, dict[str, str]] = {
    "QUICK": {
        "scope": "Fast core SAST, secret detection, and critical manifest checks for rapid PR feedback.",
        "cost_profile": "Low CPU/memory (<60s target); excludes heavy sidecar containers and deep compliance packs.",
    },
    "STANDARD": {
        "scope": "Balanced static security, IaC, API/DB static analysis, and core supply-chain checks.",
        "cost_profile": "Moderate CPU/memory; excludes heavy sidecars (CodeQL, Psalm, ScanCode) and deep legal/SBOM policy suites (LicensePolicy, Bomctl, Promptfoo).",
    },
    "DEEP": {
        "scope": "Full multi-language SAST, deep license/SBOM compliance (LicensePolicy, Bomctl, ScanCode), PHP taint (Psalm), AI red-team config (Promptfoo), and all applicable sidecars.",
        "cost_profile": "High CPU/memory; runs all applicable registered adapters subject to infrastructure, offline-intel, and credential gates.",
    },
}


def compute_intensity_coverage_summary(
    intensity: str,
    executed_tools: list[str] | set[str],
    catalog: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Compute honest assessment intensity coverage & omission report (WP-02A MAJOR-01)."""
    norm_intensity = normalize_intensity(intensity)
    tier_order = {"QUICK": 1, "STANDARD": 2, "DEEP": 3}
    selected_rank = tier_order.get(norm_intensity, 2)
    executed_set = {str(t) for t in executed_tools}

    omitted_by_intensity: list[str] = []
    applicable_by_tier: list[str] = []
    blocked_by_infra: list[str] = []
    creds_required: list[str] = []
    config_required: list[str] = []
    readiness_only: list[str] = []

    if catalog is not None:
        by_id = {str(t["id"]): t for t in catalog.get("tools", [])}
    else:
        by_id = {}

    for entry in TOOL_CATALOG:
        entry_rank = tier_order.get(entry.tier, 2)
        if entry_rank > selected_rank:
            omitted_by_intensity.append(entry.id)
        else:
            applicable_by_tier.append(entry.id)
        info = by_id.get(entry.id)
        if info:
            cap = str(info.get("capability_state") or "")
            if cap == "BLOCKED":
                blocked_by_infra.append(entry.id)
            elif cap == "CREDENTIALS_REQUIRED":
                creds_required.append(entry.id)
            elif cap == "CONFIGURATION_REQUIRED":
                config_required.append(entry.id)
            elif cap == "READINESS_ONLY":
                readiness_only.append(entry.id)

    return {
        "selected_intensity": norm_intensity,
        "tier_policy": INTENSITY_TIER_POLICY.get(norm_intensity, INTENSITY_TIER_POLICY["STANDARD"]),
        "applicable_tools_count": len(applicable_by_tier),
        "executed_tools": sorted(executed_set),
        "executed_tools_count": len(executed_set),
        "omitted_by_intensity": sorted(omitted_by_intensity),
        "omitted_by_intensity_count": len(omitted_by_intensity),
        "blocked_by_infrastructure": sorted(blocked_by_infra),
        "credentials_required": sorted(creds_required),
        "configuration_required": sorted(config_required),
        "readiness_only": sorted(readiness_only),
        "omission_notice": (
            f"{len(omitted_by_intensity)} tool(s) omitted by '{norm_intensity}' intensity tier; "
            "omitted controls are NOT verified and must never be interpreted as Pass."
        ),
    }


def catalog_status() -> dict[str, Any]:
    """Return authoritative multi-dimensional availability summary across all 105 roadmap tools."""
    from app.scanners.capabilities import CapabilityState

    prewarmed: dict[tuple[str, str], bool] = {}
    if is_docker_sandbox_active():
        default_img = getattr(settings, "SANDBOX_IMAGE", "python:3.11-slim")
        by_img: dict[str, list[str]] = {}
        for entry in TOOL_CATALOG:
            if entry.binary_name and entry.mode not in ("builtin", "enrichment"):
                img = entry.image or default_img
                by_img.setdefault(img, []).append(entry.binary_name)
        for img, bins in by_img.items():
            if image_available(img):
                for b_name, ok in batch_check_tools_in_image(img, bins).items():
                    prewarmed[(img, b_name)] = ok

    items = [evaluate_entry_status(entry, prewarmed=prewarmed) for entry in TOOL_CATALOG]
    counts: dict[str, int] = {"LIVE": 0, "NOT_VERIFIED": 0, "NOT_IMPLEMENTED": 0}
    capability_counts: dict[str, int] = {st.value: 0 for st in CapabilityState}
    categories: dict[str, dict[str, int]] = {}
    for item in items:
        st = item["status"]
        cap = item["capability_state"]
        counts[st] = counts.get(st, 0) + 1
        capability_counts[cap] = capability_counts.get(cap, 0) + 1
        cat = categories.setdefault(
            item["category"],
            {
                "total": 0,
                "live": 0,
                "operational": 0,
                "verified": 0,
                "blocked": 0,
                "credentials_required": 0,
                "configuration_required": 0,
                "readiness_only": 0,
                "not_verified": 0,
                "not_implemented": 0,
            },
        )
        cat["total"] += 1
        if st == "LIVE":
            cat["live"] += 1
        elif st == "NOT_VERIFIED":
            cat["not_verified"] += 1
        else:
            cat["not_implemented"] += 1
        if cap == CapabilityState.OPERATIONAL.value:
            cat["operational"] += 1
        elif cap == CapabilityState.VERIFIED.value:
            cat["verified"] += 1
        elif cap == CapabilityState.BLOCKED.value:
            cat["blocked"] += 1
        elif cap == CapabilityState.CREDENTIALS_REQUIRED.value:
            cat["credentials_required"] += 1
        elif cap == CapabilityState.CONFIGURATION_REQUIRED.value:
            cat["configuration_required"] += 1
        elif cap == CapabilityState.READINESS_ONLY.value:
            cat["readiness_only"] += 1

    return {
        "total": len(items),
        "counts": counts,
        "capability_counts": capability_counts,
        "categories": categories,
        "tools": items,
    }
