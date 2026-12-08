import React from 'react';
import { useQuery } from '@tanstack/react-query';
import { AlertTriangle, Cpu, ShieldAlert } from 'lucide-react';
import { fetchPlatformEngines, fetchPlatformOverview } from '../../services/platformApi';

export interface SubsystemSpec {
  id: string;
  title: string;
  subtitle: string;
  engineIds: string[];
  emptyMessage: string;
  coverageNote: string;
}

export const SUBSYSTEM_SPECS: Record<string, SubsystemSpec> = {
  applications: {
    id: 'applications',
    title: 'Applications & Scoped Assets',
    subtitle: 'Verified repositories, targets, and tenant-isolated project inventory.',
    engineIds: ['E01', 'E06', 'E14'],
    emptyMessage: 'No active application scans have completed for the selected workspace.',
    coverageNote: 'Repository & target scans remain isolated until explicitly executed.',
  },
  assessments: {
    id: 'assessments',
    title: 'Assessments & Execution Queue',
    subtitle: 'Orchestrated static, dynamic, and assurance runs with fail-closed capability gates.',
    engineIds: ['E01', 'E03', 'E05', 'E06', 'E11'],
    emptyMessage: 'No active assessment runs recorded in the current workspace.',
    coverageNote: 'Unavailable or missing engines report Not Verified or Error, never Pass.',
  },
  'code-intelligence': {
    id: 'code-intelligence',
    title: 'Code Intelligence (E01–E02)',
    subtitle: 'Static typing, lint, and maintainability complexity analysis (Ruff, mypy, ESLint, tsc, Radon).',
    engineIds: ['E01', 'E02'],
    emptyMessage: 'No code intelligence findings have been recorded yet.',
    coverageNote: 'E01–E02 adapters are pinned in tools.lock and remain non-active by default.',
  },
  'security-hub': {
    id: 'security-hub',
    title: 'Security Assurance Hub (E06–E15)',
    subtitle: 'SAST, DAST, AuthZ/BOLA, Secrets, Supply Chain, IaC, Transport, and AI Security.',
    engineIds: ['E06', 'E07', 'E08', 'E10', 'E11', 'E12', 'E14', 'E15'],
    emptyMessage: 'Select an audit or execute a verified engine to view security findings.',
    coverageNote: 'DAST and AuthZ/BOLA require verified ownership, recorded consent, and two test accounts.',
  },
  dependencies: {
    id: 'dependencies',
    title: 'Dependencies & SBOM (E11)',
    subtitle: 'Software Bill of Materials and vulnerability matching (OSV-Scanner, Grype, Syft, Trivy).',
    engineIds: ['E11'],
    emptyMessage: 'No SBOM inventory or dependency CVE findings recorded yet.',
    coverageNote: 'Offline or missing scanner binaries yield Not Verified.',
  },
  credentials: {
    id: 'credentials',
    title: 'Credentials & Secrets Hygiene (E10)',
    subtitle: 'Secret detection and parser-boundary redaction enforcement (Gitleaks, TruffleHog).',
    engineIds: ['E10'],
    emptyMessage: 'No secret scan findings persisted in this workspace.',
    coverageNote: 'Raw secrets are redacted at the parser boundary as [REDACTED:<type>] and never stored.',
  },
  'functional-testing': {
    id: 'functional-testing',
    title: 'Functional & Build Assurance (E03–E05)',
    subtitle: 'Build diagnostics, runtime exception analysis, and pytest/Vitest/Playwright runs.',
    engineIds: ['E03', 'E04', 'E05'],
    emptyMessage: 'No functional test or build diagnostics runs recorded yet.',
    coverageNote: 'Execution runs only inside WO-03 hardened container isolation when activated.',
  },
  'api-intelligence': {
    id: 'api-intelligence',
    title: 'API Intelligence & Contract Testing (E09)',
    subtitle: 'OpenAPI & Postman contract validation and negative fuzzing (Schemathesis, Newman).',
    engineIds: ['E09'],
    emptyMessage: 'No API contract fuzzing results recorded yet.',
    coverageNote: 'Requires target ownership verification, recorded consent, and SSRF allowlist validation.',
  },
  database: {
    id: 'database',
    title: 'Database Security Assurance (E16)',
    subtitle: 'Strictly read-only database configuration, permission, encryption, and backup checks.',
    engineIds: ['E16'],
    emptyMessage: 'No read-only database posture assessments recorded yet.',
    coverageNote: 'Database connectors possess zero write/DDL/DML capability by design.',
  },
  performance: {
    id: 'performance',
    title: 'Performance & Resilience (E17–E20)',
    subtitle: 'Bounded load testing (k6/Locust), Lighthouse, axe-core accessibility, and circuit breakers.',
    engineIds: ['E17', 'E18', 'E19', 'E20'],
    emptyMessage: 'No performance or resilience runs recorded yet.',
    coverageNote: 'Load testing enforces platform hard caps, target verification, consent, and instant cancellation.',
  },
  infrastructure: {
    id: 'infrastructure',
    title: 'Infrastructure & Container Security (E12)',
    subtitle: 'IaC, Kubernetes, Terraform, and Dockerfile checks (Checkov, Hadolint).',
    engineIds: ['E12'],
    emptyMessage: 'No infrastructure-as-code findings recorded yet.',
    coverageNote: 'Infrastructure posture depends on static manifests unless runtime access is verified.',
  },
  'ai-security': {
    id: 'ai-security',
    title: 'AI & LLM Security (E15)',
    subtitle: 'Promptfoo & OWASP LLM Top 10 prompt-injection, tool-abuse, and redaction checks.',
    engineIds: ['E15'],
    emptyMessage: 'No AI application security runs recorded yet.',
    coverageNote: 'Untrusted inputs are nonce-delimited and never permitted to alter tools, scopes, or credentials.',
  },
  integrations: {
    id: 'integrations',
    title: 'Integrations & External Services (E21)',
    subtitle: 'External service SLA/TLS health and least-privilege GitHub App PR integration status.',
    engineIds: ['E21'],
    emptyMessage: 'No external service health probes recorded yet.',
    coverageNote: 'Live GitHub PR writes remain disabled by default (H-008/H-009) until human authorization.',
  },
};

export const DomainSubsystemPage: React.FC<{ specKey: string }> = ({ specKey }) => {
  const spec = SUBSYSTEM_SPECS[specKey] ?? SUBSYSTEM_SPECS.applications;
  const { data: overview } = useQuery({
    queryKey: ['platform-overview'],
    queryFn: fetchPlatformOverview,
  });
  const { data: enginesData, isLoading } = useQuery({
    queryKey: ['platform-engines'],
    queryFn: fetchPlatformEngines,
  });

  const relevantEngines = (enginesData?.engines ?? []).filter((e) => spec.engineIds.includes(e.engine_id));

  return (
    <div className="max-w-6xl mx-auto px-4 py-8 space-y-6">
      <header className="space-y-1">
        <h1 className="text-2xl font-bold text-slate-900 dark:text-white">{spec.title}</h1>
        <p className="text-sm text-slate-600 dark:text-slate-400">{spec.subtitle}</p>
      </header>

      <div
        role="status"
        className="rounded-xl border border-amber-300 dark:border-amber-800 bg-amber-50 dark:bg-amber-950/40 p-4 flex items-start gap-3 text-sm text-amber-900 dark:text-amber-200"
      >
        <AlertTriangle className="w-5 h-5 flex-shrink-0 mt-0.5" />
        <div>
          <p className="font-semibold">
            {overview?.execution_ready ? 'Verified Execution Active' : 'Limited Coverage / Execution Gate Active'}
          </p>
          <p className="text-xs mt-1">
            {overview?.unavailable_message ?? 'Assessment execution is unavailable because the verified execution environment is not ready.'}{' '}
            {spec.coverageNote}
          </p>
        </div>
      </div>

      <section className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-5 space-y-4">
        <div className="flex items-center justify-between">
          <h2 className="text-sm font-semibold text-slate-900 dark:text-white flex items-center gap-2">
            <Cpu className="w-4 h-4 text-indigo-500" /> Registered Engine Capabilities
          </h2>
          <span className="text-xs font-mono text-slate-500">
            Active: {enginesData?.active_count ?? 0} / {enginesData?.total_count ?? 24}
          </span>
        </div>

        {isLoading ? (
          <p className="text-xs text-slate-500">Loading engine registry...</p>
        ) : (
          <div className="grid sm:grid-cols-2 lg:grid-cols-3 gap-3">
            {relevantEngines.map((eng) => (
              <div
                key={eng.engine_id}
                className="p-3 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950/50 space-y-1.5"
              >
                <div className="flex items-center justify-between">
                  <span className="font-mono text-xs font-bold text-slate-800 dark:text-slate-200">
                    {eng.engine_id}
                  </span>
                  <span className="px-2 py-0.5 rounded text-[11px] font-medium bg-slate-200 dark:bg-slate-800 text-slate-700 dark:text-slate-300">
                    {eng.state}
                  </span>
                </div>
                <p className="text-xs font-medium text-slate-900 dark:text-white">{eng.name}</p>
                {eng.pinned_tools && eng.pinned_tools.length > 0 && (
                  <p className="text-[11px] font-mono text-slate-500 truncate">
                    {eng.pinned_tools.join(', ')}
                  </p>
                )}
              </div>
            ))}
          </div>
        )}
      </section>

      <section className="rounded-xl border border-dashed border-slate-300 dark:border-slate-700 p-8 text-center space-y-2">
        <ShieldAlert className="w-6 h-6 mx-auto text-slate-400" />
        <p className="text-sm font-medium text-slate-700 dark:text-slate-300">{spec.emptyMessage}</p>
        <p className="text-xs text-slate-500">
          Zero illustrative or synthetic findings are shown as real results.
        </p>
      </section>
    </div>
  );
};
