import React, { useEffect, useState } from 'react';
import { useParams, Link } from 'react-router-dom';
import {
  Clock,
  ArrowRight,
  StopCircle,
} from 'lucide-react';
import { getAudit, getAuditEvents, getScannerRuns, cancelAudit } from '../../services/api';
import { ScannerRunStatus } from '../../components/ScannerRunStatus';
import { Audit, AuditEvent, ScannerRun } from '../../types/contracts';

const ENGINE_DISPLAY_NAMES: Record<string, string> = {
  gitleaks: 'Gitleaks Secret Scanner',
  gitleaks_builtin_fallback: 'Gitleaks (Fallback Pattern Engine)',
  trufflehog: 'TruffleHog Credential Scanner',
  builtin_trufflehog_fallback: 'TruffleHog (Fallback Pattern Engine)',
  semgrep: 'Semgrep SAST Analyzer',
  semgrep_builtin_fallback: 'Semgrep (Fallback SAST Engine)',
  'osv-scanner': 'OSV Dependency Scanner',
  osv_scanner: 'OSV Dependency Scanner',
  builtin_dependency_advisories: 'Dependency Advisories (Builtin Fallback)',
  bandit: 'Bandit Python SAST',
  bandit_builtin_fallback: 'Bandit (Fallback Python Engine)',
  custom: 'Custom Security Rule Engine',
  iac_config: 'IaC & Config Analyzer',
  builtin_iac_config: 'IaC & Config Analyzer',
  db_static: 'Database Static Analyzer',
  api_security: 'API Security & BOLA Analyzer',
  ai_security: 'AI & LLM Security Analyzer',
  sbom: 'SBOM Supply Chain Generator',
  dast_zap: 'OWASP ZAP DAST Scanner',
  httpx_probe: 'HTTPX Security Header Probe',
  nuclei: 'Nuclei Template Scanner',
  katana: 'Katana JS/Web Endpoint Crawler',
  testssl: 'testssl.sh TLS/Cipher Suite Auditor',
  trivy: 'Trivy Vulnerability & Misconfig Scanner',
  syft: 'Syft CycloneDX SBOM Engine',
  grype: 'Grype CVE Vulnerability Matcher',
  hadolint: 'Hadolint Dockerfile Analyzer',
  zizmor: 'Zizmor GitHub Actions Security',
  actionlint: 'Actionlint CI/CD Workflow Validator',
  checkov: 'Checkov IaC Policy Scanner',
  kubescape: 'Kubescape Kubernetes Security',
  'kube-linter': 'KubeLinter Manifest Auditor',
  gosec: 'Gosec Go AST Security Scanner',
  'pip-audit': 'pip-audit Python Dependency Scanner',
  sqlfluff: 'SQLFluff SQL Security Linter',
  database_runtime: 'Runtime Database Assurance',
};

function formatEngineName(run: ScannerRun): string {
  const scannerKey = (run.scanner || '').trim().toLowerCase();
  const raw = (ENGINE_DISPLAY_NAMES[scannerKey]
    ? run.scanner
    : run.evidence_classification?.engine || run.scanner || ''
  ).trim();
  const key = raw.toLowerCase();
  if (ENGINE_DISPLAY_NAMES[key]) return ENGINE_DISPLAY_NAMES[key];
  if (raw) return raw.replace(/_/g, ' ');
  return 'Security Engine';
}

export const AuditProgressPage: React.FC = () => {
  const { auditId } = useParams<{ auditId: string }>();
  const [audit, setAudit] = useState<Audit | null>(null);
  const [events, setEvents] = useState<AuditEvent[]>([]);
  const [scannerRuns, setScannerRuns] = useState<ScannerRun[]>([]);
  const [cancelling, setCancelling] = useState(false);
  const [showNotApplicable, setShowNotApplicable] = useState(false);

  useEffect(() => {
    if (!auditId) return;

    const fetchData = async () => {
      try {
        const [auditData, eventsData, runsData] = await Promise.all([
          getAudit(auditId),
          getAuditEvents(auditId),
          getScannerRuns(auditId)
        ]);
        setAudit(auditData);
        setEvents(eventsData);
        setScannerRuns(runsData);
      } catch {
        // silent retry on network hiccup
      }
    };

    fetchData();
    const interval = setInterval(fetchData, 1500);

    return () => clearInterval(interval);
  }, [auditId]);

  const handleCancelAudit = async () => {
    if (!auditId) return;
    if (!confirm('Are you sure you want to abort the active security scan pipeline?')) return;
    try {
      setCancelling(true);
      await cancelAudit(auditId);
      const auditData = await getAudit(auditId);
      setAudit(auditData);
    } catch (err: any) {
      alert(`Failed to cancel audit: ${err.message || 'Unknown error'}`);
    } finally {
      setCancelling(false);
    }
  };

  const isFinished = ['COMPLETED', 'PARTIAL', 'REPORT_READY'].includes(audit?.status || '');
  const isFailed = audit?.status === 'FAILED';

  const incompleteCoverage = audit?.status === 'PARTIAL' || audit?.mandatory_coverage?.complete === false;

  return (
    <div className="max-w-5xl mx-auto px-4 py-6 sm:py-10">
      {/* Top Header Card */}
      <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-2xl p-5 sm:p-6 mb-6 shadow-xs">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
          <div className="flex items-center gap-3">
            <img
              src="/logo.jpg"
              alt="SecureScan AI Logo"
              className="w-12 h-12 rounded-xl shadow-sm border border-slate-200 dark:border-slate-700 object-cover flex-shrink-0"
            />
            <div className="min-w-0">
              <div className="flex items-center gap-2 mb-0.5">
                <h1 className="text-xl sm:text-2xl font-bold truncate text-slate-900 dark:text-white">
                  {incompleteCoverage
                    ? 'Audit finished with incomplete coverage'
                    : isFinished
                    ? 'Audit finished'
                    : isFailed
                    ? 'Audit Aborted / Interrupted'
                    : 'Security Audit in Progress'}
                </h1>
                <span className={`px-2 py-0.5 rounded text-[11px] font-bold ${
                  incompleteCoverage
                    ? 'bg-amber-100 text-amber-800 dark:bg-amber-950/60 dark:text-amber-300'
                    : isFinished
                    ? 'bg-emerald-100 text-emerald-800 dark:bg-emerald-950/60 dark:text-emerald-300'
                    : isFailed
                    ? 'bg-red-100 text-red-800 dark:bg-red-950/60 dark:text-red-300'
                    : 'bg-blue-100 text-blue-800 dark:bg-blue-950/60 dark:text-blue-300 animate-pulse'
                }`}>
                  {audit?.status || 'QUEUED'}
                </span>
              </div>
              <p className="text-xs font-mono text-slate-500 truncate">Scan ID: {auditId}</p>
            </div>
          </div>

          {/* Action Buttons */}
          <div className="flex flex-wrap items-center gap-2 sm:gap-2.5">
            {audit?.status === 'QUEUED' && (
              <button
                onClick={handleCancelAudit}
                disabled={cancelling}
                className="px-3.5 py-2 bg-red-50 hover:bg-red-100 dark:bg-red-950/40 dark:hover:bg-red-900/50 text-red-700 dark:text-red-300 border border-red-200 dark:border-red-800 rounded-xl text-xs font-semibold flex items-center gap-1.5 transition cursor-pointer"
              >
                <StopCircle className="w-3.5 h-3.5" />
                <span>{cancelling ? 'Cancelling?' : 'Cancel queued audit'}</span>
              </button>
            )}

            {isFinished && (
              <>
                <Link
                  to={`/audits/${auditId}/security`}
                  className="px-4 py-2.5 bg-blue-600 text-white rounded-xl text-xs sm:text-sm font-semibold hover:bg-blue-700 transition flex items-center gap-1.5 shadow-xs"
                >
                  <span>Results Dashboard</span>
                  <ArrowRight className="w-3.5 h-3.5" />
                </Link>
                <Link
                  to={`/audits/${auditId}/dpdp`}
                  className="px-4 py-2.5 bg-emerald-600 text-white rounded-xl text-xs sm:text-sm font-semibold hover:bg-emerald-700 transition flex items-center gap-1.5 shadow-xs"
                >
                  <span>DPDP Readiness</span>
                  <ArrowRight className="w-3.5 h-3.5" />
                </Link>
                <Link
                  to={`/audits/${auditId}/report`}
                  className="px-4 py-2.5 bg-slate-800 text-white rounded-xl text-xs sm:text-sm font-semibold hover:bg-slate-700 transition shadow-xs"
                >
                  Export Report
                </Link>
              </>
            )}
          </div>
        </div>
      </div>

      {audit?.mandatory_coverage && (
        <section className="mb-6" aria-label="Mandatory assessment coverage">
          <ul className="grid grid-cols-1 sm:grid-cols-3 gap-2 text-sm">
            {Object.entries(audit.mandatory_coverage.components).map(([component, status]) => (
              <li className="p-2 border rounded-lg" key={component}>{component} - {status.replace(/_/g, ' ')}</li>
            ))}
          </ul>
        </section>
      )}

      {/* Scanner Runs Detail */}
      {scannerRuns.length > 0 && (() => {
        const activeRuns = scannerRuns.filter((run) => run.status !== 'NOT_APPLICABLE');
        const notApplicableRuns = scannerRuns.filter((run) => run.status === 'NOT_APPLICABLE');
        return (
          <div className="mb-6 space-y-3">
            {activeRuns.length > 0 && (
              <div className="grid grid-cols-1 sm:grid-cols-2 md:grid-cols-3 gap-3">
                {activeRuns.map((run) => (
                  <div key={run.id} className="p-4 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl shadow-xs">
                    <div className="flex items-center justify-between mb-1.5">
                      <span className="font-semibold text-xs sm:text-sm text-slate-900 dark:text-white truncate">{formatEngineName(run)}</span>
                      <span className="text-[10px] font-mono text-slate-400">{run.evidence_classification?.version || run.version || '1.0.0'}</span>
                    </div>
                    <ScannerRunStatus run={run} />
                    <p className="text-xs text-slate-500">{run.findings_count} findings discovered</p>
                  </div>
                ))}
              </div>
            )}
            {notApplicableRuns.length > 0 && (
              <div className="border border-slate-200 dark:border-slate-800 rounded-xl bg-slate-50/70 dark:bg-slate-900/60 px-4 py-2.5">
                <button
                  type="button"
                  onClick={() => setShowNotApplicable((prev) => !prev)}
                  className="text-xs font-medium text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-white cursor-pointer flex items-center justify-between w-full"
                >
                  <span>Not applicable to this target ({notApplicableRuns.length})</span>
                  <span className="font-mono text-[11px]">{showNotApplicable ? 'Hide' : 'Show'}</span>
                </button>
                {showNotApplicable && (
                  <div className="mt-2.5 flex flex-wrap gap-1.5">
                    {notApplicableRuns.map((run) => (
                      <span key={run.id} className="px-2 py-0.5 rounded bg-white dark:bg-slate-800 border border-slate-200 dark:border-slate-700 text-[11px] text-slate-500">
                        {formatEngineName(run)}
                      </span>
                    ))}
                  </div>
                )}
              </div>
            )}
          </div>
        );
      })()}

      {/* Real-Time Pipeline Events Log */}
      <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-2xl p-5 sm:p-6 shadow-xs" role="region" aria-label="Audit Pipeline Events">
        <h2 className="text-sm sm:text-base font-bold mb-4 flex items-center gap-2 text-slate-900 dark:text-white">
          <Clock className="w-4 h-4 text-blue-500" />
          <span>Real-Time Audit Timeline</span>
        </h2>
        <div className="space-y-2.5 font-mono text-xs max-h-96 overflow-y-auto pr-1">
          {events.length === 0 ? (
            <div className="text-slate-400 py-6 text-center text-xs">Waiting for scanner pipeline events...</div>
          ) : (
            events.map((event, idx) => (
              <div
                key={`${event.timestamp}-${idx}`}
                className="flex flex-col sm:flex-row sm:items-start gap-1.5 sm:gap-3 p-3 rounded-xl bg-slate-50 dark:bg-slate-800/60 border border-slate-200/70 dark:border-slate-800"
              >
                <div className="flex items-center gap-2 flex-shrink-0">
                  <span className="text-[11px] text-slate-400">
                    {new Date(event.timestamp).toLocaleTimeString([], { hour12: false, hour: '2-digit', minute: '2-digit', second: '2-digit' })}
                  </span>
                  <span className={`px-2 py-0.5 rounded text-[10px] font-bold uppercase tracking-wider ${
                    event.stage === 'ERROR' || event.stage === 'FAILED'
                      ? 'bg-red-100 text-red-800 dark:bg-red-950 dark:text-red-300'
                      : event.stage === 'COMPLETED'
                      ? 'bg-emerald-100 text-emerald-800 dark:bg-emerald-950 dark:text-emerald-300'
                      : 'bg-blue-100 text-blue-800 dark:bg-blue-950 dark:text-blue-300'
                  }`}>
                    {event.stage}
                  </span>
                </div>
                <p className="text-slate-700 dark:text-slate-300 break-words flex-1 leading-relaxed text-[11px] sm:text-xs">
                  {event.message}
                </p>
              </div>
            ))
          )}
        </div>
      </div>
    </div>
  );
};

export default AuditProgressPage;
