import React, { useState } from 'react';
import { FileDown } from 'lucide-react';
import { useOptionalWorkspace } from '../../auth/WorkspaceContext';
import { ExportGenerateResponse, generatePlatformExport } from '../../services/platformApi';

const FORMATS: Array<{ id: 'sarif' | 'cyclonedx' | 'spdx' | 'json' | 'pdf'; label: string }> = [
  { id: 'sarif', label: 'SARIF 2.1.0' },
  { id: 'cyclonedx', label: 'CycloneDX 1.5' },
  { id: 'spdx', label: 'SPDX 2.3' },
  { id: 'json', label: 'Canonical JSON' },
  { id: 'pdf', label: 'Executive PDF' },
];

export const ReportsCenterPage: React.FC = () => {
  const workspace = useOptionalWorkspace();
  const orgId = workspace?.activeOrgId ?? '';
  const projectId = workspace?.activeProjectId ?? '';
  const [artifact, setArtifact] = useState<ExportGenerateResponse | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loadingFmt, setLoadingFmt] = useState<string | null>(null);

  const handleGenerate = async (fmt: 'sarif' | 'cyclonedx' | 'spdx' | 'json' | 'pdf') => {
    if (!orgId || !projectId) return;
    setError(null);
    setLoadingFmt(fmt);
    try {
      const res = await generatePlatformExport(orgId, projectId, fmt);
      setArtifact(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Export generation failed.');
    } finally {
      setLoadingFmt(null);
    }
  };

  return (
    <div className="max-w-6xl mx-auto px-4 py-8 space-y-6">
      <header className="space-y-1">
        <h1 className="text-2xl font-bold text-slate-900 dark:text-white">Reports &amp; Deterministic Exports</h1>
        <p className="text-sm text-slate-600 dark:text-slate-400">
          Generate secret-redacted, SHA-256 verified exports in SARIF, CycloneDX, SPDX, JSON, and PDF formats.
        </p>
      </header>

      {!orgId || !projectId ? (
        <div className="rounded-xl border border-dashed border-slate-300 dark:border-slate-700 p-8 text-center text-sm text-slate-600 dark:text-slate-400">
          Select an organization and project in Workspace to generate authorized exports.
        </div>
      ) : (
        <div className="space-y-4">
          <div className="flex flex-wrap gap-3">
            {FORMATS.map((f) => (
              <button
                key={f.id}
                type="button"
                disabled={loadingFmt !== null}
                onClick={() => handleGenerate(f.id)}
                className="px-4 py-2 rounded-lg bg-indigo-600 hover:bg-indigo-500 disabled:opacity-50 text-white text-xs font-semibold flex items-center gap-2"
              >
                <FileDown className="w-4 h-4" />
                {loadingFmt === f.id ? `Generating ${f.label}...` : `Generate ${f.label}`}
              </button>
            ))}
          </div>

          {error && (
            <div role="alert" className="p-3 rounded-lg bg-red-50 dark:bg-red-950/40 border border-red-300 dark:border-red-800 text-xs text-red-700 dark:text-red-300">
              {error}
            </div>
          )}

          {artifact && (
            <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-5 space-y-3 text-xs">
              <div className="flex justify-between flex-wrap gap-2">
                <span className="font-semibold text-slate-900 dark:text-white">{artifact.filename}</span>
                <span className="font-mono text-slate-500">SHA-256: {artifact.sha256}</span>
              </div>
              <pre
                tabIndex={0}
                aria-label="Export artifact preview"
                className="p-3 rounded-lg bg-slate-950 text-slate-100 overflow-x-auto max-h-80 text-[11px] font-mono focus:outline-none focus:ring-2 focus:ring-indigo-500"
              >
                {artifact.content_preview}
              </pre>
            </div>
          )}
        </div>
      )}
    </div>
  );
};
