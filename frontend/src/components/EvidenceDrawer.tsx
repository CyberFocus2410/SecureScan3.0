import React, { useEffect } from 'react';
import { X, ShieldCheck, Hash, FileCode2 } from 'lucide-react';
import type { CanonicalEvidenceItem } from '../services/platformApi';

interface EvidenceDrawerProps {
  item: CanonicalEvidenceItem | null;
  onClose: () => void;
}

const SEVEN_STATES = [
  'Pass',
  'Fail',
  'Potential Gap',
  'Not Verified',
  'Not Applicable',
  'Error',
  'Upcoming',
] as const;

export const EvidenceDrawer: React.FC<EvidenceDrawerProps> = ({ item, onClose }) => {
  useEffect(() => {
    if (!item) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [item, onClose]);

  if (!item) return null;

  return (
    <div
      className="fixed inset-0 z-50 flex justify-end bg-slate-950/60 backdrop-blur-sm"
      role="dialog"
      aria-modal="true"
      aria-labelledby="evidence-drawer-title"
    >
      <div className="w-full max-w-lg bg-white dark:bg-slate-900 h-full shadow-2xl border-l border-slate-200 dark:border-slate-800 p-6 overflow-y-auto flex flex-col gap-5">
        <div className="flex items-start justify-between gap-4 border-b border-slate-200 dark:border-slate-800 pb-4">
          <div>
            <p className="text-xs font-mono uppercase tracking-wider text-slate-500">
              Universal Evidence Record
            </p>
            <h2 id="evidence-drawer-title" className="text-lg font-bold text-slate-900 dark:text-white mt-1">
              {item.title}
            </h2>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close evidence drawer"
            className="p-2 rounded-lg text-slate-500 hover:text-slate-900 dark:hover:text-white hover:bg-slate-100 dark:hover:bg-slate-800"
          >
            <X className="w-5 h-5" />
          </button>
        </div>

        <div className="grid grid-cols-2 gap-3 text-xs">
          <div className="p-3 rounded-lg bg-slate-50 dark:bg-slate-800/60 border border-slate-200 dark:border-slate-700">
            <span className="text-slate-500 block">Evidence State</span>
            <span className="font-semibold text-slate-900 dark:text-white mt-0.5 block">
              {item.evidence_state}
            </span>
          </div>
          <div className="p-3 rounded-lg bg-slate-50 dark:bg-slate-800/60 border border-slate-200 dark:border-slate-700">
            <span className="text-slate-500 block">Lifecycle Stage</span>
            <span className="font-semibold text-slate-900 dark:text-white mt-0.5 block">
              {item.validation_state}
            </span>
          </div>
          <div className="p-3 rounded-lg bg-slate-50 dark:bg-slate-800/60 border border-slate-200 dark:border-slate-700">
            <span className="text-slate-500 block">Engine &amp; Version</span>
            <span className="font-mono text-slate-900 dark:text-white mt-0.5 block">
              {item.engine_id} @ {item.engine_version}
            </span>
          </div>
          <div className="p-3 rounded-lg bg-slate-50 dark:bg-slate-800/60 border border-slate-200 dark:border-slate-700">
            <span className="text-slate-500 block">Severity / Category</span>
            <span className="font-semibold text-slate-900 dark:text-white mt-0.5 block">
              {item.severity} · {item.category}
            </span>
          </div>
        </div>

        <div className="p-3 rounded-lg bg-slate-50 dark:bg-slate-800/60 border border-slate-200 dark:border-slate-700 text-xs space-y-2">
          <div className="flex items-center gap-1.5 font-semibold text-slate-700 dark:text-slate-200">
            <Hash className="w-4 h-4" /> Provenance Digest
          </div>
          <p className="font-mono break-all text-slate-600 dark:text-slate-300">{item.digest}</p>
          {item.file_path && (
            <div className="flex items-center gap-1.5 text-slate-600 dark:text-slate-300 pt-1">
              <FileCode2 className="w-4 h-4" />
              <span className="font-mono">{item.file_path}</span>
            </div>
          )}
        </div>

        <div className="space-y-2">
          <div className="flex items-center gap-1.5 text-xs font-semibold text-slate-700 dark:text-slate-200">
            <ShieldCheck className="w-4 h-4" /> Canonical Evidence State Taxonomy
          </div>
          <div className="flex flex-wrap gap-1.5">
            {SEVEN_STATES.map((st) => (
              <span
                key={st}
                className={`px-2 py-0.5 rounded text-xs font-medium border ${
                  item.evidence_state === st
                    ? 'bg-indigo-600 text-white border-indigo-600'
                    : 'bg-slate-100 dark:bg-slate-800 text-slate-600 dark:text-slate-400 border-slate-200 dark:border-slate-700'
                }`}
              >
                {st}
              </span>
            ))}
          </div>
        </div>
      </div>
    </div>
  );
};
