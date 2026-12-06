import { AlertTriangle, CheckCircle2 } from 'lucide-react';
import type { ScannerRun } from '../types/contracts';

export function ScannerRunStatus({ run }: { run: ScannerRun }) {
  const evidence = run.evidence_classification;
  const verified = run.status === 'COMPLETED' && run.evidence_status === 'CURRENT_PIPELINE'
    && evidence?.historical === false && evidence.eligible_for_current_assurance === true;
  return (
    <div className={`flex items-center gap-1.5 text-xs font-medium ${verified ? 'text-emerald-600' : 'text-amber-700 dark:text-amber-300'}`}>
      {verified ? <CheckCircle2 aria-label="Verified execution" className="w-3.5 h-3.5" />
        : <AlertTriangle aria-hidden="true" className="w-3.5 h-3.5" />}
      <span>{verified ? 'COMPLETED' : `${evidence?.historical ? 'Historical evidence' : 'Execution not verified'} (recorded ${run.status})`}</span>
    </div>
  );
}
