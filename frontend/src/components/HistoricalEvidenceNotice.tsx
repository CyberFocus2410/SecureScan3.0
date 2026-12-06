import { useQuery } from '@tanstack/react-query';
import { getAudit } from '../services/api';

export function HistoricalEvidenceNotice({ auditId, evidenceStatus }: { auditId?: string; evidenceStatus?: string }) {
  const { data, isError } = useQuery({
    queryKey: ['audit-evidence', auditId],
    queryFn: () => getAudit(auditId!),
    enabled: Boolean(auditId) && !evidenceStatus,
    retry: false,
  });
  const status = evidenceStatus ?? data?.evidence_status;
  if (!isError && (!status || status === 'CURRENT_PIPELINE')) return null;

  return (
    <p role="status" className="mb-4 rounded-md border border-amber-500/50 bg-amber-50 p-3 text-sm text-amber-900 dark:bg-amber-950 dark:text-amber-200">
      {isError ? 'Evidence status unavailable.' : 'Historical evidence. Reassess before relying on these results.'}
    </p>
  );
}
