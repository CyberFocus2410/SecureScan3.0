import React from 'react';
import { useQuery } from '@tanstack/react-query';
import { Scale } from 'lucide-react';
import { fetchPlatformCompliance } from '../../services/platformApi';

export const CompliancePage: React.FC = () => {
  const { data, isLoading } = useQuery({
    queryKey: ['platform-compliance'],
    queryFn: () => fetchPlatformCompliance(),
  });

  return (
    <div className="max-w-6xl mx-auto px-4 py-8 space-y-6">
      <header className="space-y-1">
        <h1 className="text-2xl font-bold text-slate-900 dark:text-white">DPDP &amp; Global Compliance (E22–E23)</h1>
        <p className="text-sm text-slate-600 dark:text-slate-400">
          Signed policy packs with Gazette commencement evaluation as of {data?.as_of_date ?? 'today'}.
        </p>
      </header>

      <div className="rounded-xl border border-amber-300 dark:border-amber-800 bg-amber-50 dark:bg-amber-950/40 p-4 flex items-start gap-3 text-xs text-amber-900 dark:text-amber-200">
        <Scale className="w-4 h-4 flex-shrink-0 mt-0.5" />
        <div className="space-y-1">
          <p className="font-semibold">{data?.penalty_caveat ?? 'Statutory maxima are never summed or presented as predicted fines.'}</p>
          <p>{data?.legal_disclaimer}</p>
        </div>
      </div>

      {isLoading ? (
        <p className="text-sm text-slate-500">Loading signed policy packs...</p>
      ) : (
        <div className="grid md:grid-cols-2 gap-4">
          <section className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-4 space-y-3">
            <h2 className="text-sm font-semibold">DPDP Act 2023 / Rules 2025 Commencement</h2>
            <ul className="space-y-2 text-xs">
              {(data?.commencement_phases ?? []).map((p) => (
                <li key={String(p.phase_id)} className="p-2.5 rounded border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950">
                  <div className="flex justify-between font-semibold">
                    <span>{String(p.title)}</span>
                    <span className="font-mono">{String(p.status)}</span>
                  </div>
                  <p className="text-slate-500 mt-1">
                    Effective: {String(p.effective_date)} · {String(p.citation)} · Status:{' '}
                    <span className="font-mono">{String(p.verification_status ?? 'verified')}</span>
                  </p>
                </li>
              ))}
            </ul>
          </section>

          <section className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-4 space-y-3">
            <h2 className="text-sm font-semibold">Global Compliance Frameworks ({data?.frameworks.length ?? 12})</h2>
            <div className="grid grid-cols-2 gap-2 text-xs">
              {(data?.frameworks ?? []).map((fw) => (
                <div key={String(fw.framework_id)} className="p-2.5 rounded border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950">
                  <span className="font-semibold block">{String(fw.name)}</span>
                  <span className="text-slate-500 font-mono block">
                    {String(fw.version)} · {String(fw.control_count)} controls
                  </span>
                  <span className="text-[11px] font-mono text-amber-700 dark:text-amber-300 block mt-0.5">
                    Citation: {String(fw.verification_status ?? 'unverified - legal review required')}
                  </span>
                </div>
              ))}
            </div>
          </section>
        </div>
      )}
    </div>
  );
};
