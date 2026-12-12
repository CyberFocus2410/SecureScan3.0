import React from 'react';
import { useQuery } from '@tanstack/react-query';
import { TrendingUp } from 'lucide-react';
import { fetchPlatformFinancialRisk } from '../../services/platformApi';

export const FinancialRiskPage: React.FC = () => {
  const { data, isLoading } = useQuery({
    queryKey: ['platform-financial-risk'],
    queryFn: ({ signal }) => fetchPlatformFinancialRisk(signal),
  });

  return (
    <div className="max-w-6xl mx-auto px-4 py-8 space-y-6">
      <header className="space-y-1">
        <h1 className="text-2xl font-bold text-slate-900 dark:text-white">Financial &amp; Operational Risk (E24)</h1>
        <p className="text-sm text-slate-600 dark:text-slate-400">
          {data?.model_methodology ?? 'FAIR-inspired expected annual loss = frequency × loss magnitude.'}
        </p>
      </header>

      <div className="rounded-xl border border-amber-300 dark:border-amber-800 bg-amber-50 dark:bg-amber-950/40 p-4 text-xs text-amber-900 dark:text-amber-200 space-y-1">
        <p className="font-semibold">
          Statutory Penalty Ceilings Separated: {data?.statutory_ceilings_separated ? 'Yes' : 'No'} · Summation Prohibited:{' '}
          {data?.summation_prohibited ? 'Yes' : 'No'} · Predicted Fines Prohibited: {data?.prediction_prohibited ? 'Yes' : 'No'}
        </p>
        <p>{data?.disclaimer}</p>
      </div>

      {isLoading ? (
        <p className="text-sm text-slate-500">Loading statutory ceilings and risk model...</p>
      ) : (
        <section className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-5 space-y-3">
          <h2 className="text-sm font-semibold flex items-center gap-2">
            <TrendingUp className="w-4 h-4 text-indigo-500" /> Non-Summed DPDP Act Schedule I Statutory Ceilings
          </h2>
          <div className="space-y-2 text-xs">
            {(data?.statutory_ceilings ?? []).map((c) => (
              <div
                key={String(c.entry_id)}
                className="p-3 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950 flex items-center justify-between gap-4"
              >
                <div>
                  <p className="font-semibold text-slate-900 dark:text-white">{String(c.description)}</p>
                  <p className="text-slate-500 font-mono">{String(c.section)}</p>
                </div>
                <span className="font-mono font-bold text-slate-900 dark:text-white whitespace-nowrap">
                  Up to &#8377;{String(c.max_penalty_inr_crore)} Cr
                </span>
              </div>
            ))}
          </div>
        </section>
      )}
    </div>
  );
};
