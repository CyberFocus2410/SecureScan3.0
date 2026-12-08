import React from 'react';
import { useQuery } from '@tanstack/react-query';
import { Bot, ShieldCheck } from 'lucide-react';
import { fetchPlatformSwarm } from '../../services/platformApi';

export const SwarmPage: React.FC = () => {
  const { data, isLoading } = useQuery({
    queryKey: ['platform-swarm'],
    queryFn: fetchPlatformSwarm,
  });

  return (
    <div className="max-w-6xl mx-auto px-4 py-8 space-y-6">
      <header className="space-y-1">
        <h1 className="text-2xl font-bold text-slate-900 dark:text-white">AI Swarm Governance (A01–A24)</h1>
        <p className="text-sm text-slate-600 dark:text-slate-400">
          Typed-contract multi-agent DAG with least-privilege delegations, prompt/response redaction, and kill-switch control.
        </p>
      </header>

      <div className="grid grid-cols-3 gap-4 text-xs">
        <div className="p-4 rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900">
          <span className="text-slate-500 block">Registered Agents</span>
          <span className="text-xl font-bold mt-1 block">{data?.total_agents ?? 24}</span>
        </div>
        <div className="p-4 rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900">
          <span className="text-slate-500 block">Kill-Switch Enforcement</span>
          <span className="text-xl font-bold mt-1 block">{data?.kill_switch_supported ? 'Enforced' : 'Pending'}</span>
        </div>
        <div className="p-4 rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900">
          <span className="text-slate-500 block">Self-Approval / Escalation</span>
          <span className="text-xl font-bold mt-1 block">Prohibited</span>
        </div>
      </div>

      {isLoading ? (
        <p className="text-sm text-slate-500">Loading agent registry...</p>
      ) : (
        <div className="grid sm:grid-cols-2 lg:grid-cols-3 gap-3">
          {(data?.agents ?? []).map((a) => (
            <div key={a.agent_id} className="p-4 rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 space-y-1.5">
              <div className="flex items-center justify-between">
                <span className="font-mono text-xs font-bold text-indigo-600 dark:text-indigo-400 flex items-center gap-1">
                  <Bot className="w-3.5 h-3.5" /> {a.agent_id}
                </span>
                <span className="text-[11px] font-mono text-slate-500">TTL &le; {a.max_delegation_ttl_seconds}s</span>
              </div>
              <p className="text-sm font-semibold text-slate-900 dark:text-white">{a.name}</p>
              <p className="text-xs text-slate-600 dark:text-slate-400">{a.role}</p>
              <div className="flex items-center gap-1 text-[11px] text-emerald-700 dark:text-emerald-400 pt-1">
                <ShieldCheck className="w-3.5 h-3.5" /> Tools: {a.allowed_tools.length > 0 ? a.allowed_tools.join(', ') : 'read-only'}
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  );
};
