import React from 'react';
import { AlertCircle, AlertTriangle, Info, Loader2, ShieldAlert } from 'lucide-react';

export const PageHeader: React.FC<{
  title: string;
  subtitle: string;
  badge?: string;
  actions?: React.ReactNode;
}> = ({ title, subtitle, badge, actions }) => (
  <header className="flex flex-wrap items-start justify-between gap-4 pb-4 border-b border-slate-200 dark:border-slate-800">
    <div className="space-y-1">
      <div className="flex items-center gap-2.5 flex-wrap">
        <h1 className="text-2xl font-bold tracking-tight text-slate-900 dark:text-white">{title}</h1>
        {badge && (
          <span className="px-2 py-0.5 rounded-md text-[11px] font-mono font-semibold bg-slate-100 text-slate-700 border border-slate-200 dark:bg-slate-800 dark:text-slate-300 dark:border-slate-700">
            {badge}
          </span>
        )}
      </div>
      <p className="text-sm text-slate-600 dark:text-slate-400">{subtitle}</p>
    </div>
    {actions && <div className="flex items-center gap-2 flex-wrap">{actions}</div>}
  </header>
);

export const MetricCard: React.FC<{
  label: string;
  value: string | number;
  hint?: string;
  tone?: 'default' | 'success' | 'warning' | 'danger';
}> = ({ label, value, hint, tone = 'default' }) => {
  const valueCls = {
    default: 'text-slate-900 dark:text-white',
    success: 'text-emerald-700 dark:text-emerald-400',
    warning: 'text-amber-700 dark:text-amber-400',
    danger: 'text-rose-700 dark:text-rose-400',
  }[tone];
  return (
    <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-4 shadow-xs">
      <span className="text-xs font-medium text-slate-500 uppercase tracking-wider block">{label}</span>
      <span className={`text-2xl font-bold mt-1 block ${valueCls}`}>{value}</span>
      {hint && <span className="text-[11px] text-slate-500 mt-1 block">{hint}</span>}
    </div>
  );
};

export const MetricGrid: React.FC<{ children: React.ReactNode }> = ({ children }) => (
  <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">{children}</div>
);

export const StatusBadge: React.FC<{ status: string }> = ({ status }) => {
  const norm = status.toUpperCase();
  let cls =
    'bg-slate-100 text-slate-700 border-slate-200 dark:bg-slate-800 dark:text-slate-300 dark:border-slate-700';
  if (['COMPLETED', 'VERIFIED', 'OPERATIONAL', 'CONNECTED', 'AVAILABLE', 'PASS', 'LOW'].includes(norm)) {
    cls = 'bg-emerald-50 text-emerald-800 border-emerald-200 dark:bg-emerald-950/60 dark:text-emerald-300 dark:border-emerald-800';
  } else if (['CRITICAL', 'HIGH', 'FAILED', 'ERROR', 'BLOCKED', 'FAIL'].includes(norm)) {
    cls = 'bg-rose-50 text-rose-800 border-rose-200 dark:bg-rose-950/60 dark:text-rose-300 dark:border-rose-800';
  } else if (
    ['MEDIUM', 'PARTIAL', 'CREDENTIALS_REQUIRED', 'CONFIGURATION_REQUIRED', 'INFRASTRUCTURE_REQUIRED', 'STALE', 'NOT_VERIFIED', 'RESTRICTED'].includes(norm)
  ) {
    cls = 'bg-amber-50 text-amber-800 border-amber-200 dark:bg-amber-950/60 dark:text-amber-300 dark:border-amber-800';
  } else if (['READINESS_ONLY', 'QUEUED', 'SCANNING', 'IMPORTING', 'NORMALIZING', 'INFO'].includes(norm)) {
    cls = 'bg-indigo-50 text-indigo-800 border-indigo-200 dark:bg-indigo-950/60 dark:text-indigo-300 dark:border-indigo-800';
  }
  return (
    <span className={`inline-flex items-center px-2 py-0.5 rounded-full text-[11px] font-semibold border whitespace-nowrap ${cls}`}>
      {status.replace(/_/g, ' ')}
    </span>
  );
};

export const SectionCard: React.FC<{
  title: string;
  subtitle?: string;
  right?: React.ReactNode;
  children: React.ReactNode;
}> = ({ title, subtitle, right, children }) => (
  <section className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 shadow-xs overflow-hidden">
    <div className="px-5 py-3.5 border-b border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-800/40 flex flex-wrap items-center justify-between gap-2">
      <div>
        <h2 className="text-sm font-semibold text-slate-900 dark:text-white">{title}</h2>
        {subtitle && <p className="text-xs text-slate-500 mt-0.5">{subtitle}</p>}
      </div>
      {right}
    </div>
    <div className="p-5">{children}</div>
  </section>
);

export const RestrictedCapabilityBanner: React.FC<{
  title: string;
  description: string;
  tone?: 'warning' | 'info';
}> = ({ title, description, tone = 'warning' }) => (
  <div
    role="status"
    className={`rounded-xl border p-4 flex items-start gap-3 text-sm ${
      tone === 'warning'
        ? 'border-amber-300 dark:border-amber-800 bg-amber-50 dark:bg-amber-950/40 text-amber-950 dark:text-amber-200'
        : 'border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-900 text-slate-700 dark:text-slate-300'
    }`}
  >
    {tone === 'warning' ? (
      <AlertTriangle className="w-4 h-4 flex-shrink-0 mt-0.5" />
    ) : (
      <Info className="w-4 h-4 flex-shrink-0 mt-0.5" />
    )}
    <div>
      <p className="font-semibold text-xs">{title}</p>
      <p className="text-xs mt-1 leading-relaxed">{description}</p>
    </div>
  </div>
);

export const LoadingState: React.FC<{ message?: string }> = ({ message = 'Loading workspace data...' }) => (
  <div role="status" className="py-12 text-center text-slate-500 flex flex-col items-center gap-2">
    <Loader2 className="w-6 h-6 animate-spin text-indigo-600" />
    <span className="text-xs font-medium">{message}</span>
  </div>
);

export const ErrorState: React.FC<{ message: string; onRetry?: () => void }> = ({ message, onRetry }) => (
  <div
    role="alert"
    className="rounded-xl border border-rose-200 dark:border-rose-900 bg-rose-50 dark:bg-rose-950/40 p-5 flex items-start justify-between gap-4 text-rose-900 dark:text-rose-200"
  >
    <div className="flex items-start gap-3">
      <AlertCircle className="w-5 h-5 flex-shrink-0 mt-0.5" />
      <div>
        <p className="text-sm font-semibold">Unable to load data</p>
        <p className="text-xs mt-1">{message}</p>
      </div>
    </div>
    {onRetry && (
      <button
        type="button"
        onClick={onRetry}
        className="px-3 py-1.5 rounded-lg bg-rose-700 text-white text-xs font-medium hover:bg-rose-800"
      >
        Retry
      </button>
    )}
  </div>
);

export const EmptyState: React.FC<{
  title: string;
  description: string;
  action?: React.ReactNode;
}> = ({ title, description, action }) => (
  <div className="rounded-xl border border-dashed border-slate-300 dark:border-slate-700 p-8 text-center space-y-2">
    <ShieldAlert className="w-6 h-6 mx-auto text-slate-400" />
    <p className="text-sm font-semibold text-slate-800 dark:text-slate-200">{title}</p>
    <p className="text-xs text-slate-500 max-w-lg mx-auto">{description}</p>
    {action && <div className="pt-2">{action}</div>}
  </div>
);

export const EvidenceCodeBlock: React.FC<{ text: string | null | undefined; label?: string }> = ({
  text,
  label = 'Redacted Evidence Excerpt (Untrusted Text)',
}) => (
  <div className="rounded-lg border border-slate-200 dark:border-slate-800 overflow-hidden bg-slate-950 text-slate-100">
    <div className="px-3 py-1.5 bg-slate-900 border-b border-slate-800 text-[11px] font-mono text-slate-400">
      {label}
    </div>
    <pre className="p-3 text-xs font-mono overflow-x-auto whitespace-pre-wrap break-all">
      {text && text.trim() ? text : '(no excerpt recorded)'}
    </pre>
  </div>
);

export const WorkspaceRequiredState: React.FC<{
  onProvision?: () => void;
  provisioning?: boolean;
}> = ({ onProvision, provisioning }) => (
  <EmptyState
    title="Select or Create a Workspace Project"
    description="All dashboards require an authorized organization and project scope. Select an active workspace from the top bar or provision your personal workspace."
    action={
      onProvision ? (
        <button
          type="button"
          onClick={onProvision}
          disabled={provisioning}
          className="px-4 py-2 rounded-lg bg-slate-900 text-white text-xs font-semibold hover:bg-slate-800 disabled:opacity-50 dark:bg-white dark:text-slate-900"
        >
          {provisioning ? 'Provisioning Workspace...' : 'Create Personal Workspace'}
        </button>
      ) : undefined
    }
  />
);
