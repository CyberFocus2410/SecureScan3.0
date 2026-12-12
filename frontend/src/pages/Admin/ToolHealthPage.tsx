import React from 'react';
import { Link } from 'react-router-dom';
import { fetchToolCatalog, fetchToolHealth, ToolCatalogResponse, ToolHealthResponse } from '../../services/api';

export const ToolHealthPage: React.FC = () => {
  const [token, setToken] = React.useState('');
  const [data, setData] = React.useState<ToolHealthResponse>();
  const [catalog, setCatalog] = React.useState<ToolCatalogResponse>();
  const [catalogError, setCatalogError] = React.useState<string>();
  const [categoryFilter, setCategoryFilter] = React.useState<string>('ALL');
  const [stateFilter, setStateFilter] = React.useState<string>('ALL');
  const [error, setError] = React.useState<string>();
  const [isFetching, setFetching] = React.useState(false);

  React.useEffect(() => {
    const controller = new AbortController();
    fetchToolCatalog(controller.signal)
      .then((res) => setCatalog(res))
      .catch((err) => {
        if ((err as { name?: string })?.name !== 'AbortError') {
          setCatalogError(err instanceof Error ? err.message : 'Unable to load 105-tool catalog.');
        }
      });
    return () => controller.abort();
  }, []);

  async function loadDiagnostics(event: React.FormEvent) {
    event.preventDefault();
    setData(undefined);
    setError(undefined);
    setFetching(true);
    try {
      setData(await fetchToolHealth(token));
    } catch (failure) {
      setError(failure instanceof Error ? failure.message : 'Diagnostics unavailable.');
    } finally {
      setFetching(false);
    }
  }

  return (
    <div className="max-w-6xl mx-auto px-4 py-8">
      {/* Breadcrumb & Navigation */}
      <div className="flex items-center justify-between mb-6">
        <div className="flex items-center gap-2 text-sm text-slate-500">
          <Link to="/" className="hover:text-slate-800 dark:hover:text-slate-200">
            Home
          </Link>
          <span>/</span>
          <span className="font-semibold text-slate-900 dark:text-slate-100">Tool Health & Diagnostics</span>
        </div>
      </div>
      <form onSubmit={loadDiagnostics} className="mb-6 flex flex-wrap items-end gap-3">
        <label className="flex flex-col gap-1 text-sm">
          Operator token
          <input
            type="password"
            value={token}
            onChange={(event) => setToken(event.target.value)}
            autoComplete="off"
            className="rounded border border-slate-400 bg-transparent px-3 py-1.5"
          />
        </label>
        <button type="submit" disabled={!token || isFetching} className="rounded bg-slate-900 px-3 py-2 text-xs text-white disabled:opacity-50 dark:bg-slate-100 dark:text-slate-900">
          {isFetching ? 'Checking tools?' : 'Run diagnostics'}
        </button>
      </form>


      {/* Title */}
      <div className="mb-8">
        <h1 className="text-2xl font-bold tracking-tight text-slate-900 dark:text-white flex items-center gap-3">
          Tool Doctor & Sandbox Health
          {data && (
            <span
              className={`px-2.5 py-0.5 rounded-full text-xs font-semibold uppercase tracking-wider ${
                data.status === 'HEALTHY'
                  ? 'bg-emerald-100 text-emerald-800 dark:bg-emerald-950/60 dark:text-emerald-400 border border-emerald-300 dark:border-emerald-800'
                  : 'bg-amber-100 text-amber-800 dark:bg-amber-950/60 dark:text-amber-400 border border-amber-300 dark:border-amber-800'
              }`}
            >
              {data.status}
            </span>
          )}
        </h1>
        <p className="text-sm text-slate-600 dark:text-slate-400 mt-1">
          Self-test diagnostics across all 10 security tool areas and active sandbox backend isolation (Architecture §5, ADR-002).
        </p>
      </div>

      {isFetching && (
        <div className="py-20 text-center">
          <div className="w-8 h-8 border-3 border-indigo-600 border-t-transparent rounded-full animate-spin mx-auto mb-4"></div>
          <p className="text-sm text-slate-500">Running diagnostic self-tests against sandbox fixtures...</p>
        </div>
      )}

      {error && (
        <div className="p-4 rounded-xl bg-rose-50 dark:bg-rose-950/40 border border-rose-200 dark:border-rose-900 text-rose-800 dark:text-rose-300 text-sm">
          Failed to load tool diagnostic report: {error}
        </div>
      )}

      {data && (
        <div className="space-y-6">
          {/* Top Metrics Cards */}
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
            <div className="p-4 rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 shadow-sm">
              <div className="text-xs font-medium text-slate-500 uppercase tracking-wider">Active Sandbox Engine</div>
              <div className="text-lg font-bold text-slate-900 dark:text-white mt-1 capitalize flex items-center gap-2">
                <span className="truncate">{data.sandbox.active_engine}</span>
                <span className={`w-2 h-2 rounded-full flex-shrink-0 ${
                  data.sandbox.active_engine.toLowerCase().includes('none') || data.sandbox.active_engine.toLowerCase().includes('unavailable')
                    ? 'bg-amber-500'
                    : 'bg-emerald-500'
                }`}></span>
              </div>
              <div className="text-xs text-slate-500 mt-1">
                Env: <span className="font-mono">{data.sandbox.environment}</span> (Fail-Closed: {data.sandbox.fail_closed_enforced ? 'Yes' : 'No'})
              </div>
            </div>

            <div className="p-4 rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 shadow-sm">
              <div className="text-xs font-medium text-slate-500 uppercase tracking-wider">Total Scanners</div>
              <div className="text-lg font-bold text-slate-900 dark:text-white mt-1">{data.total_areas} Areas</div>
              <div className="text-xs text-slate-500 mt-1">Configured diagnostic categories</div>
            </div>

            <div className="p-4 rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 shadow-sm">
              <div className="text-xs font-medium text-slate-500 uppercase tracking-wider">Primary Tools Detected</div>
              <div className="text-lg font-bold text-emerald-600 dark:text-emerald-400 mt-1">
                {data.primary_count} Installed
              </div>
              <div className="text-xs text-slate-500 mt-1">Hardware / Container binaries</div>
            </div>

            <div className="p-4 rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 shadow-sm">
              <div className="text-xs font-medium text-slate-500 uppercase tracking-wider">Fallbacks Reported</div>
              <div className="text-lg font-bold text-blue-600 dark:text-blue-400 mt-1">
                {data.fallback_count} Reported
              </div>
              <div className="text-xs text-slate-500 mt-1">Built-in fallback availability</div>
            </div>
          </div>

          {/* Tools Status Table */}
          <div className="border border-slate-200 dark:border-slate-800 rounded-xl overflow-hidden bg-white dark:bg-slate-900 shadow-sm">
            <div className="px-5 py-4 border-b border-slate-200 dark:border-slate-800 bg-slate-50/50 dark:bg-slate-800/50 flex items-center justify-between">
              <h2 className="text-sm font-semibold text-slate-900 dark:text-white">Security Tool Status Matrix</h2>
              <span className="text-xs font-mono text-slate-500">Section 5 Compliance</span>
            </div>

            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead>
                  <tr className="border-b border-slate-200 dark:border-slate-800 text-slate-500 bg-slate-50 dark:bg-slate-800/30">
                    <th className="py-3 px-4 font-semibold">Area</th>
                    <th className="py-3 px-4 font-semibold">Status</th>
                    <th className="py-3 px-4 font-semibold">Active Engine</th>
                    <th className="py-3 px-4 font-semibold">Primary Tool</th>
                    <th className="py-3 px-4 font-semibold">Primary Version</th>
                    <th className="py-3 px-4 font-semibold">Details</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100 dark:divide-slate-800">
                  {data.tools.map((tool) => (
                    <tr key={tool.category} className="hover:bg-slate-50/60 dark:hover:bg-slate-800/40 transition-colors">
                      <td className="py-3 px-4 font-medium text-slate-900 dark:text-white whitespace-nowrap">
                        {tool.category}
                      </td>
                      <td className="py-3 px-4 whitespace-nowrap">
                        {tool.status === 'PASS' ? (
                          <span className="inline-flex items-center gap-1.5 px-2 py-0.5 rounded-full text-[11px] font-semibold bg-emerald-50 dark:bg-emerald-950/60 text-emerald-700 dark:text-emerald-400 border border-emerald-200 dark:border-emerald-800">
                            <span className="w-1.5 h-1.5 rounded-full bg-emerald-500"></span>
                            PASS
                          </span>
                        ) : tool.status === 'FALLBACK_ACTIVE' ? (
                          <span className="inline-flex items-center gap-1.5 px-2 py-0.5 rounded-full text-[11px] font-semibold bg-sky-50 dark:bg-sky-950/60 text-sky-700 dark:text-sky-300 border border-sky-200 dark:border-sky-800">
                            <span className="w-1.5 h-1.5 rounded-full bg-sky-500"></span>
                            FALLBACK ACTIVE
                          </span>
                        ) : (
                          <span className="inline-flex items-center gap-1.5 px-2 py-0.5 rounded-full text-[11px] font-semibold bg-rose-50 dark:bg-rose-950/60 text-rose-700 dark:text-rose-400 border border-rose-200 dark:border-rose-800">
                            <span className="w-1.5 h-1.5 rounded-full bg-rose-500"></span>
                            FAIL
                          </span>
                        )}
                      </td>
                      <td className="py-3 px-4 font-mono text-[11px] text-slate-700 dark:text-slate-300 whitespace-nowrap">
                        {tool.active_engine}
                      </td>
                      <td className="py-3 px-4 text-slate-600 dark:text-slate-400 whitespace-nowrap">
                        {tool.primary_tool}
                      </td>
                      <td className="py-3 px-4 font-mono text-[11px] text-slate-500 whitespace-nowrap">
                        {tool.primary_version || '—'}
                      </td>
                      <td className="py-3 px-4 text-slate-500 text-[11px] max-w-xs truncate" title={tool.details}>
                        {tool.details}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}

      {/* 105-Tool Authoritative Capability Matrix */}
      <div className="mt-8 border border-slate-200 dark:border-slate-800 rounded-xl overflow-hidden bg-white dark:bg-slate-900 shadow-sm">
        <div className="px-5 py-4 border-b border-slate-200 dark:border-slate-800 bg-slate-50/60 dark:bg-slate-800/50 flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="text-sm font-semibold text-slate-900 dark:text-white">
              SecureScan 3.0 Authoritative Tool Capability Matrix (
              {catalog
                ? `${(catalog.capability_counts?.VERIFIED ?? 0) + (catalog.capability_counts?.OPERATIONAL ?? 0)}/${catalog.total} Operational`
                : 'Loading...'}
              )
            </h2>
            <p className="text-xs text-slate-500 mt-0.5">
              Multi-dimensional capability posture across registration, installation, implementation completeness, egress policy, offline intelligence, and credentials.
            </p>
          </div>
          {catalog && (
            <div className="flex flex-wrap gap-2 text-xs">
              <span className="px-2.5 py-1 rounded-full bg-emerald-100 text-emerald-800 dark:bg-emerald-950/60 dark:text-emerald-300 font-semibold">
                {catalog.capability_counts?.VERIFIED ?? 0} Verified
              </span>
              <span className="px-2.5 py-1 rounded-full bg-teal-100 text-teal-800 dark:bg-teal-950/60 dark:text-teal-300 font-semibold">
                {catalog.capability_counts?.OPERATIONAL ?? 0} Operational
              </span>
              <span className="px-2.5 py-1 rounded-full bg-sky-100 text-sky-800 dark:bg-sky-950/60 dark:text-sky-300 font-semibold">
                {catalog.capability_counts?.INSTALLED ?? 0} Installed
              </span>
              <span className="px-2.5 py-1 rounded-full bg-amber-100 text-amber-800 dark:bg-amber-950/60 dark:text-amber-300 font-semibold">
                {catalog.capability_counts?.CONFIGURATION_REQUIRED ?? 0} Config Required
              </span>
              <span className="px-2.5 py-1 rounded-full bg-orange-100 text-orange-800 dark:bg-orange-950/60 dark:text-orange-300 font-semibold">
                {catalog.capability_counts?.CREDENTIALS_REQUIRED ?? 0} Credentials Required
              </span>
              <span className="px-2.5 py-1 rounded-full bg-rose-100 text-rose-800 dark:bg-rose-950/60 dark:text-rose-300 font-semibold">
                {catalog.capability_counts?.BLOCKED ?? 0} Blocked
              </span>
              <span className="px-2.5 py-1 rounded-full bg-purple-100 text-purple-800 dark:bg-purple-950/60 dark:text-purple-300 font-semibold">
                {catalog.capability_counts?.READINESS_ONLY ?? 0} Readiness Only
              </span>
            </div>
          )}
        </div>

        {catalogError && (
          <div className="p-4 text-xs text-rose-600 dark:text-rose-400">{catalogError}</div>
        )}

        {catalog && (
          <>
            <div className="px-5 py-3 border-b border-slate-200 dark:border-slate-800 flex flex-wrap gap-2">
              <button
                type="button"
                onClick={() => setCategoryFilter('ALL')}
                className={`px-2.5 py-1 rounded-lg text-xs font-medium transition cursor-pointer ${
                  categoryFilter === 'ALL'
                    ? 'bg-slate-900 text-white dark:bg-white dark:text-slate-900'
                    : 'bg-slate-100 text-slate-700 dark:bg-slate-800 dark:text-slate-300'
                }`}
              >
                All Categories ({catalog.total})
              </button>
              {Object.entries(catalog.categories).map(([cat, stats]) => (
                <button
                  key={cat}
                  type="button"
                  onClick={() => setCategoryFilter(cat)}
                  className={`px-2.5 py-1 rounded-lg text-xs font-medium transition cursor-pointer ${
                    categoryFilter === cat
                      ? 'bg-slate-900 text-white dark:bg-white dark:text-slate-900'
                      : 'bg-slate-100 text-slate-700 dark:bg-slate-800 dark:text-slate-300'
                  }`}
                >
                  {cat} ({stats.live}/{stats.total})
                </button>
              ))}
            </div>

            <div className="px-5 py-2.5 border-b border-slate-200 dark:border-slate-800 bg-slate-50/40 dark:bg-slate-800/20 flex flex-wrap items-center gap-2">
              <span className="text-[11px] font-semibold text-slate-500 uppercase tracking-wider mr-1">Capability State:</span>
              {(['ALL', 'VERIFIED', 'OPERATIONAL', 'INSTALLED', 'CONFIGURATION_REQUIRED', 'CREDENTIALS_REQUIRED', 'BLOCKED', 'READINESS_ONLY'] as const).map((st) => (
                <button
                  key={st}
                  type="button"
                  onClick={() => setStateFilter(st)}
                  className={`px-2 py-0.5 rounded text-[11px] font-medium transition cursor-pointer ${
                    stateFilter === st
                      ? 'bg-indigo-600 text-white'
                      : 'bg-slate-100 text-slate-600 dark:bg-slate-800 dark:text-slate-300'
                  }`}
                >
                  {st === 'ALL' ? 'All States' : `${st.replace(/_/g, ' ')} (${catalog.capability_counts?.[st] ?? 0})`}
                </button>
              ))}
            </div>

            <div className="overflow-x-auto max-h-[520px] overflow-y-auto">
              <table className="w-full text-left text-xs">
                <thead className="sticky top-0 bg-slate-50 dark:bg-slate-800 border-b border-slate-200 dark:border-slate-700 text-slate-500">
                  <tr>
                    <th className="py-2.5 px-3 font-semibold">#</th>
                    <th className="py-2.5 px-3 font-semibold">Tool</th>
                    <th className="py-2.5 px-3 font-semibold">Engine</th>
                    <th className="py-2.5 px-3 font-semibold">Version</th>
                    <th className="py-2.5 px-3 font-semibold">Backend</th>
                    <th className="py-2.5 px-3 font-semibold">Capability State</th>
                    <th className="py-2.5 px-3 font-semibold">Verification</th>
                    <th className="py-2.5 px-3 font-semibold">Details</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100 dark:divide-slate-800">
                  {catalog.tools
                    .filter((item) => categoryFilter === 'ALL' || item.category === categoryFilter)
                    .filter((item) => stateFilter === 'ALL' || (item.capability_state || item.status) === stateFilter)
                    .map((item) => {
                      const capState = item.capability_state || item.status;
                      const badgeCls =
                        capState === 'VERIFIED' || capState === 'OPERATIONAL' || capState === 'LIVE'
                          ? 'bg-emerald-50 text-emerald-700 border border-emerald-200 dark:bg-emerald-950/60 dark:text-emerald-300 dark:border-emerald-800'
                          : capState === 'BLOCKED'
                          ? 'bg-rose-50 text-rose-700 border border-rose-200 dark:bg-rose-950/60 dark:text-rose-300 dark:border-rose-800'
                          : capState === 'READINESS_ONLY'
                          ? 'bg-purple-50 text-purple-700 border border-purple-200 dark:bg-purple-950/60 dark:text-purple-300 dark:border-purple-800'
                          : capState === 'CREDENTIALS_REQUIRED' || capState === 'CONFIGURATION_REQUIRED' || capState === 'NOT_VERIFIED'
                          ? 'bg-amber-50 text-amber-700 border border-amber-200 dark:bg-amber-950/60 dark:text-amber-300 dark:border-amber-800'
                          : 'bg-slate-100 text-slate-600 border border-slate-200 dark:bg-slate-800 dark:text-slate-400 dark:border-slate-700';
                      return (
                        <tr key={item.id} className="hover:bg-slate-50/60 dark:hover:bg-slate-800/40">
                          <td className="py-2.5 px-3 font-mono text-slate-400">{item.roadmap_number}</td>
                          <td className="py-2.5 px-3 font-medium text-slate-900 dark:text-white whitespace-nowrap">{item.display_name}</td>
                          <td className="py-2.5 px-3 font-mono text-[11px] text-slate-600 dark:text-slate-400">{item.engine_id || '—'}</td>
                          <td className="py-2.5 px-3 font-mono text-[11px] text-slate-500">{item.version || '—'}</td>
                          <td className="py-2.5 px-3 font-mono text-[11px] text-slate-500 whitespace-nowrap">{item.execution_backend || item.mode}</td>
                          <td className="py-2.5 px-3 whitespace-nowrap">
                            <span className={`inline-flex px-2 py-0.5 rounded-full text-[11px] font-semibold ${badgeCls}`}>
                              {capState.replace(/_/g, ' ')}
                            </span>
                          </td>
                          <td className="py-2.5 px-3 font-mono text-[11px] text-slate-500 whitespace-nowrap">
                            {(item.verification_coverage || 'UNVERIFIED').replace(/_/g, ' ')}
                          </td>
                          <td className="py-2.5 px-3 text-slate-500 text-[11px] max-w-md truncate" title={item.reason}>
                            {item.reason}
                          </td>
                        </tr>
                      );
                    })}
                </tbody>
              </table>
            </div>
          </>
        )}
      </div>
    </div>
  );
};
