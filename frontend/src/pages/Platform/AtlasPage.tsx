import React, { useMemo, useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { Download, GitCompare, Network, Search, ShieldAlert, Zap } from 'lucide-react';
import { useOptionalWorkspace } from '../../auth/WorkspaceContext';
import {
  fetchAtlasBlastRadius,
  fetchAtlasCompare,
  fetchAtlasExport,
  fetchAtlasNodeNeighborhood,
  fetchAtlasRiskPaths,
  fetchAtlasSummary,
  fetchPlatformAtlas,
} from '../../services/platformApi';
import { tenantQueryKey } from '../../services/queryKeys';
import {
  EmptyState,
  LoadingState,
  MetricCard,
  MetricGrid,
  PageHeader,
  RestrictedCapabilityBanner,
  SectionCard,
  StatusBadge,
} from '../../components/ui/Primitives';

export const AtlasPage: React.FC = () => {
  const workspace = useOptionalWorkspace();
  const userId = workspace?.activeUserId ?? null;
  const orgId = workspace?.activeOrgId ?? '';
  const projectId = workspace?.activeProjectId ?? '';

  const [search, setSearch] = useState('');
  const [nodeTypeFilter, setNodeTypeFilter] = useState<string>('ALL');
  const [labelFilter, setLabelFilter] = useState<'ALL' | 'observed' | 'inferred'>('ALL');
  const [selectedRevision, setSelectedRevision] = useState<string>('');
  const [compareTargetRev, setCompareTargetRev] = useState<string>('');
  const [selectedNodeId, setSelectedNodeId] = useState<string | null>(null);
  const [activeTab, setActiveTab] = useState<'graph' | 'risk' | 'compare'>('graph');
  const [exportStatus, setExportStatus] = useState<string | null>(null);

  const summaryQ = useQuery({
    queryKey: tenantQueryKey(userId, orgId, projectId, 'atlas-summary', selectedRevision || 'all'),
    queryFn: ({ signal }) => fetchAtlasSummary(orgId, projectId, selectedRevision || null, signal),
    enabled: Boolean(orgId && projectId),
  });

  const graphQ = useQuery({
    queryKey: tenantQueryKey(userId, orgId, projectId, 'platform-atlas'),
    queryFn: ({ signal }) => fetchPlatformAtlas(orgId, projectId, signal),
    enabled: Boolean(orgId && projectId),
  });

  const neighborhoodQ = useQuery({
    queryKey: tenantQueryKey(userId, orgId, projectId, 'atlas-neighborhood', selectedNodeId ?? 'none'),
    queryFn: ({ signal }) => fetchAtlasNodeNeighborhood(orgId, projectId, selectedNodeId!, 1, signal),
    enabled: Boolean(orgId && projectId && selectedNodeId),
  });

  const blastQ = useQuery({
    queryKey: tenantQueryKey(userId, orgId, projectId, 'atlas-blast', selectedNodeId ?? 'none'),
    queryFn: ({ signal }) => fetchAtlasBlastRadius(orgId, projectId, selectedNodeId!, selectedRevision || null, signal),
    enabled: Boolean(orgId && projectId && selectedNodeId),
  });

  const riskQ = useQuery({
    queryKey: tenantQueryKey(userId, orgId, projectId, 'atlas-risk-paths', selectedRevision || 'all'),
    queryFn: ({ signal }) => fetchAtlasRiskPaths(orgId, projectId, selectedRevision || null, signal),
    enabled: Boolean(orgId && projectId && activeTab === 'risk'),
  });

  const compareQ = useQuery({
    queryKey: tenantQueryKey(userId, orgId, projectId, 'atlas-compare', `${selectedRevision}:${compareTargetRev}`),
    queryFn: ({ signal }) => fetchAtlasCompare(orgId, projectId, selectedRevision, compareTargetRev, signal),
    enabled: Boolean(orgId && projectId && activeTab === 'compare' && selectedRevision && compareTargetRev),
  });

  const nodes = graphQ.data?.nodes ?? [];
  const edges = graphQ.data?.edges ?? [];
  const revisions = summaryQ.data?.available_revisions ?? [];

  const filteredNodes = useMemo(() => {
    const q = search.trim().toLowerCase();
    return nodes.filter((n) => {
      if (nodeTypeFilter !== 'ALL' && n.node_type !== nodeTypeFilter) return false;
      if (q && !n.name.toLowerCase().includes(q) && !n.node_type.toLowerCase().includes(q) && !(n.source_file ?? '').toLowerCase().includes(q)) {
        return false;
      }
      return true;
    });
  }, [nodes, search, nodeTypeFilter]);

  const filteredEdges = useMemo(() => {
    const visibleIds = new Set(filteredNodes.map((n) => n.node_id));
    return edges.filter((e) => {
      if (labelFilter !== 'ALL' && e.label !== labelFilter) return false;
      if (visibleIds.size > 0 && (!visibleIds.has(e.source_node_id) && !visibleIds.has(e.target_node_id))) return false;
      return true;
    });
  }, [edges, filteredNodes, labelFilter]);

  const svgNodes = useMemo(() => {
    const slice = filteredNodes.slice(0, 36);
    const cx = 340;
    const cy = 175;
    const radius = 135;
    return slice.map((n, i) => {
      const angle = (2 * Math.PI * i) / Math.max(1, slice.length);
      return { ...n, x: cx + radius * Math.cos(angle), y: cy + radius * Math.sin(angle) };
    });
  }, [filteredNodes]);

  const svgPosById = useMemo(() => new Map(svgNodes.map((n) => [n.node_id, n])), [svgNodes]);
  const nodeTypes = useMemo(() => Array.from(new Set(nodes.map((n) => n.node_type))).sort(), [nodes]);

  const handleExport = async () => {
    if (!orgId || !projectId) return;
    setExportStatus('Exporting redacted Atlas JSON...');
    try {
      const report = await fetchAtlasExport(orgId, projectId, selectedRevision || null);
      const blob = new Blob([JSON.stringify(report, null, 2)], { type: 'application/json' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `atlas-report-${projectId.slice(0, 8)}.json`;
      a.click();
      URL.revokeObjectURL(url);
      setExportStatus('Redacted Atlas report downloaded.');
    } catch (err) {
      setExportStatus(`Export failed: ${(err as Error).message}`);
    }
  };

  const riskPaths = ((riskQ.data?.paths as Array<Record<string, unknown>> | undefined) ?? []);
  const blastDirect = ((blastQ.data?.direct_observed_associations as Array<Record<string, unknown>> | undefined) ?? []);
  const blastPotential = ((blastQ.data?.potential_downstream_impact as Array<Record<string, unknown>> | undefined) ?? []);

  return (
    <div className="max-w-6xl mx-auto px-4 py-8 space-y-6">
      <PageHeader
        title="Advanced Atlas Intelligence & Application Knowledge Graph"
        subtitle="Evidence-backed repository ontology, static data-flow, trust boundaries, defensive POTENTIAL_PATH risk analysis, blast-radius impact, and immutable revision diffs."
        badge={`WP-06 · ${summaryQ.data?.ontology_version ?? 'wp06.v1'}`}
        actions={
          orgId && projectId ? (
            <button
              type="button"
              onClick={handleExport}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-slate-300 dark:border-slate-700 text-xs font-medium hover:bg-slate-50 dark:hover:bg-slate-800"
            >
              <Download className="w-3.5 h-3.5" />
              Export Redacted JSON
            </button>
          ) : undefined
        }
      />

      <RestrictedCapabilityBanner
        tone="info"
        title="Observed vs. Inferred Epistemic Separation"
        description={
          summaryQ.data?.non_promotion_notice ??
          'Inferred edges and POTENTIAL_PATH risk pathways are never promoted to observed runtime facts or confirmed exploitability. Live runtime execution remains restricted (H-015).'
        }
      />

      {exportStatus && <p className="text-xs text-indigo-600 dark:text-indigo-400">{exportStatus}</p>}

      {!orgId || !projectId ? (
        <EmptyState
          title="Select a Workspace Project"
          description="Choose an organization and project in the header to explore real persisted tenant-scoped Atlas knowledge graph data."
        />
      ) : graphQ.isLoading ? (
        <LoadingState message="Loading bounded Atlas knowledge graph..." />
      ) : (
        <>
          <MetricGrid>
            <MetricCard label="Persisted Nodes" value={summaryQ.data?.total_nodes ?? nodes.length} hint="Bounded project scope" />
            <MetricCard label="Observed Edges" value={summaryQ.data?.edge_counts_by_label?.observed ?? 0} tone="success" hint="Direct source/manifest evidence" />
            <MetricCard label="Inferred Edges" value={summaryQ.data?.edge_counts_by_label?.inferred ?? 0} tone="warning" hint="Qualified heuristics/boundaries" />
            <MetricCard label="Indexed Revisions" value={revisions.length} hint="Immutable snapshot history" />
          </MetricGrid>

          <div className="flex flex-wrap items-center gap-2 border-b border-slate-200 dark:border-slate-800 pb-3">
            <button
              type="button"
              onClick={() => setActiveTab('graph')}
              className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium ${activeTab === 'graph' ? 'bg-indigo-600 text-white' : 'text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800'}`}
            >
              <Network className="w-3.5 h-3.5" /> Interactive Graph &amp; Table
            </button>
            <button
              type="button"
              onClick={() => setActiveTab('risk')}
              className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium ${activeTab === 'risk' ? 'bg-indigo-600 text-white' : 'text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800'}`}
            >
              <ShieldAlert className="w-3.5 h-3.5" /> Defensive Risk Paths
            </button>
            <button
              type="button"
              onClick={() => setActiveTab('compare')}
              className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium ${activeTab === 'compare' ? 'bg-indigo-600 text-white' : 'text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800'}`}
            >
              <GitCompare className="w-3.5 h-3.5" /> Revision Comparison
            </button>
          </div>

          {activeTab === 'graph' && (
            <div className="space-y-4">
              <div className="flex flex-wrap items-center gap-3">
                <div className="relative flex-1 min-w-[200px]">
                  <Search className="w-3.5 h-3.5 absolute left-2.5 top-2.5 text-slate-400" />
                  <input
                    type="text"
                    value={search}
                    onChange={(e) => setSearch(e.target.value)}
                    placeholder="Filter nodes by name, type, or file..."
                    aria-label="Filter Atlas nodes"
                    className="w-full pl-8 pr-3 py-1.5 text-xs rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900"
                  />
                </div>
                <select
                  value={nodeTypeFilter}
                  onChange={(e) => setNodeTypeFilter(e.target.value)}
                  aria-label="Filter by node type"
                  className="text-xs rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-2.5 py-1.5"
                >
                  <option value="ALL">All Node Types</option>
                  {nodeTypes.map((t) => (
                    <option key={t} value={t}>{t}</option>
                  ))}
                </select>
                <select
                  value={labelFilter}
                  onChange={(e) => setLabelFilter(e.target.value as 'ALL' | 'observed' | 'inferred')}
                  aria-label="Filter by provenance label"
                  className="text-xs rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-2.5 py-1.5"
                >
                  <option value="ALL">Observed + Inferred</option>
                  <option value="observed">Observed Only</option>
                  <option value="inferred">Inferred Only</option>
                </select>
              </div>

              {nodes.length === 0 ? (
                <EmptyState
                  title="No Persisted Atlas Graph Yet"
                  description="Run an authorized repository audit in this project to populate real persisted Atlas nodes, static data-flow, trust boundaries, and finding associations."
                />
              ) : (
                <>
                  <SectionCard
                    title={`Interactive Bounded Graph View (showing ${svgNodes.length} of ${filteredNodes.length} filtered nodes)`}
                    subtitle="Click any node to expand its bounded 1-hop neighborhood, inspect provenance, and calculate potential blast radius."
                  >
                    <div className="overflow-x-auto">
                      <svg viewBox="0 0 680 350" className="w-full h-72 rounded-lg bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800" role="img" aria-label="Interactive Atlas Knowledge Graph">
                        {filteredEdges.slice(0, 120).map((e) => {
                          const s = svgPosById.get(e.source_node_id);
                          const t = svgPosById.get(e.target_node_id);
                          if (!s || !t) return null;
                          return (
                            <line
                              key={e.edge_id}
                              x1={s.x}
                              y1={s.y}
                              x2={t.x}
                              y2={t.y}
                              stroke={e.label === 'observed' ? '#4f46e5' : '#d97706'}
                              strokeWidth={1.25}
                              strokeDasharray={e.label === 'observed' ? undefined : '4 3'}
                              opacity={0.65}
                            />
                          );
                        })}
                        {svgNodes.map((n) => {
                          const isSel = selectedNodeId === n.node_id;
                          return (
                            <g key={n.node_id} onClick={() => setSelectedNodeId(n.node_id)} className="cursor-pointer">
                              <circle
                                cx={n.x}
                                cy={n.y}
                                r={isSel ? 9 : 6.5}
                                fill={isSel ? '#4f46e5' : n.node_type === 'security_finding' ? '#dc2626' : '#0f172a'}
                                stroke="#ffffff"
                                strokeWidth={1.5}
                              />
                              <text x={n.x + 10} y={n.y + 3} fontSize="9" fill="currentColor" className="text-slate-700 dark:text-slate-300 select-none">
                                {n.name.slice(0, 22)}
                              </text>
                            </g>
                          );
                        })}
                      </svg>
                    </div>
                  </SectionCard>

                  {selectedNodeId && (
                    <SectionCard
                      title="Selected Node Evidence, Neighborhood & Potential Blast Radius"
                      subtitle="Reachable nodes represent potential impact scope, not confirmed runtime impact."
                    >
                      <div className="grid md:grid-cols-2 gap-4 text-xs">
                        <div className="space-y-1.5">
                          <h3 className="font-semibold flex items-center gap-1.5">
                            <Network className="w-3.5 h-3.5 text-indigo-500" />
                            1-Hop Neighbors ({((neighborhoodQ.data?.neighbors as unknown[] | undefined) ?? []).length})
                          </h3>
                          <ul className="space-y-1 max-h-44 overflow-y-auto">
                            {((neighborhoodQ.data?.neighbors as Array<Record<string, unknown>> | undefined) ?? []).map((nb) => (
                              <li key={String(nb.node_key)} className="p-1.5 rounded bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 flex justify-between">
                                <span className="font-mono truncate">{String(nb.name)}</span>
                                <StatusBadge status={String(nb.node_type)} />
                              </li>
                            ))}
                          </ul>
                        </div>
                        <div className="space-y-1.5">
                          <h3 className="font-semibold flex items-center gap-1.5">
                            <Zap className="w-3.5 h-3.5 text-amber-500" />
                            Blast Radius (Direct: {blastDirect.length} · Potential: {blastPotential.length})
                          </h3>
                          <ul className="space-y-1 max-h-44 overflow-y-auto">
                            {[...blastDirect, ...blastPotential].slice(0, 15).map((item, idx) => (
                              <li key={`${String(item.node_key)}-${idx}`} className="p-1.5 rounded bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 flex justify-between gap-2">
                                <span className="font-mono truncate">{String(item.name)}</span>
                                <StatusBadge status={String(item.edge_label ?? 'inferred')} />
                              </li>
                            ))}
                          </ul>
                        </div>
                      </div>
                    </SectionCard>
                  )}

                  <div className="grid md:grid-cols-2 gap-4">
                    <SectionCard title={`Accessible Node Table (${filteredNodes.length})`} subtitle="Click any row to inspect neighborhood and blast radius.">
                      <ul className="space-y-1.5 text-xs max-h-72 overflow-y-auto">
                        {filteredNodes.slice(0, 100).map((n) => (
                          <li
                            key={n.node_id}
                            onClick={() => setSelectedNodeId(n.node_id)}
                            className={`p-2 rounded border cursor-pointer flex items-center justify-between gap-2 ${
                              selectedNodeId === n.node_id
                                ? 'border-indigo-500 bg-indigo-50/50 dark:bg-indigo-950/30'
                                : 'border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950'
                            }`}
                          >
                            <span className="font-medium truncate">{n.name}</span>
                            <StatusBadge status={n.node_type} />
                          </li>
                        ))}
                      </ul>
                    </SectionCard>
                    <SectionCard title={`Provenance Edges (${filteredEdges.length})`} subtitle="Every edge carries explicit source file, line range, extractor, and label.">
                      <ul className="space-y-1.5 text-xs max-h-72 overflow-y-auto">
                        {filteredEdges.slice(0, 100).map((e) => (
                          <li key={e.edge_id} className="p-2 rounded bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 space-y-1">
                            <div className="flex justify-between items-center">
                              <span className="font-mono font-semibold">{e.relationship}</span>
                              <StatusBadge status={e.label} />
                            </div>
                            <p className="text-[11px] text-slate-500 font-mono">
                              {e.source_file}:{e.line_range} ({e.extractor})
                            </p>
                          </li>
                        ))}
                      </ul>
                    </SectionCard>
                  </div>
                </>
              )}
            </div>
          )}

          {activeTab === 'risk' && (
            <SectionCard
              title="Defensive Risk Paths (POTENTIAL_PATH Only)"
              subtitle="Bounded traversal for remediation prioritization. Zero exploitation payloads or confirmed attack claims."
            >
              {riskQ.isLoading ? (
                <LoadingState message="Analyzing bounded defensive risk paths..." />
              ) : riskPaths.length === 0 ? (
                <EmptyState title="No Potential Risk Paths Found" description="Index a repository with routes, findings, or sensitive data assets to inspect potential connected risk paths." />
              ) : (
                <ul className="space-y-2 text-xs">
                  {riskPaths.map((p, idx) => (
                    <li key={idx} className="p-3 rounded-lg border border-slate-200 dark:border-slate-800 space-y-1">
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-mono font-semibold">{String(p.source_node_key)} &rarr; {String(p.target_node_key)}</span>
                        <StatusBadge status={String(p.classification ?? 'POTENTIAL_PATH')} />
                      </div>
                      <p className="text-[11px] text-slate-500">
                        Hops: {String(p.hop_count)} · Contains inferred hop: {p.has_inferred_hop ? 'Yes' : 'No'} · Exploitability confirmed: No
                      </p>
                    </li>
                  ))}
                </ul>
              )}
            </SectionCard>
          )}

          {activeTab === 'compare' && (
            <SectionCard
              title="Immutable Source Revision Comparison"
              subtitle="Compare two revisions of the same project without mutating historical graph observations."
            >
              <div className="flex flex-wrap items-center gap-3 mb-4">
                <select
                  value={selectedRevision}
                  onChange={(e) => setSelectedRevision(e.target.value)}
                  aria-label="Base revision"
                  className="text-xs rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-2.5 py-1.5"
                >
                  <option value="">Select base revision...</option>
                  {revisions.map((r) => <option key={r} value={r}>{r}</option>)}
                </select>
                <select
                  value={compareTargetRev}
                  onChange={(e) => setCompareTargetRev(e.target.value)}
                  aria-label="Target revision"
                  className="text-xs rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-2.5 py-1.5"
                >
                  <option value="">Select target revision...</option>
                  {revisions.map((r) => <option key={r} value={r}>{r}</option>)}
                </select>
              </div>
              {compareQ.data ? (
                <div className="space-y-2 text-xs">
                  <p className="text-amber-700 dark:text-amber-400">{String(compareQ.data.coverage_warning ?? '')}</p>
                  <p>
                    Added nodes: {((compareQ.data.added_nodes as unknown[] | undefined) ?? []).length} · Removed nodes:{' '}
                    {((compareQ.data.removed_nodes as unknown[] | undefined) ?? []).length} · Changed nodes:{' '}
                    {((compareQ.data.changed_nodes as unknown[] | undefined) ?? []).length} · Added edges:{' '}
                    {((compareQ.data.added_edges as unknown[] | undefined) ?? []).length} · Removed edges:{' '}
                    {((compareQ.data.removed_edges as unknown[] | undefined) ?? []).length}
                  </p>
                </div>
              ) : (
                <EmptyState title="Select Two Revisions" description="Choose a base and target revision to compare added/removed nodes, dependencies, endpoints, and findings." />
              )}
            </SectionCard>
          )}
        </>
      )}
    </div>
  );
};
