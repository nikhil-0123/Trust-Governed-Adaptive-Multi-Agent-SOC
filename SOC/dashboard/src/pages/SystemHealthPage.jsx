import React, { useState, useEffect, useCallback, useRef } from 'react';
import {
  Server,
  Radio,
  BrainCircuit,
  Cpu,
  Scale,
  TrendingUp,
  RefreshCw,
  ShieldAlert,
} from 'lucide-react';
import { api, getApiConfig } from '../api/client';
import { PageHeader } from '../components/common/PageHeader';
import { SectionHeader } from '../components/common/SectionHeader';
import { StatusBadge } from '../components/common/Badges';
import { Timestamp } from '../components/common/Timestamp';
import { LoadingSkeleton } from '../components/common/LoadingSkeleton';
import {
  HEALTH_STATES,
  classifyApiErrorState,
  classifyEndpointTelemetryHealth,
  classifyReasoningService,
  classifyMlRegistryService,
  classifyDriftService,
  computeOverallSystemPosture,
} from '../utils/systemHealth';
import { summarizeEndpointFleet, CHANNEL_VISIBILITY_LIMITATION } from '../utils/endpointHealth';

const HEALTH_DOMAIN_MAP = Object.fromEntries(
  Object.entries(HEALTH_STATES).map(([k, v]) => [k, { label: v.label, tone: v.tone, symbol: k.slice(0, 4) }])
);

export function SystemHealthPage({
  endpoints = null,
  reasoningHealth = null,
  backendConnected = null,
  syncStatus = 'checking',
  lastSuccessfulSyncAt = null,
  lastLatencyMs = null,
  onRefreshParent = null,
  onOpenSettings = null,
  onNavigate = null,
}) {
  const [diagnostics, setDiagnostics] = useState({
    policy: { status: 'UNAVAILABLE', data: null, detail: 'Loading...' },
    registry: { status: 'UNAVAILABLE', configured: false, modelCount: null, activeCount: null, detail: 'Loading...' },
    drift: { status: 'UNAVAILABLE', baselineStatus: 'UNAVAILABLE', conceptDriftStatus: 'UNAVAILABLE', detail: 'Loading...' },
    conflicts: { status: 'UNAVAILABLE', count: null, detail: 'Loading...' },
    manager: { status: 'UNAVAILABLE', workerCount: 0, healthyCount: 0, workers: {}, detail: 'Loading...' },
    storage: { status: 'UNAVAILABLE', backend: 'sqlite', embeddingKind: 'unknown', detail: 'Loading...' },
    graph: { status: 'UNAVAILABLE', engine: 'unknown', incidents: 0, nodes: 0, edges: 0 },
  });
  const [isLoading, setIsLoading] = useState(true);
  const abortRef = useRef(null);

  const loadDiagnostics = useCallback(async () => {
    if (abortRef.current) abortRef.current.abort();
    const controller = new AbortController();
    abortRef.current = controller;
    setIsLoading(true);

    try {
      const [policyRes, registryRes, driftRes, conflictsRes, managerRes, storageRes, graphRes] = await Promise.allSettled([
        api.getGovernancePolicy({ signal: controller.signal }),
        api.getMlRegistryModels({ signal: controller.signal }),
        api.getMlDriftSummary({ osName: 'windows' }, { signal: controller.signal }),
        api.getConflicts({ signal: controller.signal }),
        api.getManagerHealth({ signal: controller.signal }),
        api.getStorageInfo({ signal: controller.signal }),
        api.getThreatGraphSummary(25, { signal: controller.signal }),
      ]);

      if (controller.signal.aborted) return;

      const nextPolicy =
        policyRes.status === 'fulfilled'
          ? { status: 'HEALTHY', data: policyRes.value, detail: `Policy ${policyRes.value?.policy_version || 'loaded'} (${policyRes.value?.source || 'config'}).` }
          : { status: classifyApiErrorState(policyRes.reason), data: null, detail: policyRes.reason?.message || 'Governance policy unavailable.' };

      const nextRegistry =
        registryRes.status === 'fulfilled'
          ? classifyMlRegistryService(registryRes.value, null)
          : classifyMlRegistryService(null, registryRes.reason);

      const nextDrift =
        driftRes.status === 'fulfilled'
          ? classifyDriftService(driftRes.value, null)
          : classifyDriftService(null, driftRes.reason);

      const nextConflicts =
        conflictsRes.status === 'fulfilled'
          ? {
              status: Array.isArray(conflictsRes.value) && conflictsRes.value.length > 0 ? 'DEGRADED' : 'HEALTHY',
              count: Array.isArray(conflictsRes.value) ? conflictsRes.value.length : 0,
              detail: `${Array.isArray(conflictsRes.value) ? conflictsRes.value.length : 0} integrity conflict(s) recorded.`,
            }
          : { status: classifyApiErrorState(conflictsRes.reason), count: null, detail: conflictsRes.reason?.message || 'Conflicts query unavailable.' };

      const nextManager =
        managerRes.status === 'fulfilled'
          ? {
              status: managerRes.value?.status === 'HEALTHY' ? 'HEALTHY' : managerRes.value?.status === 'DEGRADED' ? 'DEGRADED' : 'UNAVAILABLE',
              workerCount: managerRes.value?.worker_count ?? 0,
              healthyCount: managerRes.value?.healthy_count ?? 0,
              workers: managerRes.value?.workers || {},
              detail: `${managerRes.value?.healthy_count ?? 0}/${managerRes.value?.worker_count ?? 0} orchestrated workers running.`,
            }
          : { status: classifyApiErrorState(managerRes.reason), workerCount: 0, healthyCount: 0, workers: {}, detail: managerRes.reason?.message || 'SOC Manager health unavailable.' };

      const nextStorage =
        storageRes.status === 'fulfilled'
          ? {
              status: 'HEALTHY',
              backend: storageRes.value?.storage?.active_runtime_backend || 'sqlite',
              embeddingKind: storageRes.value?.embeddings?.active_embedding_kind || 'hashed_token_l2_fallback',
              detail: `Configured: ${storageRes.value?.storage?.configured_backend || 'sqlite'} • pgvector DDL ready`,
            }
          : { status: 'UNAVAILABLE', backend: 'unknown', embeddingKind: 'unknown', detail: 'Storage info unavailable.' };

      const nextGraph =
        graphRes.status === 'fulfilled'
          ? {
              status: 'HEALTHY',
              engine: graphRes.value?.engine || 'unknown',
              incidents: graphRes.value?.incidents_covered ?? 0,
              nodes: graphRes.value?.unique_node_count ?? 0,
              edges: graphRes.value?.total_edge_count ?? 0,
            }
          : { status: 'UNAVAILABLE', engine: 'unknown', incidents: 0, nodes: 0, edges: 0 };

      setDiagnostics({
        policy: nextPolicy,
        registry: nextRegistry,
        drift: nextDrift,
        conflicts: nextConflicts,
        manager: nextManager,
        storage: nextStorage,
        graph: nextGraph,
      });
    } finally {
      if (!controller.signal.aborted) {
        setIsLoading(false);
      }
    }
  }, []);

  useEffect(() => {
    const timer = setTimeout(() => {
      loadDiagnostics();
    }, 0);
    return () => {
      clearTimeout(timer);
      if (abortRef.current) abortRef.current.abort();
    };
  }, [loadDiagnostics]);

  const handleManualRefresh = () => {
    if (onRefreshParent) onRefreshParent();
    loadDiagnostics();
  };

  const apiCfg = getApiConfig();
  const backendStatus = !apiCfg.hasOperatorToken
    ? 'AUTH_REQUIRED'
    : syncStatus === 'fresh'
      ? 'HEALTHY'
      : syncStatus === 'stale'
        ? 'STALE'
        : syncStatus === 'disconnected' || syncStatus === 'failed'
          ? 'DISCONNECTED'
          : backendConnected === true
            ? 'HEALTHY'
            : 'UNAVAILABLE';

  const fleet = summarizeEndpointFleet(endpoints);
  const endpointHealth = classifyEndpointTelemetryHealth({
    endpoints,
    fleet,
    backendStatus,
    conflictCount: diagnostics.conflicts.count,
  });
  const endpointStatus = endpointHealth.status;
  const reasoning = classifyReasoningService(reasoningHealth, null);

  const overallPosture = computeOverallSystemPosture([
    backendStatus,
    diagnostics.policy.status,
    reasoning.status,
    endpointStatus,
    diagnostics.conflicts.status,
  ]);

  return (
    <div className="space-y-6">
      <PageHeader
        title="System Health & Diagnostics"
        subtitle="Independent service status aggregated via Promise.allSettled. Partial failures never mask missing telemetry."
        badges={<StatusBadge status={overallPosture} domainMap={HEALTH_DOMAIN_MAP} />}
        actions={
          <div className="flex items-center gap-2">
            {onOpenSettings && (
              <button
                type="button"
                onClick={onOpenSettings}
                className="px-3 py-1.5 rounded-lg bg-soc-panel hover:bg-soc-border text-xs font-mono text-soc-textMain border border-soc-border focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400"
              >
                Auth &amp; Connection
              </button>
            )}
            <button
              type="button"
              onClick={handleManualRefresh}
              disabled={isLoading}
              className="px-3 py-1.5 rounded-lg bg-soc-panel hover:bg-soc-border text-xs font-mono text-soc-textMain border border-soc-border flex items-center gap-1.5 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${isLoading ? 'animate-spin motion-reduce:animate-none text-cyan-400' : ''}`} />
              <span>Refresh Health</span>
            </button>
          </div>
        }
      />

      {isLoading && !diagnostics.policy.data && diagnostics.registry.status === 'UNAVAILABLE' ? (
        <LoadingSkeleton count={6} type="card" />
      ) : (
        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-5">
          {/* 1. Backend Connectivity */}
          <div className="p-5 rounded-xl bg-soc-card border border-soc-border space-y-3">
            <SectionHeader
              title="Backend Connectivity"
              icon={Server}
              actions={<StatusBadge status={backendStatus} domainMap={HEALTH_DOMAIN_MAP} />}
            />
            <div className="space-y-1.5 text-xs font-mono">
              <div className="flex justify-between gap-2">
                <span className="text-soc-textMuted">Target URL:</span>
                <span className="text-soc-textMain truncate">{apiCfg.baseUrl}</span>
              </div>
              <div className="flex justify-between gap-2">
                <span className="text-soc-textMuted">Configured Role:</span>
                <span className="text-soc-textMain">
                  {apiCfg.hasAdminToken && apiCfg.hasOperatorToken
                    ? 'Operator + Admin (SHARED_TOKEN)'
                    : apiCfg.hasOperatorToken
                      ? 'Operator (SHARED_TOKEN)'
                      : 'No Credentials'}
                </span>
              </div>
              <div className="flex justify-between gap-2">
                <span className="text-soc-textMuted">Client Measured RTT:</span>
                <span className="text-soc-textMain tabular-nums">
                  {lastLatencyMs !== null ? `${lastLatencyMs} ms` : 'Unavailable'}
                </span>
              </div>
              <div className="flex justify-between gap-2">
                <span className="text-soc-textMuted">Last Sync:</span>
                <Timestamp value={lastSuccessfulSyncAt} mode="utc" />
              </div>
            </div>
          </div>

          {/* 2. Endpoint & Telemetry Health */}
          <div className="p-5 rounded-xl bg-soc-card border border-soc-border space-y-3">
            <SectionHeader
              title="Endpoint & Telemetry"
              icon={Radio}
              actions={<StatusBadge status={endpointStatus} domainMap={HEALTH_DOMAIN_MAP} />}
            />
            <div className="space-y-1.5 text-xs font-mono">
              <div className="flex justify-between gap-2">
                <span className="text-soc-textMuted">Registered Agents:</span>
                <span className="text-soc-textMain tabular-nums">{fleet ? fleet.total : 'Unavailable'}</span>
              </div>
              <div className="flex justify-between gap-2">
                <span className="text-soc-textMuted">Online / Offline:</span>
                <span className="text-soc-textMain tabular-nums">
                  {fleet ? `${fleet.online} / ${fleet.offline}` : 'Unavailable'}
                </span>
              </div>
              <div className="flex justify-between gap-2">
                <span className="text-soc-textMuted">Integrity Conflicts:</span>
                <span className="text-soc-textMain tabular-nums">
                  {diagnostics.conflicts.count !== null ? diagnostics.conflicts.count : 'Unavailable'}
                </span>
              </div>
              <div className="flex justify-between gap-2">
                <span className="text-soc-textMuted">Ubuntu Pipeline:</span>
                <span className="text-soc-textMain">
                  {fleet ? `${fleet.ubuntuCount ?? 0} registered` : 'Unavailable'}
                </span>
              </div>
            </div>
            <p className="text-[11px] text-soc-textMuted leading-relaxed">{endpointHealth.detail}</p>
            <p className="text-[11px] text-soc-textMuted leading-relaxed">{CHANNEL_VISIBILITY_LIMITATION}</p>
          </div>

          {/* 3. LLM Reasoning */}
          <div className="p-5 rounded-xl bg-soc-card border border-soc-border space-y-3">
            <SectionHeader
              title="LLM Reasoning"
              icon={BrainCircuit}
              actions={<StatusBadge status={reasoning.status} domainMap={HEALTH_DOMAIN_MAP} />}
            />
            <div className="space-y-1.5 text-xs font-mono">
              <div className="flex justify-between gap-2">
                <span className="text-soc-textMuted">Provider:</span>
                <span className="text-soc-textMain">{reasoningHealth?.configured_provider || 'Unavailable'}</span>
              </div>
              <div className="flex justify-between gap-2">
                <span className="text-soc-textMuted">Preferred Model:</span>
                <span className="text-soc-textMain">{reasoningHealth?.preferred_model || 'Unavailable'}</span>
              </div>
              <div className="flex justify-between gap-2">
                <span className="text-soc-textMuted">Authority:</span>
                <span className="text-amber-400">Advisory Only</span>
              </div>
            </div>
            <p className="text-[11px] text-soc-textMuted leading-relaxed">
              {reasoning.detail} Reachability does not guarantee incident verification success.
            </p>
          </div>

          {/* 4. Native ML */}
          <div className="p-5 rounded-xl bg-soc-card border border-soc-border space-y-3">
            <SectionHeader
              title="Native ML Registry"
              icon={Cpu}
              actions={<StatusBadge status={diagnostics.registry.status} domainMap={HEALTH_DOMAIN_MAP} />}
            />
            <div className="space-y-1.5 text-xs font-mono">
              <div className="flex justify-between gap-2">
                <span className="text-soc-textMuted">Registry Config:</span>
                <span className="text-soc-textMain">
                  {diagnostics.registry.status === 'UNCONFIGURED'
                    ? 'UNCONFIGURED (503)'
                    : diagnostics.registry.configured
                      ? 'CONFIGURED'
                      : 'Unavailable'}
                </span>
              </div>
              <div className="flex justify-between gap-2">
                <span className="text-soc-textMuted">Registered Models:</span>
                <span className="text-soc-textMain tabular-nums">
                  {diagnostics.registry.modelCount !== null ? diagnostics.registry.modelCount : 'Unavailable'}
                </span>
              </div>
              <div className="flex justify-between gap-2">
                <span className="text-soc-textMuted">Active Production:</span>
                <span className="text-soc-textMain tabular-nums">
                  {diagnostics.registry.activeCount !== null ? diagnostics.registry.activeCount : 'Unavailable'}
                </span>
              </div>
            </div>
            <p className="text-[11px] text-soc-textMuted leading-relaxed">{diagnostics.registry.detail}</p>
          </div>

          {/* 5. Governance & Response */}
          <div className="p-5 rounded-xl bg-soc-card border border-soc-border space-y-3">
            <SectionHeader
              title="Governance & Response"
              icon={Scale}
              actions={<StatusBadge status={diagnostics.policy.status} domainMap={HEALTH_DOMAIN_MAP} />}
            />
            <div className="space-y-1.5 text-xs font-mono">
              <div className="flex justify-between gap-2">
                <span className="text-soc-textMuted">Policy Version:</span>
                <span className="text-soc-textMain">{diagnostics.policy.data?.policy_version || 'Unavailable'}</span>
              </div>
              <div className="flex justify-between gap-2">
                <span className="text-soc-textMuted">Environment:</span>
                <span className="text-soc-textMain">{diagnostics.policy.data?.environment || 'Unavailable'}</span>
              </div>
              <div className="flex justify-between gap-2">
                <span className="text-soc-textMuted">Real Containment:</span>
                <span className="text-amber-400">Disabled (simulation_only)</span>
              </div>
              <div className="flex justify-between gap-2">
                <span className="text-soc-textMuted">Overrides:</span>
                <span className="text-soc-textMain">Immutable (HTTP 501)</span>
              </div>
            </div>
            <p className="text-[11px] text-soc-textMuted leading-relaxed">{diagnostics.policy.detail}</p>
          </div>

          {/* 6. Drift & Adaptive Intelligence */}
          <div className="p-5 rounded-xl bg-soc-card border border-soc-border space-y-3">
            <SectionHeader
              title="Drift & Adaptive Intel"
              icon={TrendingUp}
              actions={<StatusBadge status={diagnostics.drift.status} domainMap={HEALTH_DOMAIN_MAP} />}
            />
            <div className="space-y-1.5 text-xs font-mono">
              <div className="flex justify-between gap-2">
                <span className="text-soc-textMuted">Baseline Status:</span>
                <span className="text-soc-textMain">{diagnostics.drift.baselineStatus}</span>
              </div>
              <div className="flex justify-between gap-2">
                <span className="text-soc-textMuted">Concept Drift:</span>
                <span className="text-soc-textMain">{diagnostics.drift.conceptDriftStatus}</span>
              </div>
              <div className="flex justify-between gap-2">
                <span className="text-soc-textMuted">Auto-Retrain/Promote:</span>
                <span className="text-soc-textMain">Disabled</span>
              </div>
            </div>
            <p className="text-[11px] text-soc-textMuted leading-relaxed">
              {diagnostics.drift.detail} Full drift &amp; reliability diagnostics are available in AI &amp; ML.
            </p>
          </div>

          {/* 7. SOC Manager Worker Orchestration */}
          <div className="p-5 rounded-xl bg-soc-card border border-soc-border space-y-3 md:col-span-2 lg:col-span-3">
            <SectionHeader
              title="SOC Manager Worker Orchestration"
              icon={Server}
              actions={<StatusBadge status={diagnostics.manager.status} domainMap={HEALTH_DOMAIN_MAP} />}
            />
            <p className="text-[11px] text-soc-textMuted leading-relaxed">{diagnostics.manager.detail}</p>
            {Object.keys(diagnostics.manager.workers || {}).length > 0 ? (
              <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-2 text-xs font-mono">
                {Object.entries(diagnostics.manager.workers).map(([wName, wInfo]) => (
                  <div key={wName} className="p-2.5 rounded-lg bg-soc-panel border border-soc-border flex flex-col gap-1">
                    <span className="text-soc-textMain truncate">{wName}</span>
                    <span className={wInfo?.status === 'RUNNING' ? 'text-emerald-400 text-[10px]' : 'text-amber-400 text-[10px]'}>
                      {wInfo?.status || 'UNKNOWN'}
                    </span>
                  </div>
                ))}
              </div>
            ) : (
              <p className="text-xs font-mono text-soc-textMuted">No worker telemetry returned by /api/v1/manager/health.</p>
            )}
            <div className="pt-3 border-t border-soc-border grid grid-cols-1 md:grid-cols-2 gap-3 text-xs font-mono">
              <div className="p-2.5 rounded-lg bg-soc-panel border border-soc-border">
                <div className="text-soc-textMuted text-[10px] uppercase">Storage &amp; Embeddings</div>
                <div className="text-soc-textMain">{diagnostics.storage.backend} • {diagnostics.storage.embeddingKind}</div>
                <div className="text-[10px] text-soc-textMuted">{diagnostics.storage.detail}</div>
              </div>
              <div className="p-2.5 rounded-lg bg-soc-panel border border-soc-border">
                <div className="text-soc-textMuted text-[10px] uppercase">Threat Graph ({diagnostics.graph.engine})</div>
                <div className="text-soc-textMain">{diagnostics.graph.incidents} incidents • {diagnostics.graph.nodes} nodes • {diagnostics.graph.edges} edges</div>
              </div>
            </div>
          </div>
        </div>
      )}

      <div className="p-4 rounded-xl bg-soc-card border border-soc-border flex items-start gap-3 text-xs text-soc-textSecondary">
        <ShieldAlert className="w-4 h-4 text-cyan-400 shrink-0 mt-0.5" aria-hidden="true" />
        <div className="flex-1">
          <span className="font-semibold text-soc-textMain">Security &amp; Research Boundary:</span>{' '}
          Backend FastAPI authorization remains authoritative. Configured Bearer tokens represent a shared principal (<span className="font-mono">SHARED_TOKEN_PRINCIPAL</span>) and cannot independently verify human identity.
        </div>
        {onNavigate && (
          <button
            type="button"
            onClick={() => onNavigate('overview')}
            className="px-2.5 py-1 rounded bg-soc-panel hover:bg-soc-border border border-soc-border font-mono text-xs text-soc-textMain shrink-0"
          >
            Overview
          </button>
        )}
      </div>
    </div>
  );
}
