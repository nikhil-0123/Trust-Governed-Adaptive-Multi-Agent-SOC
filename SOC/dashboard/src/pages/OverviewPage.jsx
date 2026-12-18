import React, { useMemo } from 'react';
import {
  AlertOctagon,
  ShieldCheck,
  AlertTriangle,
  Activity,
  ArrowRight,
  Radio,
  Zap,
  Clock,
  CheckCircle2,
  Ban,
  BrainCircuit,
  Scale,
} from 'lucide-react';
import { PageHeader } from '../components/common/PageHeader';
import { SectionHeader } from '../components/common/SectionHeader';
import { MetricCard } from '../components/common/MetricCard';
import { SeverityBadge, StatusBadge, DecisionBadge } from '../components/common/Badges';
import { ChartContainer } from '../components/common/ChartContainer';
import { SeverityPieChart } from '../components/charts/SeverityPieChart';
import { IncidentTrendChart } from '../components/charts/IncidentTrendChart';
import { LoadingSkeleton } from '../components/common/LoadingSkeleton';
import { ErrorState } from '../components/common/ErrorState';
import { EmptyState } from '../components/common/EmptyState';
import { Timestamp } from '../components/common/Timestamp';
import { ResponseSafetyNotice } from '../components/common/ArchitectureNotices';
import { isAutoApprovedPolicy } from '../utils/governanceState';
import {
  INCIDENT_WINDOW_LIMIT,
  summarizeOverviewMetrics,
  buildIncidentTrendBuckets,
  deriveRecentPriorityIncidents,
} from '../utils/socOverview';
import { classifyReasoningService, HEALTH_STATES } from '../utils/systemHealth';

export function OverviewPage({
  incidents = [],
  endpoints = null,
  reasoningHealth = null,
  isLoading,
  error,
  syncStatus = 'fresh',
  lastSuccessfulSyncAt = null,
  onRetry,
  onOpenSettings,
  onSelectIncident,
  onNavigate,
}) {
  const metrics = useMemo(
    () => summarizeOverviewMetrics(incidents, endpoints),
    [incidents, endpoints]
  );

  const trend = useMemo(
    () => buildIncidentTrendBuckets(incidents),
    [incidents]
  );

  const { recentIncidents, priorityIncidents } = useMemo(
    () => deriveRecentPriorityIncidents(incidents, 6),
    [incidents]
  );

  const reasoningStatus = useMemo(
    () => classifyReasoningService(reasoningHealth, null),
    [reasoningHealth]
  );

  if (isLoading) {
    return (
      <div className="space-y-6">
        <LoadingSkeleton count={5} type="card" />
        <LoadingSkeleton count={3} type="table" />
      </div>
    );
  }

  if (error) {
    return (
      <ErrorState
        error={error}
        onRetry={onRetry}
        onOpenSettings={onOpenSettings}
        title="SOC Overview Unavailable"
      />
    );
  }

  const endpointValue = metrics.endpointsAvailable ? metrics.registeredEndpoints : null;
  const endpointSubtitle = metrics.endpointsAvailable
    ? `${metrics.onlineEndpoints} Online • ${metrics.offlineEndpoints} Offline`
    : 'Endpoint inventory unavailable';

  const reasoningMeta = HEALTH_STATES[reasoningStatus.status] || HEALTH_STATES.UNAVAILABLE;

  return (
    <div className="space-y-6">
      <PageHeader
        title="SOC Operational Overview"
        subtitle="Real-time summary derived from central backend incident, endpoint, and reasoning APIs."
        badges={
          <span className="px-2 py-0.5 rounded text-[11px] font-mono bg-soc-panel text-soc-textSecondary border border-soc-border tabular-nums">
            {metrics.isBoundedAtLimit
              ? `Window Cap: ${INCIDENT_WINDOW_LIMIT} latest incidents`
              : `${metrics.returnedCount} incident(s) in window`}
          </span>
        }
        actions={
          lastSuccessfulSyncAt ? (
            <span className="text-xs text-soc-textMuted font-mono">
              Synced: <Timestamp value={lastSuccessfulSyncAt} mode="utc" />
            </span>
          ) : null
        }
      />

      <ResponseSafetyNotice />

      {/* Operational Summary KPI Row */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-4">
        <button
          type="button"
          onClick={() => onNavigate('incidents')}
          className="text-left rounded-xl focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400"
        >
          <MetricCard
            title="Window Incidents"
            value={metrics.returnedCount}
            subtitle={metrics.isBoundedAtLimit ? `Capped at latest ${INCIDENT_WINDOW_LIMIT} records` : 'Returned by /api/v1/incidents'}
            icon={AlertOctagon}
            color="cyan"
          />
        </button>

        <button
          type="button"
          onClick={() => onNavigate('incidents')}
          className="text-left rounded-xl focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400"
        >
          <MetricCard
            title="Critical & High"
            value={metrics.criticalCount + metrics.highCount}
            subtitle={`${metrics.criticalCount} Critical • ${metrics.highCount} High`}
            icon={AlertTriangle}
            color="rose"
          />
        </button>

        <button
          type="button"
          onClick={() => onNavigate('governance')}
          className="text-left rounded-xl focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400"
        >
          <MetricCard
            title="Pending Approvals"
            value={metrics.pendingHumanCount}
            subtitle={`${metrics.openCount} Open • ${metrics.autoApprovedCount} Auto-Approve`}
            icon={Scale}
            color="amber"
          />
        </button>

        <button
          type="button"
          onClick={() => onNavigate('endpoints')}
          className="text-left rounded-xl focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400"
        >
          <MetricCard
            title="Registered Endpoints"
            value={endpointValue}
            subtitle={endpointSubtitle}
            icon={Radio}
            color="emerald"
          />
        </button>

        <button
          type="button"
          onClick={() => onNavigate('ml-intelligence')}
          className="text-left rounded-xl focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400"
        >
          <MetricCard
            title="AI Evaluated"
            value={`${metrics.analyzedCount} / ${metrics.returnedCount}`}
            subtitle={`${metrics.assessedCount} assessed (Trust/Risk)`}
            icon={ShieldCheck}
            color="purple"
          />
        </button>
      </div>

      {/* Incident Activity & Trends */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        <div className="lg:col-span-2">
          <ChartContainer
            title="Incident Activity Over Available Window"
            subtitle={
              trend.timeRangeStartUtc && trend.timeRangeEndUtc
                ? `Sample: ${trend.sampleSize} incident(s) • ${trend.timeRangeStartUtc} to ${trend.timeRangeEndUtc}${trend.isBoundedAtLimit ? ' (100-record API limit)' : ''}`
                : 'Derived strictly from returned incident timestamps (no fabricated historical buckets)'
            }
            isEmpty={trend.buckets.length === 0}
            emptyTitle="No Incident Activity"
            emptyReason="No incident records were returned by /api/v1/incidents."
          >
            <IncidentTrendChart buckets={trend.buckets} />
          </ChartContainer>
        </div>

        <ChartContainer
          title="Severity Distribution"
          subtitle={`Based on ${metrics.returnedCount} returned incident(s)`}
          isEmpty={metrics.returnedCount === 0}
          emptyTitle="No Severity Data"
          emptyReason="No incident severity records available."
        >
          <SeverityPieChart incidents={incidents} />
        </ChartContainer>
      </div>

      {/* Operational Safety Posture */}
      <div className="p-5 rounded-xl bg-soc-card border border-soc-border space-y-4">
        <SectionHeader
          title="Operational Safety & Capability Posture"
          subtitle="Live backend status where queried; detailed registry & drift diagnostics available in System Health."
          icon={ShieldCheck}
          actions={
            <button
              type="button"
              onClick={() => onNavigate('system-health')}
              className="inline-flex items-center gap-1 px-2.5 py-1 rounded text-xs font-mono text-cyan-400 hover:bg-cyan-950/40 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400"
            >
              <span>System Health</span>
              <ArrowRight className="w-3.5 h-3.5" />
            </button>
          }
        />

        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-3 text-xs">
          <button
            type="button"
            onClick={() => onNavigate('endpoints')}
            className="text-left p-3 rounded-lg bg-soc-panel border border-soc-border hover:border-cyan-500/40 transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400"
          >
            <span className="text-[11px] font-mono text-soc-textMuted uppercase block">Endpoint Telemetry</span>
            <span className="font-semibold text-soc-textMain mt-1 block">
              {metrics.endpointsAvailable ? `${metrics.onlineEndpoints} Online / ${metrics.registeredEndpoints} Total` : 'Unavailable'}
            </span>
            <span className="text-[11px] text-soc-textMuted mt-0.5 block">Per-channel coverage unavailable via list API</span>
          </button>

          <button
            type="button"
            onClick={() => onNavigate('ml-intelligence')}
            className="text-left p-3 rounded-lg bg-soc-panel border border-soc-border hover:border-cyan-500/40 transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400"
          >
            <span className="text-[11px] font-mono text-soc-textMuted uppercase block">LLM Reasoning</span>
            <span className="font-semibold text-soc-textMain mt-1 flex items-center gap-1.5">
              <BrainCircuit className="w-3.5 h-3.5 text-purple-400" aria-hidden="true" />
              <span>{reasoningMeta.label}</span>
            </span>
            <span className="text-[11px] text-soc-textMuted mt-0.5 block truncate">{reasoningStatus.detail}</span>
          </button>

          <button
            type="button"
            onClick={() => onNavigate('system-health')}
            className="text-left p-3 rounded-lg bg-soc-panel border border-soc-border hover:border-cyan-500/40 transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400"
          >
            <span className="text-[11px] font-mono text-soc-textMuted uppercase block">Native ML &amp; Registry</span>
            <span className="font-semibold text-soc-textMain mt-1 block">Inspect in System Health</span>
            <span className="text-[11px] text-soc-textMuted mt-0.5 block">Live registry status available in System Health.</span>
          </button>

          <button
            type="button"
            onClick={() => onNavigate('governance')}
            className="text-left p-3 rounded-lg bg-soc-panel border border-soc-border hover:border-cyan-500/40 transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400"
          >
            <span className="text-[11px] font-mono text-soc-textMuted uppercase block">Governance &amp; Containment</span>
            <span className="font-semibold text-soc-textMain mt-1 block">
              {metrics.pendingHumanCount} Pending Approval • {metrics.dispatchedCommandCount}{' '}
              {metrics.dispatchedCommandCount === 1 ? 'Command Dispatched' : 'Commands Dispatched'}
            </span>
            <span className="text-[11px] text-soc-textMuted mt-0.5 block">
              Real containment disabled (simulation_only); lifecycle status in Governance
            </span>
          </button>
        </div>
      </div>

      {/* Recent & Priority Incidents */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        <div className="lg:col-span-2 p-5 rounded-xl bg-soc-card border border-soc-border flex flex-col space-y-4">
          <SectionHeader
            title="Recent Incidents Stream"
            subtitle={
              syncStatus !== 'fresh' && lastSuccessfulSyncAt
                ? 'Showing cached incident window during sync degradation'
                : 'Chronological feed of correlated detection incidents'
            }
            icon={Activity}
            actions={
              <button
                type="button"
                onClick={() => onNavigate('incidents')}
                className="inline-flex items-center gap-1 px-2 py-1 rounded text-xs text-cyan-400 hover:bg-cyan-950/40 font-medium focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400"
              >
                <span>View All</span>
                <ArrowRight className="w-3.5 h-3.5" />
              </button>
            }
          />

          {recentIncidents.length === 0 ? (
            <EmptyState
              title="No Incidents Ingested"
              description="The central SOC backend currently contains no correlated incidents."
            />
          ) : (
            <div className="divide-y divide-soc-border">
              {recentIncidents.map((inc, idx) => {
                const incId = inc?.incident_id || `unknown-${idx}`;
                const isAutoPolicy = isAutoApprovedPolicy(inc);
                const queuedCount = Number(inc?.mitigation_dispatched_count || 0);

                return (
                  <button
                    type="button"
                    key={incId}
                    onClick={() => {
                      if (!inc?.incident_id) return;
                      onSelectIncident(inc.incident_id);
                      onNavigate('investigation');
                    }}
                    className="w-full text-left py-3 px-2.5 flex items-center justify-between gap-3 hover:bg-soc-panel/60 rounded-lg transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400"
                  >
                    <div className="space-y-1 min-w-0">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="font-mono text-xs font-semibold text-cyan-400">{incId}</span>
                        <SeverityBadge severity={inc?.max_severity} />
                        <StatusBadge status={inc?.status} />
                        {inc?.governance_decision && <DecisionBadge decision={inc.governance_decision} />}
                        {isAutoPolicy ? (
                          <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded text-[10px] font-mono font-bold bg-cyan-950/80 text-cyan-300 border border-cyan-500/50">
                            <Zap className="w-3 h-3 text-cyan-400" aria-hidden="true" />
                            <span>AUTO-APPROVE ({queuedCount} QUEUED)</span>
                          </span>
                        ) : inc?.approval_status === 'PENDING' ? (
                          <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded text-[10px] font-mono font-bold bg-amber-950/80 text-amber-300 border border-amber-500/50">
                            <Clock className="w-3 h-3 text-amber-400" aria-hidden="true" />
                            <span>PENDING REVIEW</span>
                          </span>
                        ) : inc?.approval_status === 'APPROVED' ? (
                          <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded text-[10px] font-mono font-bold bg-emerald-950/80 text-emerald-300 border border-emerald-500/50">
                            <CheckCircle2 className="w-3 h-3 text-emerald-400" aria-hidden="true" />
                            <span>APPROVED</span>
                          </span>
                        ) : inc?.approval_status === 'REJECTED' ? (
                          <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded text-[10px] font-mono font-bold bg-rose-950/80 text-rose-300 border border-rose-500/50">
                            <Ban className="w-3 h-3 text-rose-400" aria-hidden="true" />
                            <span>REJECTED</span>
                          </span>
                        ) : null}
                      </div>
                      <div className="text-[11px] text-soc-textMuted">
                        Last seen: <Timestamp value={inc?.last_seen} mode="utc" showRelative />
                      </div>
                    </div>
                    <ArrowRight className="w-4 h-4 text-soc-textMuted shrink-0" aria-hidden="true" />
                  </button>
                );
              })}
            </div>
          )}
        </div>

        {/* Recent Critical / High Priority Incidents */}
        <div className="p-5 rounded-xl bg-soc-card border border-soc-border flex flex-col space-y-4">
          <SectionHeader
            title="Critical & High Priority"
            count={priorityIncidents.length}
            icon={AlertTriangle}
          />
          {priorityIncidents.length === 0 ? (
            <EmptyState
              title="No Critical/High Incidents"
              description="No CRITICAL or HIGH severity incidents in the current 100-record window."
            />
          ) : (
            <div className="space-y-2.5">
              {priorityIncidents.map((inc) => (
                <button
                  type="button"
                  key={inc.incident_id}
                  onClick={() => {
                    onSelectIncident(inc.incident_id);
                    onNavigate('investigation');
                  }}
                  className="w-full text-left p-3 rounded-lg bg-soc-panel border border-soc-border hover:border-rose-500/40 transition-colors space-y-1.5 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400"
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-mono text-xs font-semibold text-soc-textMain truncate">{inc.incident_id}</span>
                    <SeverityBadge severity={inc.max_severity} />
                  </div>
                  <div className="text-[11px] text-soc-textMuted">
                    <Timestamp value={inc.last_seen} mode="utc" showRelative />
                  </div>
                </button>
              ))}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
