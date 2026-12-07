import React, { useMemo } from 'react';
import { AlertOctagon, ShieldCheck, AlertTriangle, Activity, ArrowRight, ExternalLink, Shield, Zap, Clock, CheckCircle2, Ban } from 'lucide-react';
import { MetricCard } from '../components/common/MetricCard';
import { SeverityBadge, StatusBadge, DecisionBadge } from '../components/common/Badges';
import { SeverityPieChart } from '../components/charts/SeverityPieChart';
import { LoadingSkeleton } from '../components/common/LoadingSkeleton';
import { ErrorState } from '../components/common/ErrorState';
import { EmptyState } from '../components/common/EmptyState';
import { ResponseSafetyNotice } from '../components/common/ArchitectureNotices';
import { formatSafeDate, isAutoApprovedPolicy } from '../utils/governanceState';

export function OverviewPage({
  incidents = [],
  isLoading,
  error,
  syncStatus = 'fresh',
  lastSuccessfulSyncAt = null,
  onRetry,
  onOpenSettings,
  onSelectIncident,
  onNavigate
}) {
  const {
    safeIncidents,
    totalCount,
    criticalCount,
    highCount,
    openCount,
    assessedCount,
    analyzedCount,
    autoApprovedCount,
    pendingHumanCount,
    recentIncidents,
  } = useMemo(() => {
    const safeIncidents = Array.isArray(incidents) ? incidents : [];
    let critical = 0;
    let high = 0;
    let open = 0;
    let assessed = 0;
    let analyzed = 0;
    let autoApproved = 0;
    let pendingHuman = 0;

    for (let i = 0; i < safeIncidents.length; i += 1) {
      const inc = safeIncidents[i];
      if (!inc) continue;
      const sev = (inc.max_severity || '').toUpperCase();
      if (sev === 'CRITICAL') critical += 1;
      else if (sev === 'HIGH') high += 1;
      if ((inc.status || '').toUpperCase() === 'OPEN') open += 1;
      if (inc.latest_assessment_id) assessed += 1;
      if (inc.latest_analysis_id) analyzed += 1;
      if (isAutoApprovedPolicy(inc)) autoApproved += 1;
      if ((inc.approval_status || '').toUpperCase() === 'PENDING') pendingHuman += 1;
    }

    return {
      safeIncidents,
      totalCount: safeIncidents.length,
      criticalCount: critical,
      highCount: high,
      openCount: open,
      assessedCount: assessed,
      analyzedCount: analyzed,
      autoApprovedCount: autoApproved,
      pendingHumanCount: pendingHuman,
      recentIncidents: safeIncidents.slice(0, 6),
    };
  }, [incidents]);

  if (isLoading) {
    return (
      <div className="space-y-6">
        <LoadingSkeleton count={5} type="card" />
        <LoadingSkeleton count={3} type="table" />
      </div>
    );
  }

  if (error) {
    return <ErrorState error={error} onRetry={onRetry} onOpenSettings={onOpenSettings} title="SOC Overview Unavailable" />;
  }

  return (
    <div className="space-y-6">
      {/* Top Banner Notice */}
      <ResponseSafetyNotice />

      {/* KPI Cards Row */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-4">
        <MetricCard
          title="Total Incidents"
          value={totalCount}
          subtitle="Fused from endpoint events"
          icon={AlertOctagon}
          color="cyan"
        />
        <MetricCard
          title="Critical Alerts"
          value={criticalCount}
          subtitle="Immediate priority events"
          icon={AlertTriangle}
          color="rose"
        />
        <MetricCard
          title="Open / Active"
          value={openCount}
          subtitle="Incidents requiring SOC triage"
          icon={Activity}
          color="amber"
        />
        <MetricCard
          title="AI Evaluated"
          value={`${analyzedCount} / ${totalCount}`}
          subtitle={`${assessedCount} assessed with Trust/Risk`}
          icon={ShieldCheck}
          color="emerald"
        />
        <MetricCard
          title="Auto-approved decisions"
          value={autoApprovedCount}
          subtitle={`${pendingHumanCount} awaiting human review`}
          icon={Zap}
          color="cyan"
        />
      </div>

      {/* Two Column Grid: Charts and Recent Alerts */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* Severity Distribution Chart */}
        <div className="p-5 rounded-xl bg-soc-card border border-soc-border flex flex-col">
          <div className="flex items-center justify-between pb-3 border-b border-slate-800">
            <h3 className="text-sm font-semibold text-white flex items-center gap-2">
              <Shield className="w-4 h-4 text-cyan-400" />
              Severity Distribution
            </h3>
            <span className="text-xs text-slate-400 font-mono tabular-nums">{totalCount} Total</span>
          </div>

          <div className="flex-1 flex items-center justify-center pt-2">
            <SeverityPieChart incidents={safeIncidents} />
          </div>

          <div className="grid grid-cols-2 gap-2 pt-3 border-t border-slate-800 text-xs font-mono tabular-nums">
            <div className="flex items-center justify-between px-2.5 py-1.5 rounded bg-slate-900/60 border border-slate-800">
              <span className="text-rose-400">Critical:</span>
              <span className="text-white font-bold">{criticalCount}</span>
            </div>
            <div className="flex items-center justify-between px-2.5 py-1.5 rounded bg-slate-900/60 border border-slate-800">
              <span className="text-amber-400">High:</span>
              <span className="text-white font-bold">{highCount}</span>
            </div>
          </div>
        </div>

        {/* Recent Alerts Feed */}
        <div className="lg:col-span-2 p-5 rounded-xl bg-soc-card border border-soc-border flex flex-col">
          <div className="flex items-center justify-between gap-2 pb-3 border-b border-slate-800">
            <div>
              <h3 className="text-sm font-semibold text-white flex items-center gap-2">
                <Activity className="w-4 h-4 text-cyan-400" />
                Recent Incidents Stream
              </h3>
              <p className="text-xs text-slate-400">
                Chronological feed of correlated detection incidents
                {syncStatus !== 'fresh' && lastSuccessfulSyncAt ? ` (cached ${formatSafeDate(lastSuccessfulSyncAt)})` : ''}
              </p>
            </div>
            <button
              type="button"
              onClick={() => onNavigate('incidents')}
              className="inline-flex items-center gap-1 px-2 py-1 rounded text-xs text-cyan-400 hover:text-cyan-300 hover:bg-cyan-950/40 font-medium transition-colors duration-150 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400 shrink-0"
            >
              <span>View All</span>
              <ArrowRight className="w-3.5 h-3.5" />
            </button>
          </div>

          <div className="mt-4 flex-1">
            {recentIncidents.length === 0 ? (
              <EmptyState
                title="No Incidents Ingested"
                description="The central SOC backend currently contains no correlated incidents. Deploy endpoints or ingest test events."
              />
            ) : (
              <div className="divide-y divide-slate-800/80">
                {recentIncidents.map((inc, idx) => {
                  const incId = inc?.incident_id || `unknown-${idx}`;
                  const isAutoPolicy = isAutoApprovedPolicy(inc);
                  const queuedCount = Number(inc?.mitigation_dispatched_count || 0);
                  const firstQueuedType = Array.isArray(inc?.dispatched_command_types) && inc.dispatched_command_types.length > 0
                    ? inc.dispatched_command_types[0]
                    : null;

                  return (
                    <button
                      type="button"
                      key={incId}
                      onClick={() => {
                        if (!inc?.incident_id) return;
                        onSelectIncident(inc.incident_id);
                        onNavigate('investigation');
                      }}
                      className="w-full text-left py-3 px-2.5 flex items-center justify-between gap-3 hover:bg-slate-800/40 rounded-lg cursor-pointer transition-colors duration-150 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400 group"
                    >
                      <div className="space-y-1 min-w-0">
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="font-mono text-xs font-semibold text-cyan-300 group-hover:text-cyan-200">
                            {incId}
                          </span>
                          <SeverityBadge severity={inc?.max_severity} />
                          <StatusBadge status={inc?.status} />
                          {inc?.governance_decision && (
                            <DecisionBadge decision={inc.governance_decision} />
                          )}

                          {isAutoPolicy ? (
                            <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded text-[10px] font-mono font-bold bg-cyan-950/80 text-cyan-300 border border-cyan-500/50">
                              <Zap className="w-3 h-3 text-cyan-400" />
                              <span>
                                {queuedCount > 0
                                  ? `QUEUED (${queuedCount}${firstQueuedType ? `: ${firstQueuedType}` : ''})`
                                  : 'AUTO-APPROVE POLICY (0 QUEUED)'}
                              </span>
                            </span>
                          ) : inc?.approval_status === 'PENDING' ? (
                            <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded text-[10px] font-mono font-bold bg-amber-950/80 text-amber-300 border border-amber-500/50">
                              <Clock className="w-3 h-3 text-amber-400" />
                              <span>PENDING HUMAN REVIEW</span>
                            </span>
                          ) : inc?.approval_status === 'APPROVED' ? (
                            <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded text-[10px] font-mono font-bold bg-emerald-950/80 text-emerald-300 border border-emerald-500/50">
                              <CheckCircle2 className="w-3 h-3 text-emerald-400" />
                              <span>ANALYST APPROVED ({queuedCount} QUEUED)</span>
                            </span>
                          ) : inc?.approval_status === 'REJECTED' ? (
                            <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded text-[10px] font-mono font-bold bg-rose-950/80 text-rose-300 border border-rose-500/50">
                              <Ban className="w-3 h-3 text-rose-400" />
                              <span>MITIGATION REJECTED</span>
                            </span>
                          ) : null}
                        </div>
                        <div className="text-[11px] text-slate-400 font-mono tabular-nums flex flex-wrap items-center gap-2">
                          <span>First: {formatSafeDate(inc?.first_seen)}</span>
                          <span>•</span>
                          <span>Last: {formatSafeDate(inc?.last_seen)}</span>
                        </div>
                      </div>

                      <div className="flex items-center gap-3 shrink-0">
                        <div className="text-right hidden sm:block">
                          <span className="text-[11px] font-mono text-slate-400 block">
                            {inc?.latest_analysis_id ? 'AI Analyzed' : inc?.latest_assessment_id ? 'Risk Assessed' : 'Correlated'}
                          </span>
                        </div>
                        <ExternalLink className="w-4 h-4 text-slate-400 group-hover:text-cyan-400 transition-colors duration-150" />
                      </div>
                    </button>
                  );
                })}
              </div>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
