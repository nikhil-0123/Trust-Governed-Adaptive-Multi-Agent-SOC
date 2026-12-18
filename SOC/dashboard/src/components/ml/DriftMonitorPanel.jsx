import React, { useMemo } from 'react';
import { RefreshCw, AlertTriangle, Lock } from 'lucide-react';
import { SectionHeader } from '../common/SectionHeader';
import { MetricCard } from '../common/MetricCard';
import { StatusBadge } from '../common/Badges';
import { UnavailableState } from '../common/UnavailableState';
import { LoadingSkeleton } from '../common/LoadingSkeleton';
import { Timestamp } from '../common/Timestamp';
import { classifyDriftSummary } from '../../utils/mlGovernance';

export function DriftMonitorPanel({
  driftPayload,
  driftError,
  isLoading,
  filters,
  onFiltersChange,
  onRefresh
}) {
  const driftState = useMemo(
    () => classifyDriftSummary(driftPayload, driftError),
    [driftPayload, driftError]
  );

  const baselineId = driftPayload?.baseline_identity;
  const sampleCounts = driftPayload?.sample_counts || {};
  const coverage = driftPayload?.missingness_and_coverage || {};
  const featureDrift = driftPayload?.feature_drift || {};
  const modelScoreDrift = driftPayload?.model_score_drift || {};
  const conceptDrift = driftPayload?.concept_drift || {};
  const reviewDedup = driftPayload?.review_deduplication || {};

  return (
    <div className="space-y-6 min-w-0 max-w-full">
      <SectionHeader
        title="Feature, Coverage & Model Drift Monitoring"
        subtitle="Bounded read-only view from GET /api/v1/ml/drift-summary. Drift never triggers automatic retraining, promotion, or containment."
        actions={
          <button
            type="button"
            onClick={onRefresh}
            disabled={isLoading}
            className="px-3 py-1.5 rounded-lg bg-soc-surface hover:bg-soc-panel text-xs font-mono text-soc-text-main border border-soc-border flex items-center gap-1.5 transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[var(--soc-focus)]"
          >
            <RefreshCw className={`w-3.5 h-3.5 text-cyan-500 ${isLoading ? 'animate-spin motion-reduce:animate-none' : ''}`} />
            Refresh Drift
          </button>
        }
      />

      {/* Bounded Drift Query Controls */}
      <div className="p-4 rounded-xl bg-soc-card border border-soc-border grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-3 text-xs font-mono">
        <div>
          <label htmlFor="drift-agent-input" className="block text-[11px] text-soc-text-muted mb-1">Agent ID</label>
          <input
            id="drift-agent-input"
            type="text"
            value={filters.agentId}
            onChange={(e) => onFiltersChange({ ...filters, agentId: e.target.value })}
            placeholder="All agents"
            className="w-full px-2.5 py-1.5 rounded-lg bg-soc-surface border border-soc-border text-soc-text-main"
          />
        </div>
        <div>
          <label htmlFor="drift-family-select" className="block text-[11px] text-soc-text-muted mb-1">Feature Family</label>
          <select
            id="drift-family-select"
            value={filters.featureFamily}
            onChange={(e) => onFiltersChange({ ...filters, featureFamily: e.target.value })}
            className="w-full px-2.5 py-1.5 rounded-lg bg-soc-surface border border-soc-border text-soc-text-main"
          >
            <option value="">All Families</option>
            <option value="auth">auth</option>
            <option value="priv_acct">priv_acct</option>
            <option value="sysmon_proc">sysmon_proc</option>
            <option value="sysmon_net">sysmon_net</option>
            <option value="sysmon_dns">sysmon_dns</option>
          </select>
        </div>
        <div>
          <label htmlFor="drift-baseline-input" className="block text-[11px] text-soc-text-muted mb-1">Baseline ID</label>
          <input
            id="drift-baseline-input"
            type="text"
            value={filters.baselineId}
            onChange={(e) => onFiltersChange({ ...filters, baselineId: e.target.value })}
            placeholder="Latest compatible"
            className="w-full px-2.5 py-1.5 rounded-lg bg-soc-surface border border-soc-border text-soc-text-main"
          />
        </div>
        <div>
          <label htmlFor="drift-window-select" className="block text-[11px] text-soc-text-muted mb-1">Window (Hours)</label>
          <select
            id="drift-window-select"
            value={filters.windowHours}
            onChange={(e) => onFiltersChange({ ...filters, windowHours: Number(e.target.value) })}
            className="w-full px-2.5 py-1.5 rounded-lg bg-soc-surface border border-soc-border text-soc-text-main"
          >
            <option value={1}>1 hour</option>
            <option value={6}>6 hours</option>
            <option value={24}>24 hours</option>
            <option value={72}>72 hours</option>
          </select>
        </div>
        <div className="flex items-end">
          <button
            type="button"
            onClick={onRefresh}
            disabled={isLoading}
            className="soc-btn-primary w-full px-3 py-1.5 rounded-lg bg-cyan-700 hover:bg-cyan-800 disabled:opacity-50 disabled:cursor-not-allowed text-white font-semibold focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[var(--soc-focus)]"
          >
            Evaluate Window
          </button>
        </div>
      </div>

      {isLoading && !driftPayload && !driftError ? (
        <LoadingSkeleton count={3} type="card" />
      ) : driftError ? (
        <UnavailableState
          title="Drift Monitoring Unavailable"
          statusCode="DRIFT_UNAVAILABLE"
          reason={driftState.message}
          actionLabel="Retry Drift Query"
          onAction={onRefresh}
        />
      ) : (
        <div className="space-y-6">
          {/* Status Summary Cards */}
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4 min-w-0">
            <MetricCard title="Overall Drift Posture" value={driftState.overallStatus} subtitle={`Baseline: ${driftState.baselineStatus}`} tone={driftState.overallStatus === 'REVIEW_REQUIRED' ? 'danger' : 'info'} />
            <MetricCard title="Feature Drift" value={driftState.featureDriftStatus} subtitle={`Eligible vectors: ${sampleCounts.eligible_vectors ?? 0}`} tone="info" />
            <MetricCard title="Model Score Drift" value={driftState.modelScoreDriftStatus} subtitle="Requires matching model + validation baseline" tone="warning" />
            <MetricCard title="Concept Drift" value={driftState.conceptDriftStatus} subtitle={`Qualified labels: ${driftPayload?.qualified_analyst_feedback_count ?? 0}`} tone="neutral" />
          </div>

          {driftState.isDuplicateWindow && (
            <div className="p-3.5 rounded-xl bg-amber-500/10 border border-amber-500/40 flex items-start gap-2.5 text-xs">
              <AlertTriangle className="w-4 h-4 text-amber-500 shrink-0 mt-0.5" />
              <span className="text-soc-text-secondary">
                Repeated/overlapping evaluation window detected (`evaluation_count={driftState.evaluationCount}`). Overlapping windows do not constitute independent sustained drift evidence.
              </span>
            </div>
          )}

          {/* Baseline & Provenance + Coverage & Structural Inapplicability */}
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6 min-w-0">
            <div className="min-w-0 p-5 rounded-xl bg-soc-card border border-soc-border space-y-3">
              <SectionHeader title="Baseline Identity & Window" subtitle="Manifest-bound reference provenance" />
              <dl className="space-y-2 text-xs font-mono min-w-0">
                <div className="flex flex-wrap justify-between items-center gap-2 min-w-0">
                  <dt className="text-soc-text-muted">Baseline Status</dt>
                  <dd className="min-w-0 max-w-full"><StatusBadge status={driftState.baselineStatus} /></dd>
                </div>
                <div className="flex flex-wrap justify-between items-center gap-2 min-w-0">
                  <dt className="text-soc-text-muted">Baseline ID / Kind</dt>
                  <dd className="text-soc-text-main text-right min-w-0 [overflow-wrap:anywhere]">{baselineId ? `${baselineId.baseline_id} (${baselineId.baseline_kind})` : 'BASELINE_UNAVAILABLE'}</dd>
                </div>
                <div className="flex flex-wrap justify-between items-center gap-2 min-w-0">
                  <dt className="text-soc-text-muted">Schema / Extractor</dt>
                  <dd className="text-soc-text-secondary text-right min-w-0 break-all">{baselineId ? `${baselineId.feature_schema} / ${String(baselineId.extractor_revision || '').slice(0, 12)}` : 'Unavailable'}</dd>
                </div>
                <div className="flex flex-wrap justify-between items-center gap-2 min-w-0">
                  <dt className="text-soc-text-muted">Window Start / End</dt>
                  <dd className="text-right min-w-0 [overflow-wrap:anywhere]">
                    <Timestamp value={driftPayload?.evaluation_window?.window_start_utc} /> — <Timestamp value={driftPayload?.evaluation_window?.window_end_utc} />
                  </dd>
                </div>
                <div className="flex flex-wrap justify-between items-center gap-2 min-w-0">
                  <dt className="text-soc-text-muted">Window Hash</dt>
                  <dd className="text-soc-text-muted text-right min-w-0 break-all">{reviewDedup.window_hash || 'Unavailable'}</dd>
                </div>
              </dl>
            </div>

            <div className="min-w-0 p-5 rounded-xl bg-soc-card border border-soc-border space-y-3">
              <SectionHeader title="Missingness vs Structural Inapplicability" subtitle="Distinguishes channel-inapplicable fields from unexpected drops" />
              <dl className="space-y-2 text-xs font-mono tabular-nums min-w-0">
                <div className="flex flex-wrap justify-between items-center gap-2 min-w-0">
                  <dt className="text-soc-text-muted">Coverage Status</dt>
                  <dd className="min-w-0 max-w-full"><StatusBadge status={driftState.coverageStatus} /></dd>
                </div>
                <div className="flex justify-between gap-2">
                  <dt className="text-soc-text-muted">Structurally Not Applicable</dt>
                  <dd className="text-soc-text-main">{coverage.not_applicable_count ?? 0}</dd>
                </div>
                <div className="flex justify-between gap-2">
                  <dt className="text-soc-text-muted">Unexpected Missing</dt>
                  <dd className="text-soc-text-main">{coverage.unexpected_missing_count ?? 0}</dd>
                </div>
                <div className="flex justify-between gap-2">
                  <dt className="text-soc-text-muted">Collection Failures / Transport Gaps</dt>
                  <dd className="text-soc-text-main">{coverage.collection_failure_count ?? 0} / {coverage.transport_gap_count ?? 0}</dd>
                </div>
                <div className="flex justify-between gap-2">
                  <dt className="text-soc-text-muted">Max Missingness Shift</dt>
                  <dd className="text-soc-text-main">{coverage.max_missingness_shift ?? 'Unavailable'}</dd>
                </div>
              </dl>
            </div>
          </div>

          {/* Model Score Drift & Concept Drift Details + Governance Guard */}
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6 min-w-0">
            <div className="min-w-0 p-5 rounded-xl bg-soc-card border border-soc-border space-y-2 text-xs font-mono">
              <SectionHeader title="Feature & Model Score Drift Detail" />
              <div className="text-soc-text-secondary [overflow-wrap:anywhere]">
                Feature Drift Reason: {featureDrift.reason || featureDrift.status || 'Unavailable'}
              </div>
              <div className="text-soc-text-secondary [overflow-wrap:anywhere]">
                Model Score Drift: {modelScoreDrift.reason || modelScoreDrift.note || modelScoreDrift.status}
              </div>
              <div className="text-soc-text-secondary [overflow-wrap:anywhere]">
                Concept Drift: {conceptDrift.reason || conceptDrift.limitation || conceptDrift.status}
              </div>
            </div>

            <div className="p-5 rounded-xl bg-soc-card border border-soc-border flex items-start gap-3 text-xs">
              <Lock className="w-4 h-4 text-amber-500 shrink-0 mt-0.5" />
              <div className="space-y-1">
                <div className="font-mono font-bold text-soc-text-main">
                  Autonomous Retraining & Promotion Disabled
                </div>
                <p className="text-soc-text-secondary">
                  `auto_retraining_allowed: false` | `auto_demotion_allowed: false`. Drift diagnostics require human review and cannot trigger retraining, promotion, or containment.
                </p>
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
