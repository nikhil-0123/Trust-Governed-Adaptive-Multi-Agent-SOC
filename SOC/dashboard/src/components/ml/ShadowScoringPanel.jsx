import React, { useState, useMemo } from 'react';
import { RefreshCw, Activity } from 'lucide-react';
import { SectionHeader } from '../common/SectionHeader';
import { DataTable } from '../common/DataTable';
import { StatusBadge } from '../common/Badges';
import { UnavailableState } from '../common/UnavailableState';
import { EmptyState } from '../common/EmptyState';
import { LoadingSkeleton } from '../common/LoadingSkeleton';
import { Timestamp } from '../common/Timestamp';
import {
  classifyRegistryState,
  classifyShadowRowStatus,
  classifyShadowScoreSummary
} from '../../utils/mlIntelligence';

export function ShadowScoringPanel({
  shadowPayload,
  shadowError,
  isLoading,
  registryPayload,
  registryError,
  filters,
  onFiltersChange,
  onRefresh
}) {
  const [selectedShadowId, setSelectedShadowId] = useState(null);

  const registryClass = useMemo(
    () => classifyRegistryState(registryPayload, registryError),
    [registryPayload, registryError]
  );

  const summary = useMemo(
    () => classifyShadowScoreSummary(shadowPayload, registryClass, shadowError),
    [shadowPayload, registryClass, shadowError]
  );

  const rows = useMemo(
    () => (Array.isArray(shadowPayload?.shadow_scores) ? shadowPayload.shadow_scores : []),
    [shadowPayload]
  );

  const selectedRow = useMemo(
    () => rows.find((r) => r.shadow_id === selectedShadowId) || rows[0] || null,
    [rows, selectedShadowId]
  );

  const columns = [
    {
      key: 'created_at',
      label: 'Observation Time',
      render: (row) => <Timestamp value={row.created_at} />
    },
    {
      key: 'agent_id',
      label: 'Agent / OS',
      render: (row) => (
        <div className="font-mono text-xs">
          <div className="text-soc-text-main truncate max-w-[160px]" title={row.agent_id}>{row.agent_id}</div>
          <div className="text-[11px] text-soc-text-muted uppercase">{row.os}</div>
        </div>
      )
    },
    {
      key: 'model_id',
      label: 'Model / Extractor',
      render: (row) => (
        <div className="font-mono text-xs">
          <div className="text-soc-text-main">{row.model_id || 'NONE'} v{row.model_version || '-'}</div>
          <div className="text-[11px] text-soc-text-muted truncate max-w-[160px]" title={row.extractor_revision || ''}>
            {row.extractor_revision ? `ext:${String(row.extractor_revision).slice(0, 10)}` : 'ext:Unavailable'}
          </div>
        </div>
      )
    },
    {
      key: 'coverage_status',
      label: 'Source / Coverage',
      render: (row) => (
        <div className="font-mono text-[11px]">
          <div className="text-soc-text-secondary">{row.coverage_status || 'Unavailable'}</div>
          <div className="text-soc-text-muted">missing: {row.missing_feature_count ?? 'Unavailable'}</div>
        </div>
      )
    },
    {
      key: 'model_score',
      label: 'Score / Threshold',
      render: (row) => {
        const hasScore = typeof row.model_score === 'number' && Number.isFinite(row.model_score);
        const hasThresh = typeof row.threshold_value === 'number' && Number.isFinite(row.threshold_value);
        return (
          <div className="font-mono text-xs tabular-nums">
            <div className="text-soc-text-main font-semibold">
              {hasScore ? row.model_score.toFixed(6) : 'Unavailable'}
            </div>
            <div className="text-[11px] text-soc-text-muted">
              thr: {hasThresh ? row.threshold_value.toFixed(6) : 'Unavailable'}
            </div>
          </div>
        );
      }
    },
    {
      key: 'status',
      label: 'Score Status',
      render: (row) => {
        const rowClass = classifyShadowRowStatus(row);
        return <StatusBadge status={rowClass === 'SCORED' ? row.status : rowClass} />;
      }
    }
  ];

  return (
    <div className="space-y-5">
      <SectionHeader
        title="Shadow ML Scoring Observations"
        subtitle="Bounded read-only view of GET /api/v1/ml/shadow-scores. Browser does not generate scores or activate models."
        actions={
          <button
            type="button"
            onClick={onRefresh}
            disabled={isLoading}
            className="px-3 py-1.5 rounded-lg bg-soc-surface hover:bg-soc-panel text-xs font-mono text-soc-text-main border border-soc-border flex items-center gap-1.5 transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[var(--soc-focus)]"
          >
            <RefreshCw className={`w-3.5 h-3.5 text-cyan-500 ${isLoading ? 'animate-spin motion-reduce:animate-none' : ''}`} />
            Refresh Scores
          </button>
        }
      />

      {/* Bounded Filter Controls */}
      <div className="p-4 rounded-xl bg-soc-card border border-soc-border grid grid-cols-1 sm:grid-cols-4 gap-3 text-xs font-mono">
        <div>
          <label htmlFor="shadow-os-select" className="block text-[11px] text-soc-text-muted mb-1">OS Filter</label>
          <select
            id="shadow-os-select"
            value={filters.osName}
            onChange={(e) => onFiltersChange({ ...filters, osName: e.target.value })}
            className="w-full px-2.5 py-1.5 rounded-lg bg-soc-surface border border-soc-border text-soc-text-main focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[var(--soc-focus)]"
          >
            <option value="">All OS</option>
            <option value="windows">windows</option>
            <option value="ubuntu">ubuntu</option>
          </select>
        </div>
        <div>
          <label htmlFor="shadow-agent-input" className="block text-[11px] text-soc-text-muted mb-1">Agent ID</label>
          <input
            id="shadow-agent-input"
            type="text"
            value={filters.agentId}
            onChange={(e) => onFiltersChange({ ...filters, agentId: e.target.value })}
            placeholder="Exact agent_id..."
            className="w-full px-2.5 py-1.5 rounded-lg bg-soc-surface border border-soc-border text-soc-text-main placeholder:text-soc-text-muted focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[var(--soc-focus)]"
          />
        </div>
        <div>
          <label htmlFor="shadow-limit-select" className="block text-[11px] text-soc-text-muted mb-1">Bounded Limit</label>
          <select
            id="shadow-limit-select"
            value={filters.limit}
            onChange={(e) => onFiltersChange({ ...filters, limit: Number(e.target.value) })}
            className="w-full px-2.5 py-1.5 rounded-lg bg-soc-surface border border-soc-border text-soc-text-main focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[var(--soc-focus)]"
          >
            <option value={25}>25 rows</option>
            <option value={50}>50 rows</option>
            <option value={100}>100 rows</option>
            <option value={250}>250 rows</option>
          </select>
        </div>
        <div className="flex items-end">
          <button
            type="button"
            onClick={onRefresh}
            disabled={isLoading}
            className="w-full px-3 py-1.5 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-white font-semibold transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[var(--soc-focus)]"
          >
            Apply Bounded Query
          </button>
        </div>
      </div>

      {isLoading && !shadowPayload && !shadowError ? (
        <LoadingSkeleton count={3} type="table" />
      ) : summary.state === 'UNAVAILABLE' ? (
        <UnavailableState
          title="Shadow Scoring Unavailable"
          statusCode={summary.statusCode}
          reason={summary.message}
          actionLabel="Retry Shadow Scores"
          onAction={onRefresh}
        />
      ) : summary.state === 'NO_MODEL_REGISTERED' ? (
        <UnavailableState
          title="No Active or Registered ML Model"
          statusCode="NO_MODEL_REGISTERED"
          reason={summary.message}
          actionLabel="Refresh"
          onAction={onRefresh}
        />
      ) : summary.state === 'NO_OBSERVATIONS' ? (
        <EmptyState
          title="No Shadow Score Observations"
          description={summary.message}
        />
      ) : (
        <div className="grid grid-cols-1 xl:grid-cols-3 gap-5">
          <div className="xl:col-span-2">
            <DataTable
              columns={columns}
              rows={rows}
              keyField="shadow_id"
              selectedRowKey={selectedRow?.shadow_id}
              onRowClick={(r) => setSelectedShadowId(r.shadow_id)}
              emptyMessage="No shadow score rows."
            />
          </div>
          <div className="p-5 rounded-xl bg-soc-card border border-soc-border space-y-3 text-xs font-mono">
            <div className="flex items-center justify-between pb-2 border-b border-soc-border">
              <span className="font-semibold text-soc-text-main flex items-center gap-1.5">
                <Activity className="w-4 h-4 text-cyan-500" />
                Shadow Observation Detail
              </span>
              {selectedRow && <StatusBadge status={classifyShadowRowStatus(selectedRow)} />}
            </div>
            {selectedRow ? (
              <dl className="space-y-2">
                <div className="flex justify-between gap-2">
                  <dt className="text-soc-text-muted">Shadow ID</dt>
                  <dd className="text-soc-text-main text-right break-all">{selectedRow.shadow_id}</dd>
                </div>
                <div className="flex justify-between gap-2">
                  <dt className="text-soc-text-muted">Scoring Source</dt>
                  <dd className="text-soc-text-secondary text-right">{selectedRow.scoring_source || 'Unavailable'}</dd>
                </div>
                <div className="flex justify-between gap-2">
                  <dt className="text-soc-text-muted">Model Revision</dt>
                  <dd className="text-soc-text-secondary text-right break-all">{selectedRow.model_revision || 'Unavailable'}</dd>
                </div>
                <div className="flex justify-between gap-2">
                  <dt className="text-soc-text-muted">Lifecycle / Qual</dt>
                  <dd className="text-soc-text-secondary text-right">{selectedRow.lifecycle_state} / {selectedRow.qualification_state}</dd>
                </div>
                <div className="flex justify-between gap-2">
                  <dt className="text-soc-text-muted">Scoring Latency</dt>
                  <dd className="text-soc-text-main text-right tabular-nums">
                    {typeof selectedRow.scoring_latency_ms === 'number' ? `${selectedRow.scoring_latency_ms.toFixed(2)} ms` : 'Unavailable'}
                  </dd>
                </div>
                {selectedRow.error_detail && (
                  <div className="p-2.5 rounded bg-rose-500/10 border border-rose-500/30 text-rose-700 dark:text-rose-300 break-words">
                    Failure reason: {selectedRow.error_detail}
                  </div>
                )}
              </dl>
            ) : (
              <p className="text-soc-text-muted">Select an observation row.</p>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
