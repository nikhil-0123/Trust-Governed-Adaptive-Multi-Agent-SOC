import React, { useState, useMemo } from 'react';
import { Lock, GitCompare, RefreshCw, AlertTriangle, ShieldCheck } from 'lucide-react';
import { SectionHeader } from '../common/SectionHeader';
import { LifecycleBadge, StatusBadge } from '../common/Badges';
import { UnavailableState } from '../common/UnavailableState';
import { DataTable } from '../common/DataTable';
import { Timestamp } from '../common/Timestamp';
import { api } from '../../api/client';
import {
  LIFECYCLE_STATES_ORDER,
  LIFECYCLE_TRANSITIONS,
  classifyRegistryState,
  normalizeRegistryModels,
  evaluateComparisonResult,
  buildPromotionBindingPreview
} from '../../utils/mlIntelligence';

export function ModelLifecyclePanel({
  registryPayload,
  registryError,
  auditPayload,
  auditError,
  isLoading,
  onRefresh
}) {
  const [candidateKey, setCandidateKey] = useState('');
  const [incumbentKey, setIncumbentKey] = useState('');
  const [compareLoading, setCompareLoading] = useState(false);
  const [compareError, setCompareError] = useState(null);
  const [compareResult, setCompareResult] = useState(null);

  const registryClass = useMemo(
    () => classifyRegistryState(registryPayload, registryError),
    [registryPayload, registryError]
  );

  const models = useMemo(
    () => normalizeRegistryModels(registryPayload),
    [registryPayload]
  );

  const modelsByKey = useMemo(() => {
    const map = {};
    models.forEach((m) => {
      map[m.key] = m;
    });
    return map;
  }, [models]);

  const effectiveCandidateKey = candidateKey && modelsByKey[candidateKey] ? candidateKey : (models[0]?.key || '');
  const comparisonEval = useMemo(
    () => evaluateComparisonResult(compareResult, modelsByKey),
    [compareResult, modelsByKey]
  );

  const bindingPreview = useMemo(() => {
    const cand = effectiveCandidateKey ? modelsByKey[effectiveCandidateKey] : null;
    if (!cand) return null;
    const allowedNext = LIFECYCLE_TRANSITIONS[cand.lifecycle_state] || [];
    return buildPromotionBindingPreview(cand, allowedNext[0] || '', compareResult, 'preview-non-executable');
  }, [effectiveCandidateKey, modelsByKey, compareResult]);

  const auditRows = useMemo(
    () => (Array.isArray(auditPayload?.audit) ? auditPayload.audit : []),
    [auditPayload]
  );

  const handleRunCompare = async () => {
    if (!effectiveCandidateKey) return;
    setCompareLoading(true);
    setCompareError(null);
    try {
      const res = await api.compareMlModels({
        candidate_key: effectiveCandidateKey,
        incumbent_key: incumbentKey || undefined
      });
      setCompareResult(res);
    } catch (err) {
      setCompareError(err.message || 'Candidate comparison failed.');
    } finally {
      setCompareLoading(false);
    }
  };

  const auditColumns = [
    {
      key: 'timestamp_utc',
      label: 'Timestamp',
      render: (row) => <Timestamp value={row.timestamp_utc || row.created_at} />
    },
    {
      key: 'action',
      label: 'Action',
      render: (row) => <span className="font-mono text-xs font-semibold text-soc-text-main">{row.action || row.event || 'AUDIT'}</span>
    },
    {
      key: 'model_key',
      label: 'Model / Target',
      render: (row) => (
        <span className="font-mono text-xs text-soc-text-secondary">
          {row.model_key || `${row.model_id || '-'}:${row.model_version || '-'}`}
        </span>
      )
    },
    {
      key: 'approved_by',
      label: 'Principal',
      render: (row) => <span className="font-mono text-xs text-soc-text-muted">{row.approved_by || 'System'}</span>
    },
    {
      key: 'reason',
      label: 'Reason / Evidence',
      render: (row) => (
        <span className="text-xs text-soc-text-secondary truncate block max-w-[260px]" title={row.reason || ''}>
          {row.reason || 'Unavailable'}
        </span>
      )
    }
  ];

  return (
    <div className="space-y-6">
      {/* Lifecycle State Machine */}
      <div className="p-5 rounded-xl bg-soc-card border border-soc-border space-y-4">
        <SectionHeader
          title="Native ML Lifecycle State Machine (registry.py)"
          subtitle="Explicit transitions enforced by ALLOWED_PROMOTION_TRANSITIONS. RETIRED is terminal and cannot be reactivated."
          actions={
            <button
              type="button"
              onClick={onRefresh}
              disabled={isLoading}
              className="px-3 py-1.5 rounded-lg bg-soc-surface hover:bg-soc-panel text-xs font-mono text-soc-text-main border border-soc-border flex items-center gap-1.5 transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[var(--soc-focus)]"
            >
              <RefreshCw className={`w-3.5 h-3.5 text-cyan-500 ${isLoading ? 'animate-spin motion-reduce:animate-none' : ''}`} />
              Refresh
            </button>
          }
        />

        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-3">
          {LIFECYCLE_STATES_ORDER.map((state) => {
            const targets = LIFECYCLE_TRANSITIONS[state] || [];
            return (
              <div key={state} className="p-3.5 rounded-lg bg-soc-panel border border-soc-border space-y-2">
                <div className="flex items-center justify-between">
                  <LifecycleBadge state={state} />
                  {state === 'RETIRED' && (
                    <span className="text-[10px] font-mono text-rose-600 dark:text-rose-300 font-semibold">TERMINAL</span>
                  )}
                </div>
                <div className="text-[11px] font-mono text-soc-text-muted">
                  Allowed next:{' '}
                  <span className="text-soc-text-secondary">
                    {targets.length > 0 ? targets.join(', ') : 'None (Terminal)'}
                  </span>
                </div>
              </div>
            );
          })}
        </div>
      </div>

      {/* Candidate Comparison + Non-Executable Governance Guard */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="p-5 rounded-xl bg-soc-card border border-soc-border space-y-4">
          <SectionHeader
            title="Controlled Candidate Comparison"
            subtitle="POST /api/v1/ml/registry/compare — enabled only when registered candidates exist."
          />

          {registryClass.state !== 'POPULATED' ? (
            <UnavailableState
              title={registryClass.state === 'UNCONFIGURED' ? 'ML Registry Unconfigured' : 'No Registered Candidates for Comparison'}
              statusCode={registryClass.statusCode}
              reason={registryClass.message}
            />
          ) : (
            <div className="space-y-4">
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 text-xs font-mono">
                <div>
                  <label htmlFor="compare-candidate-select" className="block text-[11px] text-soc-text-muted mb-1">Candidate</label>
                  <select
                    id="compare-candidate-select"
                    value={effectiveCandidateKey}
                    onChange={(e) => setCandidateKey(e.target.value)}
                    className="w-full px-2.5 py-1.5 rounded-lg bg-soc-surface border border-soc-border text-soc-text-main"
                  >
                    {models.map((m) => (
                      <option key={m.key} value={m.key}>{m.key} ({m.lifecycle_state})</option>
                    ))}
                  </select>
                </div>
                <div>
                  <label htmlFor="compare-incumbent-select" className="block text-[11px] text-soc-text-muted mb-1">Incumbent (Optional)</label>
                  <select
                    id="compare-incumbent-select"
                    value={incumbentKey}
                    onChange={(e) => setIncumbentKey(e.target.value)}
                    className="w-full px-2.5 py-1.5 rounded-lg bg-soc-surface border border-soc-border text-soc-text-main"
                  >
                    <option value="">Active Incumbent (Auto)</option>
                    {models.map((m) => (
                      <option key={m.key} value={m.key}>{m.key}</option>
                    ))}
                  </select>
                </div>
              </div>

              <button
                type="button"
                onClick={handleRunCompare}
                disabled={compareLoading || !effectiveCandidateKey}
                className="px-3.5 py-2 rounded-lg bg-cyan-600 hover:bg-cyan-500 disabled:opacity-50 text-white text-xs font-mono font-semibold flex items-center gap-2"
              >
                <GitCompare className="w-4 h-4" />
                {compareLoading ? 'Running Comparison...' : 'Run Candidate Comparison'}
              </button>

              {compareError && (
                <div className="p-3 rounded-lg bg-rose-500/10 border border-rose-500/40 text-xs text-rose-700 dark:text-rose-300">
                  {compareError}
                </div>
              )}

              {comparisonEval && (
                <div className="p-3.5 rounded-lg bg-soc-panel border border-soc-border space-y-2 text-xs font-mono">
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-semibold text-soc-text-main">Status: {comparisonEval.status}</span>
                    <StatusBadge status={comparisonEval.compatible ? 'COMPATIBLE' : comparisonEval.status} />
                  </div>
                  {comparisonEval.isStale && (
                    <div className="p-2 rounded bg-amber-500/15 border border-amber-500/40 text-amber-700 dark:text-amber-300 flex items-center gap-1.5">
                      <AlertTriangle className="w-3.5 h-3.5 shrink-0" />
                      STALE COMPARISON: Candidate artifact or extractor changed since comparison_hash was issued.
                    </div>
                  )}
                  <div className="text-[11px] text-soc-text-muted break-all">
                    comparison_hash: {comparisonEval.comparisonHash || 'Unavailable'}
                  </div>
                  {comparisonEval.limitations.length > 0 && (
                    <ul className="list-disc pl-4 text-[11px] text-soc-text-secondary space-y-0.5">
                      {comparisonEval.limitations.map((lim, i) => <li key={i}>{lim}</li>)}
                    </ul>
                  )}
                </div>
              )}
            </div>
          )}
        </div>

        {/* Non-Executable Lifecycle Controls */}
        <div className="p-5 rounded-xl bg-soc-card border border-soc-border space-y-4">
          <SectionHeader
            title="Lifecycle Promotion & Rollback Controls"
            subtitle="Mandatory W6-E bindings enforced. Execution is disabled in W7-E to protect operational registry invariants."
          />

          <div className="p-3.5 rounded-lg bg-amber-500/10 border border-amber-500/40 flex items-start gap-2.5 text-xs">
            <Lock className="w-4 h-4 text-amber-500 shrink-0 mt-0.5" />
            <div className="space-y-1">
              <div className="font-mono font-bold text-amber-700 dark:text-amber-300">
                EXECUTION DISABLED (W7-E SAFETY GUARD)
              </div>
              <p className="text-soc-text-secondary">
                Promotion, rollback, and operational activation buttons remain non-executable in the live application environment. Operational activation (`activate_operational`) is locked to `false`.
              </p>
            </div>
          </div>

          <div className="space-y-2 text-xs font-mono">
            <div className="text-soc-text-muted font-semibold">Mandatory W6-E Promotion Bindings:</div>
            <div className="p-3 rounded-lg bg-soc-panel border border-soc-border space-y-1 text-[11px] text-soc-text-secondary">
              <div>expected_current_state: {bindingPreview?.expected_current_state || 'Unavailable'}</div>
              <div className="break-all">expected_artifact_hash: {bindingPreview?.expected_artifact_hash || 'Unavailable'}</div>
              <div className="break-all">expected_extractor_revision: {bindingPreview?.expected_extractor_revision || 'Unavailable'}</div>
              <div className="break-all">comparison_hash: {bindingPreview?.comparison_hash || 'Unavailable'}</div>
              <div>operation_id: {bindingPreview?.operation_id || 'Required per mutation'}</div>
              <div className="text-emerald-600 dark:text-emerald-300 font-semibold">activate_operational: false (locked)</div>
            </div>
          </div>

          <div className="flex flex-wrap gap-2 pt-1">
            <button
              type="button"
              disabled
              aria-disabled="true"
              className="px-3 py-1.5 rounded-lg bg-soc-panel text-soc-text-muted border border-soc-border text-xs font-mono cursor-not-allowed opacity-60 flex items-center gap-1.5"
            >
              <ShieldCheck className="w-3.5 h-3.5" />
              Promote Model (Disabled)
            </button>
            <button
              type="button"
              disabled
              aria-disabled="true"
              className="px-3 py-1.5 rounded-lg bg-soc-panel text-soc-text-muted border border-soc-border text-xs font-mono cursor-not-allowed opacity-60 flex items-center gap-1.5"
            >
              <Lock className="w-3.5 h-3.5" />
              Rollback Model (Disabled)
            </button>
            <button
              type="button"
              disabled
              aria-disabled="true"
              className="px-3 py-1.5 rounded-lg bg-soc-panel text-soc-text-muted border border-soc-border text-xs font-mono cursor-not-allowed opacity-60 flex items-center gap-1.5"
            >
              <Lock className="w-3.5 h-3.5" />
              Operational Activation: false
            </button>
          </div>
        </div>
      </div>

      {/* Bounded Registry Audit History */}
      <div className="p-5 rounded-xl bg-soc-card border border-soc-border space-y-4">
        <SectionHeader
          title="Registry Audit Trail"
          subtitle="Bounded read-only audit history from GET /api/v1/ml/registry/audit?limit=100"
        />
        {auditError ? (
          <UnavailableState
            title="Registry Audit Unavailable"
            statusCode={auditError.code || 'AUDIT_UNAVAILABLE'}
            reason={auditError.message || 'Unable to load registry audit trail.'}
          />
        ) : (
          <DataTable
            columns={auditColumns}
            rows={auditRows}
            keyField="operation_id"
            emptyMessage="No registry audit entries recorded."
          />
        )}
      </div>
    </div>
  );
}
