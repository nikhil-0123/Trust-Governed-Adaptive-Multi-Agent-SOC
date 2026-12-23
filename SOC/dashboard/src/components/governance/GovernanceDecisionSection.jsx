import React, { useState } from 'react';
import { ShieldCheck, AlertTriangle, CheckCircle2, XCircle, Clock } from 'lucide-react';
import { SectionHeader } from '../common/SectionHeader';
import { MetricCard } from '../common/MetricCard';
import { StatusBadge } from '../common/Badges';
import { Timestamp } from '../common/Timestamp';
import { ConfirmationDialog } from '../common/ConfirmationDialog';
import {
  classifyDecisionState,
  formatScorePercent,
  resolveGovernanceActionTargets,
} from '../../utils/governanceState';

export function GovernanceDecisionSection({
  activeIncident,
  assessment,
  decision,
  governanceStatus,
  actionPending,
  actionError,
  actionNotice,
  onApprove,
  onReject
}) {
  const [analystName, setAnalystName] = useState('soc_analyst');
  const [actionNotes, setActionNotes] = useState('');
  const [confirmState, setConfirmState] = useState(null); // { mode: 'approve' | 'reject', actionType?: string }

  const state = classifyDecisionState(governanceStatus, decision);
  const trustScore = typeof assessment?.trust_score === 'number' ? assessment.trust_score : null;
  const riskScore = typeof assessment?.risk_score === 'number' ? assessment.risk_score : null;
  const actionTargets = resolveGovernanceActionTargets(governanceStatus);
  const usingAuthoritativeBindings = Array.isArray(governanceStatus?.authorized_actions) && governanceStatus.authorized_actions.length > 0;
  const allTargetsValid = actionTargets.length > 0 && actionTargets.every((t) => !t.isAmbiguousOrMissing);
  const decisionId = governanceStatus?.decision_id || decision?.decision_id || null;
  const evidenceRevision = governanceStatus?.evidence_revision || decision?.evidence_revision || null;
  const policyVersion = governanceStatus?.policy_version || decision?.policy_version || null;
  const configVersion = governanceStatus?.config_version || decision?.config_version || null;
  const expiresAt = governanceStatus?.expires_at || decision?.expires_at || null;
  const createdAt = decision?.created_at || governanceStatus?.updated_at || null;
  const rationale = governanceStatus?.reason || decision?.reason || null;

  const handleConfirm = async () => {
    if (!confirmState || actionPending) return;
    if (confirmState.mode === 'approve') {
      await onApprove({
        actionType: confirmState.actionType || null,
        isBulkApproval: Boolean(confirmState.isBulkApproval),
        analystName: analystName.trim() || 'soc_analyst',
        reason: actionNotes.trim(),
        recommendationId: confirmState.recommendationId || null,
        targetAgentId: confirmState.targetAgentId || null,
        expectedTargetKey: confirmState.expectedTargetKey || null
      });
    } else if (confirmState.mode === 'reject') {
      await onReject({
        analystName: analystName.trim() || 'soc_analyst',
        reason: actionNotes.trim() || 'Analyst rejected proposed containment action'
      });
    }
    setConfirmState(null);
  };

  return (
    <div className="space-y-6">
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        <MetricCard
          title="Trust Score (Evidence Quality)"
          value={formatScorePercent(trustScore)}
          subtitle={`Formula: ${assessment?.formula_version || 'Unavailable'} (High Trust alone is not containment authority)`}
          tone="info"
        />
        <MetricCard
          title="Incident Risk Score"
          value={formatScorePercent(riskScore)}
          subtitle={`Max Severity: ${activeIncident?.max_severity || 'Unavailable'}`}
          tone="danger"
        />
        <MetricCard
          title="Governance Outcome"
          value={state.decision}
          subtitle={`Approval Status: ${state.approvalStatus}`}
          tone={state.decision === 'HOLD' || state.decision === 'REJECT' ? 'warning' : 'info'}
        />
        <MetricCard
          title="Decision Binding"
          value={decisionId ? `${String(decisionId).slice(0, 12)}...` : null}
          subtitle={`Evidence Rev: ${evidenceRevision || 'Unavailable'}`}
          tone="neutral"
        />
      </div>

      {/* Decision Metadata & Transparency */}
      <div className="p-5 rounded-xl bg-soc-card border border-soc-border space-y-4">
        <SectionHeader
          title="Authoritative Decision Context & Provenance"
          subtitle="Backend-computed decision state. Client-side expiry checks are informational only; backend revalidation remains authoritative."
        />

        <dl className="grid grid-cols-1 md:grid-cols-3 gap-3 text-xs font-mono">
          <div className="p-3 rounded-lg bg-soc-panel border border-soc-border">
            <dt className="text-soc-text-muted">Decision ID</dt>
            <dd className="text-soc-text-main break-all mt-0.5">{decisionId || 'Unavailable'}</dd>
          </div>
          <div className="p-3 rounded-lg bg-soc-panel border border-soc-border">
            <dt className="text-soc-text-muted">Policy / Assessment Version</dt>
            <dd className="text-soc-text-main mt-0.5">
              {policyVersion || 'Unavailable'} / {configVersion || assessment?.formula_version || 'Unavailable'}
            </dd>
          </div>
          <div className="p-3 rounded-lg bg-soc-panel border border-soc-border">
            <dt className="text-soc-text-muted">Evidence Revision & Coverage</dt>
            <dd className="text-soc-text-main mt-0.5">
              {evidenceRevision || 'Unavailable'} ({assessment?.input_snapshot?.confidence_coverage ?? 'Coverage N/A'})
            </dd>
          </div>
          <div className="p-3 rounded-lg bg-soc-panel border border-soc-border">
            <dt className="text-soc-text-muted">Created At</dt>
            <dd className="mt-0.5"><Timestamp value={createdAt} /></dd>
          </div>
          <div className="p-3 rounded-lg bg-soc-panel border border-soc-border">
            <dt className="text-soc-text-muted">Approval Expiry</dt>
            <dd className="mt-0.5 flex items-center gap-2">
              <Timestamp value={expiresAt} />
              {state.isExpired && <StatusBadge status="EXPIRED" />}
            </dd>
          </div>
          <div className="p-3 rounded-lg bg-soc-panel border border-soc-border">
            <dt className="text-soc-text-muted">Status</dt>
            <dd className="mt-0.5 flex items-center gap-2">
              <StatusBadge status={state.approvalStatus} />
            </dd>
          </div>
        </dl>

        {rationale && (
          <div className="p-3.5 rounded-lg bg-soc-panel border border-soc-border text-xs text-soc-text-secondary">
            <span className="font-mono font-semibold text-soc-text-main block mb-1">Decision Rationale:</span>
            {rationale}
          </div>
        )}
      </div>

      {/* Human Approval Workflow */}
      <div className="p-5 rounded-xl bg-soc-card border border-soc-border space-y-4">
        <SectionHeader
          title="Human-in-the-Loop Approval & Rejection"
          subtitle="Bound to decision_id and evidence_revision. Single-attempt mutation (no automatic retry); stale 409 conflicts refresh authoritative state."
        />

        {actionError && (
          <div className="p-3 rounded-lg bg-rose-500/10 border border-rose-500/40 text-xs text-rose-700 dark:text-rose-300 flex items-start gap-2">
            <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5" />
            <span>{actionError}</span>
          </div>
        )}
        {actionNotice && (
          <div className="p-3 rounded-lg bg-emerald-500/10 border border-emerald-500/40 text-xs text-emerald-700 dark:text-emerald-300 flex items-start gap-2">
            <ShieldCheck className="w-4 h-4 shrink-0 mt-0.5" />
            <span>{actionNotice}</span>
          </div>
        )}

        {(state.isExpired || state.isSuperseded) && (
          <div className="p-3 rounded-lg bg-amber-500/10 border border-amber-500/40 text-xs text-amber-700 dark:text-amber-300 flex items-center gap-2">
            <Clock className="w-4 h-4 shrink-0" />
            <span>
              This decision is {state.isExpired ? 'EXPIRED' : 'SUPERSEDED'} and cannot be approved or rejected.
            </span>
          </div>
        )}

        {/* Frozen Proposed / Authoritative Bound Actions */}
        {actionTargets.length > 0 && (
          <div className="space-y-2">
            <div className="text-xs font-mono font-semibold text-soc-text-muted">
              {usingAuthoritativeBindings
                ? 'Authoritative Bound Actions (Immutable backend target bindings; revalidated on approval):'
                : 'Frozen Proposed Actions (Recommendation metadata only; backend authoritative binding missing):'}
            </div>
            <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
              {actionTargets.map((targetInfo, idx) => {
                const disableRecApprove = !state.isActionable || actionPending || targetInfo.isAmbiguousOrMissing;
                return (
                  <div key={`${targetInfo.recommendationId || 'rec'}-${targetInfo.targetAgentId || idx}-${idx}`} className="p-3.5 rounded-lg bg-soc-panel border border-soc-border flex items-start justify-between gap-3 text-xs font-mono">
                    <div className="min-w-0 space-y-1">
                      <div className="font-bold text-soc-text-main">{targetInfo.actionType}</div>
                      <div className="text-[11px] text-soc-text-secondary break-all">
                        Target: <span className="font-semibold text-soc-text-main">{targetInfo.targetDisplay}</span>
                      </div>
                      {targetInfo.targetAgentId && (
                        <div className="text-[11px] text-soc-text-muted break-all">
                          Target Agent ID: {targetInfo.targetAgentId}
                        </div>
                      )}
                      {targetInfo.targetResource && (
                        <div className="text-[11px] text-soc-text-muted break-all">
                          Target Key: {targetInfo.targetResource}
                        </div>
                      )}
                      {targetInfo.recommendationId && (
                        <div className="text-[11px] text-soc-text-muted break-all">
                          Recommendation ID: {targetInfo.recommendationId}
                        </div>
                      )}
                      {targetInfo.actionFingerprint && (
                        <div className="text-[11px] text-soc-text-muted break-all">
                          Action Fingerprint: {targetInfo.actionFingerprint.slice(0, 16)}...
                        </div>
                      )}
                      {targetInfo.isAmbiguousOrMissing && (
                        <div className="text-[11px] text-amber-700 dark:text-amber-300">
                          Target unavailable or ambiguous; single-action approval blocked pending authoritative binding.
                        </div>
                      )}
                    </div>
                    <button
                      type="button"
                      disabled={disableRecApprove}
                      onClick={() => setConfirmState({
                        mode: 'approve',
                        isBulkApproval: false,
                        actionType: targetInfo.actionType,
                        target: targetInfo.targetDisplay,
                        targetAgentId: targetInfo.targetAgentId,
                        expectedTargetKey: targetInfo.targetResource,
                        recommendationId: targetInfo.recommendationId
                      })}
                      className="soc-btn-approve shrink-0 px-3 py-1.5 rounded-lg bg-emerald-700 hover:bg-emerald-800 disabled:opacity-50 disabled:cursor-not-allowed text-white font-semibold flex items-center gap-1.5 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[var(--soc-focus)]"
                    >
                      <CheckCircle2 className="w-3.5 h-3.5" />
                      Approve
                    </button>
                  </div>
                );
              })}
            </div>
          </div>
        )}

        <div className="grid grid-cols-1 md:grid-cols-2 gap-3 text-xs font-mono">
          <div>
            <label htmlFor="gov-analyst-input" className="block text-[11px] text-soc-text-muted mb-1">Analyst Name</label>
            <input
              id="gov-analyst-input"
              type="text"
              value={analystName}
              onChange={(e) => setAnalystName(e.target.value)}
              className="w-full px-2.5 py-1.5 rounded-lg bg-soc-surface border border-soc-border text-soc-text-main"
            />
          </div>
          <div>
            <label htmlFor="gov-notes-input" className="block text-[11px] text-soc-text-muted mb-1">Approval / Rejection Justification</label>
            <input
              id="gov-notes-input"
              type="text"
              value={actionNotes}
              onChange={(e) => setActionNotes(e.target.value)}
              placeholder="Required rationale..."
              className="w-full px-2.5 py-1.5 rounded-lg bg-soc-surface border border-soc-border text-soc-text-main"
            />
          </div>
        </div>

        <div className="flex flex-wrap gap-3 pt-1">
          {actionTargets.length > 1 && (
            <button
              type="button"
              disabled={!state.isActionable || actionPending || !allTargetsValid}
              onClick={() => {
                const summaryTargets = actionTargets.map((t) => `${t.actionType} (${t.targetDisplay})`).join(', ');
                setConfirmState({
                  mode: 'approve',
                  isBulkApproval: true,
                  actionType: null,
                  target: `ALL ${actionTargets.length} proposed actions: ${summaryTargets}`
                });
              }}
              className="soc-btn-approve px-3.5 py-2 rounded-lg bg-emerald-700 hover:bg-emerald-800 disabled:opacity-50 disabled:cursor-not-allowed text-white text-xs font-mono font-semibold flex items-center gap-1.5 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[var(--soc-focus)]"
            >
              <CheckCircle2 className="w-4 h-4" />
              Approve All ({actionTargets.length}) Proposed Actions
            </button>
          )}
          {actionTargets.length === 1 && (() => {
            const single = actionTargets[0];
            return (
              <button
                type="button"
                disabled={!state.isActionable || actionPending || single.isAmbiguousOrMissing}
                onClick={() => setConfirmState({
                  mode: 'approve',
                  isBulkApproval: false,
                  actionType: single.actionType,
                  target: single.targetDisplay,
                  targetAgentId: single.targetAgentId,
                  expectedTargetKey: single.targetResource,
                  recommendationId: single.recommendationId
                })}
                className="soc-btn-approve px-3.5 py-2 rounded-lg bg-emerald-700 hover:bg-emerald-800 disabled:opacity-50 disabled:cursor-not-allowed text-white text-xs font-mono font-semibold flex items-center gap-1.5 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[var(--soc-focus)]"
              >
                <CheckCircle2 className="w-4 h-4" />
                Approve {single.actionType}
              </button>
            );
          })()}
          <button
            type="button"
            disabled={!state.isActionable || actionPending}
            onClick={() => setConfirmState({ mode: 'reject' })}
            className="soc-btn-reject px-3.5 py-2 rounded-lg bg-rose-700 hover:bg-rose-800 disabled:opacity-50 disabled:cursor-not-allowed text-white text-xs font-mono font-semibold flex items-center gap-1.5 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[var(--soc-focus)]"
          >
            <XCircle className="w-4 h-4" />
            Reject Decision
          </button>
        </div>
      </div>

      <ConfirmationDialog
        isOpen={Boolean(confirmState)}
        onCancel={() => setConfirmState(null)}
        onConfirm={handleConfirm}
        title={
          confirmState?.mode === 'approve'
            ? (confirmState?.isBulkApproval ? 'Confirm Bulk Governed Approval' : 'Confirm Governed Approval')
            : 'Confirm Governance Rejection'
        }
        description={
          confirmState?.mode === 'approve'
            ? (confirmState?.isBulkApproval
                ? `Approve ${confirmState?.target} for decision ${decisionId} (evidence revision ${evidenceRevision || 'Unavailable'})? Backend revalidation and simulation gates remain enforced.`
                : `Approve ${confirmState?.actionType} targeting ${confirmState?.target}${confirmState?.recommendationId ? ` (recommendation ${confirmState.recommendationId})` : ''} for decision ${decisionId}? Backend revalidation and simulation gates remain enforced.`)
            : `Reject pending governance decision ${decisionId}?`
        }
        confirmLabel={confirmState?.mode === 'approve' ? 'Confirm Approval' : 'Confirm Rejection'}
        isSubmitting={actionPending}
      />
    </div>
  );
}
