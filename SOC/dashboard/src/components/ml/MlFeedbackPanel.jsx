import React, { useState, useMemo } from 'react';
import { Lock, ShieldAlert, Send } from 'lucide-react';
import { SectionHeader } from '../common/SectionHeader';
import { UnavailableState } from '../common/UnavailableState';
import { ConfirmationDialog } from '../common/ConfirmationDialog';
import { api, getApiConfig } from '../../api/client';
import { classifyRegistryState } from '../../utils/mlIntelligence';
import { evaluateMlFeedbackEligibility } from '../../utils/mlGovernance';

export function MlFeedbackPanel({
  registryPayload,
  registryError,
  shadowPayload,
  onFeedbackSubmitted,
  onOpenSettings
}) {
  const apiCfg = getApiConfig();
  const registryClass = useMemo(
    () => classifyRegistryState(registryPayload, registryError),
    [registryPayload, registryError]
  );
  const shadowRows = useMemo(
    () => (Array.isArray(shadowPayload?.shadow_scores) ? shadowPayload.shadow_scores : []),
    [shadowPayload]
  );
  const eligibility = useMemo(
    () =>
      evaluateMlFeedbackEligibility({
        registryClass,
        registryPayload,
        hasAdminToken: Boolean(apiCfg.adminToken),
        shadowRows
      }),
    [registryClass, registryPayload, apiCfg.adminToken, shadowRows]
  );

  const [selectedObsId, setSelectedObsId] = useState('');
  const [confirmedLabel, setConfirmedLabel] = useState('0');
  const [analystId, setAnalystId] = useState('');
  const [sourceRef, setSourceRef] = useState('admin_review');
  const [notes, setNotes] = useState('');
  const [isConfirmOpen, setIsConfirmOpen] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [submitError, setSubmitError] = useState(null);
  const [submitResult, setSubmitResult] = useState(null);

  const eligibleRows = useMemo(
    () => shadowRows.filter((r) => r?.detection_event_id && typeof r?.model_score === 'number'),
    [shadowRows]
  );
  const activeRow = eligibleRows.find((r) => r.shadow_id === selectedObsId) || eligibleRows[0] || null;

  const handleConfirmSubmit = async () => {
    if (!activeRow || submitting) return;
    setSubmitting(true);
    setSubmitError(null);
    setSubmitResult(null);
    try {
      const res = await api.submitMlFeedback({
        detection_event_id: activeRow.detection_event_id,
        confirmed_label: Number(confirmedLabel),
        analyst_id: analystId.trim(),
        source_ref: sourceRef.trim(),
        notes: notes.trim() || undefined,
        model_revision: activeRow.model_revision || undefined,
        idempotency_key: `w7f-mlfb-${activeRow.detection_event_id}-${Date.now()}`
      });
      setSubmitResult(res);
      setIsConfirmOpen(false);
      onFeedbackSubmitted?.();
    } catch (err) {
      setSubmitError(err.message || 'ML feedback submission rejected.');
      setIsConfirmOpen(false);
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="space-y-5">
      <SectionHeader
        title="Controlled Admin ML Feedback (POST /api/v1/ml/feedback)"
        subtitle="Admin-authenticated adjudication for eligible scored observations. Controlled-lab and synthetic evidence remain isolated from operational reliability."
      />

      <div className="p-3.5 rounded-xl bg-amber-500/10 border border-amber-500/40 flex items-start gap-2.5 text-xs">
        <ShieldAlert className="w-4 h-4 text-amber-500 shrink-0 mt-0.5" />
        <span className="text-soc-text-secondary">
          <strong className="font-mono text-amber-700 dark:text-amber-300">Shared-Token & Provenance Guard:</strong>{' '}
          Backend derives provenance and principal assurance (`SHARED_TOKEN_PRINCIPAL`). Synthetic, demonstration, and unverified records cannot contribute to operational labels.
        </span>
      </div>

      {!eligibility.eligible ? (
        <UnavailableState
          title="ML Feedback Submission Unavailable"
          statusCode={eligibility.reasonCode}
          reason={eligibility.message}
          actionLabel={eligibility.reasonCode === 'ADMIN_AUTH_REQUIRED' ? 'Open Auth Settings' : undefined}
          onAction={eligibility.reasonCode === 'ADMIN_AUTH_REQUIRED' ? onOpenSettings : undefined}
        />
      ) : (
        <div className="p-5 rounded-xl bg-soc-card border border-soc-border space-y-4 text-xs font-mono">
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            <div>
              <label htmlFor="mlfb-obs-select" className="block text-[11px] text-soc-text-muted mb-1">Scored Observation</label>
              <select
                id="mlfb-obs-select"
                value={activeRow?.shadow_id || ''}
                onChange={(e) => setSelectedObsId(e.target.value)}
                className="w-full px-2.5 py-1.5 rounded-lg bg-soc-surface border border-soc-border text-soc-text-main"
              >
                {eligibleRows.map((r) => (
                  <option key={r.shadow_id} value={r.shadow_id}>
                    {r.detection_event_id} ({r.model_id} v{r.model_version})
                  </option>
                ))}
              </select>
            </div>
            <div>
              <label htmlFor="mlfb-label-select" className="block text-[11px] text-soc-text-muted mb-1">Confirmed Label</label>
              <select
                id="mlfb-label-select"
                value={confirmedLabel}
                onChange={(e) => setConfirmedLabel(e.target.value)}
                className="w-full px-2.5 py-1.5 rounded-lg bg-soc-surface border border-soc-border text-soc-text-main"
              >
                <option value="0">0 — Benign / False Positive</option>
                <option value="1">1 — Confirmed Anomaly / Positive</option>
                <option value="-1">-1 — Inconclusive</option>
              </select>
            </div>
            <div>
              <label htmlFor="mlfb-analyst-input" className="block text-[11px] text-soc-text-muted mb-1">Analyst Identifier</label>
              <input
                id="mlfb-analyst-input"
                type="text"
                value={analystId}
                onChange={(e) => setAnalystId(e.target.value)}
                placeholder="Required (self-asserted; bound to Admin principal)"
                className="w-full px-2.5 py-1.5 rounded-lg bg-soc-surface border border-soc-border text-soc-text-main"
              />
            </div>
            <div>
              <label htmlFor="mlfb-source-input" className="block text-[11px] text-soc-text-muted mb-1">Source Reference</label>
              <input
                id="mlfb-source-input"
                type="text"
                value={sourceRef}
                onChange={(e) => setSourceRef(e.target.value)}
                className="w-full px-2.5 py-1.5 rounded-lg bg-soc-surface border border-soc-border text-soc-text-main"
              />
            </div>
          </div>

          <div>
            <label htmlFor="mlfb-notes-input" className="block text-[11px] text-soc-text-muted mb-1">Adjudication Notes</label>
            <textarea
              id="mlfb-notes-input"
              rows={2}
              value={notes}
              onChange={(e) => setNotes(e.target.value)}
              className="w-full px-2.5 py-1.5 rounded-lg bg-soc-surface border border-soc-border text-soc-text-main"
            />
          </div>

          {submitError && (
            <div className="p-3 rounded-lg bg-rose-500/10 border border-rose-500/40 text-rose-700 dark:text-rose-300">
              {submitError}
            </div>
          )}
          {submitResult && (
            <div className="p-3 rounded-lg bg-emerald-500/10 border border-emerald-500/40 text-emerald-700 dark:text-emerald-300">
              Feedback recorded: {submitResult.feedback_id} ({submitResult.provenance_class})
            </div>
          )}

          <div className="flex items-center justify-between pt-2">
            <span className="text-[11px] text-soc-text-muted flex items-center gap-1.5">
              <Lock className="w-3.5 h-3.5" />
              Single-attempt Admin mutation (no automatic retry)
            </span>
            <button
              type="button"
              disabled={!analystId.trim() || !sourceRef.trim() || submitting}
              onClick={() => setIsConfirmOpen(true)}
              className="px-3.5 py-2 rounded-lg bg-cyan-600 hover:bg-cyan-500 disabled:opacity-50 text-white font-semibold flex items-center gap-1.5"
            >
              <Send className="w-3.5 h-3.5" />
              Submit ML Feedback
            </button>
          </div>
        </div>
      )}

      <ConfirmationDialog
        isOpen={isConfirmOpen}
        onCancel={() => setIsConfirmOpen(false)}
        onConfirm={handleConfirmSubmit}
        title="Confirm Admin ML Feedback Submission"
        description={`Submit label ${confirmedLabel} for detection ${activeRow?.detection_event_id || ''}? Backend will enforce provenance eligibility and shared-token principal limits.`}
        confirmLabel="Confirm Submission"
        isSubmitting={submitting}
      />
    </div>
  );
}
