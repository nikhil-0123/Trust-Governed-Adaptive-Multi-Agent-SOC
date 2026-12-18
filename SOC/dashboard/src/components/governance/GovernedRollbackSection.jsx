import React, { useState, useMemo } from 'react';
import { RotateCcw, Lock, AlertTriangle } from 'lucide-react';
import { SectionHeader } from '../common/SectionHeader';
import { StatusBadge } from '../common/Badges';
import { ConfirmationDialog } from '../common/ConfirmationDialog';
import { EmptyState } from '../common/EmptyState';
import { evaluateRollbackEligibility } from '../../utils/governanceState';

export function GovernedRollbackSection({
  commands = [],
  rollbackPending,
  rollbackError,
  rollbackNotice,
  onRequestRollback
}) {
  const list = useMemo(() => (Array.isArray(commands) ? commands : []), [commands]);
  const parentCommands = useMemo(() => list.filter((c) => !c.parent_command_id), [list]);

  const [reason, setReason] = useState('');
  const [confirmCmd, setConfirmCmd] = useState(null);

  const handleConfirm = async () => {
    if (!confirmCmd || rollbackPending) return;
    await onRequestRollback(confirmCmd, reason.trim() || 'Analyst-initiated governed rollback');
    setConfirmCmd(null);
    setReason('');
  };

  return (
    <div className="space-y-5">
      <SectionHeader
        title="Governed Response Rollback (POST /api/v1/incidents/{id}/governance/rollback)"
        subtitle="Ownership-verified, pre-action-digest-bound rollback. Submitting a rollback request issues a recovery command; it does not mean rollback has completed."
      />

      {rollbackError && (
        <div className="p-3 rounded-lg bg-rose-500/10 border border-rose-500/40 text-xs text-rose-700 dark:text-rose-300 flex items-start gap-2">
          <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5" />
          <span>{rollbackError}</span>
        </div>
      )}
      {rollbackNotice && (
        <div className="p-3 rounded-lg bg-emerald-500/10 border border-emerald-500/40 text-xs text-emerald-700 dark:text-emerald-300">
          {rollbackNotice}
        </div>
      )}

      {parentCommands.length === 0 ? (
        <EmptyState
          title="No Parent Response Commands"
          description="No parent response commands exist for governed rollback evaluation."
        />
      ) : (
        <div className="space-y-4">
          <div className="p-4 rounded-xl bg-soc-card border border-soc-border text-xs font-mono">
            <label htmlFor="rollback-reason-input" className="block text-[11px] text-soc-text-muted mb-1">
              Rollback Justification (required, min 3 chars)
            </label>
            <input
              id="rollback-reason-input"
              type="text"
              value={reason}
              onChange={(e) => setReason(e.target.value)}
              placeholder="Document operational reason for governed rollback..."
              className="w-full px-3 py-1.5 rounded-lg bg-soc-surface border border-soc-border text-soc-text-main"
            />
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            {parentCommands.map((cmd) => {
              const elig = evaluateRollbackEligibility(cmd);
              return (
                <div key={cmd.command_id} className="p-4 rounded-xl bg-soc-card border border-soc-border space-y-3 text-xs font-mono">
                  <div className="flex items-center justify-between gap-2">
                    <div>
                      <div className="font-bold text-soc-text-main">{cmd.command_type}</div>
                      <div className="text-[11px] text-soc-text-muted">{cmd.command_id}</div>
                    </div>
                    <StatusBadge status={elig.statusCode} />
                  </div>

                  <dl className="space-y-1 text-[11px]">
                    <div className="flex justify-between gap-2">
                      <dt className="text-soc-text-muted">Target Resource (Locked)</dt>
                      <dd className="text-soc-text-main text-right break-all">{elig.targetResource || 'Unavailable'}</dd>
                    </div>
                    <div className="flex justify-between gap-2">
                      <dt className="text-soc-text-muted">Pre-Action Digest</dt>
                      <dd className="text-soc-text-secondary text-right break-all">{elig.preActionDigest || 'Unavailable'}</dd>
                    </div>
                    <div className="flex justify-between gap-2">
                      <dt className="text-soc-text-muted">Expected Recovery Action</dt>
                      <dd className="text-soc-text-main text-right">{elig.recoveryAction || 'IRREVERSIBLE / NONE'}</dd>
                    </div>
                    {cmd.rollback_command_id && (
                      <div className="flex justify-between gap-2">
                        <dt className="text-soc-text-muted">Rollback Command ID</dt>
                        <dd className="text-cyan-600 dark:text-cyan-300 text-right break-all">{cmd.rollback_command_id}</dd>
                      </div>
                    )}
                  </dl>

                  <p className="text-[11px] text-soc-text-secondary font-sans">{elig.reason}</p>

                  <button
                    type="button"
                    disabled={!elig.eligible || rollbackPending || reason.trim().length < 3}
                    onClick={() => setConfirmCmd({ cmd, elig })}
                    className="w-full px-3 py-2 rounded-lg bg-amber-600 hover:bg-amber-500 disabled:opacity-40 disabled:cursor-not-allowed text-white font-semibold flex items-center justify-center gap-1.5"
                  >
                    {elig.eligible ? <RotateCcw className="w-3.5 h-3.5" /> : <Lock className="w-3.5 h-3.5" />}
                    {elig.eligible ? `Request ${elig.recoveryAction}` : elig.statusCode}
                  </button>
                </div>
              );
            })}
          </div>
        </div>
      )}

      <ConfirmationDialog
        isOpen={Boolean(confirmCmd)}
        onCancel={() => setConfirmCmd(null)}
        onConfirm={handleConfirm}
        title="Confirm Governed Rollback Request"
        description={
          confirmCmd
            ? `Issue governed rollback (${confirmCmd.elig.recoveryAction}) for original ${confirmCmd.cmd.command_type} targeting "${confirmCmd.elig.targetResource}"?`
            : ''
        }
        confirmLabel="Confirm Rollback Request"
        isSubmitting={rollbackPending}
      />
    </div>
  );
}
