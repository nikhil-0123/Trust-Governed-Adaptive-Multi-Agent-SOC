import React, { useState, useMemo } from 'react';
import { Terminal, ShieldCheck, AlertTriangle } from 'lucide-react';
import { SectionHeader } from '../common/SectionHeader';
import { DataTable } from '../common/DataTable';
import { StatusBadge } from '../common/Badges';
import { Timestamp } from '../common/Timestamp';
import { EmptyState } from '../common/EmptyState';
import {
  classifyCommandLifecycleStage,
  classifyVerificationState,
  summarizeCommandLifecycle
} from '../../utils/governanceState';

export function ResponseLifecycleSection({ commands = [], onInspectJson }) {
  const list = useMemo(() => (Array.isArray(commands) ? commands : []), [commands]);
  const [selectedCmdId, setSelectedCmdId] = useState(null);

  const selectedCmd = useMemo(
    () => list.find((c) => c.command_id === selectedCmdId) || list[0] || null,
    [list, selectedCmdId]
  );

  const summary = useMemo(() => summarizeCommandLifecycle(list), [list]);
  const selectedStage = selectedCmd ? classifyCommandLifecycleStage(selectedCmd) : null;
  const selectedVerification = selectedCmd ? classifyVerificationState(selectedCmd) : null;

  const columns = [
    {
      key: 'command_id',
      label: 'Command',
      render: (row) => (
        <div className="font-mono text-xs">
          <div className="font-semibold text-soc-text-main">{row.command_type}</div>
          <div className="text-[11px] text-soc-text-muted">{String(row.command_id || '').slice(0, 14)}</div>
        </div>
      )
    },
    {
      key: 'agent_id',
      label: 'Target Agent',
      render: (row) => <span className="font-mono text-xs text-soc-text-secondary">{row.agent_id}</span>
    },
    {
      key: 'status',
      label: 'Lifecycle Stage',
      render: (row) => {
        const st = classifyCommandLifecycleStage(row);
        return (
          <div className="space-y-0.5">
            <StatusBadge status={row.status} />
            <div className="text-[10px] font-mono text-soc-text-muted">{st.label}</div>
          </div>
        );
      }
    },
    {
      key: 'verification_status',
      label: 'Verification (w4_verification_v1)',
      render: (row) => {
        const ver = classifyVerificationState(row);
        return <StatusBadge status={ver.status} />;
      }
    },
    {
      key: 'simulation_only',
      label: 'Mode',
      render: (row) => (
        <span className="font-mono text-[11px] text-soc-text-secondary">
          {row.simulation_only ? 'SIMULATED' : (row.execution_mode || 'Unavailable')}
        </span>
      )
    }
  ];

  return (
    <div className="space-y-6">
      <SectionHeader
        title="Response Command Lifecycle & Execution Verification"
        subtitle={`Total commands: ${summary.total} (Simulated: ${summary.simulated}, Executed: ${summary.executed}, Unknown Outcome: ${summary.outcomeUnknown}, Verification Failed: ${summary.verificationFailed})`}
      />

      {list.length === 0 ? (
        <EmptyState
          title="No Response Commands Dispatched"
          description="No W4 response commands have been issued for this incident."
        />
      ) : (
        <div className="grid grid-cols-1 xl:grid-cols-3 gap-5">
          <div className="xl:col-span-2">
            <DataTable
              columns={columns}
              rows={list}
              keyField="command_id"
              selectedRowKey={selectedCmd?.command_id}
              onRowClick={(r) => setSelectedCmdId(r.command_id)}
              emptyMessage="No commands."
            />
          </div>

          <div className="p-5 rounded-xl bg-soc-card border border-soc-border space-y-4 text-xs font-mono">
            <div className="flex items-center justify-between pb-2 border-b border-soc-border">
              <span className="font-semibold text-soc-text-main flex items-center gap-1.5">
                <Terminal className="w-4 h-4 text-cyan-500" />
                Command & Verification Detail
              </span>
              {selectedCmd && <StatusBadge status={selectedCmd.status} />}
            </div>

            {selectedCmd && (
              <div className="space-y-4">
                <dl className="space-y-2">
                  <div className="flex justify-between gap-2">
                    <dt className="text-soc-text-muted">Command ID</dt>
                    <dd className="text-soc-text-main text-right break-all">{selectedCmd.command_id}</dd>
                  </div>
                  <div className="flex justify-between gap-2">
                    <dt className="text-soc-text-muted">Parent Incident</dt>
                    <dd className="text-soc-text-secondary text-right">{selectedCmd.incident_id || 'Unavailable'}</dd>
                  </div>
                  <div className="flex justify-between gap-2">
                    <dt className="text-soc-text-muted">Lifecycle Stage</dt>
                    <dd className="text-soc-text-main text-right">{selectedStage?.label}</dd>
                  </div>
                  <div className="flex justify-between gap-2">
                    <dt className="text-soc-text-muted">Fingerprint</dt>
                    <dd className="text-soc-text-secondary text-right break-all">{selectedCmd.action_fingerprint || 'Unavailable'}</dd>
                  </div>
                  <div className="flex justify-between gap-2">
                    <dt className="text-soc-text-muted">Issued / Expires</dt>
                    <dd className="text-right">
                      <Timestamp value={selectedCmd.created_at} /> / <Timestamp value={selectedCmd.expires_at} />
                    </dd>
                  </div>
                </dl>

                {/* w4_verification_v1 */}
                <div className="p-3.5 rounded-lg bg-soc-panel border border-soc-border space-y-2">
                  <div className="flex items-center justify-between">
                    <span className="font-semibold text-soc-text-main flex items-center gap-1.5">
                      <ShieldCheck className="w-3.5 h-3.5 text-cyan-500" />
                      w4_verification_v1
                    </span>
                    <StatusBadge status={selectedVerification?.status} />
                  </div>
                  <div className="text-[11px] text-soc-text-secondary">
                    Expected: {selectedVerification?.expectedOutcome || 'Unavailable'}
                  </div>
                  <div className="text-[11px] text-soc-text-secondary">
                    Observed: {selectedVerification?.observedOutcome || 'Unavailable'}
                  </div>
                  {selectedVerification?.reason && (
                    <div className="text-[11px] text-amber-700 dark:text-amber-300">
                      Detail: {selectedVerification.reason}
                    </div>
                  )}
                  <div className="text-[10px] text-soc-text-muted flex items-start gap-1.5 pt-1 border-t border-soc-border">
                    <AlertTriangle className="w-3 h-3 text-amber-500 shrink-0 mt-0.5" />
                    <span>
                      {selectedVerification?.isSimulated
                        ? 'Simulated action: no physical host/firewall containment occurred.'
                        : 'Endpoint-reported verification is not independent external proof.'}
                    </span>
                  </div>
                </div>

                {onInspectJson && (
                  <button
                    type="button"
                    onClick={() => onInspectJson({ title: `Command ${selectedCmd.command_id}`, data: selectedCmd })}
                    className="w-full px-3 py-1.5 rounded-lg bg-soc-surface hover:bg-soc-panel border border-soc-border text-soc-text-main"
                  >
                    Inspect Raw Command JSON
                  </button>
                )}
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
