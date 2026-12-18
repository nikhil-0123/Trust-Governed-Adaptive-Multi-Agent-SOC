import React, { useState, useMemo } from 'react';
import { Lock, AlertTriangle } from 'lucide-react';
import { SectionHeader } from '../common/SectionHeader';
import { FilterBar } from '../common/FilterBar';
import { DataTable } from '../common/DataTable';
import { StatusBadge } from '../common/Badges';
import { Timestamp } from '../common/Timestamp';
import { UnavailableState } from '../common/UnavailableState';
import { filterGovernanceAuditHistory, formatPolicyThresholdsSummary } from '../../utils/governanceState';

export function GovernanceAuditPolicySection({
  historicalDecisions = [],
  dispatchedCommands = [],
  governancePolicy,
  policyError,
  overrideStatus,
  onTestOverride501,
  onNavigateInvestigation
}) {
  const [incidentFilter, setIncidentFilter] = useState('');
  const [decisionStatus, setDecisionStatus] = useState('ALL');
  const [commandStatus, setCommandStatus] = useState('ALL');
  const [actionType, setActionType] = useState('ALL');

  const { filteredDecisions, filteredCommands } = useMemo(
    () =>
      filterGovernanceAuditHistory({
        historicalDecisions,
        dispatchedCommands,
        filters: { incidentId: incidentFilter, decisionStatus, commandStatus, actionType }
      }),
    [historicalDecisions, dispatchedCommands, incidentFilter, decisionStatus, commandStatus, actionType]
  );

  const policySummary = useMemo(() => formatPolicyThresholdsSummary(governancePolicy), [governancePolicy]);

  const decisionColumns = [
    { key: 'created_at', label: 'Created', render: (r) => <Timestamp value={r.created_at} /> },
    { key: 'decision_id', label: 'Decision ID', render: (r) => <span className="font-mono text-xs">{String(r.decision_id || '').slice(0, 14)}</span> },
    { key: 'decision', label: 'Decision', render: (r) => <StatusBadge status={r.decision} /> },
    { key: 'reason', label: 'Reason', render: (r) => <span className="text-xs text-soc-text-secondary">{r.reason || 'Unavailable'}</span> }
  ];

  const commandColumns = [
    { key: 'created_at', label: 'Issued', render: (r) => <Timestamp value={r.created_at} /> },
    { key: 'command_type', label: 'Action', render: (r) => <span className="font-mono text-xs font-semibold">{r.command_type}</span> },
    { key: 'status', label: 'Status', render: (r) => <StatusBadge status={r.status} /> },
    { key: 'rollback_status', label: 'Rollback', render: (r) => <StatusBadge status={r.rollback_status || 'NONE'} /> }
  ];

  return (
    <div className="space-y-6">
      {/* Governance Policy & Safety Posture */}
      <div className="p-5 rounded-xl bg-soc-card border border-soc-border space-y-4">
        <SectionHeader
          title="Authoritative Governance Policy & Safety Posture"
          subtitle="Policy is immutable from the dashboard. Real endpoint containment remains disabled; policy overrides return HTTP 501."
        />

        {policyError ? (
          <UnavailableState title="Governance Policy Unavailable" statusCode="POLICY_UNAVAILABLE" reason={policyError} />
        ) : !policySummary ? (
          <UnavailableState title="Governance Policy Unavailable" statusCode="POLICY_UNAVAILABLE" reason="Policy payload unavailable." />
        ) : (
          <dl className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3 text-xs font-mono">
            <div className="p-3 rounded-lg bg-soc-panel border border-soc-border">
              <dt className="text-soc-text-muted">Policy / Config Version</dt>
              <dd className="text-soc-text-main mt-0.5">{policySummary.policyVersion} / {policySummary.configVersion}</dd>
            </div>
            <div className="p-3 rounded-lg bg-soc-panel border border-soc-border">
              <dt className="text-soc-text-muted">Environment</dt>
              <dd className="text-soc-text-main mt-0.5">{policySummary.environment}</dd>
            </div>
            <div className="p-3 rounded-lg bg-soc-panel border border-soc-border">
              <dt className="text-soc-text-muted">Autonomous Allowlist</dt>
              <dd className="text-soc-text-main mt-0.5">{policySummary.allowlist.length > 0 ? policySummary.allowlist.join(', ') : 'Empty (Human Approval Required)'}</dd>
            </div>
            <div className="p-3 rounded-lg bg-soc-panel border border-soc-border">
              <dt className="text-soc-text-muted">Auto-Approve Thresholds</dt>
              <dd className="text-soc-text-main mt-0.5">
                T&gt;={policySummary.autoApproveMinTrust || 'N/A'} | R&lt;={policySummary.autoApproveMaxRisk || 'N/A'}
              </dd>
            </div>
          </dl>
        )}

        <div className="flex flex-wrap items-center justify-between gap-3 pt-2 border-t border-soc-border text-xs">
          <span className="text-soc-text-muted flex items-center gap-1.5">
            <Lock className="w-3.5 h-3.5 text-amber-500" />
            No frontend toggle exists to enable real containment or bypass governance.
          </span>
          <button
            type="button"
            onClick={onTestOverride501}
            className="px-3 py-1.5 rounded-lg bg-soc-surface hover:bg-soc-panel border border-soc-border font-mono text-soc-text-main"
          >
            Verify 501 Override Boundary
          </button>
        </div>

        {overrideStatus && (
          <div className="p-3 rounded-lg bg-amber-500/10 border border-amber-500/40 text-xs font-mono text-amber-700 dark:text-amber-300">
            {overrideStatus}
          </div>
        )}
      </div>

      {/* Bounded Audit History */}
      <div className="p-5 rounded-xl bg-soc-card border border-soc-border space-y-4">
        <SectionHeader
          title="Bounded Governance & Command Audit History"
          subtitle="Displays records returned by /api/v1/incidents/{id}/history and /governance for the selected incident; not a complete global audit log."
          actions={
            onNavigateInvestigation && (
              <button
                type="button"
                onClick={onNavigateInvestigation}
                className="px-3 py-1.5 rounded-lg bg-soc-surface hover:bg-soc-panel border border-soc-border text-xs font-mono text-soc-text-main"
              >
                Open Incident Investigation
              </button>
            )
          }
        />

        <div className="p-3 rounded-lg bg-soc-panel border border-soc-border text-[11px] text-soc-text-muted flex items-center gap-2">
          <AlertTriangle className="w-3.5 h-3.5 text-amber-500 shrink-0" />
          <span>Bounded per-incident window. Missing historical rows must not be interpreted as zero activity.</span>
        </div>

        <FilterBar
          searchValue={incidentFilter}
          onSearchChange={setIncidentFilter}
          searchPlaceholder="Filter by incident ID..."
          filters={[
            {
              id: 'audit-dec-filter',
              label: 'Decision',
              value: decisionStatus,
              onChange: setDecisionStatus,
              options: [
                { value: 'ALL', label: 'All Decisions' },
                { value: 'HUMAN_APPROVAL', label: 'HUMAN_APPROVAL' },
                { value: 'HOLD', label: 'HOLD' },
                { value: 'REJECT', label: 'REJECT' },
                { value: 'AUTO_APPROVE', label: 'AUTO_APPROVE' }
              ]
            },
            {
              id: 'audit-cmd-filter',
              label: 'Command',
              value: commandStatus,
              onChange: setCommandStatus,
              options: [
                { value: 'ALL', label: 'All Commands' },
                { value: 'SIMULATED', label: 'SIMULATED' },
                { value: 'EXECUTED', label: 'EXECUTED' },
                { value: 'OUTCOME_UNKNOWN', label: 'OUTCOME_UNKNOWN' },
                { value: 'EXPIRED', label: 'EXPIRED' }
              ]
            },
            {
              id: 'audit-action-filter',
              label: 'Action',
              value: actionType,
              onChange: setActionType,
              options: [
                { value: 'ALL', label: 'All Actions' },
                { value: 'BLOCK_SOURCE', label: 'BLOCK_SOURCE' },
                { value: 'ISOLATE_HOST', label: 'ISOLATE_HOST' },
                { value: 'DISABLE_ACCOUNT', label: 'DISABLE_ACCOUNT' },
                { value: 'KILL_PROCESS', label: 'KILL_PROCESS' }
              ]
            }
          ]}
          onReset={() => {
            setIncidentFilter('');
            setDecisionStatus('ALL');
            setCommandStatus('ALL');
            setActionType('ALL');
          }}
        />

        <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
          <DataTable columns={decisionColumns} rows={filteredDecisions} keyField="decision_id" emptyMessage="No decision history records." />
          <DataTable columns={commandColumns} rows={filteredCommands} keyField="command_id" emptyMessage="No command history records." />
        </div>
      </div>
    </div>
  );
}
