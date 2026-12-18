import React, { useState, useEffect, useCallback, useRef } from 'react';
import {
  ShieldCheck,
  Terminal,
  RotateCcw,
  History,
  RefreshCw,
  FileCode
} from 'lucide-react';
import { api, subscribeCredentialChange } from '../api/client';
import { PageHeader } from '../components/common/PageHeader';
import { SeverityBadge } from '../components/common/Badges';
import { LoadingSkeleton } from '../components/common/LoadingSkeleton';
import { ErrorState } from '../components/common/ErrorState';
import { EmptyState } from '../components/common/EmptyState';
import { JsonModal } from '../components/common/JsonModal';
import { GovernancePolicyNotice, ResponseSafetyNotice } from '../components/common/ArchitectureNotices';
import { GovernanceDecisionSection } from '../components/governance/GovernanceDecisionSection';
import { ResponseLifecycleSection } from '../components/governance/ResponseLifecycleSection';
import { GovernedRollbackSection } from '../components/governance/GovernedRollbackSection';
import { GovernanceAuditPolicySection } from '../components/governance/GovernanceAuditPolicySection';
import {
  buildGovernanceApprovalPayload,
  buildGovernanceRejectionPayload,
  buildRollbackPayload,
} from '../utils/governanceState';

const GOVERNANCE_SECTIONS = [
  { id: 'decisions', label: 'Overview & Decisions', icon: ShieldCheck },
  { id: 'lifecycle', label: 'Response & Verification', icon: Terminal },
  { id: 'rollback', label: 'Governed Rollback', icon: RotateCcw },
  { id: 'audit-policy', label: 'Audit & Policy', icon: History }
];

export function GovernancePage({
  incidents = [],
  selectedIncidentId,
  onSelectIncident,
  onOpenSettings,
  onRefresh,
  onNavigate
}) {
  const safeIncidents = Array.isArray(incidents) ? incidents : [];
  const activeIncident =
    safeIncidents.find((i) => i?.incident_id === selectedIncidentId) || safeIncidents[0] || null;

  const [activeSection, setActiveSection] = useState('decisions');
  const [assessment, setAssessment] = useState(null);
  const [decision, setDecision] = useState(null);
  const [history, setHistory] = useState(null);
  const [governanceStatus, setGovernanceStatus] = useState(null);
  const [governancePolicy, setGovernancePolicy] = useState(null);
  const [policyError, setPolicyError] = useState(null);

  const [isLoading, setIsLoading] = useState(false);
  const [error, setError] = useState(null);
  const [actionPending, setActionPending] = useState(false);
  const [actionError, setActionError] = useState(null);
  const [actionNotice, setActionNotice] = useState(null);

  const [rollbackPending, setRollbackPending] = useState(false);
  const [rollbackError, setRollbackError] = useState(null);
  const [rollbackNotice, setRollbackNotice] = useState(null);

  const [overrideStatus, setOverrideStatus] = useState(null);
  const [activeJson, setActiveJson] = useState(null);

  const abortRef = useRef(null);
  const requestEpochRef = useRef(0);

  const loadGovernanceData = useCallback(async (incidentId) => {
    if (!incidentId) return;
    if (abortRef.current) abortRef.current.abort();
    const controller = new AbortController();
    abortRef.current = controller;
    const reqEpoch = ++requestEpochRef.current;

    setIsLoading(true);
    setError(null);
    setPolicyError(null);

    try {
      const [assRes, decRes, histRes, govRes, polRes] = await Promise.allSettled([
        api.getIncidentAssessment(incidentId, { signal: controller.signal }),
        api.getIncidentDecision(incidentId, { signal: controller.signal }),
        api.getIncidentHistory(incidentId, { signal: controller.signal }),
        api.getIncidentGovernance(incidentId, { signal: controller.signal }),
        api.getGovernancePolicy({ signal: controller.signal })
      ]);

      if (controller.signal.aborted || reqEpoch !== requestEpochRef.current) return;

      setAssessment(assRes.status === 'fulfilled' ? assRes.value : null);
      setDecision(decRes.status === 'fulfilled' ? decRes.value : null);
      setHistory(histRes.status === 'fulfilled' ? histRes.value : null);

      if (govRes.status === 'fulfilled') {
        setGovernanceStatus(govRes.value);
      } else {
        setGovernanceStatus(null);
        if (govRes.reason?.status && govRes.reason.status !== 404) {
          setError(govRes.reason.message || 'Failed to load governance state.');
        }
      }

      if (polRes.status === 'fulfilled') {
        setGovernancePolicy(polRes.value);
      } else {
        setGovernancePolicy(null);
        setPolicyError(polRes.reason?.message || 'Policy endpoint unavailable.');
      }
    } catch (err) {
      if (err?.name === 'AbortError') return;
      setError(err.message || 'Failed to fetch governance data.');
    } finally {
      if (!controller.signal.aborted && reqEpoch === requestEpochRef.current) {
        setIsLoading(false);
      }
    }
  }, []);

  useEffect(() => {
    const unsubscribe = subscribeCredentialChange(() => {
      requestEpochRef.current += 1;
      if (abortRef.current) abortRef.current.abort();
      setAssessment(null);
      setDecision(null);
      setHistory(null);
      setGovernanceStatus(null);
      setGovernancePolicy(null);
      setActionError(null);
      setActionNotice(null);
      setRollbackError(null);
      setRollbackNotice(null);
      setError(null);
    });
    return unsubscribe;
  }, []);

  useEffect(() => {
    if (!activeIncident?.incident_id) return;
    const timer = setTimeout(() => {
      loadGovernanceData(activeIncident.incident_id);
    }, 0);
    return () => {
      clearTimeout(timer);
      if (abortRef.current) abortRef.current.abort();
    };
  }, [activeIncident?.incident_id, loadGovernanceData]);

  const handleApprove = async ({
    actionType,
    isBulkApproval = false,
    analystName,
    reason,
    recommendationId,
    targetAgentId,
    expectedTargetKey,
  }) => {
    if (!activeIncident?.incident_id || actionPending) return;
    setActionPending(true);
    setActionError(null);
    setActionNotice(null);
    try {
      const payload = buildGovernanceApprovalPayload({
        decisionId: governanceStatus?.decision_id || decision?.decision_id,
        action: actionType || null,
        isBulkApproval,
        analystName,
        reason: reason || 'Analyst approved governed action',
        assessmentId: assessment?.assessment_id || null,
        analysisId: activeIncident?.latest_analysis_id || null,
        evidenceRevision: governanceStatus?.evidence_revision || null,
        policyVersion: governanceStatus?.policy_version || null,
        configVersion: governanceStatus?.config_version || null,
        recommendationId: recommendationId || null,
        targetAgentId: targetAgentId || null,
        expectedTargetKey: expectedTargetKey || null,
      });
      const res = await api.approveGovernanceMitigation(activeIncident.incident_id, payload);
      setActionNotice(res?.message || 'Approval recorded; refreshing authoritative governance state.');
      await loadGovernanceData(activeIncident.incident_id);
      onRefresh?.();
    } catch (err) {
      setActionError(
        err?.status === 409
          ? `Conflict / Stale Decision (409): ${err.message}. Refreshing authoritative state.`
          : err?.message || 'Approval request failed.'
      );
      if (err?.status === 409) {
        await loadGovernanceData(activeIncident.incident_id);
      }
    } finally {
      setActionPending(false);
    }
  };

  const handleReject = async ({ analystName, reason }) => {
    if (!activeIncident?.incident_id || actionPending) return;
    setActionPending(true);
    setActionError(null);
    setActionNotice(null);
    try {
      const payload = buildGovernanceRejectionPayload({
        decisionId: governanceStatus?.decision_id || decision?.decision_id,
        analystName,
        reason,
        assessmentId: assessment?.assessment_id || null,
        analysisId: activeIncident?.latest_analysis_id || null,
        evidenceRevision: governanceStatus?.evidence_revision || null,
        policyVersion: governanceStatus?.policy_version || null,
        configVersion: governanceStatus?.config_version || null,
      });
      const res = await api.rejectGovernanceMitigation(activeIncident.incident_id, payload);
      setActionNotice(res?.message || 'Rejection recorded; refreshing authoritative governance state.');
      await loadGovernanceData(activeIncident.incident_id);
      onRefresh?.();
    } catch (err) {
      setActionError(
        err?.status === 409
          ? `Conflict / Stale Decision (409): ${err.message}. Refreshing authoritative state.`
          : err?.message || 'Rejection request failed.'
      );
      if (err?.status === 409) {
        await loadGovernanceData(activeIncident.incident_id);
      }
    } finally {
      setActionPending(false);
    }
  };

  const handleRequestRollback = async (cmd, reasonText) => {
    if (!activeIncident?.incident_id || rollbackPending) return;
    setRollbackPending(true);
    setRollbackError(null);
    setRollbackNotice(null);
    try {
      const payload = buildRollbackPayload(cmd, reasonText, 'soc_analyst');
      const res = await api.requestGovernedRollback(activeIncident.incident_id, payload);
      setRollbackNotice(
        `Rollback requested (${res?.rollback_command_id || 'issued'}). Recovery execution remains pending endpoint verification.`
      );
      await loadGovernanceData(activeIncident.incident_id);
      onRefresh?.();
    } catch (err) {
      setRollbackError(err?.message || 'Governed rollback request rejected.');
    } finally {
      setRollbackPending(false);
    }
  };

  const handleTestOverride501 = async () => {
    if (!activeIncident?.incident_id) return;
    setOverrideStatus(null);
    try {
      await api.submitOverrideAttempt(
        activeIncident.incident_id,
        'FORCE_APPROVE',
        'Analyst architectural constraint test'
      );
      setOverrideStatus('Unexpected override response.');
    } catch (err) {
      setOverrideStatus(
        err?.status === 501
          ? `Confirmed HTTP 501 Not Implemented: ${err.message}`
          : `Override rejected (${err?.status || 'ERR'}): ${err.message}`
      );
    }
  };

  if (!activeIncident) {
    return (
      <div className="space-y-6">
        <PageHeader
          title="Trust, Governance & Response Control"
          subtitle="Human-in-the-loop approvals, W4 response command lifecycle, execution verification, and governed rollback."
        />
        <GovernancePolicyNotice />
        <ResponseSafetyNotice />
        <EmptyState
          title="No Incident Selected"
          description="Select an incident to inspect governance decisions, response commands, verification, and rollback eligibility."
        />
      </div>
    );
  }

  const dispatchedCommands = Array.isArray(governanceStatus?.dispatched_commands)
    ? governanceStatus.dispatched_commands
    : [];
  const historicalDecisions = Array.isArray(history?.historical_decisions)
    ? history.historical_decisions
    : [];

  return (
    <div className="space-y-6">
      <PageHeader
        title="Trust, Governance & Response Control"
        subtitle="Human-in-the-loop approvals, W4 response command lifecycle, execution verification, and governed rollback."
        actions={
          <div className="flex flex-wrap items-center gap-2">
            <label htmlFor="governance-case-select" className="text-xs font-mono text-soc-text-muted">Case:</label>
            <select
              id="governance-case-select"
              value={activeIncident.incident_id}
              onChange={(e) => onSelectIncident(e.target.value)}
              className="px-3 py-1.5 text-xs bg-soc-surface border border-soc-border rounded-lg text-soc-text-main font-mono"
            >
              {safeIncidents.map((inc) => (
                <option key={inc.incident_id} value={inc.incident_id}>
                  {inc.incident_id} ({inc.max_severity})
                </option>
              ))}
            </select>
            <SeverityBadge severity={activeIncident.max_severity} />
            <button
              type="button"
              onClick={() => loadGovernanceData(activeIncident.incident_id)}
              disabled={isLoading}
              aria-label="Refresh governance data"
              className="px-3 py-1.5 rounded-lg bg-soc-surface hover:bg-soc-panel text-xs font-mono text-soc-text-main border border-soc-border flex items-center gap-1.5"
            >
              <RefreshCw className={`w-3.5 h-3.5 text-cyan-500 ${isLoading ? 'animate-spin motion-reduce:animate-none' : ''}`} />
              Refresh
            </button>
            {governanceStatus && (
              <button
                type="button"
                onClick={() => setActiveJson({ title: `Governance Status: ${activeIncident.incident_id}`, data: governanceStatus })}
                className="px-3 py-1.5 rounded-lg bg-soc-surface hover:bg-soc-panel text-xs font-mono text-soc-text-main border border-soc-border flex items-center gap-1.5"
              >
                <FileCode className="w-3.5 h-3.5 text-cyan-500" />
                Raw JSON
              </button>
            )}
          </div>
        }
      />

      <GovernancePolicyNotice />
      <ResponseSafetyNotice />

      {/* Section Tabs */}
      <div
        role="tablist"
        aria-label="Governance Workspace Sections"
        className="flex flex-wrap gap-2 p-1.5 rounded-xl bg-soc-card border border-soc-border"
      >
        {GOVERNANCE_SECTIONS.map((sec) => {
          const Icon = sec.icon;
          const isActive = activeSection === sec.id;
          return (
            <button
              key={sec.id}
              role="tab"
              type="button"
              aria-selected={isActive}
              onClick={() => setActiveSection(sec.id)}
              className={`px-3.5 py-2 rounded-lg text-xs font-mono font-semibold flex items-center gap-2 transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[var(--soc-focus)] ${
                isActive
                  ? 'soc-btn-primary bg-cyan-700 hover:bg-cyan-800 text-white'
                  : 'text-soc-text-secondary hover:text-soc-text-main hover:bg-soc-panel'
              }`}
            >
              <Icon className="w-4 h-4 shrink-0" />
              <span>{sec.label}</span>
            </button>
          );
        })}
      </div>

      {isLoading ? (
        <LoadingSkeleton count={3} type="card" />
      ) : error ? (
        <ErrorState
          error={error}
          onRetry={() => loadGovernanceData(activeIncident.incident_id)}
          onOpenSettings={onOpenSettings}
          title="Governance State Error"
        />
      ) : (
        <div role="tabpanel">
          {activeSection === 'decisions' && (
            <GovernanceDecisionSection
              activeIncident={activeIncident}
              assessment={assessment}
              decision={decision}
              governanceStatus={governanceStatus}
              actionPending={actionPending}
              actionError={actionError}
              actionNotice={actionNotice}
              onApprove={handleApprove}
              onReject={handleReject}
            />
          )}

          {activeSection === 'lifecycle' && (
            <ResponseLifecycleSection
              commands={dispatchedCommands}
              onInspectJson={setActiveJson}
            />
          )}

          {activeSection === 'rollback' && (
            <GovernedRollbackSection
              commands={dispatchedCommands}
              rollbackPending={rollbackPending}
              rollbackError={rollbackError}
              rollbackNotice={rollbackNotice}
              onRequestRollback={handleRequestRollback}
            />
          )}

          {activeSection === 'audit-policy' && (
            <GovernanceAuditPolicySection
              historicalDecisions={historicalDecisions}
              dispatchedCommands={dispatchedCommands}
              governancePolicy={governancePolicy}
              policyError={policyError}
              overrideStatus={overrideStatus}
              onTestOverride501={handleTestOverride501}
              onNavigateInvestigation={() => onNavigate?.('investigation', activeIncident.incident_id)}
            />
          )}
        </div>
      )}

      <JsonModal
        isOpen={Boolean(activeJson)}
        onClose={() => setActiveJson(null)}
        title={activeJson?.title || 'Governance JSON'}
        data={activeJson?.data}
      />
    </div>
  );
}
