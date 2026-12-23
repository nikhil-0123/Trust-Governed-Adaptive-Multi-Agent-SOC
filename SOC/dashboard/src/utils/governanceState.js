// Pure helpers for truthful governance, command lifecycle, and defensive telemetry formatting.
import { formatUtcTimestamp, parseUtcTimestamp, isTimestampExpired } from './timestamps.js';

export const IRREVERSIBLE_RESPONSE_ACTIONS = Object.freeze(['KILL_PROCESS']);

export const ROLLBACK_ACTION_MAP = Object.freeze({
  BLOCK_SOURCE: 'UNBLOCK_SOURCE',
  BLOCK_SOURCE_IP: 'UNBLOCK_SOURCE',
  ISOLATE_HOST: 'RESTORE_HOST',
  DISABLE_ACCOUNT: 'ENABLE_ACCOUNT',
});

export function formatSafeDate(value) {
  return formatUtcTimestamp(value);
}

export function formatSafeTime(value) {
  if (value === null || value === undefined || value === '') return 'Unavailable';
  const parsed = parseUtcTimestamp(value);
  if (!parsed) return 'Invalid timestamp';
  const pad = (n) => String(n).padStart(2, '0');
  return `${pad(parsed.getUTCHours())}:${pad(parsed.getUTCMinutes())}:${pad(parsed.getUTCSeconds())} UTC`;
}

export function formatScorePercent(score) {
  if (typeof score !== 'number' || Number.isNaN(score) || !Number.isFinite(score)) {
    return null;
  }
  const clamped = Math.min(Math.max(score, 0), 1);
  return `${(clamped * 100).toFixed(1)}%`;
}

export function isAutoApprovedPolicy(incidentOrGov) {
  if (!incidentOrGov || typeof incidentOrGov !== 'object') return false;
  const decision = String(
    incidentOrGov.governance_decision || incidentOrGov.decision || ''
  ).toUpperCase();
  const approvalStatus = String(incidentOrGov.approval_status || '').toUpperCase();
  return decision === 'AUTO_APPROVE' || approvalStatus === 'AUTO_APPROVED';
}

export function summarizeCommandLifecycle(commands = []) {
  const list = Array.isArray(commands) ? commands : [];
  const counts = {
    total: list.length,
    pending: 0,
    sent: 0,
    acked: 0,
    executing: 0,
    executed: 0,
    simulated: 0,
    failed: 0,
    rejected: 0,
    expired: 0,
    revoked: 0,
    cancelled: 0,
    outcomeUnknown: 0,
    verificationFailed: 0,
    partialSuccess: 0,
    rolledBack: 0,
    rollbackPending: 0,
    rollbackFailed: 0,
    other: 0,
  };

  for (const cmd of list) {
    const status = String(cmd?.status || '').toUpperCase();
    const rbStatus = String(cmd?.rollback_status || '').toUpperCase();
    if (status === 'PENDING') counts.pending += 1;
    else if (status === 'SENT') counts.sent += 1;
    else if (status === 'ACKED') counts.acked += 1;
    else if (status === 'EXECUTING') counts.executing += 1;
    else if (status === 'EXECUTED') counts.executed += 1;
    else if (status === 'SIMULATED') counts.simulated += 1;
    else if (status === 'FAILED') counts.failed += 1;
    else if (status === 'REJECTED') counts.rejected += 1;
    else if (status === 'EXPIRED') counts.expired += 1;
    else if (status === 'REVOKED') counts.revoked += 1;
    else if (status === 'CANCELLED') counts.cancelled += 1;
    else if (status === 'OUTCOME_UNKNOWN') counts.outcomeUnknown += 1;
    else if (status === 'VERIFICATION_FAILED') counts.verificationFailed += 1;
    else if (status === 'PARTIAL_SUCCESS') counts.partialSuccess += 1;
    else counts.other += 1;

    if (rbStatus === 'ROLLED_BACK') counts.rolledBack += 1;
    else if (rbStatus === 'ROLLBACK_PENDING' || rbStatus === 'ROLLBACK_AUTHORIZED' || rbStatus === 'ROLLBACK_EXECUTING') counts.rollbackPending += 1;
    else if (rbStatus === 'ROLLBACK_FAILED' || rbStatus === 'ROLLBACK_OUTCOME_UNKNOWN' || rbStatus === 'ROLLBACK_PARTIAL') counts.rollbackFailed += 1;
  }

  return counts;
}

export function formatPolicyThresholdsSummary(policy) {
  if (!policy || typeof policy !== 'object') return null;
  const minTrust = formatScorePercent(policy.trust_policy?.auto_approve_min_trust);
  const maxRisk = formatScorePercent(policy.risk_policy?.auto_approve_max_risk);
  const minConf = formatScorePercent(policy.confidence_threshold?.auto_approve_min_confidence);
  const rejectMaxTrust = formatScorePercent(policy.trust_policy?.global_reject_max_trust_threshold);
  const rejectMinRisk = formatScorePercent(policy.risk_policy?.global_reject_min_risk_threshold);

  return {
    autoApproveMinTrust: minTrust,
    autoApproveMaxRisk: maxRisk,
    autoApproveMinConfidence: minConf,
    globalRejectMaxTrust: rejectMaxTrust,
    globalRejectMinRisk: rejectMinRisk,
    severityPolicy: policy.severity_policy || {},
    verificationPolicy: policy.verification_policy || {},
    mitreRestrictions: policy.mitre_restrictions || {},
    allowlist: Array.isArray(policy.autonomous_action_allowlist) ? policy.autonomous_action_allowlist : [],
    policyVersion: policy.policy_version || 'Unavailable',
    configVersion: policy.config_version || 'Unavailable',
    environment: policy.environment || 'Unavailable',
    source: policy.source || 'Unavailable',
  };
}

export function classifyDecisionState(governanceStatus, decisionRecord = null) {
  if (!governanceStatus && !decisionRecord) {
    return {
      decision: 'UNAVAILABLE',
      approvalStatus: 'UNAVAILABLE',
      isExpired: false,
      isSuperseded: false,
      isActionable: false,
      hasDecisionId: false,
    };
  }
  const decision = String(
    decisionRecord?.decision || governanceStatus?.decision || 'UNAVAILABLE'
  ).toUpperCase();
  const approvalStatus = String(governanceStatus?.approval_status || 'NOT_REQUIRED').toUpperCase();
  const expiresAt = governanceStatus?.expires_at || decisionRecord?.expires_at || null;
  const expiredByTime = isTimestampExpired(expiresAt);
  const isExpired = approvalStatus === 'EXPIRED' || (approvalStatus === 'PENDING' && expiredByTime);
  const isSuperseded = approvalStatus === 'SUPERSEDED';
  const hasDecisionId = Boolean(governanceStatus?.decision_id || decisionRecord?.decision_id);
  const isActionable = Boolean(
    hasDecisionId &&
    approvalStatus === 'PENDING' &&
    !isExpired &&
    !isSuperseded &&
    decision !== 'REJECT' &&
    decision !== 'HOLD'
  );

  return {
    decision,
    approvalStatus: isExpired ? 'EXPIRED' : approvalStatus,
    isExpired,
    isSuperseded,
    isActionable,
    hasDecisionId,
  };
}

export function classifyCommandLifecycleStage(cmd) {
  const status = String(cmd?.status || 'UNKNOWN').toUpperCase();
  const simOnly = Boolean(cmd?.simulation_only);
  switch (status) {
    case 'PENDING':
      return { stage: 'ISSUED', label: 'Command Issued (Pending Delivery)', isTerminal: false, isUnknown: false };
    case 'SENT':
      return { stage: 'DELIVERED', label: 'Command Delivered to Endpoint', isTerminal: false, isUnknown: false };
    case 'ACKED':
      return { stage: 'ACKNOWLEDGED', label: 'Acknowledged (Execution Not Confirmed)', isTerminal: false, isUnknown: false };
    case 'EXECUTING':
      return { stage: 'EXECUTING', label: 'Execution Authorized / In Progress', isTerminal: false, isUnknown: false };
    case 'EXECUTED':
      return { stage: 'COMPLETED', label: 'Execution Completed', isTerminal: true, isUnknown: false };
    case 'SIMULATED':
      return { stage: 'SIMULATED', label: 'Simulated Execution (No Physical Change)', isTerminal: true, isUnknown: false };
    case 'PARTIAL_SUCCESS':
      return { stage: 'PARTIAL', label: 'Partial Execution Reported', isTerminal: true, isUnknown: false };
    case 'VERIFICATION_FAILED':
      return { stage: 'VERIFICATION_FAILED', label: 'Post-Action Verification Failed', isTerminal: true, isUnknown: false };
    case 'FAILED':
      return { stage: 'FAILED', label: 'Execution Failed', isTerminal: true, isUnknown: false };
    case 'REJECTED':
    case 'EXPIRED':
    case 'REVOKED':
    case 'CANCELLED':
      return { stage: status, label: `Command ${status}`, isTerminal: true, isUnknown: false };
    case 'OUTCOME_UNKNOWN':
      return { stage: 'OUTCOME_UNKNOWN', label: 'Unknown Execution Outcome', isTerminal: true, isUnknown: true };
    default:
      return { stage: status, label: simOnly ? `Simulated (${status})` : status, isTerminal: false, isUnknown: false };
  }
}

export function classifyVerificationState(cmd) {
  const ver = cmd?.verification && typeof cmd.verification === 'object' ? cmd.verification : null;
  const rawStatus = String(cmd?.verification_status || ver?.verification_status || 'UNAVAILABLE').toUpperCase();
  const simOnly = Boolean(cmd?.simulation_only || ver?.synthetic_observation);
  const allowed = new Set(['PASSED', 'FAILED', 'PARTIAL', 'UNAVAILABLE', 'SIMULATED', 'SKIPPED']);
  const status = allowed.has(rawStatus) ? rawStatus : (simOnly ? 'SIMULATED' : 'UNAVAILABLE');

  return {
    status,
    contractVersion: ver?.contract_version || null,
    expectedOutcome: ver?.expected_outcome || null,
    observedOutcome: ver?.observed_outcome || null,
    verifiedAt: ver?.verified_at || null,
    reason: ver?.reason || ver?.failure_reason || null,
    evidence: ver?.evidence || null,
    isSimulated: simOnly || status === 'SIMULATED',
    endpointReportedOnly: true,
  };
}

export function evaluateRollbackEligibility(cmd) {
  if (!cmd || typeof cmd !== 'object') {
    return { eligible: false, statusCode: 'ROLLBACK_UNAVAILABLE', recoveryAction: null, reason: 'Command record unavailable.', targetResource: null, preActionDigest: null };
  }
  const origAction = String(cmd.command_type || '').trim().toUpperCase();
  const rbStatus = String(cmd.rollback_status || '').trim().toUpperCase();
  const cmdStatus = String(cmd.status || '').trim().toUpperCase();
  const rbMeta =
    cmd.rollback_metadata && typeof cmd.rollback_metadata === 'object'
      ? cmd.rollback_metadata
      : cmd.result?.rollback_metadata && typeof cmd.result.rollback_metadata === 'object'
        ? cmd.result.rollback_metadata
        : null;
  const targetResource = rbMeta?.affected_resource || cmd.target_key || cmd.parameters?.source_ip || cmd.parameters?.username || cmd.agent_id || null;
  const preActionDigest = cmd.pre_action_state_digest || null;

  if (cmd.parent_command_id) {
    return { eligible: false, statusCode: 'ROLLBACK_UNAVAILABLE', recoveryAction: null, reason: 'Rollback commands cannot themselves be rolled back.', targetResource, preActionDigest };
  }
  if (IRREVERSIBLE_RESPONSE_ACTIONS.includes(origAction)) {
    return { eligible: false, statusCode: 'ROLLBACK_NOT_SUPPORTED', recoveryAction: null, reason: `${origAction} is irreversible; governed rollback is not supported.`, targetResource, preActionDigest };
  }
  const recoveryAction = ROLLBACK_ACTION_MAP[origAction] || null;
  if (!recoveryAction) {
    return { eligible: false, statusCode: 'ROLLBACK_UNAVAILABLE', recoveryAction: null, reason: `Action '${origAction || 'UNKNOWN'}' has no governed rollback mapping.`, targetResource, preActionDigest };
  }
  if (rbStatus === 'ROLLED_BACK') {
    return { eligible: false, statusCode: 'ROLLBACK_COMPLETED', recoveryAction, reason: 'Governed rollback already completed.', targetResource, preActionDigest };
  }
  if (rbStatus === 'ROLLBACK_PENDING' || rbStatus === 'ROLLBACK_AUTHORIZED' || rbStatus === 'ROLLBACK_EXECUTING') {
    return { eligible: false, statusCode: 'ROLLBACK_ALREADY_REQUESTED', recoveryAction, reason: `Rollback already in state '${rbStatus}'.`, targetResource, preActionDigest };
  }
  if (rbStatus === 'ROLLBACK_FAILED' || rbStatus === 'ROLLBACK_OUTCOME_UNKNOWN' || rbStatus === 'ROLLBACK_PARTIAL') {
    return { eligible: false, statusCode: rbStatus, recoveryAction, reason: `Previous rollback ended in '${rbStatus}'.`, targetResource, preActionDigest };
  }
  if (!['EXECUTED', 'PARTIAL_SUCCESS', 'SIMULATED'].includes(cmdStatus)) {
    return { eligible: false, statusCode: 'ROLLBACK_UNAVAILABLE', recoveryAction, reason: `Parent command status '${cmdStatus}' is not eligible for rollback.`, targetResource, preActionDigest };
  }
  if (!preActionDigest && !rbMeta) {
    return { eligible: false, statusCode: 'ROLLBACK_UNAVAILABLE', recoveryAction, reason: 'Rollback evidence missing (no pre-action state digest or rollback metadata exposed on command).', targetResource, preActionDigest };
  }
  if (rbMeta && rbMeta.rollback_eligible === false) {
    return { eligible: false, statusCode: 'ROLLBACK_INELIGIBLE', recoveryAction, reason: 'Backend rollback metadata marks this command ineligible (rollback_eligible=false).', targetResource, preActionDigest };
  }
  if (!preActionDigest || rbMeta?.rollback_eligible !== true) {
    return { eligible: false, statusCode: 'ROLLBACK_UNAVAILABLE', recoveryAction, reason: 'Missing verified pre-action state digest or rollback_eligible=true flag.', targetResource, preActionDigest };
  }
  return {
    eligible: true,
    statusCode: cmdStatus === 'SIMULATED' ? 'SIMULATED_ROLLBACK_ELIGIBLE' : 'ROLLBACK_ELIGIBLE',
    recoveryAction,
    reason: `Eligible for governed ${recoveryAction}.`,
    targetResource,
    preActionDigest,
  };
}

export function buildRollbackPayload(cmd, reason, analystName = 'soc_analyst') {
  const elig = evaluateRollbackEligibility(cmd);
  return {
    parent_command_id: cmd.command_id,
    reason: String(reason || '').trim(),
    analyst_name: analystName || 'soc_analyst',
    expected_affected_resource: elig.targetResource || undefined,
    expected_pre_action_state_digest: elig.preActionDigest || undefined,
  };
}

export function filterGovernanceAuditHistory({ historicalDecisions = [], dispatchedCommands = [], filters = {} }) {
  const decList = Array.isArray(historicalDecisions) ? historicalDecisions : [];
  const cmdList = Array.isArray(dispatchedCommands) ? dispatchedCommands : [];
  const decFilter = String(filters.decisionStatus || 'ALL').toUpperCase();
  const cmdFilter = String(filters.commandStatus || 'ALL').toUpperCase();
  const actionFilter = String(filters.actionType || 'ALL').toUpperCase();
  const incFilter = String(filters.incidentId || '').trim().toLowerCase();

  const filteredDecisions = decList.filter((d) => {
    if (incFilter && !String(d?.incident_id || '').toLowerCase().includes(incFilter)) return false;
    if (decFilter !== 'ALL' && String(d?.decision || '').toUpperCase() !== decFilter) return false;
    return true;
  });

  const filteredCommands = cmdList.filter((c) => {
    if (incFilter && !String(c?.incident_id || '').toLowerCase().includes(incFilter)) return false;
    if (cmdFilter !== 'ALL' && String(c?.status || '').toUpperCase() !== cmdFilter) return false;
    if (actionFilter !== 'ALL' && String(c?.command_type || '').toUpperCase() !== actionFilter) return false;
    return true;
  });

  return { filteredDecisions, filteredCommands };
}

export function extractRecommendationTarget(rec) {
  if (!rec || (typeof rec !== 'object' && typeof rec !== 'string')) {
    return {
      actionType: 'UNKNOWN',
      recommendationId: null,
      targetAgentId: null,
      targetHostname: null,
      targetResource: null,
      targetDisplay: 'Unavailable',
      parameters: {},
      hasSpecificTarget: false,
      isAmbiguousOrMissing: true,
      targetBindingSource: 'RECOMMENDATION_METADATA',
    };
  }
  if (typeof rec === 'string') {
    const actionType = rec.trim().toUpperCase() || 'UNKNOWN';
    return {
      actionType,
      recommendationId: null,
      targetAgentId: null,
      targetHostname: null,
      targetResource: null,
      targetDisplay: 'Target unavailable (string recommendation)',
      parameters: {},
      hasSpecificTarget: false,
      isAmbiguousOrMissing: true,
      targetBindingSource: 'RECOMMENDATION_METADATA',
    };
  }

  const actionType = String(rec.action_type || rec.type || 'UNKNOWN').trim().toUpperCase() || 'UNKNOWN';
  const params = rec.parameters && typeof rec.parameters === 'object' ? rec.parameters : {};
  const recommendationId = rec.recommendation_id || null;
  const targetAgentId = rec.target_agent_id || params.agent_id || params.target_agent_id || null;
  const targetHostname = rec.target_hostname || rec.hostname || params.hostname || null;
  const sourceIp = rec.source_ip || params.source_ip || params.ip || null;
  const username = rec.username || params.username || null;
  const processId = rec.process_id || params.process_id || params.pid || null;
  const explicitTarget = rec.target || rec.target_key || null;

  let targetResource = null;
  let hasSpecificTarget = false;

  if (actionType === 'ISOLATE_HOST' || actionType === 'RESTORE_HOST') {
    targetResource = targetAgentId || explicitTarget || targetHostname || null;
    hasSpecificTarget = Boolean(targetAgentId || explicitTarget);
  } else if (actionType === 'BLOCK_SOURCE' || actionType === 'BLOCK_SOURCE_IP' || actionType === 'UNBLOCK_SOURCE') {
    targetResource = sourceIp || explicitTarget || null;
    hasSpecificTarget = Boolean(sourceIp || explicitTarget);
  } else if (actionType === 'DISABLE_ACCOUNT' || actionType === 'ENABLE_ACCOUNT') {
    targetResource = username || explicitTarget || null;
    hasSpecificTarget = Boolean(username || explicitTarget);
  } else if (actionType === 'KILL_PROCESS') {
    targetResource = processId ? `PID ${processId}` : explicitTarget || null;
    hasSpecificTarget = Boolean(processId || explicitTarget);
  } else {
    targetResource = explicitTarget || targetAgentId || sourceIp || username || null;
    hasSpecificTarget = Boolean(targetResource) && actionType !== 'UNKNOWN';
  }

  let targetDisplay = 'Unavailable / Ambiguous Target';
  if (hasSpecificTarget) {
    if ((actionType === 'ISOLATE_HOST' || actionType === 'RESTORE_HOST') && targetAgentId) {
      targetDisplay = targetHostname ? `${targetAgentId} (${targetHostname})` : targetAgentId;
    } else if (targetAgentId && targetResource && targetAgentId !== targetResource) {
      targetDisplay = `${targetResource} on ${targetAgentId}`;
    } else {
      targetDisplay = String(targetResource);
    }
  }

  return {
    actionType,
    recommendationId,
    targetAgentId,
    targetHostname,
    targetResource,
    targetDisplay,
    parameters: params,
    hasSpecificTarget,
    isAmbiguousOrMissing: !hasSpecificTarget || actionType === 'UNKNOWN',
    targetBindingSource: 'RECOMMENDATION_METADATA',
  };
}

function hasNonEmptyTargetKeyValue(targetKey) {
  if (typeof targetKey !== 'string') return false;
  const trimmed = targetKey.trim();
  if (!trimmed) return false;
  if (trimmed === 'pid:|proc:') return false;
  if (trimmed.endsWith(':') && !trimmed.includes('|')) return false;
  return true;
}

export function extractAuthoritativeActionTarget(boundAction) {
  if (!boundAction || typeof boundAction !== 'object') {
    return {
      actionType: 'UNKNOWN',
      recommendationId: null,
      targetAgentId: null,
      targetHostname: null,
      targetResource: null,
      targetDisplay: 'Unavailable / Ambiguous Target',
      parameters: {},
      channelEpochs: [],
      actionFingerprint: null,
      hasSpecificTarget: false,
      isAmbiguousOrMissing: true,
      targetBindingSource: 'AUTHORITATIVE_BINDING',
    };
  }

  const actionType = String(boundAction.action_type || '').trim().toUpperCase() || 'UNKNOWN';
  const recommendationId = typeof boundAction.recommendation_id === 'string' && boundAction.recommendation_id.trim()
    ? boundAction.recommendation_id.trim()
    : null;
  const targetAgentId = typeof boundAction.target_agent_id === 'string' && boundAction.target_agent_id.trim()
    ? boundAction.target_agent_id.trim()
    : null;
  const targetKey = typeof boundAction.target_key === 'string' && boundAction.target_key.trim()
    ? boundAction.target_key.trim()
    : null;
  const actionFingerprint = typeof boundAction.action_fingerprint === 'string' && boundAction.action_fingerprint.trim()
    ? boundAction.action_fingerprint.trim()
    : null;
  const parameters = boundAction.canonical_params && typeof boundAction.canonical_params === 'object'
    ? boundAction.canonical_params
    : {};
  const channelEpochs = Array.isArray(boundAction.channel_epochs) ? boundAction.channel_epochs : [];

  const hasValidKey = hasNonEmptyTargetKeyValue(targetKey);
  const hasSpecificTarget = Boolean(
    actionType !== 'UNKNOWN'
    && recommendationId
    && targetAgentId
    && hasValidKey
    && actionFingerprint
  );

  let targetDisplay = 'Unavailable / Ambiguous Target';
  if (hasSpecificTarget) {
    if (targetKey.startsWith('ip:')) {
      const ipVal = targetKey.slice(3);
      targetDisplay = `${ipVal} on ${targetAgentId}`;
    } else if (targetKey.startsWith('host:')) {
      targetDisplay = targetAgentId;
    } else if (targetKey.startsWith('acct:')) {
      targetDisplay = `${targetKey.slice(5)} on ${targetAgentId}`;
    } else {
      targetDisplay = `${targetKey} on ${targetAgentId}`;
    }
  }

  return {
    actionType,
    recommendationId,
    targetAgentId,
    targetHostname: null,
    targetResource: targetKey,
    targetDisplay,
    parameters,
    channelEpochs,
    actionFingerprint,
    hasSpecificTarget,
    isAmbiguousOrMissing: !hasSpecificTarget,
    targetBindingSource: 'AUTHORITATIVE_BINDING',
  };
}

export function resolveGovernanceActionTargets(governanceStatus) {
  const boundActions = Array.isArray(governanceStatus?.authorized_actions)
    ? governanceStatus.authorized_actions
    : [];
  if (boundActions.length > 0) {
    return boundActions.map((act) => extractAuthoritativeActionTarget(act));
  }
  const recs = Array.isArray(governanceStatus?.recommendations)
    ? governanceStatus.recommendations
    : [];
  return recs.map((rec) => extractRecommendationTarget(rec));
}

export function buildGovernanceApprovalPayload({
  decisionId,
  action = null,
  isBulkApproval = false,
  analystName = 'soc_analyst',
  reason = 'Analyst approved recommended mitigation',
  assessmentId = null,
  analysisId = null,
  evidenceRevision = null,
  policyVersion = null,
  configVersion = null,
  recommendationId = null,
  targetAgentId = null,
  expectedTargetKey = null,
  expectedChannelEpoch = null,
} = {}) {
  const cleanDecisionId = typeof decisionId === 'string' ? decisionId.trim() : '';
  if (!cleanDecisionId) {
    throw new Error('Governance approval requires a valid decision_id.');
  }
  const cleanAction = typeof action === 'string' ? action.trim().toUpperCase() : '';
  if (!isBulkApproval && (!cleanAction || cleanAction === 'UNKNOWN')) {
    throw new Error('Single-action governance approval requires a specific valid action.');
  }

  const payload = {
    decision_id: cleanDecisionId,
    analyst_name: String(analystName || '').trim() || 'soc_analyst',
    reason: String(reason || '').trim() || 'Analyst approved recommended mitigation',
  };

  if (!isBulkApproval) {
    payload.action = cleanAction;
  }
  if (assessmentId) payload.assessment_id = assessmentId;
  if (analysisId) payload.analysis_id = analysisId;
  if (evidenceRevision) payload.evidence_revision = evidenceRevision;
  if (policyVersion) payload.policy_version = policyVersion;
  if (configVersion) payload.config_version = configVersion;
  if (recommendationId) payload.recommendation_id = recommendationId;
  if (targetAgentId) payload.target_agent_id = targetAgentId;
  if (expectedTargetKey) payload.expected_target_key = expectedTargetKey;
  if (typeof expectedChannelEpoch === 'number' && Number.isInteger(expectedChannelEpoch)) {
    payload.expected_channel_epoch = expectedChannelEpoch;
  }

  return payload;
}

export function buildGovernanceRejectionPayload({
  decisionId,
  analystName = 'soc_analyst',
  reason = 'Analyst rejected recommended mitigation',
  assessmentId = null,
  analysisId = null,
  evidenceRevision = null,
  policyVersion = null,
  configVersion = null,
} = {}) {
  const cleanDecisionId = typeof decisionId === 'string' ? decisionId.trim() : '';
  if (!cleanDecisionId) {
    throw new Error('Governance rejection requires a valid decision_id.');
  }
  const payload = {
    decision_id: cleanDecisionId,
    analyst_name: String(analystName || '').trim() || 'soc_analyst',
    reason: String(reason || '').trim() || 'Analyst rejected recommended mitigation',
  };
  if (assessmentId) payload.assessment_id = assessmentId;
  if (analysisId) payload.analysis_id = analysisId;
  if (evidenceRevision) payload.evidence_revision = evidenceRevision;
  if (policyVersion) payload.policy_version = policyVersion;
  if (configVersion) payload.config_version = configVersion;
  return payload;
}
