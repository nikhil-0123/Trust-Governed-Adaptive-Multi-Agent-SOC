// Pure helpers for truthful governance, command lifecycle, and defensive telemetry formatting.

export function formatSafeDate(value) {
  if (!value) return 'Unavailable';
  const parsed = new Date(value);
  if (Number.isNaN(parsed.getTime())) return 'Invalid timestamp';
  return parsed.toLocaleString();
}

export function formatSafeTime(value) {
  if (!value) return 'Unavailable';
  const parsed = new Date(value);
  if (Number.isNaN(parsed.getTime())) return 'Invalid timestamp';
  return parsed.toLocaleTimeString();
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
