// TGAM-SOC Dashboard Client Contract Test
import assert from 'node:assert';

// Mock localStorage and sessionStorage for node environment
const createMemStorage = () => ({
  store: {},
  getItem(key) { return this.store[key] || null; },
  setItem(key, value) { this.store[key] = String(value); },
  removeItem(key) { delete this.store[key]; },
  clear() { this.store = {}; }
});
globalThis.localStorage = createMemStorage();
globalThis.sessionStorage = createMemStorage();

// Import client & state helpers
const { getApiConfig, setApiConfig, resetApiConfig, api } = await import('./src/api/client.js');
const {
  formatSafeDate,
  formatSafeTime,
  formatScorePercent,
  isAutoApprovedPolicy,
  summarizeCommandLifecycle,
  formatPolicyThresholdsSummary,
} = await import('./src/utils/governanceState.js');
const {
  createInitialPollingState,
  beginPollingRequest,
  applyPollingSuccess,
  applyPollingFailure,
} = await import('./src/utils/pollingState.js');
const {
  executeBulkEndpointDeletion,
  formatBulkDeletionSummary,
} = await import('./src/utils/endpointDeletion.js');

console.log('Testing TGAM-SOC Dashboard Client Configuration...');

// 1. Defaults
resetApiConfig();
const def = getApiConfig();
assert.strictEqual(def.baseUrl, 'http://localhost:8000', 'Default baseUrl should be http://localhost:8000');
assert.strictEqual(def.token, 'dev-token-123', 'Default token should be dev-token-123');
assert.strictEqual(def.adminToken, '', 'Default adminToken should be empty');
assert.strictEqual(def.analystName, 'SOC Analyst', 'Default analystName should be SOC Analyst');
console.log('[PASS] Default API configuration verified.');

// 2. Set Config (including session-scoped adminToken and analystName)
setApiConfig('http://192.168.1.100:8000/', 'custom-soc-token-xyz', {
  adminToken: 'admin-secret-999',
  analystName: 'Alice IR'
});
const custom = getApiConfig();
assert.strictEqual(custom.baseUrl, 'http://192.168.1.100:8000', 'Trailing slash should be trimmed');
assert.strictEqual(custom.token, 'custom-soc-token-xyz', 'Custom token should be stored');
assert.strictEqual(custom.adminToken, 'admin-secret-999', 'Admin token should be stored in sessionStorage');
assert.strictEqual(globalThis.localStorage.getItem('tgam_soc_admin_token'), null, 'Admin token must not persist in localStorage');
assert.strictEqual(custom.analystName, 'Alice IR', 'Analyst name should be stored');
console.log('[PASS] Custom API configuration, session isolation, and normalization verified.');

// 3. Reset
resetApiConfig();
const reset = getApiConfig();
assert.strictEqual(reset.baseUrl, 'http://localhost:8000', 'Reset should restore default baseUrl');
assert.strictEqual(reset.token, 'dev-token-123', 'Reset should restore default token');
assert.strictEqual(reset.adminToken, '', 'Reset should clear adminToken');
assert.strictEqual(reset.analystName, 'SOC Analyst', 'Reset should restore default analystName');
console.log('[PASS] Reset API configuration verified.');

// 4. Governance & Observability API Method Contracts
assert.strictEqual(typeof api.getGovernancePolicy, 'function', 'api.getGovernancePolicy must be a function');
assert.strictEqual(typeof api.getIncidentGovernance, 'function', 'api.getIncidentGovernance must be a function');
assert.strictEqual(typeof api.approveGovernanceMitigation, 'function', 'api.approveGovernanceMitigation must be a function');
assert.strictEqual(typeof api.rejectGovernanceMitigation, 'function', 'api.rejectGovernanceMitigation must be a function');
assert.strictEqual(typeof api.getReasoningHealth, 'function', 'api.getReasoningHealth must be a function');
assert.strictEqual(typeof api.getConflicts, 'function', 'api.getConflicts must be a function');
assert.strictEqual(typeof api.resolveEpochGap, 'function', 'api.resolveEpochGap must be a function');
console.log('[PASS] Governance and observability API method contracts verified.');

// 5. Mocked Fetch Behavioral Contracts (auth headers, errors, abort)
const origFetch = globalThis.fetch;
try {
  setApiConfig('http://127.0.0.1:8000', 'operator-tok', { adminToken: 'admin-tok' });

  const recordedCalls = [];
  globalThis.fetch = async (url, init) => {
    recordedCalls.push({ url, init });
    if (url.endsWith('/api/v1/governance/policy')) {
      return {
        ok: true,
        status: 200,
        json: async () => ({
          policy_version: 'v1.0',
          config_version: 'v1.0',
          environment: 'DEVELOPMENT / EXPERIMENTAL',
          source: 'config_file',
          trust_policy: {
            global_reject_max_trust_threshold: 0.2,
            auto_approve_min_trust: 0.35,
          },
          risk_policy: {
            global_reject_min_risk_threshold: 0.9,
            auto_approve_max_risk: 0.4,
          },
          confidence_threshold: {
            auto_approve_min_confidence: 0.8,
          },
          severity_policy: { LOW: 'AUTO_APPROVE', CRITICAL: 'HUMAN_APPROVAL' },
          verification_policy: { VERIFIED: 'AUTO_APPROVE', CONTRADICTED: 'REJECT' },
          autonomous_action_allowlist: ['BLOCK_SOURCE'],
          mitre_restrictions: { Execution: ['ISOLATE_HOST'] },
          approval_timeout_seconds: 86400,
        })
      };
    }
    if (url.endsWith('/api/v1/reasoning/health')) {
      return {
        ok: true,
        status: 200,
        json: async () => ({ langgraph_enabled: true, preferred_model: 'qwen3:4b' })
      };
    }
    if (url.startsWith('http://127.0.0.1:8000/api/v1/conflicts')) {
      return {
        ok: true,
        status: 200,
        json: async () => ([{ conflict_id: 'c1', event_id: 'e1' }])
      };
    }
    if (url.includes('/resolve_gap')) {
      return {
        ok: true,
        status: 200,
        json: async () => ({ resolved: true, current_epoch: 3 })
      };
    }
    if (url.includes('/commands')) {
      return {
        ok: false,
        status: 403,
        statusText: 'Forbidden',
        json: async () => ({ detail: 'Disruptive manual command dispatch is disabled' })
      };
    }
    if (url.includes('/override')) {
      return {
        ok: false,
        status: 501,
        statusText: 'Not Implemented',
        json: async () => ({ detail: 'Governance decisions are immutable' })
      };
    }
    return { ok: false, status: 401, statusText: 'Unauthorized', json: async () => ({}) };
  };

  const health = await api.getReasoningHealth();
  assert.strictEqual(health.preferred_model, 'qwen3:4b');

  const policy = await api.getGovernancePolicy();
  assert.strictEqual(policy.policy_version, 'v1.0');
  assert.strictEqual(policy.trust_policy.auto_approve_min_trust, 0.35);
  const policySummary = formatPolicyThresholdsSummary(policy);
  assert.strictEqual(policySummary.autoApproveMinTrust, '35.0%');
  assert.strictEqual(policySummary.autoApproveMaxRisk, '40.0%');
  assert.strictEqual(policySummary.autoApproveMinConfidence, '80.0%');
  assert.strictEqual(formatPolicyThresholdsSummary(null), null);

  const conflicts = await api.getConflicts({ incidentId: 'incident/one' });
  assert.strictEqual(conflicts.length, 1);
  assert.ok(
    recordedCalls.some(c => c.url.endsWith('/api/v1/conflicts?incident_id=incident%2Fone')),
    'getConflicts should scope requests to the requested incident'
  );

  const gapRes = await api.resolveEpochGap('agent-1', 'Security', 3, 'Owner approved');
  assert.strictEqual(gapRes.current_epoch, 3);
  const gapCall = recordedCalls.find(c => c.url.includes('/resolve_gap'));
  assert.strictEqual(gapCall.init.headers.Authorization, 'Bearer admin-tok', 'resolveEpochGap must use adminToken');

  await assert.rejects(
    () => api.sendEndpointCommand('agent-1', 'BLOCK_SOURCE', { ip: '1.2.3.4' }),
    (err) => err.status === 403 && /disabled/i.test(err.message)
  );
  await assert.rejects(
    () => api.submitOverrideAttempt('inc-1', 'FORCE', 'test'),
    (err) => err.status === 501
  );
  await assert.rejects(
    () => api.getIncidents(),
    (err) => err.status === 401
  );

  // Caller AbortSignal cancellation
  const abortController = new AbortController();
  abortController.abort();
  await assert.rejects(
    () => api.getIncidents({ signal: abortController.signal }),
    (err) => err.name === 'AbortError'
  );

  let retryAttempts = 0;
  globalThis.fetch = async () => {
    retryAttempts += 1;
    throw new TypeError('temporary network failure');
  };
  const retryAbort = new AbortController();
  const retryRequest = api.getIncidents({ signal: retryAbort.signal, retries: 2, timeout: 1000 });
  setTimeout(() => retryAbort.abort(), 20);
  await assert.rejects(retryRequest, (err) => err.name === 'AbortError');
  assert.strictEqual(retryAttempts, 1, 'An aborted request must not issue its delayed retry');

  await assert.rejects(
    () => api.getIncidents({ retries: 1 }),
    (err) => err.status === 0 && /Cannot connect/.test(err.message)
  );
  console.log('[PASS] Fetch header separation, 401/403/501 handling, and AbortSignal contracts verified.');

  // 6. Governance Policy 503 Unavailable Contract (must fail explicitly, never fabricate)
  globalThis.fetch = async (url) => {
    if (url.endsWith('/api/v1/governance/policy')) {
      return {
        ok: false,
        status: 503,
        statusText: 'Service Unavailable',
        json: async () => ({ detail: 'Governance policy configuration is unavailable' })
      };
    }
    return { ok: false, status: 404, statusText: 'Not Found', json: async () => ({}) };
  };
  await assert.rejects(
    () => api.getGovernancePolicy(),
    (err) => err.status === 503 && /unavailable/i.test(err.message)
  );
  console.log('[PASS] Governance policy 503 unavailability handling verified.');

  // 7. Mocked Endpoint Deletion Contract (no live endpoint mutation)
  const deletedUrls = [];
  globalThis.fetch = async (url, init) => {
    deletedUrls.push({ url, method: init?.method });
    return { ok: true, status: 200, json: async () => ({ acknowledged: true, deleted: true }) };
  };
  const delRes = await api.deleteEndpoint('win-test-agent-01');
  assert.strictEqual(delRes.deleted, true);
  assert.strictEqual(deletedUrls.length, 1);
  assert.strictEqual(deletedUrls[0].method, 'DELETE');
  assert.ok(deletedUrls[0].url.endsWith('/api/v1/endpoints/win-test-agent-01'));

  globalThis.fetch = async () => ({
    ok: false,
    status: 404,
    statusText: 'Not Found',
    json: async () => ({ detail: 'Endpoint agent not found' })
  });
  await assert.rejects(
    () => api.deleteEndpoint('missing-agent'),
    (err) => err.status === 404 && /not found/i.test(err.message)
  );
  console.log('[PASS] Mocked endpoint deletion API contract and 404 failure propagation verified.');
} finally {
  globalThis.fetch = origFetch;
  resetApiConfig();
}

// 8. Governance State & Defensive Telemetry Formatting Tests
assert.strictEqual(
  isAutoApprovedPolicy({ governance_decision: 'AUTO_APPROVE', approval_status: 'NOT_REQUIRED' }),
  true,
  'AUTO_APPROVE decision with NOT_REQUIRED approval_status must be recognized as auto-approve policy'
);
assert.strictEqual(
  isAutoApprovedPolicy({ governance_decision: 'HUMAN_APPROVAL', approval_status: 'PENDING' }),
  false
);
assert.strictEqual(
  isAutoApprovedPolicy({ governance_decision: 'REJECT', approval_status: 'NOT_REQUIRED' }),
  false
);

const cmdCounts = summarizeCommandLifecycle([
  { status: 'PENDING' },
  { status: 'SENT' },
  { status: 'ACKED' },
  { status: 'EXECUTING' },
  { status: 'EXECUTED' },
  { status: 'SIMULATED' },
  { status: 'FAILED' },
  { status: 'REJECTED' },
  { status: 'EXPIRED' },
  { status: 'REVOKED' },
  { status: 'OUTCOME_UNKNOWN' },
]);
assert.deepStrictEqual(cmdCounts, {
  total: 11,
  pending: 1,
  sent: 1,
  acked: 1,
  executing: 1,
  executed: 1,
  simulated: 1,
  failed: 1,
  rejected: 1,
  expired: 1,
  revoked: 1,
  cancelled: 0,
  outcomeUnknown: 1,
  verificationFailed: 0,
  partialSuccess: 0,
  rolledBack: 0,
  rollbackPending: 0,
  rollbackFailed: 0,
  other: 0,
});

assert.strictEqual(formatSafeDate(null), 'Unavailable');
assert.strictEqual(formatSafeDate('not-a-timestamp'), 'Invalid timestamp');
assert.strictEqual(formatSafeTime('bad-time'), 'Invalid timestamp');
assert.strictEqual(formatScorePercent(null), null);
assert.strictEqual(formatScorePercent(Number.NaN), null);
assert.strictEqual(formatScorePercent(0.35), '35.0%');
console.log('[PASS] Governance lifecycle mapping and defensive telemetry formatting verified.');

// 9. Polling State Reliability (Initial Failure, Stale Preservation, Recovery, Obsolete Guard)
let pState = createInitialPollingState();
const req1 = beginPollingRequest(pState, false);
pState = req1.state;
pState = applyPollingFailure(pState, req1.nextRequestId, 'Cannot connect to SOC backend at http://localhost:8000.');
assert.strictEqual(pState.hasLoaded, false);
assert.strictEqual(pState.syncStatus, 'failed');
assert.strictEqual(pState.incidents.length, 0);
assert.ok(pState.initialError.includes('Cannot connect'));

const req2 = beginPollingRequest(pState, false);
pState = req2.state;
pState = applyPollingSuccess(pState, req2.nextRequestId, {
  incidents: [{ incident_id: 'inc-100', max_severity: 'HIGH' }],
  reasoningHealth: { configured_provider: 'mock' },
  syncedAt: '2026-12-06T12:00:00.000Z',
});
assert.strictEqual(pState.hasLoaded, true);
assert.strictEqual(pState.syncStatus, 'fresh');
assert.strictEqual(pState.backendConnected, true);
assert.strictEqual(pState.incidents.length, 1);

// Background network failure must preserve previously loaded incidents and mark disconnected
const req3 = beginPollingRequest(pState, true);
pState = req3.state;
pState = applyPollingFailure(pState, req3.nextRequestId, 'Cannot connect to SOC backend at http://localhost:8000.');
assert.strictEqual(pState.hasLoaded, true);
assert.strictEqual(pState.syncStatus, 'disconnected');
assert.strictEqual(pState.backendConnected, false);
assert.strictEqual(pState.incidents.length, 1, 'Previously loaded incidents must be preserved on background failure');
assert.strictEqual(pState.incidents[0].incident_id, 'inc-100');
assert.strictEqual(pState.lastSuccessfulSyncAt, '2026-12-06T12:00:00.000Z');

// Start req4, then req5 supersedes it; obsolete req4 must not overwrite req5
const req4 = beginPollingRequest(pState, true);
pState = req4.state;
const req5 = beginPollingRequest(pState, true);
pState = req5.state;
pState = applyPollingSuccess(pState, req5.nextRequestId, {
  incidents: [{ incident_id: 'inc-200', max_severity: 'CRITICAL' }],
  reasoningHealth: { configured_provider: 'ollama' },
  syncedAt: '2026-12-06T12:01:00.000Z',
});
pState = applyPollingFailure(pState, req4.nextRequestId, 'Obsolete failure');
pState = applyPollingSuccess(pState, req4.nextRequestId, {
  incidents: [{ incident_id: 'inc-old', max_severity: 'LOW' }],
  reasoningHealth: null,
  syncedAt: '2026-12-06T11:59:00.000Z',
});
assert.strictEqual(pState.syncStatus, 'fresh');
assert.strictEqual(pState.incidents[0].incident_id, 'inc-200', 'Obsolete response must not overwrite newer state');
assert.strictEqual(pState.lastSuccessfulSyncAt, '2026-12-06T12:01:00.000Z');
console.log('[PASS] Polling initial-failure, stale-preservation, recovery, and obsolete-response guard verified.');

// 10. Bulk Endpoint Deletion & Partial Failure Accounting
const bulkTargets = [
  { agent_id: 'ep-1', hostname: 'HOST-1', status: 'OFFLINE' },
  { agent_id: 'ep-2', hostname: 'HOST-2', status: 'OFFLINE' },
  { agent_id: 'ep-3', hostname: 'HOST-3', status: 'ONLINE' },
  { agent_id: 'ep-4', hostname: 'HOST-4', status: 'OFFLINE' },
];
const partialRes = await executeBulkEndpointDeletion(
  bulkTargets,
  async (id) => {
    if (id === 'ep-2') {
      const err = new Error('HTTP 500 Internal Server Error');
      err.status = 500;
      throw err;
    }
    return { deleted: true };
  },
  { inactiveOnly: true }
);
assert.strictEqual(partialRes.succeeded.length, 2);
assert.strictEqual(partialRes.failed.length, 1);
assert.strictEqual(partialRes.skipped.length, 1);
assert.strictEqual(partialRes.unattempted.length, 0);
assert.strictEqual(partialRes.allSucceeded, false);
const partialMsg = formatBulkDeletionSummary(partialRes, 'prune');
assert.strictEqual(partialMsg.type, 'warning', 'Partial failure must never report success');
assert.ok(partialMsg.message.includes('2 deleted, 1 failed, 1 skipped, 0 unattempted'));

// Auth failure (403) must abort loop and mark remaining targets as unattempted
const authAbortRes = await executeBulkEndpointDeletion(
  [
    { agent_id: 'ep-a', hostname: 'A', status: 'OFFLINE' },
    { agent_id: 'ep-b', hostname: 'B', status: 'OFFLINE' },
    { agent_id: 'ep-c', hostname: 'C', status: 'OFFLINE' },
  ],
  async (id) => {
    if (id === 'ep-b') {
      const err = new Error('Forbidden');
      err.status = 403;
      throw err;
    }
    return { deleted: true };
  },
  { inactiveOnly: true }
);
assert.strictEqual(authAbortRes.succeeded.length, 1);
assert.strictEqual(authAbortRes.failed.length, 1);
assert.strictEqual(authAbortRes.unattempted.length, 1);
assert.strictEqual(authAbortRes.unattempted[0].agent_id, 'ep-c');

// Unregistered evidence-inferred fallback records must never be passed to delete API
const fallbackSkipRes = await executeBulkEndpointDeletion(
  [
    { agent_id: 'ep-unreg', hostname: 'GHOST', status: 'UNREGISTERED', isRegistered: false },
    { agent_id: 'ep-reg', hostname: 'REAL', status: 'OFFLINE', isRegistered: true },
  ],
  async (id) => {
    assert.strictEqual(id, 'ep-reg');
    return { deleted: true };
  },
  { inactiveOnly: true }
);
assert.strictEqual(fallbackSkipRes.succeeded.length, 1);
assert.strictEqual(fallbackSkipRes.skipped.length, 1);
assert.strictEqual(fallbackSkipRes.skipped[0].agent_id, 'ep-unreg');
console.log('[PASS] Bulk endpoint deletion partial-failure, skip, fallback exclusion, and auth-abort accounting verified.');

// Test Link candidate override must not persist changes to stored API config
setApiConfig('http://127.0.0.1:8000', 'saved-operator-tok', { adminToken: 'saved-admin-tok' });
const savedBefore = getApiConfig();
const origTestFetch = globalThis.fetch;
try {
  let capturedTestCall = null;
  globalThis.fetch = async (url, init) => {
    capturedTestCall = { url, init };
    return { ok: true, status: 200, json: async () => [] };
  };
  await api.testConnection({ baseUrl: 'http://10.99.99.1:9000/', tokenOverride: 'candidate-tok' });
  assert.strictEqual(capturedTestCall.url, 'http://10.99.99.1:9000/api/v1/incidents');
  assert.strictEqual(capturedTestCall.init.headers.Authorization, 'Bearer candidate-tok');
  const savedAfter = getApiConfig();
  assert.deepStrictEqual(savedAfter, savedBefore, 'testConnection with overrides must not mutate persisted config');
} finally {
  globalThis.fetch = origTestFetch;
  resetApiConfig();
}
console.log('[PASS] Non-persistent Settings Test Link override contract verified.');

// W4-D command lifecycle summary compatibility (verification & rollback states)
const w4dSummary = summarizeCommandLifecycle([
  { status: 'EXECUTED', verification_status: 'PASSED', rollback_status: 'ROLLED_BACK' },
  { status: 'VERIFICATION_FAILED', verification_status: 'FAILED', rollback_status: 'ROLLBACK_OUTCOME_UNKNOWN' },
  { status: 'PARTIAL_SUCCESS', verification_status: 'PARTIAL', rollback_status: 'ROLLBACK_PARTIAL' },
  { status: 'OUTCOME_UNKNOWN', rollback_status: 'ROLLBACK_PENDING' },
]);
assert.strictEqual(w4dSummary.executed, 1);
assert.strictEqual(w4dSummary.verificationFailed, 1);
assert.strictEqual(w4dSummary.partialSuccess, 1);
assert.strictEqual(w4dSummary.outcomeUnknown, 1);
assert.strictEqual(w4dSummary.rolledBack, 1);
assert.strictEqual(w4dSummary.rollbackPending, 1);
assert.strictEqual(w4dSummary.rollbackFailed, 2);
console.log('[PASS] W4-D verification and rollback lifecycle summary contract verified.');

console.log('=== ALL CLIENT CONFIGURATION TESTS PASSED ===');
