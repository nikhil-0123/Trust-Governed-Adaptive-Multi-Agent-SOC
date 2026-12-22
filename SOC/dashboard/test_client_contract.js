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
const { subscribeCredentialChange } = await import('./src/api/client.js');
const {
  FROZEN_W6_RESEARCH_EVALUATION,
  OTHER_RESEARCH_MODELS_STATUS,
  LIFECYCLE_TRANSITIONS,
  deriveLlmServiceState,
  classifyRegistryState,
  normalizeRegistryModels,
  filterRegistryModels,
  classifyShadowRowStatus,
  classifyShadowScoreSummary,
  evaluateComparisonResult,
  buildPromotionBindingPreview,
} = await import('./src/utils/mlIntelligence.js');

console.log('Testing TGAM-SOC Dashboard Client Configuration...');

// 1. Defaults (no hardcoded dev-token-123 fallback)
resetApiConfig();
const def = getApiConfig();
assert.strictEqual(def.baseUrl, 'http://localhost:8000', 'Default baseUrl should be http://localhost:8000');
assert.strictEqual(def.token, '', 'Default token must be empty (no hardcoded dev-token-123)');
assert.strictEqual(def.adminToken, '', 'Default adminToken should be empty');
assert.strictEqual(def.analystName, 'SOC Analyst', 'Default analystName should be SOC Analyst');
assert.strictEqual(def.hasOperatorToken, false);
assert.strictEqual(def.hasAdminToken, false);
console.log('[PASS] Default API configuration verified (hardcoded token fallback removed).');

// 2. Set Config (in-memory default, zero localStorage credential persistence, opt-in sessionStorage)
setApiConfig('http://192.168.1.100:8000/', 'custom-soc-token-xyz', {
  adminToken: 'admin-secret-999',
  analystName: 'Alice IR',
  persistInSession: false,
});
const custom = getApiConfig();
assert.strictEqual(custom.baseUrl, 'http://192.168.1.100:8000', 'Trailing slash should be trimmed');
assert.strictEqual(custom.token, 'custom-soc-token-xyz', 'Custom token should be stored in memory');
assert.strictEqual(custom.adminToken, 'admin-secret-999', 'Admin token should be stored in memory');
assert.strictEqual(globalThis.localStorage.getItem('tgam_soc_api_token'), null, 'Operator token must not persist in localStorage');
assert.strictEqual(globalThis.localStorage.getItem('tgam_soc_admin_token'), null, 'Admin token must not persist in localStorage');
assert.strictEqual(globalThis.sessionStorage.getItem('tgam_soc_session_operator_token'), null, 'Session storage stays empty when persistInSession is false');
assert.strictEqual(custom.analystName, 'Alice IR', 'Analyst name should be stored');
console.log('[PASS] Custom API configuration, memory isolation, and normalization verified.');

// 3. Reset
resetApiConfig();
const reset = getApiConfig();
assert.strictEqual(reset.baseUrl, 'http://localhost:8000', 'Reset should restore default baseUrl');
assert.strictEqual(reset.token, '', 'Reset should clear operator token');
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

// === W7-B Focused Foundation Tests ===
const { clearCredentials, getCredentialEpoch } = await import('./src/api/client.js');
const { getStoredTheme, setStoredTheme, toggleTheme, THEME_STORAGE_KEY } = await import('./src/utils/theme.js');
const { normalizeTabId, NAVIGATION_GROUPS } = await import('./src/utils/navigationState.js');
const { formatUtcTimestamp, formatLocalTimestamp, formatRelativeTime, isTimestampExpired } = await import('./src/utils/timestamps.js');
const { getStatusMeta, DRIFT_STATUS, MODEL_LIFECYCLE, formatMetricValue } = await import('./src/utils/statusSemantics.js');

// 13. Theme initialization, persistence & toggle
globalThis.localStorage.clear();
assert.strictEqual(getStoredTheme(), 'dark', 'Initial theme must default to dark');
setStoredTheme('light');
assert.strictEqual(globalThis.localStorage.getItem(THEME_STORAGE_KEY), 'light');
assert.strictEqual(toggleTheme('light'), 'dark');
console.log('[PASS] Theme initialization, persistence, and toggle verified.');

// 14. Navigation groups & backward-compatible routes
assert.strictEqual(NAVIGATION_GROUPS.length, 4, 'Navigation must organize into 4 groups');
assert.strictEqual(normalizeTabId('analysis'), 'ml-intelligence', 'Legacy ?tab=analysis must map to ml-intelligence');
assert.strictEqual(normalizeTabId('unknown-tab'), 'overview', 'Invalid tab must fall back to overview');
assert.strictEqual(normalizeTabId('system-health'), 'system-health');
console.log('[PASS] Navigation groups and backward-compatible routing verified.');

// 15. Timestamp formatting, invalid/missing safety & UTC expiry
assert.strictEqual(formatUtcTimestamp(null), 'Unavailable');
assert.strictEqual(formatUtcTimestamp('not-a-date'), 'Invalid timestamp');
assert.strictEqual(formatUtcTimestamp('2026-12-18T10:00:00Z'), '2026-12-18 10:00:00 UTC');
assert.ok(formatLocalTimestamp('2026-12-18T10:00:00Z').includes('(Local)'));
assert.strictEqual(formatRelativeTime('2026-12-18T09:55:00Z', Date.parse('2026-12-18T10:00:00Z')), '5m ago');
assert.strictEqual(isTimestampExpired('2026-12-18T09:59:59Z', Date.parse('2026-12-18T10:00:00Z')), true);
assert.strictEqual(isTimestampExpired('2026-12-18T10:00:01Z', Date.parse('2026-12-18T10:00:00Z')), false);
console.log('[PASS] Centralized UTC/local timestamp formatting and expiry checks verified.');

// 16. Unknown status & missing vs numeric zero distinction
const unknownDrift = getStatusMeta(DRIFT_STATUS, 'UNRECOGNIZED_STATE');
assert.strictEqual(unknownDrift.isUnknown, true);
assert.strictEqual(unknownDrift.label, 'UNKNOWN (UNRECOGNIZED_STATE)');
const retiredMeta = getStatusMeta(MODEL_LIFECYCLE, 'RETIRED');
assert.strictEqual(retiredMeta.isUnknown, false);
assert.strictEqual(formatMetricValue(0), '0', 'Numeric zero must remain 0');
assert.strictEqual(formatMetricValue(null), 'Unavailable', 'Null must map to Unavailable');
assert.strictEqual(formatMetricValue(undefined, { unit: '%', decimals: 1 }), 'Unavailable');
assert.strictEqual(formatMetricValue(0, { unit: '%', decimals: 1 }), '0.0%');
console.log('[PASS] Unknown status preservation and missing-vs-zero metric formatting verified.');

// 17. Obsolete localStorage scrubbing, credential separation, logout & 401/403/503 contracts
globalThis.localStorage.setItem('tgam_soc_api_token', 'stale-secret');
globalThis.localStorage.setItem('tgam_soc_admin_token', 'stale-admin');
const scrubbedCfg = getApiConfig();
assert.strictEqual(scrubbedCfg.token, '', 'Obsolete localStorage operator token must be scrubbed');
assert.strictEqual(globalThis.localStorage.getItem('tgam_soc_api_token'), null);
assert.strictEqual(globalThis.localStorage.getItem('tgam_soc_admin_token'), null);

setApiConfig('http://127.0.0.1:8000', 'op-only-tok', { adminToken: '', persistInSession: true });
assert.strictEqual(globalThis.sessionStorage.getItem('tgam_soc_session_operator_token'), 'op-only-tok');
await assert.rejects(
  () => api.promoteMlModel({ model_id: 'm1', model_version: '1.0.0', target_state: 'SHADOW', reason: 'test', evidence_ref: 'ref' }),
  (err) => err.status === 401 && err.code === 'ADMIN_AUTH_REQUIRED',
  'Admin endpoint must reject when adminToken is absent (never substitute operator token)'
);
const epochBeforeLogout = getCredentialEpoch();
clearCredentials();
assert.ok(getCredentialEpoch() > epochBeforeLogout, 'clearCredentials must advance credentialEpoch');
assert.strictEqual(globalThis.sessionStorage.getItem('tgam_soc_session_operator_token'), null);

const origW7bFetch = globalThis.fetch;
try {
  setApiConfig('http://127.0.0.1:8000', 'op-tok', { adminToken: 'adm-tok' });
  const w7bCalls = [];
  let postAttempts = 0;
  globalThis.fetch = async (url, init) => {
    w7bCalls.push({ url, init });
    if (url.endsWith('/api/v1/ml/registry/models')) {
      return { ok: false, status: 503, statusText: 'Service Unavailable', json: async () => ({ detail: 'SOC_ML_REGISTRY_DIR is not configured' }) };
    }
    if (url.endsWith('/api/v1/ml/registry/promote')) {
      postAttempts += 1;
      throw new TypeError('transient socket drop');
    }
    if (url.endsWith('/api/v1/ml/drift-summary?os_name=windows&window_hours=24')) {
      return { ok: true, status: 200, json: async () => ({ status: 'BASELINE_UNAVAILABLE' }) };
    }
    if (url.endsWith('/api/v1/incidents/inc-1/governance/rollback')) {
      return { ok: true, status: 200, json: async () => ({ rollback_command_id: 'rb-1' }) };
    }
    if (url.endsWith('/api/v1/governance/detector-reliability?include_calibration=true')) {
      return { ok: true, status: 200, json: async () => ({ config: {}, detectors: [] }) };
    }
    return { ok: true, status: 200, json: async () => ({}) };
  };

  await assert.rejects(
    () => api.getMlRegistryModels(),
    (err) => err.status === 503 && err.code === 'ML_REGISTRY_UNCONFIGURED'
  );
  await assert.rejects(
    () => api.promoteMlModel({ model_id: 'm1', model_version: '1.0.0', target_state: 'SHADOW', reason: 'r', evidence_ref: 'e', activate_operational: true }),
    (err) => err.status === 0
  );
  assert.strictEqual(postAttempts, 1, 'Non-idempotent POST mutation must not automatically retry');
  const promoteBody = JSON.parse(w7bCalls.find((c) => c.url.endsWith('/promote')).init.body);
  assert.strictEqual(promoteBody.activate_operational, false, 'W7 client must enforce activate_operational=false');

  const drift = await api.getMlDriftSummary({ osName: 'windows', windowHours: 24 });
  assert.strictEqual(drift.status, 'BASELINE_UNAVAILABLE');
  const rb = await api.requestGovernedRollback('inc-1', { parent_command_id: 'cmd-1', reason: 'restore' });
  assert.strictEqual(rb.rollback_command_id, 'rb-1');
  const rel = await api.getDetectorReliability({ includeCalibration: true });
  assert.deepStrictEqual(rel.detectors, []);
  console.log('[PASS] W7-B credential separation, 503 ML unconfigured, no-retry mutation, and new API contracts verified.');
} finally {
  globalThis.fetch = origW7bFetch;
  resetApiConfig();
}

// === W7-C Focused Overview, Endpoints & System Health Tests ===
const {
  INCIDENT_WINDOW_LIMIT,
  summarizeOverviewMetrics,
  buildIncidentTrendBuckets,
} = await import('./src/utils/socOverview.js');
const {
  filterAndSortEndpoints,
  summarizeEndpointFleet,
  CHANNEL_VISIBILITY_LIMITATION,
} = await import('./src/utils/endpointHealth.js');
const {
  classifyReasoningService,
  classifyMlRegistryService,
  classifyDriftService,
  computeOverallSystemPosture,
} = await import('./src/utils/systemHealth.js');

// 18. Overview aggregation, 100-record cap & missing-vs-zero endpoints
const hundredIncidents = Array.from({ length: INCIDENT_WINDOW_LIMIT }, (_, idx) => ({
  incident_id: `inc-${idx}`,
  max_severity: idx === 0 ? 'CRITICAL' : 'HIGH',
  status: 'OPEN',
  first_seen: '2026-12-18T10:15:00Z',
  approval_status: idx < 2 ? 'PENDING' : 'NOT_REQUIRED',
}));
const ovMissingEp = summarizeOverviewMetrics(hundredIncidents, null);
assert.strictEqual(ovMissingEp.isBoundedAtLimit, true, '100 incidents must flag bounded window limit');
assert.strictEqual(ovMissingEp.criticalCount, 1);
assert.strictEqual(ovMissingEp.highCount, 99);
assert.strictEqual(ovMissingEp.pendingHumanCount, 2);
assert.strictEqual(ovMissingEp.endpointsAvailable, false);
assert.strictEqual(ovMissingEp.registeredEndpoints, null, 'Unavailable endpoints must remain null, not 0');

const ovEmptyEp = summarizeOverviewMetrics([], []);
assert.strictEqual(ovEmptyEp.endpointsAvailable, true);
assert.strictEqual(ovEmptyEp.registeredEndpoints, 0, 'Loaded empty endpoints must report numeric 0');
console.log('[PASS] Overview bounded-limit and missing-vs-zero endpoint aggregation verified.');

// 19. Incident trend bucketing (strictly from returned timestamps)
const trendRes = buildIncidentTrendBuckets([
  { incident_id: 'i1', max_severity: 'CRITICAL', first_seen: '2026-12-18T10:05:00Z' },
  { incident_id: 'i2', max_severity: 'LOW', first_seen: '2026-12-18T10:45:00Z' },
  { incident_id: 'i3', max_severity: 'HIGH', first_seen: '2026-12-18T12:10:00Z' },
]);
assert.strictEqual(trendRes.buckets.length, 2, 'Must not fabricate empty 11:00 bucket');
assert.strictEqual(trendRes.buckets[0].total, 2);
assert.strictEqual(trendRes.buckets[0].criticalHigh, 1);
assert.strictEqual(trendRes.buckets[1].total, 1);
console.log('[PASS] Incident trend bucketing without fabricated historical buckets verified.');

// 20. Endpoint filtering, sorting & collector limitation
const sampleEndpoints = [
  { agent_id: 'win-2', hostname: 'WS-BETA', os: 'Windows 11', status: 'OFFLINE', last_heartbeat: '2026-12-18T09:00:00Z' },
  { agent_id: 'win-1', hostname: 'WS-ALPHA', os: 'Windows 11', status: 'ONLINE', last_heartbeat: '2026-12-18T10:00:00Z' },
  { agent_id: 'ubu-1', hostname: 'UBU-01', os: 'Ubuntu 22.04', status: 'OFFLINE', last_heartbeat: '2026-12-18T08:00:00Z' },
];
const winOnline = filterAndSortEndpoints(sampleEndpoints, { osFilter: 'WINDOWS', healthFilter: 'ONLINE' });
assert.strictEqual(winOnline.length, 1);
assert.strictEqual(winOnline[0].agent_id, 'win-1');
const sortedByHost = filterAndSortEndpoints(sampleEndpoints, { sortField: 'hostname', sortAsc: true });
assert.strictEqual(sortedByHost[0].hostname, 'UBU-01');
const fleet = summarizeEndpointFleet(sampleEndpoints);
assert.deepStrictEqual(fleet, { total: 3, online: 1, offline: 2, windowsCount: 2, ubuntuCount: 1 });
assert.ok(CHANNEL_VISIBILITY_LIMITATION.includes('/api/v1/endpoints'));
console.log('[PASS] Endpoint filtering, sorting, fleet summary, and channel limitation verified.');

// 21. System Health partial failures & ML registry unconfigured vs empty
const uncfgReg = classifyMlRegistryService(null, { status: 503, code: 'ML_REGISTRY_UNCONFIGURED', message: 'SOC_ML_REGISTRY_DIR is not configured' });
assert.strictEqual(uncfgReg.status, 'UNCONFIGURED');
assert.strictEqual(uncfgReg.configured, false);
const emptyReg = classifyMlRegistryService([], null);
assert.strictEqual(emptyReg.status, 'HEALTHY');
assert.strictEqual(emptyReg.configured, true);
assert.strictEqual(emptyReg.modelCount, 0);

const mockReasoning = classifyReasoningService({ configured_provider: 'mock', ollama_health: { reachable: false } }, null);
assert.strictEqual(mockReasoning.status, 'DEGRADED');
const unavailDrift = classifyDriftService({ status: 'BASELINE_UNAVAILABLE' }, null);
assert.strictEqual(unavailDrift.status, 'UNAVAILABLE');
assert.strictEqual(computeOverallSystemPosture(['HEALTHY', 'UNCONFIGURED', 'DEGRADED']), 'DEGRADED');
assert.strictEqual(computeOverallSystemPosture(['HEALTHY', 'AUTH_REQUIRED']), 'AUTH_REQUIRED');
assert.strictEqual(computeOverallSystemPosture(['HEALTHY', 'UNCONFIGURED']), 'HEALTHY');
console.log('[PASS] System Health partial-failure and unconfigured-vs-empty registry classification verified.');

// 22. Non-idempotent mutation exact 1-attempt verification
const origMutFetch = globalThis.fetch;
try {
  setApiConfig('http://127.0.0.1:8000', 'op-tok', { adminToken: 'adm-tok' });
  let mutAttempts = 0;
  globalThis.fetch = async () => {
    mutAttempts += 1;
    throw new TypeError('network reset');
  };
  await assert.rejects(() => api.requestGovernedRollback('inc-1', { parent_command_id: 'c1', reason: 'test' }));
  assert.strictEqual(mutAttempts, 1, 'Failed non-idempotent POST rollback must execute exactly 1 HTTP attempt');
  console.log('[PASS] Non-idempotent mutation single-attempt contract verified.');
} finally {
  globalThis.fetch = origMutFetch;
  resetApiConfig();
}

// === W7-D Focused Investigation, Provenance, Trust/Risk & MITRE Tests ===
const { filterAndSortIncidents, describeIncidentWindow } = await import('./src/utils/incidentQueue.js');
const {
  TRUST_RISK_FORMULAS,
  classifyEvidenceProvenance,
  sortEvidenceDeterministically,
  summarizeEvidenceCorrelation,
  parseAssessmentDetails,
  evaluateFeedbackEligibility,
} = await import('./src/utils/investigationData.js');
const { PINNED_MITRE_METADATA, buildMitreMatrixView } = await import('./src/utils/mitreCatalog.js');

// 23. Incident filtering, sorting & bounded window disclosure
const sampleIncidents = [
  { incident_id: 'inc-low', max_severity: 'LOW', status: 'OPEN', first_seen: '2026-12-18T08:00:00Z', last_seen: '2026-12-18T08:10:00Z', updated_at: '2026-12-18T08:10:00Z' },
  { incident_id: 'inc-crit', max_severity: 'CRITICAL', status: 'TRIAGED', first_seen: '2026-12-18T09:00:00Z', last_seen: '2026-12-18T10:00:00Z', updated_at: '2026-12-18T10:00:00Z', governance_decision: 'HUMAN_APPROVAL' },
];
const sortedBySev = filterAndSortIncidents(sampleIncidents, { sortField: 'max_severity', sortAsc: false });
assert.strictEqual(sortedBySev[0].incident_id, 'inc-crit');
const filteredDec = filterAndSortIncidents(sampleIncidents, { decision: 'HUMAN_APPROVAL' });
assert.strictEqual(filteredDec.length, 1);
const winDesc = describeIncidentWindow(sampleIncidents);
assert.strictEqual(winDesc.returnedCount, 2);
assert.strictEqual(winDesc.isBoundedAtLimit, false);
console.log('[PASS] Incident queue filtering, sorting, and bounded window disclosure verified.');

// 24. Deterministic evidence ordering, provenance & overlap correlation
const unorderedEvidence = [
  { detection_event_id: 'det-b', timestamp: '2026-12-18T10:00:05Z', agent_id: 'a1', source_event_id: 'src-1', evidence: { telemetry_origin: 'simulated_test_fixture' } },
  { detection_event_id: 'det-a', timestamp: '2026-12-18T10:00:01Z', agent_id: 'a1', source_event_id: 'src-1', evidence: { telemetry_origin: 'genuine_windows' } },
  { detection_event_id: 'det-c', timestamp: '2026-12-18T10:00:01Z', agent_id: 'a1', source_event_id: 'src-2', evidence: { telemetry_origin: 'controlled_lab' } },
];
const orderedEv = sortEvidenceDeterministically(unorderedEvidence);
assert.deepStrictEqual(orderedEv.map((e) => e.detection_event_id), ['det-a', 'det-c', 'det-b']);
assert.strictEqual(classifyEvidenceProvenance(orderedEv[0]), 'OPERATIONAL_VERIFIED');
assert.strictEqual(classifyEvidenceProvenance(orderedEv[1]), 'CONTROLLED_LAB');
assert.strictEqual(classifyEvidenceProvenance(orderedEv[2]), 'SYNTHETIC');
const corr = summarizeEvidenceCorrelation(orderedEv);
assert.strictEqual(corr.totalEvents, 3);
assert.strictEqual(corr.uniqueSourceGroups, 2);
assert.strictEqual(corr.overlappingGroups, 1);
console.log('[PASS] Deterministic evidence timeline, provenance, and overlap correlation verified.');

// 25. Assessment parsing, Trust/Risk formulas & missing fields
assert.ok(TRUST_RISK_FORMULAS.trustEquation.includes('exp(-0.1 * n)'));
assert.ok(TRUST_RISK_FORMULAS.riskEquation.includes('0.5 * (1 - S) * C'));
const parsedAss = parseAssessmentDetails({
  assessment_id: 'ass-1',
  trust_score: 0.44758,
  risk_score: 0.85,
  status: 'COMPLETED',
  formula_version: 'severity_anchored_v2',
  config_version: 'v2.0-experimental',
  input_snapshot: JSON.stringify({
    trust_formula_version: 'evidence_quality_v1',
    input_policy_revision: 'evidence_overlap_dedup_v1',
    raw_detection_count: 2,
    deduplicated_evidence_count: 1,
    overlap_groups: [{ group_id: 'g1' }],
  }),
});
assert.strictEqual(parsedAss.deduplicatedEvidenceCount, 1);
assert.strictEqual(parsedAss.rawDetectionCount, 2);
assert.strictEqual(parseAssessmentDetails(null), null);
console.log('[PASS] Assessment snapshot parsing and formula constants verified.');

// 26. Feedback eligibility & single-attempt submission
const synElig = evaluateFeedbackEligibility([{ detection_event_id: 'd1', evidence: { telemetry_origin: 'synthetic_fixture' } }]);
assert.strictEqual(synElig.eligibleForOperationalFeedback, false);
assert.strictEqual(synElig.provenanceClass, 'SYNTHETIC_FIXTURE');
const opElig = evaluateFeedbackEligibility([{ detection_event_id: 'd2', evidence: { telemetry_origin: 'genuine_windows' } }]);
assert.strictEqual(opElig.eligibleForOperationalFeedback, true);

const origFbFetch = globalThis.fetch;
try {
  setApiConfig('http://127.0.0.1:8000', 'op-tok');
  let fbAttempts = 0;
  globalThis.fetch = async () => {
    fbAttempts += 1;
    return { ok: false, status: 422, statusText: 'Unprocessable Entity', json: async () => ({ detail: 'synthetic evidence rejected' }) };
  };
  await assert.rejects(
    () => api.submitDetectorFeedback({ incident_id: 'i1', detection_event_id: 'd1', outcome: 'TP', analyst_id: 'a', justification: 'test' }),
    (err) => err.status === 422
  );
  assert.strictEqual(fbAttempts, 1, 'Feedback POST must execute exactly 1 HTTP attempt');
  console.log('[PASS] Feedback eligibility and single-attempt 422 handling verified.');
} finally {
  globalThis.fetch = origFbFetch;
  resetApiConfig();
}

// 27. MITRE pinned catalog & UNMAPPED handling
assert.strictEqual(PINNED_MITRE_METADATA.mitreVersion, 'v15.0');
assert.strictEqual(PINNED_MITRE_METADATA.catalogVersion, '1.2');
const mitreView = buildMitreMatrixView(
  [{ technique_id: 'T1110', technique_name: 'Brute Force', tactic: 'Credential Access', incident_count: 1, incident_ids: ['inc-crit'] }],
  sampleIncidents
);
assert.strictEqual(mitreView.observedTechniqueCount, 1);
assert.strictEqual(mitreView.mappedIncidentCount, 1);
assert.strictEqual(mitreView.unmappedCount, 1);
assert.strictEqual(mitreView.unmappedIncidents[0].incident_id, 'inc-low');
console.log('[PASS] MITRE v15.0 pinned catalog and UNMAPPED incident accounting verified.');

// 28. W7-E Registry unconfigured vs empty vs populated (disabled vs active)
const unconfReg = classifyRegistryState(null, { status: 503, code: 'ML_REGISTRY_UNCONFIGURED', message: 'unset' });
assert.strictEqual(unconfReg.state, 'UNCONFIGURED');
assert.strictEqual(unconfReg.statusCode, 'ML_REGISTRY_UNCONFIGURED');

const unavailReg = classifyRegistryState(null, { status: 500, message: 'down' });
assert.strictEqual(unavailReg.state, 'UNAVAILABLE');

const emptyRegW7e = classifyRegistryState({ models: {}, active_models: {} });
assert.strictEqual(emptyRegW7e.state, 'CONFIGURED_EMPTY');

const popPayload = {
  models: {
    'win_iforest:1.0.0': {
      model_id: 'win_iforest',
      model_version: '1.0.0',
      os: 'windows',
      model_type: 'iforest',
      lifecycle_state: 'EXPERIMENTAL',
      validation_status: 'QUALIFIED',
      execution_mode: 'disabled',
      artifact_hash: 'abc123',
      feature_extractor_revision: 'rev1'
    },
    'win_active:2.0.0': {
      model_id: 'win_active',
      model_version: '2.0.0',
      os: 'windows',
      model_type: 'iforest',
      lifecycle_state: 'APPROVED',
      validation_status: 'QUALIFIED',
      execution_mode: 'shadow',
      artifact_hash: 'def456',
      feature_extractor_revision: 'rev1'
    }
  },
  active_models: { windows: 'win_active:2.0.0' }
};
const normModels = normalizeRegistryModels(popPayload);
assert.strictEqual(normModels.length, 2);
assert.strictEqual(normModels[0].operationalClassification, 'REGISTERED_DISABLED');
assert.strictEqual(normModels[1].operationalClassification, 'OPERATIONALLY_ACTIVE');
assert.strictEqual(filterRegistryModels(normModels, { lifecycle: 'EXPERIMENTAL' }).length, 1);
console.log('[PASS] W7-E registry states (unconfigured/empty/disabled/active) verified.');

// 29. W7-E Frozen W6 research summary integrity, denominators, unavailable attack metrics & benchmarks
assert.strictEqual(FROZEN_W6_RESEARCH_EVALUATION.bannerLabel, 'FROZEN RESEARCH EVALUATION — NOT LIVE REGISTRY DATA');
assert.strictEqual(FROZEN_W6_RESEARCH_EVALUATION.model.modelId, 'iforest_reference_n100_ms512');
assert.strictEqual(FROZEN_W6_RESEARCH_EVALUATION.model.threshold, 0.039725353941401406);
assert.strictEqual(FROZEN_W6_RESEARCH_EVALUATION.model.thresholdComparison, '>=');
assert.strictEqual(FROZEN_W6_RESEARCH_EVALUATION.model.qualificationVerdict, 'QUALIFIED_BENIGN_BASELINE_ONLY');
assert.strictEqual(FROZEN_W6_RESEARCH_EVALUATION.datasetAndMetrics.b4AnomalousCount, 175);
assert.strictEqual(FROZEN_W6_RESEARCH_EVALUATION.datasetAndMetrics.b4TestCount, 12535);
assert.strictEqual(FROZEN_W6_RESEARCH_EVALUATION.datasetAndMetrics.verifiedPositiveExamples, 0);
const valDns = FROZEN_W6_RESEARCH_EVALUATION.familyMetrics.validation.find((f) => f.family === 'sysmon_dns');
const b4Dns = FROZEN_W6_RESEARCH_EVALUATION.familyMetrics.lockedB4.find((f) => f.family === 'sysmon_dns');
const b4Net = FROZEN_W6_RESEARCH_EVALUATION.familyMetrics.lockedB4.find((f) => f.family === 'sysmon_net');
assert.strictEqual(`${valDns.anomalous}/${valDns.total}`, '38/60');
assert.strictEqual(`${b4Dns.anomalous}/${b4Dns.total}`, '39/60');
assert.strictEqual(`${b4Net.anomalous}/${b4Net.total}`, '136/795');
assert.strictEqual(FROZEN_W6_RESEARCH_EVALUATION.unavailableAttackMetrics.length, 5);
assert.strictEqual(FROZEN_W6_RESEARCH_EVALUATION.benchmark.artifactSizeBytes, 1018399);
assert.strictEqual(FROZEN_W6_RESEARCH_EVALUATION.benchmark.batchThroughputEps, 172477.61);
assert.strictEqual(OTHER_RESEARCH_MODELS_STATUS.find((x) => x.id === 'win_xgb_supervised').status, 'NOT_QUALIFIED');
assert.strictEqual(OTHER_RESEARCH_MODELS_STATUS.find((x) => x.id === 'ubuntu_track').status, 'EXPERIMENTAL');
console.log('[PASS] W7-E frozen research evaluation metrics, denominators & benchmarks verified.');

// 30. W7-E LLM reachable vs reasoning completed vs claims verified vs fallback
const llmReachableNoAnalysis = deriveLlmServiceState(
  { configured_provider: 'ollama', preferred_model: 'qwen3:4b', ollama_health: { reachable: true, requested_model_present: true } },
  null,
  null
);
assert.strictEqual(llmReachableNoAnalysis.serviceReachable, true);
assert.strictEqual(llmReachableNoAnalysis.hasAnalysis, false);
assert.strictEqual(llmReachableNoAnalysis.claimsVerified, false);
assert.strictEqual(llmReachableNoAnalysis.reasoningStatus, 'SERVICE_REACHABLE_NO_ANALYSIS');

const llmFallbackState = deriveLlmServiceState(
  { configured_provider: 'ollama', preferred_model: 'qwen3:4b', ollama_health: { reachable: false } },
  { analysis_id: 'an-1' },
  { verified_claims: [{ claim_id: 'c1' }], reasoning_provenance: { real_local_inference: false, fallback_used: true } }
);
assert.strictEqual(llmFallbackState.reasoningStatus, 'FALLBACK_REASONING');
assert.strictEqual(llmFallbackState.claimsVerified, false);
console.log('[PASS] W7-E LLM reachability vs reasoning completion vs fallback semantics verified.');

// 31. W7-E Shadow scoring unavailable states and actual zero score
assert.strictEqual(classifyShadowScoreSummary({ shadow_scores: [] }, emptyRegW7e).state, 'NO_MODEL_REGISTERED');
assert.strictEqual(classifyShadowScoreSummary({ shadow_scores: [] }, { state: 'POPULATED' }).state, 'NO_OBSERVATIONS');
assert.strictEqual(classifyShadowRowStatus({ status: 'SCORED', model_score: 0 }), 'ACTUAL_ZERO_SCORE');
assert.strictEqual(classifyShadowRowStatus({ status: 'MODEL_DISABLED', model_score: null }), 'MODEL_DISABLED');
assert.strictEqual(classifyShadowRowStatus({ status: 'INCOMPATIBLE_EXTRACTOR', model_score: null }), 'INCOMPATIBLE_MODEL');
assert.strictEqual(classifyShadowRowStatus({ status: 'INSUFFICIENT_COVERAGE', model_score: null }), 'INSUFFICIENT_COVERAGE');
console.log('[PASS] W7-E shadow scoring unavailable & zero-score states verified.');

// 32. W7-E Lifecycle transitions, stale comparison detection & locked activation
assert.deepStrictEqual(LIFECYCLE_TRANSITIONS.RETIRED, []);
assert.ok(LIFECYCLE_TRANSITIONS.EXPERIMENTAL.includes('SHADOW'));
const staleCheck = evaluateComparisonResult(
  {
    comparison_status: 'NO_ELIGIBLE_INCUMBENT',
    compatible_for_comparison: false,
    comparison_hash: 'hash-1',
    candidate: { key: 'win_iforest:1.0.0', artifact_hash: 'old-hash', extractor_revision: 'rev1' }
  },
  { 'win_iforest:1.0.0': { artifact_hash: 'new-hash', feature_extractor_revision: 'rev1' } }
);
assert.strictEqual(staleCheck.isStale, true);
assert.strictEqual(staleCheck.noIncumbent, true);
const preview = buildPromotionBindingPreview(normModels[0], 'SHADOW', { comparison_hash: 'hash-1' }, 'op-1');
assert.strictEqual(preview.activate_operational, false);
assert.strictEqual(preview.expected_current_state, 'EXPERIMENTAL');
assert.strictEqual(preview.expected_artifact_hash, 'abc123');
console.log('[PASS] W7-E lifecycle transitions, stale comparison & locked activation verified.');

// 33. W7-E Mutation retry prevention & credential-change subscription
const origMlFetch = globalThis.fetch;
try {
  let credNotified = 0;
  const unsub = subscribeCredentialChange(() => { credNotified += 1; });
  setApiConfig('http://127.0.0.1:8000', 'op-tok', { adminToken: 'adm-tok' });
  assert.ok(credNotified >= 1, 'subscribeCredentialChange must fire on credential change');
  unsub();

  let mlAttempts = 0;
  globalThis.fetch = async () => {
    mlAttempts += 1;
    return { ok: false, status: 409, statusText: 'Conflict', json: async () => ({ detail: 'Stale comparison_hash' }) };
  };
  await assert.rejects(
    () => api.compareMlModels({ candidate_key: 'win_iforest:1.0.0' }),
    (err) => err.status === 409
  );
  assert.strictEqual(mlAttempts, 1, 'compareMlModels POST must execute exactly 1 HTTP attempt');
  console.log('[PASS] W7-E single-attempt mutation & credential-change invalidation verified.');
} finally {
  globalThis.fetch = origMlFetch;
  resetApiConfig();
}

console.log('=== ALL CLIENT CONFIGURATION TESTS PASSED ===');
