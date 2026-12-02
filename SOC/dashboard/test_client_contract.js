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

// Import client
const { getApiConfig, setApiConfig, resetApiConfig, api } = await import('./src/api/client.js');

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
} finally {
  globalThis.fetch = origFetch;
  resetApiConfig();
}

console.log('=== ALL CLIENT CONFIGURATION TESTS PASSED ===');
