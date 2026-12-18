// W7-G Focused Contract Tests: Governance Decisions, Command Lifecycle, Verification & Rollback
import assert from 'node:assert';

const createMemStorage = () => ({
  store: {},
  getItem(key) { return this.store[key] || null; },
  setItem(key, value) { this.store[key] = String(value); },
  removeItem(key) { delete this.store[key]; },
  clear() { this.store = {}; }
});
globalThis.localStorage = createMemStorage();
globalThis.sessionStorage = createMemStorage();

const { api, setApiConfig, resetApiConfig, subscribeCredentialChange } = await import('./src/api/client.js');
const {
  classifyDecisionState,
  classifyCommandLifecycleStage,
  classifyVerificationState,
  evaluateRollbackEligibility,
  buildRollbackPayload,
  filterGovernanceAuditHistory,
} = await import('./src/utils/governanceState.js');

// 1. Decision status mapping, expired & superseded decisions, mandatory decision_id binding
const pendingFuture = classifyDecisionState(
  { decision_id: 'dec-1', decision: 'HUMAN_APPROVAL', approval_status: 'PENDING', expires_at: '2099-01-01T00:00:00Z' }
);
assert.strictEqual(pendingFuture.isActionable, true);
assert.strictEqual(pendingFuture.hasDecisionId, true);

const expiredDec = classifyDecisionState(
  { decision_id: 'dec-2', decision: 'HUMAN_APPROVAL', approval_status: 'PENDING', expires_at: '2020-01-01T00:00:00Z' }
);
assert.strictEqual(expiredDec.isExpired, true);
assert.strictEqual(expiredDec.approvalStatus, 'EXPIRED');
assert.strictEqual(expiredDec.isActionable, false);

const supersededDec = classifyDecisionState(
  { decision_id: 'dec-3', decision: 'HUMAN_APPROVAL', approval_status: 'SUPERSEDED', expires_at: '2099-01-01T00:00:00Z' }
);
assert.strictEqual(supersededDec.isSuperseded, true);
assert.strictEqual(supersededDec.isActionable, false);

// 2. Command acknowledgement vs execution, OUTCOME_UNKNOWN & simulated execution
const ackedStage = classifyCommandLifecycleStage({ status: 'ACKED' });
assert.strictEqual(ackedStage.stage, 'ACKNOWLEDGED');
assert.strictEqual(ackedStage.isTerminal, false);

const unknownStage = classifyCommandLifecycleStage({ status: 'OUTCOME_UNKNOWN' });
assert.strictEqual(unknownStage.isUnknown, true);
assert.strictEqual(unknownStage.stage, 'OUTCOME_UNKNOWN');

const simStage = classifyCommandLifecycleStage({ status: 'SIMULATED', simulation_only: true });
assert.strictEqual(simStage.stage, 'SIMULATED');

// 3. Verification status mapping
const verSim = classifyVerificationState({
  status: 'SIMULATED',
  simulation_only: true,
  verification_status: 'SIMULATED',
  verification: { expected_outcome: 'BLOCK_IP', observed_outcome: 'SIMULATED', synthetic_observation: true }
});
assert.strictEqual(verSim.status, 'SIMULATED');
assert.strictEqual(verSim.isSimulated, true);
assert.strictEqual(verSim.endpointReportedOnly, true);

// 4. Rollback eligibility, KILL_PROCESS irreversibility, parent binding & completed vs requested
const killElig = evaluateRollbackEligibility({
  command_id: 'cmd-kill',
  command_type: 'KILL_PROCESS',
  status: 'EXECUTED',
  pre_action_state_digest: 'sha256:abc'
});
assert.strictEqual(killElig.eligible, false);
assert.strictEqual(killElig.statusCode, 'ROLLBACK_NOT_SUPPORTED');

const blockElig = evaluateRollbackEligibility({
  command_id: 'cmd-blk',
  command_type: 'BLOCK_SOURCE',
  status: 'SIMULATED',
  target_key: '10.0.0.5',
  pre_action_state_digest: 'sha256:pre123',
  rollback_metadata: { rollback_eligible: true, affected_resource: '10.0.0.5' }
});
assert.strictEqual(blockElig.eligible, true);
assert.strictEqual(blockElig.recoveryAction, 'UNBLOCK_SOURCE');
assert.strictEqual(blockElig.statusCode, 'SIMULATED_ROLLBACK_ELIGIBLE');

const rbPayload = buildRollbackPayload({
  command_id: 'cmd-blk',
  command_type: 'BLOCK_SOURCE',
  status: 'SIMULATED',
  target_key: '10.0.0.5',
  pre_action_state_digest: 'sha256:pre123',
  rollback_metadata: { rollback_eligible: true, affected_resource: '10.0.0.5' }
}, 'False positive');
assert.strictEqual(rbPayload.parent_command_id, 'cmd-blk');
assert.strictEqual(rbPayload.expected_affected_resource, '10.0.0.5');
assert.strictEqual(rbPayload.expected_pre_action_state_digest, 'sha256:pre123');

const rbPending = evaluateRollbackEligibility({
  command_id: 'cmd-blk',
  command_type: 'BLOCK_SOURCE',
  status: 'EXECUTED',
  rollback_status: 'ROLLBACK_PENDING',
  pre_action_state_digest: 'sha256:pre123'
});
assert.strictEqual(rbPending.eligible, false);
assert.strictEqual(rbPending.statusCode, 'ROLLBACK_ALREADY_REQUESTED');

// 5. Bounded audit filtering
const filteredAudit = filterGovernanceAuditHistory({
  historicalDecisions: [{ decision_id: 'd1', incident_id: 'inc-1', decision: 'HOLD' }],
  dispatchedCommands: [{ command_id: 'c1', incident_id: 'inc-1', command_type: 'BLOCK_SOURCE', status: 'SIMULATED' }],
  filters: { decisionStatus: 'HOLD', commandStatus: 'SIMULATED', actionType: 'BLOCK_SOURCE' }
});
assert.strictEqual(filteredAudit.filteredDecisions.length, 1);
assert.strictEqual(filteredAudit.filteredCommands.length, 1);

// 6. Single-attempt approve/reject/rollback, 409/501 handling & credential-change invalidation
const origFetch = globalThis.fetch;
try {
  let credNotifs = 0;
  const unsub = subscribeCredentialChange(() => { credNotifs += 1; });
  setApiConfig('http://127.0.0.1:8000', 'op-tok');
  assert.ok(credNotifs >= 1);
  unsub();

  let calls = 0;
  globalThis.fetch = async (url) => {
    calls += 1;
    if (String(url).includes('/override')) {
      return { ok: false, status: 501, statusText: 'Not Implemented', json: async () => ({ detail: 'Override prohibited' }) };
    }
    return { ok: false, status: 409, statusText: 'Conflict', json: async () => ({ detail: 'Stale decision_id' }) };
  };
  await assert.rejects(() => api.approveGovernanceMitigation('inc-1', { decision_id: 'dec-1' }), (e) => e.status === 409);
  await assert.rejects(() => api.requestGovernedRollback('inc-1', rbPayload), (e) => e.status === 409);
  await assert.rejects(() => api.submitOverrideAttempt('inc-1', 'FORCE_APPROVE', 'test'), (e) => e.status === 501);
  assert.strictEqual(calls, 3, 'Each mutation must execute exactly 1 HTTP attempt');
} finally {
  globalThis.fetch = origFetch;
  resetApiConfig();
}

console.log('=== ALL W7-G CONTRACT TESTS PASSED ===');
