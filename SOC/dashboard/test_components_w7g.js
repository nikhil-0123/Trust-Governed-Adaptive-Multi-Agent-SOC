// Minimal React SSR component tests for W7-G Governance, Lifecycle & Rollback panels
import assert from 'node:assert';
import React from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { createServer } from 'vite';

const vite = await createServer({
  server: { middlewareMode: true },
  appType: 'custom',
  logLevel: 'silent',
});

try {
  const { GovernancePage } = await vite.ssrLoadModule('/src/pages/GovernancePage.jsx');
  const { GovernanceDecisionSection } = await vite.ssrLoadModule('/src/components/governance/GovernanceDecisionSection.jsx');
  const { ResponseLifecycleSection } = await vite.ssrLoadModule('/src/components/governance/ResponseLifecycleSection.jsx');
  const { GovernedRollbackSection } = await vite.ssrLoadModule('/src/components/governance/GovernedRollbackSection.jsx');
  const { GovernanceAuditPolicySection } = await vite.ssrLoadModule('/src/components/governance/GovernanceAuditPolicySection.jsx');

  // 1. GovernancePage renders 4 workspace sections and XSS-safe incident ID
  const govHtml = renderToStaticMarkup(
    React.createElement(GovernancePage, {
      incidents: [{ incident_id: 'inc-<script>xss</script>', max_severity: 'HIGH', status: 'OPEN' }],
      selectedIncidentId: 'inc-<script>xss</script>',
      onSelectIncident: () => {},
    })
  );
  assert.ok(govHtml.includes('Overview &amp; Decisions'));
  assert.ok(govHtml.includes('Response &amp; Verification'));
  assert.ok(govHtml.includes('Governed Rollback'));
  assert.ok(govHtml.includes('Audit &amp; Policy'));
  assert.ok(!govHtml.includes('<script>xss'));
  assert.ok(govHtml.includes('&lt;script&gt;xss'));

  // 2. GovernanceDecisionSection marks expired decision non-actionable
  const decHtml = renderToStaticMarkup(
    React.createElement(GovernanceDecisionSection, {
      activeIncident: { incident_id: 'inc-1', max_severity: 'HIGH' },
      assessment: { trust_score: 0.9, risk_score: 0.7, formula_version: 'v2' },
      governanceStatus: { decision_id: 'dec-exp', decision: 'HUMAN_APPROVAL', approval_status: 'EXPIRED', expires_at: '2020-01-01T00:00:00Z' },
      actionPending: false,
      onApprove: () => {},
      onReject: () => {},
    })
  );
  assert.ok(decHtml.includes('EXPIRED'));

  // 3. ResponseLifecycleSection distinguishes SIMULATED and OUTCOME_UNKNOWN
  const lifeHtml = renderToStaticMarkup(
    React.createElement(ResponseLifecycleSection, {
      commands: [
        { command_id: 'cmd-1', command_type: 'BLOCK_SOURCE', agent_id: 'ag-1', status: 'SIMULATED', simulation_only: true, verification_status: 'SIMULATED', created_at: '2026-12-18T10:00:00Z' },
        { command_id: 'cmd-2', command_type: 'KILL_PROCESS', agent_id: 'ag-1', status: 'OUTCOME_UNKNOWN', created_at: '2026-12-18T10:01:00Z' },
      ],
    })
  );
  assert.ok(lifeHtml.includes('Simulated Execution'));
  assert.ok(lifeHtml.includes('OUTCOME_UNKNOWN'));

  // 4. GovernedRollbackSection enforces ROLLBACK_NOT_SUPPORTED on KILL_PROCESS
  const rbHtml = renderToStaticMarkup(
    React.createElement(GovernedRollbackSection, {
      commands: [
        { command_id: 'cmd-kill', command_type: 'KILL_PROCESS', status: 'EXECUTED', pre_action_state_digest: 'sha256:abc' },
        { command_id: 'cmd-blk', command_type: 'BLOCK_SOURCE', status: 'SIMULATED', target_key: '10.0.0.5', pre_action_state_digest: 'sha256:pre', rollback_metadata: { rollback_eligible: true, affected_resource: '10.0.0.5' } },
      ],
      rollbackPending: false,
      onRequestRollback: () => {},
    })
  );
  assert.ok(rbHtml.includes('ROLLBACK_NOT_SUPPORTED'));
  assert.ok(rbHtml.includes('Request UNBLOCK_SOURCE'));

  // 5. GovernanceAuditPolicySection preserves 501 boundary and bounded window notice
  const audHtml = renderToStaticMarkup(
    React.createElement(GovernanceAuditPolicySection, {
      historicalDecisions: [],
      dispatchedCommands: [],
      governancePolicy: { policy_version: 'v2.0', config_version: '2.0', environment: 'DEMONSTRATION', autonomous_action_allowlist: [] },
      onTestOverride501: () => {},
    })
  );
  assert.ok(audHtml.includes('Verify 501 Override Boundary'));
  assert.ok(audHtml.includes('Bounded per-incident window'));

  console.log('=== ALL 5 W7-G REACT COMPONENT TESTS PASSED ===');
} finally {
  await vite.close();
}
