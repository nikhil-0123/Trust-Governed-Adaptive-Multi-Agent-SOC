// W35-C Regression Tests — Authoritative Governance Target Binding
import assert from 'node:assert';
import React from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { createServer } from 'vite';

const {
  classifyDecisionState,
  extractAuthoritativeActionTarget,
  extractRecommendationTarget,
  resolveGovernanceActionTargets,
} = await import('./src/utils/governanceState.js');

// 1. Valid authoritative binding resolves structured target cleanly
const validGov = {
  decision_id: 'dec-w35c-1',
  decision: 'HUMAN_APPROVAL',
  approval_status: 'PENDING',
  evidence_revision: 'evrev-1',
  policy_version: 'v2.0',
  config_version: 'v2.0',
  expires_at: '2099-12-23T12:00:00Z',
  recommendations: [
    {
      type: 'BLOCK_SOURCE',
      reason: 'Verified evidence shows 15 failed authentication attempts from IP 203.0.113.99.',
      supporting_claims: ['claim_1'],
    },
  ],
  authorized_actions: [
    {
      recommendation_id: 'rec-1',
      action_type: 'BLOCK_SOURCE',
      target_agent_id: '958c8c3a-5ba0-49f3-bae2-77eb72852ca7',
      channel_epochs: [1],
      target_key: 'ip:203.0.113.99',
      canonical_params: { action: 'block', direction: 'inbound', ip: '203.0.113.99' },
      action_fingerprint: '8662c191b5dd2e0b03f54c555eee23065e38420841d5078d3a635d24d094c132',
    },
  ],
};

const resolvedValid = resolveGovernanceActionTargets(validGov);
assert.strictEqual(resolvedValid.length, 1);
assert.strictEqual(resolvedValid[0].targetBindingSource, 'AUTHORITATIVE_BINDING');
assert.strictEqual(resolvedValid[0].isAmbiguousOrMissing, false);
assert.strictEqual(resolvedValid[0].targetAgentId, '958c8c3a-5ba0-49f3-bae2-77eb72852ca7');
assert.strictEqual(resolvedValid[0].targetResource, 'ip:203.0.113.99');
assert.strictEqual(resolvedValid[0].recommendationId, 'rec-1');
assert.strictEqual(resolvedValid[0].targetDisplay, '203.0.113.99 on 958c8c3a-5ba0-49f3-bae2-77eb72852ca7');

// 2. Missing authoritative binding + free-text LLM reason NEVER extracts IP from prose
const missingGov = {
  ...validGov,
  authorized_actions: [],
};
const resolvedMissing = resolveGovernanceActionTargets(missingGov);
assert.strictEqual(resolvedMissing.length, 1);
assert.strictEqual(resolvedMissing[0].targetBindingSource, 'RECOMMENDATION_METADATA');
assert.strictEqual(resolvedMissing[0].isAmbiguousOrMissing, true);
assert.strictEqual(resolvedMissing[0].targetDisplay, 'Unavailable / Ambiguous Target');
assert.strictEqual(extractRecommendationTarget(missingGov.recommendations[0]).isAmbiguousOrMissing, true);

// 3. Ambiguous / incomplete authoritative target_key blocks approval
const ambiguousAction = extractAuthoritativeActionTarget({
  recommendation_id: 'rec-1',
  action_type: 'BLOCK_SOURCE',
  target_agent_id: '958c8c3a-5ba0-49f3-bae2-77eb72852ca7',
  target_key: 'ip:',
  canonical_params: {},
  action_fingerprint: 'abc123',
});
assert.strictEqual(ambiguousAction.isAmbiguousOrMissing, true);
assert.strictEqual(ambiguousAction.targetDisplay, 'Unavailable / Ambiguous Target');

// 4. Stale / superseded decision is non-actionable
const staleState = classifyDecisionState({
  ...validGov,
  approval_status: 'SUPERSEDED',
});
assert.strictEqual(staleState.isSuperseded, true);
assert.strictEqual(staleState.isActionable, false);

// 5. SSR render check for GovernanceDecisionSection with valid vs missing authoritative bindings
const vite = await createServer({
  server: { middlewareMode: true },
  appType: 'custom',
});
try {
  const { GovernanceDecisionSection } = await vite.ssrLoadModule('/src/components/governance/GovernanceDecisionSection.jsx');
  const htmlValid = renderToStaticMarkup(
    React.createElement(GovernanceDecisionSection, {
      activeIncident: { incident_id: 'inc-w35c', max_severity: 'HIGH' },
      assessment: { trust_score: 0.51, risk_score: 0.79, formula_version: 'severity_anchored_v2' },
      decision: validGov,
      governanceStatus: validGov,
      actionPending: false,
      onApprove: async () => {},
      onReject: async () => {},
    })
  );
  assert.ok(htmlValid.includes('203.0.113.99 on 958c8c3a-5ba0-49f3-bae2-77eb72852ca7'));
  assert.ok(htmlValid.includes('Target Key: ip:203.0.113.99'));
  assert.ok(!htmlValid.includes('Target unavailable or ambiguous'));

  const htmlMissing = renderToStaticMarkup(
    React.createElement(GovernanceDecisionSection, {
      activeIncident: { incident_id: 'inc-w35c', max_severity: 'HIGH' },
      assessment: { trust_score: 0.51, risk_score: 0.79, formula_version: 'severity_anchored_v2' },
      decision: missingGov,
      governanceStatus: missingGov,
      actionPending: false,
      onApprove: async () => {},
      onReject: async () => {},
    })
  );
  assert.ok(htmlMissing.includes('Unavailable / Ambiguous Target'));
  assert.ok(htmlMissing.includes('Target unavailable or ambiguous'));
} finally {
  await vite.close();
}

console.log('W35-C governance target binding regression tests passed!');
