// W7-H.1 Focused Regression Tests for Security, Contract Alignment & Contrast Fixes
import assert from 'node:assert';
import React from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { createServer } from 'vite';

const { evaluateRollbackEligibility } = await import('./src/utils/governanceState.js');
const { evaluateMlFeedbackEligibility } = await import('./src/utils/mlGovernance.js');
const { STATUS_TONES } = await import('./src/utils/statusSemantics.js');

// 1. Rollback eligibility requires BOTH pre_action_state_digest AND rollback_metadata.rollback_eligible === true
const missingMetaFlag = evaluateRollbackEligibility({
  command_id: 'cmd-no-flag',
  command_type: 'BLOCK_SOURCE',
  status: 'SIMULATED',
  pre_action_state_digest: 'sha256:abc',
  rollback_metadata: { rollback_eligible: false, affected_resource: '10.0.0.5' }
});
assert.strictEqual(missingMetaFlag.eligible, false);
assert.strictEqual(missingMetaFlag.statusCode, 'ROLLBACK_INELIGIBLE');

// 2. ML feedback cannot become actionable solely because a shadow score exists without an active model
const noActiveModel = evaluateMlFeedbackEligibility({
  registryClass: { state: 'POPULATED' },
  registryPayload: { models: { 'm:1': { os: 'windows' } }, active_models: {} },
  hasAdminToken: true,
  shadowRows: [{ detection_event_id: 'det-1', model_score: 0.25, scoring_source: 'ml_feature_vector' }]
});
assert.strictEqual(noActiveModel.eligible, false);
assert.strictEqual(noActiveModel.reasonCode, 'NO_ACTIVE_OR_ELIGIBLE_MODEL');

// 3. Light/Dark dual contrast classes in STATUS_TONES and ArchitectureNotices
assert.ok(STATUS_TONES.muted.includes('dark:text-slate-300'));
assert.ok(STATUS_TONES.warning.includes('dark:text-amber-300'));

const vite = await createServer({ server: { middlewareMode: true }, appType: 'custom', logLevel: 'silent' });
try {
  const { GovernancePolicyNotice, ResponseSafetyNotice, EndpointBoundaryNotice } = await vite.ssrLoadModule('/src/components/common/ArchitectureNotices.jsx');
  const noticesHtml = renderToStaticMarkup(
    React.createElement('div', null,
      React.createElement(GovernancePolicyNotice),
      React.createElement(ResponseSafetyNotice),
      React.createElement(EndpointBoundaryNotice)
    )
  );
  assert.ok(noticesHtml.includes('dark:text-amber-200'));
  assert.ok(noticesHtml.includes('dark:text-blue-200'));
  assert.ok(noticesHtml.includes('text-soc-text-secondary'));
} finally {
  await vite.close();
}

console.log('=== ALL W7-H.1 REGRESSION TESTS PASSED ===');
