// W7-H.3 Regression Tests (H-01 through H-08 + Rollback Contract Checks)
import assert from 'node:assert';
import React from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { createServer } from 'vite';

const {
  classifyEndpointTelemetryHealth,
  classifyMlRegistryService,
  computeOverallSystemPosture,
} = await import('./src/utils/systemHealth.js');
const { summarizeEndpointFleet } = await import('./src/utils/endpointHealth.js');
const {
  resolveActiveModels,
  classifyRegistryState,
  classifyShadowScoreSummary,
} = await import('./src/utils/mlIntelligence.js');
const { evaluateMlFeedbackEligibility } = await import('./src/utils/mlGovernance.js');
const {
  filterAndSortIncidents,
  resolveVisibleIncidentSelection,
} = await import('./src/utils/incidentQueue.js');
const {
  extractRecommendationTarget,
  buildGovernanceApprovalPayload,
  buildGovernanceRejectionPayload,
  evaluateRollbackEligibility,
  ROLLBACK_ACTION_MAP,
} = await import('./src/utils/governanceState.js');
const { api, setApiConfig, ApiError } = await import('./src/api/client.js');

// 1-4. Endpoint telemetry health (H-03)
const emptyEndpoints = [];
assert.strictEqual(
  classifyEndpointTelemetryHealth({ endpoints: emptyEndpoints, fleet: summarizeEndpointFleet(emptyEndpoints) }).status,
  'NO_DATA'
);

const allOfflineEndpoints = [
  { agent_id: 'w7h-win-01', status: 'OFFLINE' },
  { agent_id: 'w7h-win-02', status: 'OFFLINE' },
];
assert.strictEqual(
  classifyEndpointTelemetryHealth({ endpoints: allOfflineEndpoints, fleet: summarizeEndpointFleet(allOfflineEndpoints) }).status,
  'OFFLINE'
);

const mixedEndpoints = [
  { agent_id: 'w7h-win-01', status: 'ONLINE' },
  { agent_id: 'w7h-win-02', status: 'OFFLINE' },
];
assert.strictEqual(
  classifyEndpointTelemetryHealth({ endpoints: mixedEndpoints, fleet: summarizeEndpointFleet(mixedEndpoints) }).status,
  'DEGRADED'
);

const onlineEndpoints = [{ agent_id: 'w7h-win-01', status: 'ONLINE' }];
const healthyHeartbeat = classifyEndpointTelemetryHealth({
  endpoints: onlineEndpoints,
  fleet: summarizeEndpointFleet(onlineEndpoints),
  conflictCount: 0,
});
assert.strictEqual(healthyHeartbeat.status, 'HEALTHY');
assert.ok(healthyHeartbeat.detail.includes('Heartbeat liveness healthy'));
assert.strictEqual(
  classifyEndpointTelemetryHealth({
    endpoints: onlineEndpoints,
    fleet: summarizeEndpointFleet(onlineEndpoints),
    conflictCount: 2,
  }).status,
  'DEGRADED'
);
assert.strictEqual(computeOverallSystemPosture(['HEALTHY', 'OFFLINE']), 'DEGRADED');
assert.strictEqual(computeOverallSystemPosture(['HEALTHY', 'NO_DATA']), 'DEGRADED');

// 5-8. Unconfigured vs configured-empty vs null/unresolved active_models (H-04)
const unconfiguredErr = new ApiError('Not configured', 503, null, 'UNAVAILABLE', 'ML_REGISTRY_UNCONFIGURED');
const unconfReg = classifyRegistryState(null, unconfiguredErr);
assert.strictEqual(unconfReg.state, 'UNCONFIGURED');
assert.strictEqual(unconfReg.registeredCount, null);
assert.strictEqual(unconfReg.activeCount, null);

const emptyReg = classifyRegistryState({ models: {}, active_models: {} });
assert.strictEqual(emptyReg.state, 'CONFIGURED_EMPTY');
assert.strictEqual(emptyReg.registeredCount, 0);
assert.strictEqual(emptyReg.activeCount, 0);

const nullActiveResolved = resolveActiveModels({
  models: { 'm1:1.0.0': { model_id: 'm1', os: 'windows', lifecycle_state: 'EXPERIMENTAL', execution_mode: 'disabled' } },
  active_models: { windows: null },
});
assert.strictEqual(nullActiveResolved.hasActiveModel, false);

const unresolvedActive = resolveActiveModels({
  models: { 'm1:1.0.0': { model_id: 'm1', os: 'windows', lifecycle_state: 'APPROVED', execution_mode: 'shadow' } },
  active_models: { windows: 'missing:9.9.9' },
});
assert.strictEqual(unresolvedActive.hasActiveModel, false);
assert.strictEqual(unresolvedActive.unresolvedReferences.length, 1);

const unconfSvc = classifyMlRegistryService(null, unconfiguredErr);
assert.strictEqual(unconfSvc.status, 'UNCONFIGURED');
assert.strictEqual(unconfSvc.modelCount, null);
assert.strictEqual(unconfSvc.activeCount, null);

const emptySvc = classifyMlRegistryService({ models: {}, active_models: {} });
assert.strictEqual(emptySvc.status, 'HEALTHY');
assert.strictEqual(emptySvc.modelCount, 0);
assert.strictEqual(emptySvc.activeCount, 0);

assert.strictEqual(classifyShadowScoreSummary({ shadow_scores: [] }, unconfReg).state, 'REGISTRY_UNAVAILABLE');
assert.strictEqual(
  evaluateMlFeedbackEligibility({ registryClass: unconfReg, registryPayload: null, hasAdminToken: true, shadowRows: [] }).reasonCode,
  'REGISTRY_UNCONFIGURED'
);

// 10-12. Filtered incident selection consistency (H-06)
const fixtureIncidents = [
  { incident_id: 'W7H-INC-001', approval_status: 'APPROVED', max_severity: 'HIGH', status: 'DECIDED', updated_at: '2026-12-18T10:00:00Z' },
  { incident_id: 'W7H-INC-003', approval_status: 'PENDING', max_severity: 'CRITICAL', status: 'DECIDED', updated_at: '2026-12-18T10:05:00Z' },
];
const pendingOnly = filterAndSortIncidents(fixtureIncidents, { approval: 'PENDING' });
const selAfterFilter = resolveVisibleIncidentSelection(pendingOnly, 'W7H-INC-001');
assert.strictEqual(selAfterFilter.selectedIncident?.incident_id, 'W7H-INC-003');
assert.strictEqual(selAfterFilter.isSelectionFilteredOut, true);

const emptyFiltered = filterAndSortIncidents(fixtureIncidents, { search: 'NO_MATCH' });
const selEmpty = resolveVisibleIncidentSelection(emptyFiltered, 'W7H-INC-001');
assert.strictEqual(selEmpty.selectedIncident, null);

const selAfterReset = resolveVisibleIncidentSelection(fixtureIncidents, 'W7H-INC-001');
assert.strictEqual(selAfterReset.selectedIncident?.incident_id, 'W7H-INC-001');
assert.strictEqual(selAfterReset.isSelectionFilteredOut, false);

// 13-18. Target identity, single-action approval serialization, reason, anti-bulk guard & binding (H-07, H-08)
const isolateRec = {
  type: 'ISOLATE_HOST',
  target_agent_id: 'w7h-win-01',
  recommendation_id: 'W7H-REC-003',
  parameters: { agent_id: 'w7h-win-01' },
};
const parsedTarget = extractRecommendationTarget(isolateRec);
assert.strictEqual(parsedTarget.actionType, 'ISOLATE_HOST');
assert.strictEqual(parsedTarget.targetAgentId, 'w7h-win-01');
assert.strictEqual(parsedTarget.targetDisplay, 'w7h-win-01');
assert.strictEqual(parsedTarget.isAmbiguousOrMissing, false);

const missingTarget = extractRecommendationTarget({ type: 'BLOCK_SOURCE_IP' });
assert.strictEqual(missingTarget.isAmbiguousOrMissing, true);

const approvalPayload = buildGovernanceApprovalPayload({
  decisionId: 'W7H-GD-003',
  action: parsedTarget.actionType,
  isBulkApproval: false,
  analystName: 'alice',
  reason: 'Verified containment target',
  recommendationId: parsedTarget.recommendationId,
  targetAgentId: parsedTarget.targetAgentId,
});
assert.strictEqual(approvalPayload.action, 'ISOLATE_HOST');
assert.strictEqual(approvalPayload.reason, 'Verified containment target');
assert.strictEqual(approvalPayload.decision_id, 'W7H-GD-003');
assert.strictEqual(approvalPayload.recommendation_id, 'W7H-REC-003');
assert.strictEqual(approvalPayload.target_agent_id, 'w7h-win-01');
assert.strictEqual('action_type' in approvalPayload, false);
assert.strictEqual('notes' in approvalPayload, false);

assert.throws(
  () => buildGovernanceApprovalPayload({ decisionId: 'W7H-GD-003', action: null, isBulkApproval: false }),
  /requires a specific valid action/
);
assert.throws(
  () => buildGovernanceApprovalPayload({ decisionId: '', action: 'ISOLATE_HOST' }),
  /valid decision_id/
);
assert.throws(
  () => buildGovernanceRejectionPayload({ decisionId: '' }),
  /valid decision_id/
);

const origFetch = globalThis.fetch;
try {
  let capturedBody = null;
  setApiConfig('http://127.0.0.1:8000', 'op-token');
  globalThis.fetch = async (_url, init) => {
    capturedBody = JSON.parse(init.body);
    return { ok: true, status: 200, json: async () => ({ status: 'APPROVED' }) };
  };
  await api.approveGovernanceMitigation('W7H-INC-003', {
    decision_id: 'W7H-GD-003',
    action_type: 'ISOLATE_HOST',
    notes: 'Legacy caller justification',
  });
  assert.strictEqual(capturedBody.action, 'ISOLATE_HOST');
  assert.strictEqual(capturedBody.reason, 'Legacy caller justification');
  assert.strictEqual('action_type' in capturedBody, false);
  assert.strictEqual('notes' in capturedBody, false);
} finally {
  globalThis.fetch = origFetch;
}

// 19. Rollback contract checks (Section 11)
assert.strictEqual(ROLLBACK_ACTION_MAP.BLOCK_SOURCE_IP, 'UNBLOCK_SOURCE');
assert.strictEqual(
  evaluateRollbackEligibility({ command_id: 'k1', command_type: 'KILL_PROCESS', status: 'EXECUTED', pre_action_state_digest: 'sha256:x', rollback_metadata: { rollback_eligible: true } }).statusCode,
  'ROLLBACK_NOT_SUPPORTED'
);
assert.strictEqual(
  evaluateRollbackEligibility({ command_id: 'm1', command_type: 'ISOLATE_HOST', status: 'SIMULATED' }).statusCode,
  'ROLLBACK_UNAVAILABLE'
);
assert.strictEqual(
  evaluateRollbackEligibility({
    command_id: 'b1',
    command_type: 'BLOCK_SOURCE_IP',
    status: 'SIMULATED',
    pre_action_state_digest: 'sha256:pre',
    result: { rollback_metadata: { rollback_eligible: true, affected_resource: '10.0.0.9' } },
  }).eligible,
  true
);

// 9 & 20. SSR regressions for Overview (H-05), Incidents empty state (H-06), Governance target (H-07), Drift overflow (H-02) & Badges (H-01)
const vite = await createServer({ server: { middlewareMode: true }, appType: 'custom', logLevel: 'silent' });
try {
  const { OverviewPage } = await vite.ssrLoadModule('/src/pages/OverviewPage.jsx');
  const overviewHtml = renderToStaticMarkup(
    React.createElement(OverviewPage, {
      incidents: [{ incident_id: 'W7H-INC-003', max_severity: 'CRITICAL', status: 'DECIDED', approval_status: 'PENDING', mitigation_dispatched_count: 1 }],
      endpoints: onlineEndpoints,
      reasoningHealth: { configured_provider: 'mock' },
      isLoading: false,
      onSelectIncident: () => {},
      onNavigate: () => {},
    })
  );
  assert.ok(overviewHtml.includes('Command Dispatched'));
  assert.ok(!overviewHtml.includes('1 Queued'));
  assert.ok(overviewHtml.includes('Live registry status available in System Health.'));
  assert.ok(!overviewHtml.includes('Rules-only fallback; no active production ML'));

  const { IncidentsPage } = await vite.ssrLoadModule('/src/pages/IncidentsPage.jsx');
  const emptyIncHtml = renderToStaticMarkup(
    React.createElement(IncidentsPage, {
      incidents: [],
      isLoading: false,
      selectedIncidentId: 'W7H-INC-001',
      onSelectIncident: () => {},
      onNavigate: () => {},
    })
  );
  assert.ok(emptyIncHtml.includes('No Visible Incident Selected'));
  assert.ok(!emptyIncHtml.includes('Investigate Evidence, Assessment'));

  const { GovernanceDecisionSection } = await vite.ssrLoadModule('/src/components/governance/GovernanceDecisionSection.jsx');
  const govHtml = renderToStaticMarkup(
    React.createElement(GovernanceDecisionSection, {
      activeIncident: { incident_id: 'W7H-INC-003', max_severity: 'HIGH' },
      assessment: { trust_score: 0.7, risk_score: 0.8 },
      decision: { decision_id: 'W7H-GD-003', decision: 'HUMAN_APPROVAL' },
      governanceStatus: {
        decision_id: 'W7H-GD-003',
        approval_status: 'PENDING',
        recommendations: [isolateRec],
      },
      onApprove: () => {},
      onReject: () => {},
    })
  );
  assert.ok(govHtml.includes('w7h-win-01'));
  assert.ok(govHtml.includes('W7H-REC-003'));
  assert.ok(govHtml.includes('soc-btn-approve'));
  assert.ok(govHtml.includes('soc-btn-reject'));
  assert.ok(govHtml.includes('bg-emerald-700'));
  assert.ok(!govHtml.includes('bg-emerald-600'));
  assert.ok(!govHtml.includes('bg-rose-600'));

  const { DriftMonitorPanel } = await vite.ssrLoadModule('/src/components/ml/DriftMonitorPanel.jsx');
  const driftHtml = renderToStaticMarkup(
    React.createElement(DriftMonitorPanel, {
      driftPayload: { overall_drift_status: 'BASELINE_UNAVAILABLE' },
      filters: { agentId: '', featureFamily: '', baselineId: '', windowHours: 24 },
      onFiltersChange: () => {},
      onRefresh: () => {},
    })
  );
  assert.ok(driftHtml.includes('[overflow-wrap:anywhere]'));
  assert.ok(driftHtml.includes('soc-btn-primary'));
  assert.ok(driftHtml.includes('bg-cyan-700'));
  assert.ok(!driftHtml.includes('bg-cyan-600'));

  const fs = await import('node:fs/promises');
  const indexCss = await fs.readFile(new URL('./src/index.css', import.meta.url), 'utf8');
  const lightWhiteIdx = indexCss.indexOf('html:not(.dark) .text-white');
  const btnPrimaryIdx = indexCss.indexOf('html:not(.dark) .soc-btn-primary');
  const btnApproveIdx = indexCss.indexOf('html:not(.dark) .soc-btn-approve');
  const btnRejectIdx = indexCss.indexOf('html:not(.dark) .soc-btn-reject');
  assert.ok(lightWhiteIdx !== -1 && btnPrimaryIdx > lightWhiteIdx);
  assert.ok(btnApproveIdx > lightWhiteIdx && btnRejectIdx > lightWhiteIdx);
  assert.ok(indexCss.includes('#0e7490') && indexCss.includes('#155e75'));
  assert.ok(indexCss.includes('#047857') && indexCss.includes('#065f46'));
  assert.ok(indexCss.includes('#be123c') && indexCss.includes('#9f1239'));
  assert.ok(indexCss.includes('color: #ffffff;'));

  const { SeverityPieChart } = await vite.ssrLoadModule('/src/components/charts/SeverityPieChart.jsx');
  const pieSource = await import('node:fs/promises').then((fs) =>
    fs.readFile(new URL('./src/components/charts/SeverityPieChart.jsx', import.meta.url), 'utf8')
  );
  assert.ok(typeof SeverityPieChart === 'function');
  assert.ok(pieSource.includes('recharts-legend-item-text'));
  assert.ok(pieSource.includes('var(--soc-text-secondary)'));

  const { AiMlPage } = await vite.ssrLoadModule('/src/pages/AiMlPage.jsx');
  const aiMlHtml = renderToStaticMarkup(
    React.createElement(AiMlPage, {
      incidents: [],
      reasoningHealth: { configured_provider: 'mock' },
      onNavigate: () => {},
    })
  );
  assert.ok(aiMlHtml.includes('soc-btn-primary'));
  assert.ok(aiMlHtml.includes('bg-cyan-700'));
  assert.ok(!aiMlHtml.includes('bg-cyan-600'));

  const { GovernancePage } = await vite.ssrLoadModule('/src/pages/GovernancePage.jsx');
  const govPageHtml = renderToStaticMarkup(
    React.createElement(GovernancePage, {
      incidents: [{ incident_id: 'W7H-INC-003', max_severity: 'HIGH' }],
      selectedIncidentId: 'W7H-INC-003',
      onSelectIncident: () => {},
      onNavigate: () => {},
    })
  );
  assert.ok(govPageHtml.includes('soc-btn-primary'));
  assert.ok(govPageHtml.includes('bg-cyan-700'));
  assert.ok(!govPageHtml.includes('bg-cyan-600'));

  const { DecisionBadge } = await vite.ssrLoadModule('/src/components/common/Badges.jsx');
  const badgeHtml = renderToStaticMarkup(React.createElement(DecisionBadge, { decision: 'HUMAN_APPROVAL' }));
  assert.ok(badgeHtml.includes('dark:text-amber-300'));
} finally {
  await vite.close();
}

console.log('=== ALL W7-H.3 REGRESSION TESTS PASSED ===');
