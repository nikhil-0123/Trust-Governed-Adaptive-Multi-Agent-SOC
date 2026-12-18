// Minimal React SSR component tests for W7-E AI & ML Intelligence panels (zero new dependencies).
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
  const { AiMlPage } = await vite.ssrLoadModule('/src/pages/AiMlPage.jsx');
  const { ModelRegistryPanel } = await vite.ssrLoadModule('/src/components/ml/ModelRegistryPanel.jsx');
  const { ResearchEvaluationPanel } = await vite.ssrLoadModule('/src/components/ml/ResearchEvaluationPanel.jsx');
  const { ShadowScoringPanel } = await vite.ssrLoadModule('/src/components/ml/ShadowScoringPanel.jsx');
  const { ModelLifecyclePanel } = await vite.ssrLoadModule('/src/components/ml/ModelLifecyclePanel.jsx');

  // 1. AiMlPage renders 5 workspace sub-tabs and W7-F scope notice
  const workspaceHtml = renderToStaticMarkup(
    React.createElement(AiMlPage, {
      incidents: [],
      selectedIncidentId: null,
      onSelectIncident: () => {},
      onOpenSettings: () => {},
      reasoningHealth: { configured_provider: 'mock', preferred_model: 'qwen3:4b', ollama_health: { reachable: false } },
    })
  );
  assert.ok(workspaceHtml.includes('LLM Reasoning'));
  assert.ok(workspaceHtml.includes('Native ML Registry'));
  assert.ok(workspaceHtml.includes('Research Evaluation'));
  assert.ok(workspaceHtml.includes('Shadow Scoring'));
  assert.ok(workspaceHtml.includes('Lifecycle &amp; Audit'));
  assert.ok(workspaceHtml.includes('Reliability &amp; Calibration'));
  assert.ok(workspaceHtml.includes('Drift Monitoring'));
  assert.ok(workspaceHtml.includes('ML Feedback'));
  assert.ok(!workspaceHtml.includes('scoped to W7-F'));
  console.log('[PASS] W7-E SSR Test 1: AiMlPage 8-tab workspace & W7-F integration verified.');

  // 2. ModelRegistryPanel distinguishes unconfigured vs empty vs populated XSS-safe metadata
  const unconfHtml = renderToStaticMarkup(
    React.createElement(ModelRegistryPanel, {
      registryPayload: null,
      registryError: { status: 503, code: 'ML_REGISTRY_UNCONFIGURED', message: 'SOC_ML_REGISTRY_DIR is not configured' },
      isLoading: false,
      onRefresh: () => {},
    })
  );
  assert.ok(unconfHtml.includes('ML_REGISTRY_UNCONFIGURED'));

  const emptyHtml = renderToStaticMarkup(
    React.createElement(ModelRegistryPanel, {
      registryPayload: { models: {}, active_models: {} },
      registryError: null,
      isLoading: false,
      onRefresh: () => {},
    })
  );
  assert.ok(emptyHtml.includes('CONFIGURED_EMPTY_REGISTRY'));

  const hostileModelHtml = renderToStaticMarkup(
    React.createElement(ModelRegistryPanel, {
      registryPayload: {
        models: {
          'm1:1.0.0': {
            model_id: 'model-<script>xss</script>',
            model_version: '1.0.0',
            os: 'windows',
            model_type: 'iforest',
            lifecycle_state: 'EXPERIMENTAL',
            execution_mode: 'disabled',
          },
        },
        active_models: {},
      },
      registryError: null,
      isLoading: false,
      onRefresh: () => {},
    })
  );
  assert.ok(!hostileModelHtml.includes('<script>xss'));
  assert.ok(hostileModelHtml.includes('&lt;script&gt;xss'));
  console.log('[PASS] W7-E SSR Test 2: ModelRegistryPanel states & XSS escaping verified.');

  // 3. ResearchEvaluationPanel displays frozen banner, B4 metrics, denominators & unavailable attack metrics
  const researchHtml = renderToStaticMarkup(React.createElement(ResearchEvaluationPanel));
  assert.ok(researchHtml.includes('FROZEN RESEARCH EVALUATION'));
  assert.ok(researchHtml.includes('iforest_reference_n100_ms512'));
  assert.ok(researchHtml.includes('1.3961%'));
  assert.ok(researchHtml.includes('39/60'));
  assert.ok(researchHtml.includes('136/795'));
  assert.ok(researchHtml.includes('UNAVAILABLE'));
  assert.ok(researchHtml.includes('NOT_QUALIFIED'));
  assert.ok(!researchHtml.includes('D:\\TGAM-SOC-Datasets'));
  console.log('[PASS] W7-E SSR Test 3: ResearchEvaluationPanel frozen metrics, caveats & path hygiene verified.');

  // 4. ShadowScoringPanel distinguishes NO_MODEL_REGISTERED and actual zero score
  const shadowNoModelHtml = renderToStaticMarkup(
    React.createElement(ShadowScoringPanel, {
      shadowPayload: { shadow_scores: [], count: 0 },
      shadowError: null,
      isLoading: false,
      registryPayload: { models: {}, active_models: {} },
      registryError: null,
      filters: { osName: '', agentId: '', limit: 50 },
      onFiltersChange: () => {},
      onRefresh: () => {},
    })
  );
  assert.ok(shadowNoModelHtml.includes('NO_MODEL_REGISTERED'));

  const shadowZeroHtml = renderToStaticMarkup(
    React.createElement(ShadowScoringPanel, {
      shadowPayload: {
        shadow_scores: [
          {
            shadow_id: 'sh-1',
            created_at: '2026-12-18T10:00:00Z',
            agent_id: 'agent-1',
            os: 'windows',
            model_id: 'iforest',
            model_version: '1.0.0',
            model_score: 0,
            threshold_value: 0.039725,
            status: 'SCORED',
            coverage_status: 'FULL_COVERAGE',
            missing_feature_count: 0,
          },
        ],
        count: 1,
      },
      shadowError: null,
      isLoading: false,
      registryPayload: { models: { 'iforest:1.0.0': { os: 'windows', lifecycle_state: 'SHADOW' } }, active_models: {} },
      registryError: null,
      filters: { osName: '', agentId: '', limit: 50 },
      onFiltersChange: () => {},
      onRefresh: () => {},
    })
  );
  assert.ok(shadowZeroHtml.includes('0.000000'));
  assert.ok(shadowZeroHtml.includes('ACTUAL_ZERO_SCORE'));
  console.log('[PASS] W7-E SSR Test 4: ShadowScoringPanel unavailable & zero-score rendering verified.');

  // 5. ModelLifecyclePanel renders disabled lifecycle controls & state machine
  const lifecycleHtml = renderToStaticMarkup(
    React.createElement(ModelLifecyclePanel, {
      registryPayload: { models: {}, active_models: {} },
      registryError: null,
      auditPayload: { audit: [] },
      auditError: null,
      isLoading: false,
      onRefresh: () => {},
    })
  );
  assert.ok(lifecycleHtml.includes('EXECUTION DISABLED'));
  assert.ok(lifecycleHtml.includes('Promote Model (Disabled)'));
  assert.ok(lifecycleHtml.includes('Rollback Model (Disabled)'));
  assert.ok(lifecycleHtml.includes('Operational Activation: false'));
  console.log('[PASS] W7-E SSR Test 5: ModelLifecyclePanel disabled controls & state machine verified.');

  console.log('=== ALL 5 W7-E REACT COMPONENT TESTS PASSED ===');
} finally {
  await vite.close();
}
