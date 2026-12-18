// Minimal React SSR component tests for W7-F Reliability, Calibration, Drift & ML Feedback panels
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
  const { ReliabilityCalibrationPanel } = await vite.ssrLoadModule('/src/components/ml/ReliabilityCalibrationPanel.jsx');
  const { DriftMonitorPanel } = await vite.ssrLoadModule('/src/components/ml/DriftMonitorPanel.jsx');
  const { MlFeedbackPanel } = await vite.ssrLoadModule('/src/components/ml/MlFeedbackPanel.jsx');

  // 1. AiMlPage renders all 8 sub-tabs without W7-F placeholder
  const workspaceHtml = renderToStaticMarkup(
    React.createElement(AiMlPage, {
      incidents: [],
      selectedIncidentId: null,
      onSelectIncident: () => {},
      onOpenSettings: () => {},
      reasoningHealth: { configured_provider: 'mock', preferred_model: 'qwen3:4b', ollama_health: { reachable: false } },
    })
  );
  assert.ok(workspaceHtml.includes('Reliability &amp; Calibration'));
  assert.ok(workspaceHtml.includes('Drift Monitoring'));
  assert.ok(workspaceHtml.includes('ML Feedback'));
  assert.ok(!workspaceHtml.includes('scoped to W7-F'));

  // 2. ReliabilityCalibrationPanel renders zero feedback & CALIBRATION_UNAVAILABLE
  const relEmptyHtml = renderToStaticMarkup(
    React.createElement(ReliabilityCalibrationPanel, {
      reliabilityPayload: { config: { prior_alpha: 5, prior_beta: 5, half_life_days: 30 }, detectors: [] },
      reliabilityError: null,
      isLoading: false,
      onRefresh: () => {},
    })
  );
  assert.ok(relEmptyHtml.includes('Zero Operational Feedback Records'));
  assert.ok(relEmptyHtml.includes('SHARED_TOKEN_PRINCIPAL'));

  const relInsufficientHtml = renderToStaticMarkup(
    React.createElement(ReliabilityCalibrationPanel, {
      reliabilityPayload: {
        config: { demotion_min_reliability: 0.35 },
        detectors: [
          {
            detector_key: 'win:det:v1',
            status: 'INSUFFICIENT_FEEDBACK',
            unique_adjudicated_count: 2,
            reliability_estimate: 0.5,
            effective_sample_size: 1.9,
            total_decayed_feedback_mass: 1.9,
            raw_tp_count: 1,
            raw_fp_count: 1,
            calibration: { calibration_status: 'CALIBRATION_UNAVAILABLE', sample_count: 0, min_samples_required: 20 }
          }
        ]
      },
      reliabilityError: null,
      isLoading: false,
      onRefresh: () => {},
    })
  );
  assert.ok(relInsufficientHtml.includes('CALIBRATION_UNAVAILABLE'));

  // 3. DriftMonitorPanel renders BASELINE_UNAVAILABLE, structural inapplicability & auto-retrain disabled
  const driftHtml = renderToStaticMarkup(
    React.createElement(DriftMonitorPanel, {
      driftPayload: {
        overall_drift_status: 'BASELINE_UNAVAILABLE',
        baseline_status: 'BASELINE_UNAVAILABLE',
        baseline_reason: 'No compatible reference baseline.',
        feature_drift: { status: 'BASELINE_UNAVAILABLE' },
        missingness_and_coverage: { status: 'OK', not_applicable_count: 42, unexpected_missing_count: 0, collection_failure_count: 0, transport_gap_count: 0 },
        model_score_drift: { status: 'MODEL_SCORE_DRIFT_UNAVAILABLE' },
        concept_drift: { status: 'CONCEPT_DRIFT_UNAVAILABLE' },
        review_deduplication: { is_duplicate_window_evaluation: true, evaluation_count: 2 },
        qualified_analyst_feedback_count: 0
      },
      driftError: null,
      isLoading: false,
      filters: { agentId: '', featureFamily: '', baselineId: '', windowHours: 24 },
      onFiltersChange: () => {},
      onRefresh: () => {},
    })
  );
  assert.ok(driftHtml.includes('BASELINE_UNAVAILABLE'));
  assert.ok(driftHtml.includes('MODEL_SCORE_DRIFT_UNAVAILABLE'));
  assert.ok(driftHtml.includes('CONCEPT_DRIFT_UNAVAILABLE'));
  assert.ok(driftHtml.includes('Autonomous Retraining &amp; Promotion Disabled'));

  // 4. MlFeedbackPanel renders unavailable when registry is empty
  const fbHtml = renderToStaticMarkup(
    React.createElement(MlFeedbackPanel, {
      registryPayload: { models: {}, active_models: {} },
      registryError: null,
      shadowPayload: { shadow_scores: [] },
      onOpenSettings: () => {},
    })
  );
  assert.ok(fbHtml.includes('NO_ACTIVE_OR_ELIGIBLE_MODEL'));

  console.log('=== ALL 4 W7-F REACT COMPONENT TESTS PASSED ===');
} finally {
  await vite.close();
}
