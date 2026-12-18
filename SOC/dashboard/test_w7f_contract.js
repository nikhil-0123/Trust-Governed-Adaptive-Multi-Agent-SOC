// W7-F Focused Contract Tests: Adaptive Reliability, Calibration, Drift & Admin ML Feedback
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
  RELIABILITY_MATH_SPEC,
  summarizeDetectorReliability,
  classifyCalibrationState,
  classifyDriftSummary,
  evaluateMlFeedbackEligibility,
} = await import('./src/utils/mlGovernance.js');

// 1. Zero feedback, prior-only reliability & insufficient evidence
const coldStart = summarizeDetectorReliability(
  { detector_key: 'win:rule:v1', status: 'COLD_START', unique_adjudicated_count: 0, reliability_estimate: 0.5 },
  { demotion_min_reliability: 0.35 }
);
assert.strictEqual(coldStart.isPriorOnly, true);
assert.strictEqual(coldStart.isSufficient, false);
assert.strictEqual(coldStart.advisoryDemotion, false);
assert.strictEqual(RELIABILITY_MATH_SPEC.formulaVersion, 'decayed_beta_bernoulli_v1');

const insuff = summarizeDetectorReliability(
  {
    detector_key: 'win:rule:v1',
    status: 'INSUFFICIENT_FEEDBACK',
    unique_adjudicated_count: 4,
    reliability_estimate: 0.3,
    shared_principal_only: true,
    identity_assurance_limitation: 'shared token'
  },
  { demotion_min_reliability: 0.35 }
);
assert.strictEqual(insuff.isPriorOnly, false);
assert.strictEqual(insuff.isSufficient, false);
assert.strictEqual(insuff.advisoryDemotion, true);
assert.strictEqual(insuff.provenanceScope, 'SHARED_TOKEN_PRINCIPAL');

// 2. Missing calibration vs numeric zero & calibration bin filtering
const calUnavail = classifyCalibrationState({
  calibration_status: 'CALIBRATION_UNAVAILABLE',
  sample_count: 0,
  min_samples_required: 20,
  brier_score: null,
  expected_calibration_error: null,
  reliability_bins: []
});
assert.strictEqual(calUnavail.isAvailable, false);
assert.strictEqual(calUnavail.brierScore, null);
assert.strictEqual(calUnavail.ece, null);

const calReady = classifyCalibrationState({
  calibration_status: 'CALIBRATION_DIAGNOSTIC_READY',
  sample_count: 25,
  min_samples_required: 20,
  brier_score: 0.0,
  expected_calibration_error: 0.0,
  mean_predicted_confidence: 0.8,
  observed_tp_proportion: 0.8,
  reliability_bins: [
    { bin_index: 0, count: 0, mean_predicted_confidence: null, observed_tp_proportion: null },
    { bin_index: 8, count: 25, mean_predicted_confidence: 0.8, observed_tp_proportion: 0.8 }
  ]
});
assert.strictEqual(calReady.isAvailable, true);
assert.strictEqual(calReady.brierScore, 0);
assert.strictEqual(calReady.bins.length, 1);

// 3. Drift baseline compatibility, structural inapplicability, overlapping windows & concept drift unavailable
const driftUnavail = classifyDriftSummary(null, { message: 'backend down' });
assert.strictEqual(driftUnavail.overallStatus, 'DRIFT_UNAVAILABLE');

const driftParsed = classifyDriftSummary({
  overall_drift_status: 'BASELINE_INCOMPATIBLE',
  baseline_status: 'BASELINE_INCOMPATIBLE',
  baseline_reason: 'extractor revision mismatch',
  feature_drift: { status: 'BASELINE_INCOMPATIBLE' },
  missingness_and_coverage: { status: 'COVERAGE_DEGRADED', not_applicable_count: 120, unexpected_missing_count: 2 },
  model_score_drift: { status: 'MODEL_SCORE_DRIFT_UNAVAILABLE' },
  concept_drift: { status: 'CONCEPT_DRIFT_UNAVAILABLE' },
  review_deduplication: { is_duplicate_window_evaluation: true, evaluation_count: 3 }
});
assert.strictEqual(driftParsed.baselineStatus, 'BASELINE_INCOMPATIBLE');
assert.strictEqual(driftParsed.coverageStatus, 'COVERAGE_DEGRADED');
assert.strictEqual(driftParsed.modelScoreDriftStatus, 'MODEL_SCORE_DRIFT_UNAVAILABLE');
assert.strictEqual(driftParsed.conceptDriftStatus, 'CONCEPT_DRIFT_UNAVAILABLE');
assert.strictEqual(driftParsed.isDuplicateWindow, true);
assert.strictEqual(driftParsed.evaluationCount, 3);

// 4. ML feedback eligibility gates (requires active_models and non-synthetic operational rows)
assert.strictEqual(
  evaluateMlFeedbackEligibility({ registryClass: { state: 'CONFIGURED_EMPTY' }, registryPayload: { active_models: {} }, hasAdminToken: true, shadowRows: [] }).reasonCode,
  'NO_ACTIVE_OR_ELIGIBLE_MODEL'
);
assert.strictEqual(
  evaluateMlFeedbackEligibility({ registryClass: { state: 'POPULATED' }, registryPayload: { active_models: {} }, hasAdminToken: true, shadowRows: [{ detection_event_id: 'd1', model_score: 0.1 }] }).reasonCode,
  'NO_ACTIVE_OR_ELIGIBLE_MODEL'
);
const ACTIVE_WIN_REGISTRY = {
  models: {
    'm1:1.0.0': { model_id: 'm1', model_version: '1.0.0', os: 'windows', lifecycle_state: 'APPROVED', execution_mode: 'shadow' }
  },
  active_models: { windows: 'm1:1.0.0' }
};
assert.strictEqual(
  evaluateMlFeedbackEligibility({ registryClass: { state: 'POPULATED' }, registryPayload: ACTIVE_WIN_REGISTRY, hasAdminToken: false, shadowRows: [{ detection_event_id: 'd1', model_score: 0.1 }] }).reasonCode,
  'ADMIN_AUTH_REQUIRED'
);
assert.strictEqual(
  evaluateMlFeedbackEligibility({ registryClass: { state: 'POPULATED' }, registryPayload: ACTIVE_WIN_REGISTRY, hasAdminToken: true, shadowRows: [{ detection_event_id: 'd1', model_score: 0.1, scoring_source: 'synthetic_fixture' }] }).reasonCode,
  'NO_ELIGIBLE_SCORED_OBSERVATIONS'
);
assert.strictEqual(
  evaluateMlFeedbackEligibility({ registryClass: { state: 'POPULATED' }, registryPayload: ACTIVE_WIN_REGISTRY, hasAdminToken: true, shadowRows: [{ detection_event_id: 'd1', model_score: 0.1, scoring_source: 'ml_feature_vector' }] }).eligible,
  true
);

// 5. Single-attempt Admin ML feedback mutation & credential-change invalidation
const origFetch = globalThis.fetch;
try {
  let credFired = 0;
  const unsub = subscribeCredentialChange(() => { credFired += 1; });
  setApiConfig('http://127.0.0.1:8000', 'op-tok', { adminToken: 'adm-tok' });
  assert.ok(credFired >= 1);
  unsub();

  let attempts = 0;
  globalThis.fetch = async () => {
    attempts += 1;
    return { ok: false, status: 422, statusText: 'Unprocessable Entity', json: async () => ({ detail: 'synthetic rejected' }) };
  };
  await assert.rejects(
    () => api.submitMlFeedback({ detection_event_id: 'd1', confirmed_label: 0, analyst_id: 'a', source_ref: 'ref' }),
    (err) => err.status === 422
  );
  assert.strictEqual(attempts, 1, 'submitMlFeedback must never auto-retry');
} finally {
  globalThis.fetch = origFetch;
  resetApiConfig();
}

console.log('=== ALL W7-F CONTRACT TESTS PASSED ===');
