/**
 * W7-F: Pure helpers for Adaptive Detector Reliability, Confidence Calibration,
 * Feature/Model Drift Monitoring, and Controlled Admin ML Feedback.
 * Uses backend-authoritative values without recomputing replacement scores.
 */

import { resolveActiveModels } from './mlIntelligence.js';

export const RELIABILITY_MATH_SPEC = Object.freeze({
  formulaVersion: 'decayed_beta_bernoulli_v1',
  equations: [
    'w_i = 2^(-age_i / half_life)',
    'alpha = alpha_0 + sum(w_i * y_i)',
    'beta = beta_0 + sum(w_i * (1 - y_i))',
    'H = alpha / (alpha + beta)',
    'n_eff = (sum(w_i))^2 / sum(w_i^2)'
  ],
  advisoryOnlyNote: 'Adaptive reliability supports advisory visibility and demotion recommendations only. It cannot authorize model promotion, operational activation, or containment.'
});

export function summarizeDetectorReliability(detectorRow, config = {}) {
  const status = String(detectorRow?.status || 'COLD_START').toUpperCase();
  const uniqueAdj = Number(detectorRow?.unique_adjudicated_count ?? 0);
  const demotionThreshold = Number(config?.demotion_min_reliability ?? 0.35);
  const reliability = typeof detectorRow?.reliability_estimate === 'number'
    ? detectorRow.reliability_estimate
    : null;

  const isPriorOnly = uniqueAdj === 0 || status === 'COLD_START';
  const isSufficient = status === 'QUALIFIED_EXPERIMENTAL';
  const advisoryDemotion = !isPriorOnly && reliability !== null && reliability < demotionThreshold;

  return {
    status,
    isPriorOnly,
    isSufficient,
    advisoryDemotion,
    demotionThreshold,
    sharedPrincipalOnly: Boolean(detectorRow?.shared_principal_only),
    singleSourceWarning: Boolean(detectorRow?.single_source_warning),
    provenanceScope: detectorRow?.identity_assurance_limitation
      ? 'SHARED_TOKEN_PRINCIPAL'
      : 'INDIVIDUAL_OR_UNSPECIFIED'
  };
}

export function classifyCalibrationState(calibrationObj) {
  if (!calibrationObj) {
    return {
      state: 'CALIBRATION_UNAVAILABLE',
      isAvailable: false,
      brierScore: null,
      ece: null,
      bins: []
    };
  }
  const rawStatus = String(calibrationObj.calibration_status || 'CALIBRATION_UNAVAILABLE').toUpperCase();
  const bins = Array.isArray(calibrationObj.reliability_bins) ? calibrationObj.reliability_bins : [];
  const isReady = rawStatus === 'CALIBRATION_DIAGNOSTIC_READY';

  return {
    state: rawStatus,
    isAvailable: isReady,
    sampleCount: calibrationObj.sample_count ?? 0,
    minSamplesRequired: calibrationObj.min_samples_required ?? null,
    brierScore: typeof calibrationObj.brier_score === 'number' ? calibrationObj.brier_score : null,
    ece: typeof calibrationObj.expected_calibration_error === 'number'
      ? calibrationObj.expected_calibration_error
      : null,
    meanPredictedConfidence: typeof calibrationObj.mean_predicted_confidence === 'number'
      ? calibrationObj.mean_predicted_confidence
      : null,
    observedTpProportion: typeof calibrationObj.observed_tp_proportion === 'number'
      ? calibrationObj.observed_tp_proportion
      : null,
    bins: bins.filter((b) => Number(b?.count ?? 0) > 0)
  };
}

export function classifyDriftSummary(driftPayload, error = null) {
  if (error) {
    return {
      overallStatus: 'DRIFT_UNAVAILABLE',
      baselineStatus: 'UNAVAILABLE',
      featureDriftStatus: 'UNAVAILABLE',
      coverageStatus: 'UNAVAILABLE',
      modelScoreDriftStatus: 'MODEL_SCORE_DRIFT_UNAVAILABLE',
      conceptDriftStatus: 'CONCEPT_DRIFT_UNAVAILABLE',
      message: error.message || 'Unable to query ML drift summary.'
    };
  }
  if (!driftPayload || typeof driftPayload !== 'object') {
    return {
      overallStatus: 'DRIFT_UNAVAILABLE',
      baselineStatus: 'UNAVAILABLE',
      featureDriftStatus: 'UNAVAILABLE',
      coverageStatus: 'UNAVAILABLE',
      modelScoreDriftStatus: 'MODEL_SCORE_DRIFT_UNAVAILABLE',
      conceptDriftStatus: 'CONCEPT_DRIFT_UNAVAILABLE',
      message: 'Drift summary response is unavailable.'
    };
  }
  return {
    overallStatus: String(driftPayload.overall_drift_status || 'INSUFFICIENT_DATA').toUpperCase(),
    baselineStatus: String(driftPayload.baseline_status || 'BASELINE_UNAVAILABLE').toUpperCase(),
    featureDriftStatus: String(driftPayload.feature_drift?.status || 'INSUFFICIENT_DATA').toUpperCase(),
    coverageStatus: String(driftPayload.missingness_and_coverage?.status || 'OK').toUpperCase(),
    modelScoreDriftStatus: String(driftPayload.model_score_drift?.status || 'MODEL_SCORE_DRIFT_UNAVAILABLE').toUpperCase(),
    conceptDriftStatus: String(driftPayload.concept_drift?.status || 'CONCEPT_DRIFT_UNAVAILABLE').toUpperCase(),
    isDuplicateWindow: Boolean(driftPayload.review_deduplication?.is_duplicate_window_evaluation),
    evaluationCount: Number(driftPayload.review_deduplication?.evaluation_count ?? 1),
    message: driftPayload.baseline_reason || null
  };
}

export function evaluateMlFeedbackEligibility({ registryClass, registryPayload = null, hasAdminToken, shadowRows = [] }) {
  const hasAdmin = Boolean(hasAdminToken && String(hasAdminToken).trim().length > 0);
  if (registryClass?.state === 'UNCONFIGURED' || registryClass?.state === 'UNAVAILABLE') {
    return {
      eligible: false,
      reasonCode: registryClass.state === 'UNCONFIGURED' ? 'REGISTRY_UNCONFIGURED' : 'REGISTRY_UNAVAILABLE',
      message: 'ML Registry is unconfigured or unavailable; model eligibility cannot be established.'
    };
  }

  const { activeEntries, unresolvedReferences } = resolveActiveModels(registryPayload);
  const hasEligibleModel = registryClass?.state === 'POPULATED' && activeEntries.length > 0;
  const eligibleRows = Array.isArray(shadowRows)
    ? shadowRows.filter((r) => {
        if (!r?.detection_event_id || typeof r?.model_score !== 'number') return false;
        const src = String(r?.scoring_source || '').toLowerCase();
        if (src.includes('synthetic') || src.includes('demo')) return false;
        const rowOs = String(r?.os || '').toLowerCase();
        const matchesActive = activeEntries.some((active) => {
          if (rowOs && active.os && active.os !== rowOs) return false;
          if (r.model_id && active.model_id && r.model_id !== active.model_id) return false;
          if (r.model_version && active.model_version && r.model_version !== active.model_version) return false;
          return true;
        });
        return matchesActive;
      })
    : [];

  if (!hasEligibleModel) {
    return {
      eligible: false,
      reasonCode: 'NO_ACTIVE_OR_ELIGIBLE_MODEL',
      message: unresolvedReferences.length > 0
        ? 'Active model reference in registry is unresolved, unapproved, or disabled. Controlled Admin ML feedback submission is disabled.'
        : 'Zero active production ML models exist in the registry. Controlled Admin ML feedback submission is disabled.'
    };
  }
  if (!hasAdmin) {
    return {
      eligible: false,
      reasonCode: 'ADMIN_AUTH_REQUIRED',
      message: 'POST /api/v1/ml/feedback requires an authenticated Admin credential.'
    };
  }
  if (eligibleRows.length === 0) {
    return {
      eligible: false,
      reasonCode: 'NO_ELIGIBLE_SCORED_OBSERVATIONS',
      message: 'No eligible operational scored shadow observations matching an active model are available to adjudicate.'
    };
  }
  return {
    eligible: true,
    reasonCode: 'ELIGIBLE',
    message: `${eligibleRows.length} scored observation(s) available for Admin adjudication.`
  };
}
