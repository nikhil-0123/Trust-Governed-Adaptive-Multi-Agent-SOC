/**
 * W7-E: Pure helpers and sanitized static frozen research data for the AI & ML workspace.
 * Zero private filesystem paths, zero raw telemetry, zero fabricated operational metrics.
 */

export const LIFECYCLE_STATES_ORDER = [
  'EXPERIMENTAL',
  'SHADOW',
  'REVIEW_REQUIRED',
  'QUALIFIED',
  'APPROVED',
  'RETIRED'
];

// Mirrors ALLOWED_PROMOTION_TRANSITIONS in ml/native_ml/registry.py
export const LIFECYCLE_TRANSITIONS = Object.freeze({
  EXPERIMENTAL: ['SHADOW', 'REVIEW_REQUIRED', 'RETIRED'],
  SHADOW: ['REVIEW_REQUIRED', 'EXPERIMENTAL', 'RETIRED'],
  REVIEW_REQUIRED: ['QUALIFIED', 'SHADOW', 'EXPERIMENTAL', 'RETIRED'],
  QUALIFIED: ['APPROVED', 'REVIEW_REQUIRED', 'RETIRED'],
  APPROVED: ['REVIEW_REQUIRED', 'RETIRED'],
  RETIRED: []
});

export const FROZEN_W6_RESEARCH_EVALUATION = Object.freeze({
  bannerLabel: 'FROZEN RESEARCH EVALUATION — NOT LIVE REGISTRY DATA',
  sourceCheckpoint: '4917e4951ff56dd89e9a9bd751eef9a98ceedf13',
  operationId: 'locked_eval_20261218T030143Z_4425b4a0',
  evaluatedAtUtc: '2026-12-18T03:01:45.917474Z',
  model: Object.freeze({
    modelId: 'iforest_reference_n100_ms512',
    version: '1.0.0',
    algorithm: 'Isolation Forest',
    featureSchema: 'windows_native_features_v1',
    featureColumnCount: 53,
    nEstimators: 100,
    maxSamples: 512,
    randomSeed: 42,
    preprocessing: 'Median imputation and StandardScaler (fitted on B3 training only)',
    threshold: 0.039725353941401406,
    thresholdComparison: '>=',
    thresholdTieCount: 0,
    lifecycleState: 'EXPERIMENTAL',
    executionMode: 'disabled',
    qualificationVerdict: 'QUALIFIED_BENIGN_BASELINE_ONLY',
    deploymentReadiness: 'NOT_READY'
  }),
  integrity: Object.freeze({
    artifactSha256: '0b1e745cc5f51fa50933a705799942e41cc44b3c806a4baa1de1be9ae6750b31',
    manifestSha256: '14b72fa94c559cf1dfd4892939d7df24b2d977a7ed48b1c151ba7657c32a207d',
    compositeDatasetSha256: '456c460dacf68714998e694b472003d85ae042ec5a3b8c06488d89684344d8cf',
    compositeSessionsSha256: 'e18af69cb4f07b62100247aaa27f25732704985959d9063baa5021201b22d8be',
    extractorRevision: '205ca8e8e12f2b532ba3325a550c20d41f0763455eb6dd968f4f8d340758f606',
    lockedTestEvaluationSha256: 'e67969e94dd53d0c6d83788e82af3fd559e8d5b6557305136574bfb976efea78',
    performanceBenchmarkSha256: 'adcdf9c885665f267fd7fbc89ee6430f3ca34630a2a5f94a05028df84e9d78df',
    qualificationReportSha256: 'a9984e6b9db48eaceb4b386e9b5d96e31c74a546914957eea9b86d0c29e2a3c7',
    authenticityBoundary: 'local_sha256_integrity_only_not_signed_PKI'
  }),
  datasetAndMetrics: Object.freeze({
    b3TrainCount: 8631,
    b3ValCount: 9698,
    b4TestCount: 12535,
    unlabeledBackgroundExcluded: 11059,
    valAnomalousCount: 194,
    valExceedanceRate: 0.020004,
    valExceedancePercent: 2.0004,
    b4AnomalousCount: 175,
    b4ExceedanceRate: 0.013961,
    b4ExceedancePercent: 1.3961,
    predeclaredGlobalGateMaxRate: 0.03,
    predeclaredGlobalGatePercent: 3.0,
    globalGatePassed: true,
    b4AnomalousPerHour: 347.667,
    b4UniqueScores: 366,
    physicalHostsCount: 1,
    verifiedPositiveExamples: 0,
    wilson95Ci: Object.freeze({
      lower: 0.012051,
      upper: 0.016169,
      caveat: 'Telemetry observations on a single physical host are temporally autocorrelated; binomial Wilson intervals assume i.i.d. trials and therefore understate uncertainty for correlated bursts. Do not interpret as independent incident rate bounds.'
    })
  }),
  familyMetrics: Object.freeze({
    validation: Object.freeze([
      { family: 'sysmon_dns', anomalous: 38, total: 60, rate: 0.633333, percent: 63.33 },
      { family: 'sysmon_net', anomalous: 156, total: 697, rate: 0.223816, percent: 22.38 },
      { family: 'sysmon_proc', anomalous: 0, total: 2908, rate: 0.0, percent: 0.0 },
      { family: 'auth', anomalous: 0, total: 6, rate: 0.0, percent: 0.0 },
      { family: 'priv_acct', anomalous: 0, total: 6, rate: 0.0, percent: 0.0 },
      { family: 'other', anomalous: 0, total: 6021, rate: 0.0, percent: 0.0 }
    ]),
    lockedB4: Object.freeze([
      { family: 'sysmon_dns', anomalous: 39, total: 60, rate: 0.65, percent: 65.0 },
      { family: 'sysmon_net', anomalous: 136, total: 795, rate: 0.171069, percent: 17.1069 },
      { family: 'sysmon_proc', anomalous: 0, total: 3832, rate: 0.0, percent: 0.0 },
      { family: 'auth', anomalous: 0, total: 12, rate: 0.0, percent: 0.0 },
      { family: 'priv_acct', anomalous: 0, total: 12, rate: 0.0, percent: 0.0 },
      { family: 'other', anomalous: 0, total: 7824, rate: 0.0, percent: 0.0 }
    ])
  }),
  unavailableAttackMetrics: Object.freeze([
    { label: 'Attack Recall', reason: 'Zero verified positive examples in B3/B4 benign baseline captures' },
    { label: 'Precision', reason: 'Zero verified positive examples; benign exceedance is not attack precision' },
    { label: 'F1 Score', reason: 'Zero verified positive examples' },
    { label: 'ROC-AUC', reason: 'Requires labeled positive and negative classes' },
    { label: 'Cross-Host Generalization', reason: 'Evaluated on 1 physical host only' }
  ]),
  benchmark: Object.freeze({
    artifactSizeBytes: 1018399,
    modelLoadWallMs: 31.3088,
    modelLoadCpuMs: 31.25,
    coldSingleInferenceMs: 6.2727,
    warmP50Ms: 6.12405,
    warmP95Ms: 10.4763,
    warmP99Ms: 12.012594,
    warmMeanMs: 6.68861,
    warmMaxMs: 15.8644,
    sequentialThroughputEps: 149.51,
    batchThroughputEps: 172477.61,
    vectorizedBatchRows: 12535,
    vectorizedBatchWallMs: 72.6761,
    processPeakRssMb: 573.2227,
    processRssIncrementMb: 5.1133,
    measurementBoundary: 'Measured times cover model-only scoring (pipeline transform + IsolationForest decision_function), excluding upstream event normalization, rolling window state lookup, and 53-feature extraction. Vectorized batch throughput is not live endpoint throughput.'
  }),
  limitations: Object.freeze([
    'Benign-only evaluation on 1 physical host; 0 verified positive examples. Attack recall, precision, F1, ROC-AUC, and cross-host generalization are unavailable.',
    'Global benign exceedance (1.3961% on B4) is NOT attack detection accuracy and must not be represented as 98.6039% accuracy.',
    'High family-level noise remains on sysmon_dns (63.33% val, 65.00% B4) and sysmon_net (22.38% val, 17.11% B4); no post-hoc family-specific thresholds were applied.',
    'Global <= 3% experimental benign baseline gate is a project-specific criterion, not an industry standard or operational deployment approval.'
  ])
});

export const OTHER_RESEARCH_MODELS_STATUS = Object.freeze([
  Object.freeze({
    id: 'lanl_xgb_research',
    name: 'Historical LANL XGBoost Research Model',
    track: 'lanl_auth_features_v1 (Research-Only)',
    status: 'RESEARCH_ONLY',
    compatibility: 'Incompatible with native Windows 53-feature schema',
    summary: 'Closed offline LANL public benchmark research track. Cannot be used for Windows endpoint/central inference.'
  }),
  Object.freeze({
    id: 'b2_iforest_historical',
    name: 'Historical B2 Windows Isolation Forest (v1.0.0)',
    track: 'Pre-W1-A Baseline (Unregistered)',
    status: 'EXPERIMENTAL',
    compatibility: 'Historical B2 capture; pre-W5 feature semantics & threshold-rounding divergence',
    summary: '10.28% validation / 10.67% test exceedance with threshold-tie clustering. Preserved as immutable historical baseline; not directly comparable to B3/B4.'
  }),
  Object.freeze({
    id: 'b3_b4_iforest_frozen',
    name: 'Frozen B3/B4 Windows Isolation Forest (iforest_reference_n100_ms512)',
    track: 'windows_native_features_v1 (53 columns)',
    status: 'QUALIFIED_BENIGN_BASELINE_ONLY',
    compatibility: 'EXPERIMENTAL / disabled; not registered in operational registry',
    summary: '1.3961% B4 global benign exceedance (175/12,535), 0 threshold ties, 1 host, 0 positives. Deployment NOT_READY.'
  }),
  Object.freeze({
    id: 'win_xgb_supervised',
    name: 'Native Windows Supervised XGBoost',
    track: 'windows_native_features_v1 (53 columns)',
    status: 'NOT_QUALIFIED',
    compatibility: 'Blocked by insufficient distinct hosts (<2) and zero verified positives',
    summary: 'Remains NOT_QUALIFIED; two agent identities on a single physical host do not satisfy multi-host qualification.'
  }),
  Object.freeze({
    id: 'ubuntu_track',
    name: 'Ubuntu Telemetry & Validation',
    track: 'ubuntu-telemetry / ubuntu_native_*',
    status: 'EXPERIMENTAL',
    compatibility: 'Ubuntu VM telemetry & rule detection active',
    summary: 'Ubuntu telemetry collection, rule-based detection, and SOC forwarding are active; native Ubuntu ML training remains pending.'
  })
]);

export function deriveLlmServiceState(reasoningHealth, analysis, parsedOutput) {
  const ollama = reasoningHealth?.ollama_health || {};
  const serviceReachable = Boolean(ollama.reachable);
  const configuredProvider = reasoningHealth?.configured_provider || 'unknown';
  const preferredModel = reasoningHealth?.preferred_model || null;
  const requestedModelPresent = Boolean(ollama.requested_model_present);

  const provenance = parsedOutput?.reasoning_provenance || null;
  const hasAnalysis = Boolean(analysis && analysis.analysis_id);
  const isFallback = Boolean(provenance?.fallback_used);
  const isRealLocal = Boolean(provenance?.real_local_inference);
  const isMock = !isRealLocal && (
    isFallback ||
    configuredProvider === 'mock' ||
    String(analysis?.model_provenance || '').toLowerCase().includes('mock')
  );

  const verifiedClaims = Array.isArray(parsedOutput?.verified_claims) ? parsedOutput.verified_claims : [];
  const rejectedClaims = Array.isArray(parsedOutput?.rejected_claims) ? parsedOutput.rejected_claims : [];
  const unsupportedClaims = Array.isArray(parsedOutput?.unsupported_claims) ? parsedOutput.unsupported_claims : [];
  const verificationResults = Array.isArray(parsedOutput?.verification_results) ? parsedOutput.verification_results : [];

  const contradictedCount = verificationResults.filter((r) => r?.verification_status === 'CONTRADICTED').length || rejectedClaims.length;
  const insufficientCount = verificationResults.filter((r) => r?.verification_status === 'INSUFFICIENT_EVIDENCE').length || unsupportedClaims.length;
  const verifiedCount = verifiedClaims.length;

  let reasoningStatus = 'UNAVAILABLE';
  if (hasAnalysis) {
    if (isFallback) reasoningStatus = 'FALLBACK_REASONING';
    else if (isMock && !isRealLocal) reasoningStatus = 'MOCK_DEMONSTRATION';
    else if (isRealLocal) reasoningStatus = 'COMPLETED_REAL_LLM';
    else reasoningStatus = 'COMPLETED_UNKNOWN_PROVENANCE';
  } else if (serviceReachable) {
    reasoningStatus = 'SERVICE_REACHABLE_NO_ANALYSIS';
  }

  return {
    configuredProvider,
    preferredModel,
    serviceReachable,
    requestedModelPresent,
    langgraphEnabled: Boolean(reasoningHealth?.langgraph_enabled),
    graphVersion: reasoningHealth?.graph_version || null,
    hasAnalysis,
    reasoningStatus,
    isRealLocal,
    isFallback,
    isMock,
    claimsVerified: hasAnalysis && verifiedCount > 0 && !isFallback,
    verifiedCount,
    contradictedCount,
    insufficientCount,
    executionTimeMs: typeof provenance?.execution_time_ms === 'number' ? provenance.execution_time_ms : null,
    fallbackReason: provenance?.fallback_reason || null
  };
}

export function resolveActiveModels(registryPayload) {
  if (!registryPayload || typeof registryPayload !== 'object') {
    return { activeEntries: [], unresolvedReferences: [], hasActiveModel: false };
  }
  const modelsMap = registryPayload.models && typeof registryPayload.models === 'object' && !Array.isArray(registryPayload.models)
    ? registryPayload.models
    : null;
  const activeMap = registryPayload.active_models && typeof registryPayload.active_models === 'object' && !Array.isArray(registryPayload.active_models)
    ? registryPayload.active_models
    : {};

  const activeEntries = [];
  const unresolvedReferences = [];

  for (const [osKey, ref] of Object.entries(activeMap)) {
    if (ref === null || ref === undefined) continue;
    const refStr = typeof ref === 'string' ? ref.trim() : '';
    if (!refStr) continue;

    if (!modelsMap) {
      unresolvedReferences.push({ os: osKey, ref: refStr, reason: 'MODELS_MAP_UNAVAILABLE' });
      continue;
    }

    const entry = modelsMap[refStr];
    if (!entry || typeof entry !== 'object') {
      unresolvedReferences.push({ os: osKey, ref: refStr, reason: 'UNRESOLVED_MODEL_REFERENCE' });
      continue;
    }

    const lifecycle = String(entry.lifecycle_state || '').toUpperCase();
    const execMode = String(entry.execution_mode || 'disabled').toLowerCase();
    if (lifecycle !== 'APPROVED' || execMode === 'disabled') {
      unresolvedReferences.push({ os: osKey, ref: refStr, reason: 'INACTIVE_OR_UNAPPROVED_REFERENCE' });
      continue;
    }

    activeEntries.push({
      os: String(entry.os || osKey || 'unknown').toLowerCase(),
      key: refStr,
      model_id: entry.model_id || refStr,
      model_version: entry.model_version || 'unknown',
      lifecycle_state: lifecycle,
      execution_mode: execMode,
    });
  }

  return {
    activeEntries,
    unresolvedReferences,
    hasActiveModel: activeEntries.length > 0,
  };
}

export function classifyRegistryState(registryPayload, error = null) {
  if (error) {
    if (error.code === 'ML_REGISTRY_UNCONFIGURED' || error.status === 503) {
      return {
        state: 'UNCONFIGURED',
        operationalState: 'UNCONFIGURED',
        statusCode: 'ML_REGISTRY_UNCONFIGURED',
        registeredCount: null,
        activeCount: null,
        message: error.message || 'SOC_ML_REGISTRY_DIR is not configured on the backend.'
      };
    }
    return {
      state: 'UNAVAILABLE',
      operationalState: 'UNAVAILABLE',
      statusCode: 'ML_REGISTRY_UNAVAILABLE',
      registeredCount: null,
      activeCount: null,
      message: error.message || 'Unable to query Native ML Registry.'
    };
  }
  if (!registryPayload || typeof registryPayload !== 'object') {
    return {
      state: 'UNAVAILABLE',
      operationalState: 'UNAVAILABLE',
      statusCode: 'ML_REGISTRY_UNAVAILABLE',
      registeredCount: null,
      activeCount: null,
      message: 'ML Registry response is unavailable.'
    };
  }
  const modelsMap = registryPayload.models && typeof registryPayload.models === 'object'
    ? registryPayload.models
    : {};
  const entries = Object.entries(modelsMap);
  if (entries.length === 0) {
    return {
      state: 'CONFIGURED_EMPTY',
      operationalState: 'CONFIGURED_EMPTY',
      statusCode: 'CONFIGURED_EMPTY_REGISTRY',
      registeredCount: 0,
      activeCount: 0,
      message: 'ML Registry is configured, but 0 models are registered. No ML anomaly detection is active.'
    };
  }
  const { activeEntries, unresolvedReferences } = resolveActiveModels(registryPayload);
  const operationalState = activeEntries.length > 0 ? 'ACTIVE' : 'REGISTERED_DISABLED';
  return {
    state: 'POPULATED',
    operationalState,
    statusCode: operationalState === 'ACTIVE' ? 'POPULATED' : 'REGISTERED_DISABLED',
    registeredCount: entries.length,
    activeCount: activeEntries.length,
    unresolvedReferences,
    message: activeEntries.length > 0
      ? `${entries.length} registered model entry(ies), ${activeEntries.length} operationally active.`
      : `${entries.length} registered model entry(ies), 0 operationally active.`
  };
}

export function normalizeRegistryModels(registryPayload) {
  const modelsMap = registryPayload?.models && typeof registryPayload.models === 'object'
    ? registryPayload.models
    : {};
  const activeModels = registryPayload?.active_models && typeof registryPayload.active_models === 'object'
    ? registryPayload.active_models
    : {};

  return Object.entries(modelsMap).map(([key, entry]) => {
    const osName = String(entry?.os || 'unknown').toLowerCase();
    const isActive = activeModels[osName] === key;
    const lifecycle = String(entry?.lifecycle_state || 'UNKNOWN').toUpperCase();
    const execMode = String(entry?.execution_mode || 'disabled').toLowerCase();

    let operationalClassification = 'REGISTERED_DISABLED';
    if (lifecycle === 'RETIRED') operationalClassification = 'RETIRED';
    else if (isActive && lifecycle === 'APPROVED' && execMode !== 'disabled') operationalClassification = 'OPERATIONALLY_ACTIVE';
    else if (lifecycle === 'APPROVED') operationalClassification = 'APPROVED';
    else if (lifecycle === 'QUALIFIED') operationalClassification = 'QUALIFIED';
    else if (lifecycle === 'SHADOW') operationalClassification = 'SHADOW';

    return {
      key,
      model_id: entry?.model_id || key,
      model_version: entry?.model_version || 'unknown',
      os: osName,
      model_type: entry?.model_type || 'unknown',
      lifecycle_state: lifecycle,
      validation_status: entry?.validation_status || entry?.qualification_report?.status || 'UNKNOWN',
      execution_mode: execMode,
      is_active: isActive,
      operationalClassification,
      feature_schema: entry?.feature_schema || null,
      feature_extractor_revision: entry?.feature_extractor_revision || null,
      dataset_sha256: entry?.dataset_sha256 || null,
      dataset_manifest_sha256: entry?.dataset_manifest_sha256 || null,
      artifact_hash: entry?.artifact_hash || null,
      threshold_policy: entry?.threshold_policy || null,
      evaluation_report: entry?.evaluation_report || null,
      qualification_report: entry?.qualification_report || null,
      registered_at_utc: entry?.registered_at_utc || null,
      updated_at_utc: entry?.updated_at_utc || null
    };
  });
}

export function filterRegistryModels(models, filters = {}) {
  const list = Array.isArray(models) ? models : [];
  const q = String(filters.search || '').trim().toLowerCase();
  const osFilter = String(filters.os || 'ALL').toLowerCase();
  const typeFilter = String(filters.modelType || 'ALL').toLowerCase();
  const lifecycleFilter = String(filters.lifecycle || 'ALL').toUpperCase();

  return list.filter((m) => {
    if (osFilter !== 'all' && String(m.os || '').toLowerCase() !== osFilter) return false;
    if (typeFilter !== 'all' && String(m.model_type || '').toLowerCase() !== typeFilter) return false;
    if (lifecycleFilter !== 'ALL' && String(m.lifecycle_state || '').toUpperCase() !== lifecycleFilter) return false;
    if (q) {
      const haystack = `${m.key} ${m.model_id} ${m.model_version} ${m.model_type} ${m.feature_schema || ''}`.toLowerCase();
      if (!haystack.includes(q)) return false;
    }
    return true;
  });
}

export function classifyShadowRowStatus(row) {
  const rawStatus = String(row?.status || 'UNKNOWN').toUpperCase();
  const score = row?.model_score;
  const hasNumericScore = typeof score === 'number' && Number.isFinite(score);

  if (rawStatus === 'NO_MODEL_REGISTERED') return 'NO_MODEL_REGISTERED';
  if (rawStatus === 'MODEL_DISABLED' || rawStatus === 'DISABLED') return 'MODEL_DISABLED';
  if (rawStatus === 'INCOMPATIBLE_EXTRACTOR' || rawStatus === 'MODEL_UNQUALIFIED' || rawStatus === 'INCOMPATIBLE_MODEL') {
    return 'INCOMPATIBLE_MODEL';
  }
  if (rawStatus === 'INSUFFICIENT_COVERAGE' || String(row?.coverage_status || '').toUpperCase().includes('PARTIAL') || String(row?.coverage_status || '').toUpperCase().includes('GAP')) {
    if (!hasNumericScore) return 'INSUFFICIENT_COVERAGE';
  }
  if (!hasNumericScore && (rawStatus === 'ERROR' || rawStatus === 'FAILED' || row?.error_detail)) {
    return 'SCORING_UNAVAILABLE';
  }
  if (hasNumericScore && score === 0) {
    return 'ACTUAL_ZERO_SCORE';
  }
  if (hasNumericScore) {
    return 'SCORED';
  }
  return 'SCORING_UNAVAILABLE';
}

export function classifyShadowScoreSummary(shadowPayload, registryClass, error = null) {
  if (error) {
    return {
      state: 'UNAVAILABLE',
      statusCode: 'SHADOW_SCORES_UNAVAILABLE',
      message: error.message || 'Unable to load shadow scores.'
    };
  }
  const rows = Array.isArray(shadowPayload?.shadow_scores) ? shadowPayload.shadow_scores : [];
  if (rows.length === 0) {
    if (registryClass?.state === 'UNCONFIGURED' || registryClass?.state === 'UNAVAILABLE') {
      return {
        state: 'REGISTRY_UNAVAILABLE',
        statusCode: registryClass.statusCode || 'ML_REGISTRY_UNAVAILABLE',
        message: 'ML Registry is unconfigured or unavailable; active model state cannot be determined and zero shadow score observations are recorded.'
      };
    }
    if (registryClass?.state === 'CONFIGURED_EMPTY') {
      return {
        state: 'NO_MODEL_REGISTERED',
        statusCode: 'NO_MODEL_REGISTERED',
        message: 'ML Registry is configured with 0 registered models and 0 shadow score observations.'
      };
    }
    if (registryClass?.operationalState === 'REGISTERED_DISABLED') {
      return {
        state: 'NO_ACTIVE_MODEL',
        statusCode: 'REGISTERED_DISABLED',
        message: 'Registered model(s) exist but 0 are operationally active; 0 shadow score observations match filter.'
      };
    }
    return {
      state: 'NO_OBSERVATIONS',
      statusCode: 'NO_OBSERVATIONS',
      message: 'Zero shadow score records match the current filter.'
    };
  }
  return {
    state: 'HAS_OBSERVATIONS',
    statusCode: 'POPULATED',
    message: `${rows.length} shadow score observation(s) loaded.`
  };
}

export function evaluateComparisonResult(result, modelsByKey = {}) {
  if (!result) return null;
  const candKey = result?.candidate?.key;
  const currentCand = candKey ? modelsByKey[candKey] : null;
  const isStale = Boolean(
    currentCand && (
      (result.candidate?.artifact_hash && currentCand.artifact_hash && result.candidate.artifact_hash !== currentCand.artifact_hash) ||
      (result.candidate?.extractor_revision && currentCand.feature_extractor_revision && result.candidate.extractor_revision !== currentCand.feature_extractor_revision)
    )
  );
  return {
    status: result.comparison_status || 'UNKNOWN',
    compatible: Boolean(result.compatible_for_comparison),
    noIncumbent: result.comparison_status === 'NO_ELIGIBLE_INCUMBENT',
    autoPromotionAllowed: Boolean(result.auto_promotion_allowed),
    comparisonHash: result.comparison_hash || null,
    isStale,
    limitations: Array.isArray(result.limitations) ? result.limitations : []
  };
}

export function buildPromotionBindingPreview(modelEntry, targetState, comparisonResult, operationId = '') {
  if (!modelEntry) return null;
  return {
    model_id: modelEntry.model_id,
    model_version: modelEntry.model_version,
    target_state: targetState || '',
    expected_current_state: modelEntry.lifecycle_state,
    expected_artifact_hash: modelEntry.artifact_hash || '',
    expected_extractor_revision: modelEntry.feature_extractor_revision || '',
    comparison_hash: comparisonResult?.comparison_hash || '',
    operation_id: operationId || '',
    activate_operational: false
  };
}
