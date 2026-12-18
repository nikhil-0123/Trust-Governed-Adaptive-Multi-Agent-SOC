// Pure helpers for Evidence Timeline ordering, Provenance/Correlation classification,
// Assessment snapshot parsing, and Detector Feedback eligibility.

import { parseUtcTimestamp } from './timestamps.js';

export const TRUST_RISK_FORMULAS = {
  trustFormulaVersion: 'evidence_quality_v1',
  trustEquation: 'T = 0.5 * (1 - exp(-0.1 * n)) + 0.5 * mean_confidence',
  riskFormulaVersion: 'severity_anchored_v2',
  riskEquation: 'R = S + 0.5 * (1 - S) * C,  C = min(1, 0.3 * d)',
  disclaimers: [
    'n is the authoritative eligible independent evidence count after overlap deduplication (evidence_overlap_dedup_v1).',
    'd is the authoritative distinct MITRE technique count.',
    'S is normalized severity (LOW=0.25, MEDIUM=0.50, HIGH=0.75, CRITICAL=1.00).',
    'Missing or insufficient assessment is not equivalent to zero trust.',
    'Trust is not a calibrated probability of attack; Risk is not a calibrated probability of loss.',
  ],
};

export function classifyEvidenceProvenance(ev) {
  if (!ev || typeof ev !== 'object') return 'UNVERIFIED';
  const evidence = ev.evidence && typeof ev.evidence === 'object' ? ev.evidence : {};
  const origin = String(ev.telemetry_origin || evidence.telemetry_origin || '').trim().toLowerCase();
  const isSynthetic =
    ev.synthetic_fixture === true ||
    ev.is_synthetic === true ||
    evidence.synthetic_fixture === true ||
    evidence.is_synthetic === true ||
    origin === 'simulated_test_fixture' ||
    origin === 'synthetic_fixture' ||
    origin === 'mock' ||
    origin === 'synthetic';

  if (isSynthetic) return 'SYNTHETIC';

  if (origin === 'controlled_lab' || origin === 'lab_capture' || origin === 'demonstration') {
    return 'CONTROLLED_LAB';
  }

  const reEval =
    String(ev.evaluation_status || evidence.evaluation_status || '').toUpperCase() === 'HISTORICAL_RE_EVALUATION' ||
    String(evidence.re_evaluation_mode || '').toUpperCase() === 'HISTORICAL_RE_EVALUATION';
  if (reEval) return 'HISTORICAL_RE_EVALUATION';

  if (origin === 'genuine_windows' || origin === 'genuine_ubuntu') {
    return 'OPERATIONAL_VERIFIED';
  }
  return 'UNVERIFIED';
}

export function sortEvidenceDeterministically(evidenceList) {
  const safe = Array.isArray(evidenceList) ? [...evidenceList] : [];
  return safe.sort((a, b) => {
    const msA = parseUtcTimestamp(a?.timestamp)?.getTime() ?? 0;
    const msB = parseUtcTimestamp(b?.timestamp)?.getTime() ?? 0;
    if (msA !== msB) return msA - msB;
    const idA = String(a?.detection_event_id || '');
    const idB = String(b?.detection_event_id || '');
    return idA.localeCompare(idB);
  });
}

export function summarizeEvidenceCorrelation(evidenceList) {
  const list = Array.isArray(evidenceList) ? evidenceList : [];
  const sourceGroups = new Map();
  const provenanceCounts = {
    OPERATIONAL_VERIFIED: 0,
    CONTROLLED_LAB: 0,
    SYNTHETIC: 0,
    HISTORICAL_RE_EVALUATION: 0,
    UNVERIFIED: 0,
  };

  for (const ev of list) {
    const prov = classifyEvidenceProvenance(ev);
    provenanceCounts[prov] = (provenanceCounts[prov] || 0) + 1;

    const srcKey = ev?.source_event_id
      ? `${ev.agent_id || 'unknown'}::${ev.source_event_id}`
      : `unique::${ev?.detection_event_id || Math.random()}`;
    if (!sourceGroups.has(srcKey)) {
      sourceGroups.set(srcKey, []);
    }
    sourceGroups.get(srcKey).push(ev);
  }

  let overlappingGroups = 0;
  for (const grp of sourceGroups.values()) {
    if (grp.length > 1) overlappingGroups += 1;
  }

  return {
    totalEvents: list.length,
    uniqueSourceGroups: sourceGroups.size,
    overlappingGroups,
    provenanceCounts,
  };
}

export function parseAssessmentDetails(assessment) {
  if (!assessment || typeof assessment !== 'object') return null;

  const parseJsonField = (raw) => {
    if (!raw) return null;
    if (typeof raw === 'object') return raw;
    try {
      return JSON.parse(raw);
    } catch {
      return null;
    }
  };

  const snapshot = parseJsonField(assessment.input_snapshot) || {};
  const trustExpl = parseJsonField(assessment.trust_explanation) || {};
  const riskExpl = parseJsonField(assessment.risk_explanation) || {};

  return {
    assessmentId: assessment.assessment_id || null,
    status: assessment.status || 'UNKNOWN',
    trustScore: typeof assessment.trust_score === 'number' ? assessment.trust_score : null,
    riskScore: typeof assessment.risk_score === 'number' ? assessment.risk_score : null,
    formulaVersion: assessment.formula_version || snapshot.formula_version || 'Unavailable',
    trustFormulaVersion: snapshot.trust_formula_version || trustExpl.trust_formula_version || 'Unavailable',
    configVersion: assessment.config_version || 'Unavailable',
    inputPolicyRevision: snapshot.input_policy_revision || trustExpl.input_policy_revision || 'Unavailable',
    rawDetectionCount: snapshot.raw_detection_count ?? trustExpl.raw_detection_count ?? null,
    deduplicatedEvidenceCount: snapshot.deduplicated_evidence_count ?? trustExpl.deduplicated_evidence_count ?? null,
    overlapGroups: Array.isArray(snapshot.overlap_groups) ? snapshot.overlap_groups : [],
    aggregationRationale: snapshot.aggregation_rationale || trustExpl.aggregation_rationale || null,
    confidenceCoverage: snapshot.confidence_coverage ?? trustExpl.confidence_coverage ?? null,
    confidenceCoverageComplete: snapshot.confidence_coverage_complete ?? null,
    missingConfidenceCount: snapshot.missing_confidence_count ?? null,
    rawFactorInputs: snapshot.raw_factor_inputs || {},
    calculationParameters: snapshot.calculation_parameters || {},
    missingnessReasons: Array.isArray(snapshot.missingness_reasons) ? snapshot.missingness_reasons : [],
    mappedTechniqueIds: Array.isArray(snapshot.mapped_technique_ids) ? snapshot.mapped_technique_ids : [],
    createdAt: assessment.created_at || null,
    riskExplanation: riskExpl,
  };
}

export function evaluateFeedbackEligibility(evidenceList) {
  const list = Array.isArray(evidenceList) ? evidenceList : [];
  if (list.length === 0) {
    return {
      eligibleForOperationalFeedback: false,
      provenanceClass: 'UNVERIFIED',
      reason: 'No evidence events available to evaluate feedback provenance.',
    };
  }

  const classes = new Set(list.map(classifyEvidenceProvenance));
  if (classes.has('SYNTHETIC')) {
    return {
      eligibleForOperationalFeedback: false,
      provenanceClass: 'SYNTHETIC_FIXTURE',
      reason: 'Synthetic or demonstration fixture evidence cannot contribute to operational detector reliability (backend rejects with HTTP 422).',
    };
  }
  if (classes.size > 1) {
    return {
      eligibleForOperationalFeedback: false,
      provenanceClass: 'MIXED_UNRESOLVED_ORIGIN',
      reason: 'Incident contains mixed evidence origins; operational feedback requires uniform verified provenance.',
    };
  }
  if (classes.has('CONTROLLED_LAB')) {
    return {
      eligibleForOperationalFeedback: false,
      provenanceClass: 'CONTROLLED_LAB_VERIFIED',
      reason: 'Controlled-lab evidence is isolated from operational reliability computations.',
    };
  }
  if (classes.has('OPERATIONAL_VERIFIED')) {
    return {
      eligibleForOperationalFeedback: true,
      provenanceClass: 'OPERATIONAL_VERIFIED',
      reason: 'Eligible for analyst adjudication (subject to server-side provenance validation and SHARED_TOKEN_PRINCIPAL attribution).',
    };
  }
  return {
    eligibleForOperationalFeedback: false,
    provenanceClass: 'UNVERIFIED',
    reason: 'Legacy or unverified telemetry origin is ineligible for operational reliability learning.',
  };
}
