// Centralized semantic status mappings across all SOC, endpoint, governance, and ML domains.
// Unknown or unrecognized statuses always remain explicitly UNKNOWN (never silently mapped to healthy).

export const STATUS_TONES = {
  critical: 'bg-rose-500/15 text-rose-800 dark:text-rose-300 border-rose-500/40',
  high: 'bg-amber-500/15 text-amber-800 dark:text-amber-300 border-amber-500/40',
  medium: 'bg-yellow-500/15 text-yellow-800 dark:text-yellow-300 border-yellow-500/40',
  low: 'bg-blue-500/15 text-blue-800 dark:text-blue-300 border-blue-500/40',
  success: 'bg-emerald-500/15 text-emerald-800 dark:text-emerald-300 border-emerald-500/40',
  info: 'bg-cyan-500/15 text-cyan-800 dark:text-cyan-300 border-cyan-500/40',
  warning: 'bg-amber-500/15 text-amber-800 dark:text-amber-300 border-amber-500/40',
  danger: 'bg-rose-500/15 text-rose-800 dark:text-rose-300 border-rose-500/40',
  purple: 'bg-purple-500/15 text-purple-800 dark:text-purple-300 border-purple-500/40',
  muted: 'bg-slate-500/15 text-slate-700 dark:text-slate-300 border-slate-500/40',
  unknown: 'bg-slate-500/15 text-slate-700 dark:text-slate-300 border-slate-500/50 border-dashed',
};

export const INCIDENT_SEVERITY = {
  CRITICAL: { label: 'CRITICAL', tone: 'critical', symbol: '!' },
  HIGH: { label: 'HIGH', tone: 'high', symbol: '^' },
  MEDIUM: { label: 'MEDIUM', tone: 'medium', symbol: '~' },
  LOW: { label: 'LOW', tone: 'low', symbol: '-' },
};

export const ENDPOINT_HEALTH = {
  ONLINE: { label: 'ONLINE', tone: 'success', symbol: 'OK' },
  OFFLINE: { label: 'OFFLINE', tone: 'danger', symbol: 'DOWN' },
  UNREGISTERED: { label: 'UNREGISTERED', tone: 'warning', symbol: '?' },
};

export const COLLECTOR_COVERAGE = {
  FULL_COVERAGE: { label: 'FULL COVERAGE', tone: 'success', symbol: 'FULL' },
  PARTIAL_COVERAGE: { label: 'PARTIAL COVERAGE', tone: 'warning', symbol: 'PART' },
  PARTIAL_WARMUP: { label: 'PARTIAL WARMUP', tone: 'info', symbol: 'WARM' },
  LATE_OUT_OF_ORDER: { label: 'LATE / OUT OF ORDER', tone: 'warning', symbol: 'LATE' },
  SOURCE_GAP_INVALID: { label: 'SOURCE GAP INVALID', tone: 'danger', symbol: 'GAP' },
  DEGRADED_DETECTION_ONLY: { label: 'DEGRADED (DETECTION ONLY)', tone: 'warning', symbol: 'DEG' },
};

export const EVIDENCE_PROVENANCE = {
  OPERATIONAL_VERIFIED: { label: 'OPERATIONAL VERIFIED', tone: 'success', symbol: 'OP' },
  CONTROLLED_LAB: { label: 'CONTROLLED LAB', tone: 'info', symbol: 'LAB' },
  SYNTHETIC: { label: 'SYNTHETIC', tone: 'purple', symbol: 'SYN' },
  UNVERIFIED: { label: 'UNVERIFIED', tone: 'warning', symbol: 'UNV' },
  HISTORICAL_RE_EVALUATION: { label: 'HISTORICAL RE-EVAL', tone: 'muted', symbol: 'HIST' },
};

export const GOVERNANCE_DECISION = {
  AUTO_APPROVE: { label: 'AUTO APPROVE', tone: 'success', symbol: 'AUTO' },
  HUMAN_APPROVAL: { label: 'HUMAN APPROVAL REQUIRED', tone: 'warning', symbol: 'GATE' },
  HOLD: { label: 'HOLD', tone: 'warning', symbol: 'HOLD' },
  REJECT: { label: 'REJECTED', tone: 'danger', symbol: 'REJ' },
  ESCALATE: { label: 'ESCALATE TO SOC LEAD', tone: 'purple', symbol: 'ESC' },
  PENDING: { label: 'PENDING GOVERNANCE', tone: 'muted', symbol: 'WAIT' },
};

export const COMMAND_STATUS = {
  PENDING: { label: 'PENDING', tone: 'info', symbol: 'Q' },
  SENT: { label: 'SENT', tone: 'info', symbol: 'TX' },
  ACKED: { label: 'ACKED', tone: 'info', symbol: 'ACK' },
  EXECUTING: { label: 'EXECUTING', tone: 'warning', symbol: 'RUN' },
  EXECUTED: { label: 'EXECUTED', tone: 'success', symbol: 'OK' },
  SIMULATED: { label: 'SIMULATED', tone: 'purple', symbol: 'SIM' },
  FAILED: { label: 'FAILED', tone: 'danger', symbol: 'ERR' },
  REJECTED: { label: 'REJECTED', tone: 'danger', symbol: 'REJ' },
  EXPIRED: { label: 'EXPIRED', tone: 'muted', symbol: 'EXP' },
  REVOKED: { label: 'REVOKED', tone: 'danger', symbol: 'REV' },
  CANCELLED: { label: 'CANCELLED', tone: 'muted', symbol: 'CAN' },
  OUTCOME_UNKNOWN: { label: 'OUTCOME UNKNOWN', tone: 'warning', symbol: '?' },
  VERIFICATION_FAILED: { label: 'VERIFICATION FAILED', tone: 'danger', symbol: 'VFAIL' },
  PARTIAL_SUCCESS: { label: 'PARTIAL SUCCESS', tone: 'warning', symbol: 'PART' },
};

export const MODEL_LIFECYCLE = {
  EXPERIMENTAL: { label: 'EXPERIMENTAL', tone: 'purple', symbol: 'EXP' },
  SHADOW: { label: 'SHADOW', tone: 'info', symbol: 'SHD' },
  REVIEW_REQUIRED: { label: 'REVIEW REQUIRED', tone: 'warning', symbol: 'REV' },
  QUALIFIED: { label: 'QUALIFIED', tone: 'success', symbol: 'QUAL' },
  APPROVED: { label: 'APPROVED', tone: 'success', symbol: 'APPR' },
  RETIRED: { label: 'RETIRED', tone: 'muted', symbol: 'RET' },
};

export const ML_QUALIFICATION = {
  QUALIFIED: { label: 'QUALIFIED', tone: 'success', symbol: 'QUAL' },
  QUALIFIED_BENIGN_BASELINE_ONLY: { label: 'BENIGN BASELINE ONLY', tone: 'info', symbol: 'BASE' },
  NOT_QUALIFIED: { label: 'NOT QUALIFIED', tone: 'danger', symbol: 'NQ' },
  TIE_SATURATED_REVIEW_REQUIRED: { label: 'TIE SATURATED (REVIEW)', tone: 'warning', symbol: 'TIE' },
  INCOMPATIBLE_EXTRACTOR: { label: 'INCOMPATIBLE EXTRACTOR', tone: 'danger', symbol: 'EXT' },
  MODEL_UNQUALIFIED: { label: 'MODEL UNQUALIFIED', tone: 'danger', symbol: 'UNQ' },
  NO_MODEL_REGISTERED: { label: 'NO MODEL REGISTERED', tone: 'muted', symbol: 'NONE' },
};

export const DRIFT_STATUS = {
  OK: { label: 'WITHIN BASELINE', tone: 'success', symbol: 'OK' },
  REVIEW_REQUIRED: { label: 'REVIEW REQUIRED', tone: 'warning', symbol: 'REV' },
  DRIFT_DETECTED: { label: 'DRIFT DETECTED', tone: 'danger', symbol: 'DRIFT' },
  BASELINE_UNAVAILABLE: { label: 'BASELINE UNAVAILABLE', tone: 'muted', symbol: 'N/A' },
  BASELINE_INCOMPATIBLE: { label: 'BASELINE INCOMPATIBLE', tone: 'warning', symbol: 'INC' },
  INSUFFICIENT_SAMPLES: { label: 'INSUFFICIENT SAMPLES', tone: 'muted', symbol: 'LOW_N' },
  CONCEPT_DRIFT_UNAVAILABLE: { label: 'CONCEPT DRIFT UNAVAILABLE', tone: 'muted', symbol: 'NO_LBL' },
};

export const CALIBRATION_STATUS = {
  CALIBRATED: { label: 'CALIBRATED', tone: 'success', symbol: 'CAL' },
  CALIBRATION_UNAVAILABLE: { label: 'CALIBRATION UNAVAILABLE', tone: 'muted', symbol: 'N/A' },
  CALIBRATION_BLOCKED_INSUFFICIENT_VERIFIED_FEEDBACK: { label: 'CALIBRATION BLOCKED (LOW FEEDBACK)', tone: 'warning', symbol: 'BLK' },
  INSUFFICIENT_SAMPLES: { label: 'INSUFFICIENT SAMPLES', tone: 'muted', symbol: 'LOW_N' },
};

export function getStatusMeta(domainMap, rawValue) {
  if (rawValue === null || rawValue === undefined || String(rawValue).trim() === '') {
    return {
      key: 'UNKNOWN',
      label: 'UNKNOWN',
      tone: 'unknown',
      toneClass: STATUS_TONES.unknown,
      symbol: '?',
      isUnknown: true,
    };
  }
  const normalized = String(rawValue).trim().toUpperCase();
  const found = domainMap && domainMap[normalized];
  if (found) {
    return {
      key: normalized,
      label: found.label,
      tone: found.tone,
      toneClass: STATUS_TONES[found.tone] || STATUS_TONES.unknown,
      symbol: found.symbol,
      isUnknown: false,
    };
  }
  return {
    key: normalized,
    label: `UNKNOWN (${normalized})`,
    tone: 'unknown',
    toneClass: STATUS_TONES.unknown,
    symbol: '?',
    isUnknown: true,
  };
}

export function formatMetricValue(value, { unit = '', decimals = 0 } = {}) {
  if (value === null || value === undefined || value === '') {
    return 'Unavailable';
  }
  const num = typeof value === 'number' ? value : Number(value);
  if (Number.isNaN(num) || !Number.isFinite(num)) {
    return 'Unavailable';
  }
  const formatted = decimals > 0 ? num.toFixed(decimals) : String(num);
  return unit ? `${formatted}${unit}` : formatted;
}
