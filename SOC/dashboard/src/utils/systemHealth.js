// Pure helpers for System Health service classification and partial-failure aggregation.
// Distinguishes AUTH_REQUIRED, FORBIDDEN, DISCONNECTED, UNCONFIGURED, UNAVAILABLE, DEGRADED, HEALTHY, and STALE.

export const HEALTH_STATES = {
  AUTH_REQUIRED: { label: 'AUTH REQUIRED', tone: 'danger' },
  FORBIDDEN: { label: 'FORBIDDEN', tone: 'danger' },
  DISCONNECTED: { label: 'DISCONNECTED', tone: 'danger' },
  OFFLINE: { label: 'OFFLINE', tone: 'danger' },
  UNCONFIGURED: { label: 'UNCONFIGURED', tone: 'muted' },
  NO_DATA: { label: 'NO DATA', tone: 'muted' },
  UNAVAILABLE: { label: 'UNAVAILABLE', tone: 'muted' },
  DEGRADED: { label: 'DEGRADED', tone: 'warning' },
  STALE: { label: 'STALE', tone: 'warning' },
  HEALTHY: { label: 'HEALTHY', tone: 'success' },
};

export function classifyApiErrorState(err) {
  if (!err) return 'UNAVAILABLE';
  if (err.code === 'ML_REGISTRY_UNCONFIGURED') return 'UNCONFIGURED';
  if (err.status === 401 || err.category === 'AUTH_REQUIRED') return 'AUTH_REQUIRED';
  if (err.status === 403 || err.category === 'FORBIDDEN') return 'FORBIDDEN';
  if (err.status === 0 || err.status === 408 || err.category === 'NETWORK') return 'DISCONNECTED';
  if (err.status === 503 || err.category === 'UNAVAILABLE') return 'UNAVAILABLE';
  return 'DEGRADED';
}

export function classifyReasoningService(reasoningHealth, err = null) {
  if (err) {
    return { status: classifyApiErrorState(err), detail: err.message || 'Reasoning health query failed.' };
  }
  if (!reasoningHealth || typeof reasoningHealth !== 'object') {
    return { status: 'UNAVAILABLE', detail: 'Reasoning health payload not available.' };
  }
  const provider = String(reasoningHealth.configured_provider || 'unknown').toLowerCase();
  const reachable = reasoningHealth.ollama_health?.reachable === true;
  const modelReady = reasoningHealth.ollama_health?.requested_model_present === true;

  if (provider === 'ollama' && reachable && modelReady) {
    return {
      status: 'HEALTHY',
      detail: `Provider ollama reachable with model ${reasoningHealth.preferred_model || 'configured'} (advisory only).`,
    };
  }
  if (provider === 'mock') {
    return {
      status: 'DEGRADED',
      detail: 'Reasoning configured with mock provider (non-LLM deterministic fallback).',
    };
  }
  return {
    status: 'DEGRADED',
    detail: reasoningHealth.ollama_health?.detail || 'Ollama provider unreachable or requested model missing.',
  };
}

export function classifyEndpointTelemetryHealth({
  endpoints,
  fleet = null,
  backendStatus = 'HEALTHY',
  conflictCount = null,
  endpointsError = null,
} = {}) {
  if (endpointsError) {
    return {
      status: classifyApiErrorState(endpointsError),
      detail: endpointsError.message || 'Endpoint telemetry query failed.',
    };
  }
  if (backendStatus === 'AUTH_REQUIRED' || backendStatus === 'DISCONNECTED' || backendStatus === 'FORBIDDEN') {
    return {
      status: backendStatus,
      detail: 'Endpoint telemetry unavailable due to backend connectivity or authentication state.',
    };
  }
  if (!Array.isArray(endpoints) || !fleet || typeof fleet.total !== 'number') {
    return {
      status: 'UNAVAILABLE',
      detail: 'Endpoint telemetry response unavailable or malformed.',
    };
  }
  if (fleet.total === 0) {
    return {
      status: 'NO_DATA',
      detail: 'Zero endpoints registered. No endpoint heartbeat telemetry available.',
    };
  }
  if (fleet.online === 0 && fleet.offline > 0) {
    return {
      status: 'OFFLINE',
      detail: `All ${fleet.total} registered endpoint(s) are offline (0/${fleet.total} heartbeat liveness).`,
    };
  }
  if (fleet.offline > 0) {
    return {
      status: 'DEGRADED',
      detail: `${fleet.online} of ${fleet.total} registered endpoint(s) online; ${fleet.offline} offline.`,
    };
  }
  if (typeof conflictCount === 'number' && conflictCount > 0) {
    return {
      status: 'DEGRADED',
      detail: `All ${fleet.total} endpoint(s) online (heartbeat only), but ${conflictCount} integrity conflict(s) recorded.`,
    };
  }
  return {
    status: 'HEALTHY',
    detail: `Heartbeat liveness healthy (${fleet.online}/${fleet.total} online). Per-channel coverage and event freshness are not inferred from heartbeat.`,
  };
}

export function classifyMlRegistryService(modelsPayload, err = null) {
  if (err) {
    const state = classifyApiErrorState(err);
    return {
      status: state,
      configured: state !== 'UNCONFIGURED',
      modelCount: null,
      activeCount: null,
      detail:
        state === 'UNCONFIGURED'
          ? 'SOC_ML_REGISTRY_DIR is not configured on backend (HTTP 503). Rules-only detection active.'
          : err.message || 'ML registry query failed.',
    };
  }
  if (!modelsPayload || typeof modelsPayload !== 'object') {
    return {
      status: 'UNAVAILABLE',
      configured: false,
      modelCount: null,
      activeCount: null,
      detail: 'ML registry response unavailable or malformed.',
    };
  }
  const modelsMap = modelsPayload.models && typeof modelsPayload.models === 'object' && !Array.isArray(modelsPayload.models)
    ? modelsPayload.models
    : null;
  const list = Array.isArray(modelsPayload)
    ? modelsPayload
    : modelsMap
      ? Object.values(modelsMap)
      : Array.isArray(modelsPayload.models)
        ? modelsPayload.models
        : [];
  const activeModelsMap = modelsPayload.active_models && typeof modelsPayload.active_models === 'object'
    ? modelsPayload.active_models
    : null;

  let activeCount = 0;
  if (activeModelsMap && modelsMap) {
    for (const ref of Object.values(activeModelsMap)) {
      if (typeof ref !== 'string' || !ref.trim()) continue;
      const entry = modelsMap[ref];
      if (!entry) continue;
      const lifecycle = String(entry.lifecycle_state || '').toUpperCase();
      const execMode = String(entry.execution_mode || 'disabled').toLowerCase();
      if (lifecycle === 'APPROVED' && execMode !== 'disabled') {
        activeCount += 1;
      }
    }
  } else {
    activeCount = list.filter(
      (m) =>
        Boolean(m?.active_operational) &&
        String(m?.lifecycle_state || '').toUpperCase() === 'APPROVED' &&
        String(m?.execution_mode || 'disabled').toLowerCase() !== 'disabled'
    ).length;
  }

  return {
    status: 'HEALTHY',
    configured: true,
    modelCount: list.length,
    activeCount,
    detail: list.length === 0
      ? 'Registry configured and empty (0 models registered; rules-only detection active).'
      : `${list.length} registered model(s), ${activeCount} operationally active.`,
  };
}

export function classifyDriftService(driftPayload, err = null) {
  if (err) {
    return {
      status: classifyApiErrorState(err),
      baselineStatus: 'UNAVAILABLE',
      conceptDriftStatus: 'UNAVAILABLE',
      detail: err.message || 'Drift summary query failed.',
    };
  }
  if (!driftPayload || typeof driftPayload !== 'object') {
    return {
      status: 'UNAVAILABLE',
      baselineStatus: 'UNAVAILABLE',
      conceptDriftStatus: 'UNAVAILABLE',
      detail: 'Drift summary unavailable.',
    };
  }
  const rawStatus = String(driftPayload.status || driftPayload.overall_status || 'UNKNOWN').toUpperCase();
  const mapped =
    rawStatus === 'OK' || rawStatus === 'HEALTHY'
      ? 'HEALTHY'
      : rawStatus === 'BASELINE_UNAVAILABLE' || rawStatus === 'INSUFFICIENT_SAMPLES' || rawStatus === 'CONCEPT_DRIFT_UNAVAILABLE'
        ? 'UNAVAILABLE'
        : 'DEGRADED';

  return {
    status: mapped,
    baselineStatus: driftPayload.baseline_status || rawStatus,
    conceptDriftStatus: driftPayload.concept_drift_status || 'UNAVAILABLE',
    detail: driftPayload.detail || `Drift monitor status: ${rawStatus}`,
  };
}

export function computeOverallSystemPosture(statuses = []) {
  const list = Array.isArray(statuses) ? statuses : [];
  if (list.some((s) => s === 'AUTH_REQUIRED')) return 'AUTH_REQUIRED';
  if (list.some((s) => s === 'DISCONNECTED')) return 'DISCONNECTED';
  if (list.some((s) => s === 'FORBIDDEN' || s === 'DEGRADED' || s === 'STALE' || s === 'UNAVAILABLE' || s === 'OFFLINE' || s === 'NO_DATA')) {
    return 'DEGRADED';
  }
  if (list.length > 0 && list.every((s) => s === 'HEALTHY' || s === 'UNCONFIGURED')) {
    return 'HEALTHY';
  }
  return 'UNAVAILABLE';
}
