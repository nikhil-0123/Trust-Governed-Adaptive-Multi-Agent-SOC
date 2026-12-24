// TGAM-SOC Central API Client
// Connects to backend FastAPI server using Bearer Token Authentication.
// Security:
// - Zero hardcoded default tokens and zero build-time VITE_* secret embedding.
// - Operator and Admin credentials are stored in memory by default; optional sessionStorage
//   continuity is explicitly opt-in and documented as XSS-accessible within the browser tab.
// - Credentials are NEVER persisted to localStorage; obsolete localStorage keys are scrubbed silently.

const DEFAULT_BASE_URL = (typeof import.meta !== 'undefined' && import.meta.env?.VITE_SOC_API_URL) || 'http://localhost:8000';
const DEFAULT_ANALYST_NAME = 'SOC Analyst';

const SESSION_OP_TOKEN_KEY = 'tgam_soc_session_operator_token';
const SESSION_ADMIN_TOKEN_KEY = 'tgam_soc_session_admin_token';
const SESSION_PERSIST_PREF_KEY = 'tgam_soc_session_persist';
const OBSOLETE_LOCAL_CREDENTIAL_KEYS = ['tgam_soc_api_token', 'tgam_soc_admin_token'];

const memoryCredentials = {
  token: '',
  adminToken: '',
};

let credentialEpoch = 0;
const credentialListeners = new Set();

function notifyCredentialChange() {
  credentialEpoch += 1;
  for (const listener of credentialListeners) {
    try {
      listener(credentialEpoch);
    } catch {
      // Ignore listener errors
    }
  }
}

export function subscribeCredentialChange(listener) {
  if (typeof listener !== 'function') return () => {};
  credentialListeners.add(listener);
  return () => {
    credentialListeners.delete(listener);
  };
}

export function getCredentialEpoch() {
  return credentialEpoch;
}

function getStorage(kind) {
  try {
    const store = kind === 'session' ? globalThis.sessionStorage : globalThis.localStorage;
    if (store && typeof store.getItem === 'function') return store;
  } catch {
    // Ignore storage access errors
  }
  return null;
}

function scrubObsoleteCredentials() {
  const localStore = getStorage('local');
  if (!localStore) return;
  for (const key of OBSOLETE_LOCAL_CREDENTIAL_KEYS) {
    try {
      if (localStore.getItem(key) !== null) {
        localStore.removeItem(key);
      }
    } catch {
      // Ignore removal errors
    }
  }
}

scrubObsoleteCredentials();

function readKey(key, kind = 'local') {
  const store = getStorage(kind);
  if (store) return store.getItem(key);
  return null;
}

function writeKey(key, value, kind = 'local') {
  const store = getStorage(kind);
  if (!store) return;
  if (value) store.setItem(key, String(value).trim());
  else store.removeItem(key);
}

function isSessionContinuityEnabled() {
  return readKey(SESSION_PERSIST_PREF_KEY, 'session') === 'true';
}

export const getApiConfig = () => {
  scrubObsoleteCredentials();
  const baseUrl = readKey('tgam_soc_api_base', 'local') || DEFAULT_BASE_URL;
  const analystName = readKey('tgam_soc_analyst_name', 'local') || DEFAULT_ANALYST_NAME;
  const persistInSession = isSessionContinuityEnabled();
  const sessionToken = persistInSession ? (readKey(SESSION_OP_TOKEN_KEY, 'session') || '') : '';
  const sessionAdmin = persistInSession ? (readKey(SESSION_ADMIN_TOKEN_KEY, 'session') || '') : '';

  const token = memoryCredentials.token || sessionToken;
  const adminToken = memoryCredentials.adminToken || sessionAdmin;

  return {
    baseUrl: baseUrl.replace(/\/+$/, ''),
    token,
    adminToken,
    analystName,
    persistInSession,
    hasOperatorToken: Boolean(token),
    hasAdminToken: Boolean(adminToken),
  };
};

export const setApiConfig = (baseUrl, token, extra = {}) => {
  scrubObsoleteCredentials();
  const prev = getApiConfig();
  let credentialsChanged = false;

  if (baseUrl !== undefined && baseUrl !== null && String(baseUrl).trim()) {
    writeKey('tgam_soc_api_base', String(baseUrl).replace(/\/+$/, ''), 'local');
  }

  const persistInSession =
    extra && Object.prototype.hasOwnProperty.call(extra, 'persistInSession')
      ? Boolean(extra.persistInSession)
      : prev.persistInSession;
  writeKey(SESSION_PERSIST_PREF_KEY, persistInSession ? 'true' : null, 'session');

  if (token !== undefined) {
    const cleanToken = String(token || '').trim();
    if (cleanToken !== prev.token) credentialsChanged = true;
    memoryCredentials.token = cleanToken;
    writeKey(SESSION_OP_TOKEN_KEY, persistInSession && cleanToken ? cleanToken : null, 'session');
  } else if (!persistInSession) {
    writeKey(SESSION_OP_TOKEN_KEY, null, 'session');
  } else if (memoryCredentials.token) {
    writeKey(SESSION_OP_TOKEN_KEY, memoryCredentials.token, 'session');
  }

  if (extra && Object.prototype.hasOwnProperty.call(extra, 'adminToken')) {
    const cleanAdmin = String(extra.adminToken || '').trim();
    if (cleanAdmin !== prev.adminToken) credentialsChanged = true;
    memoryCredentials.adminToken = cleanAdmin;
    writeKey(SESSION_ADMIN_TOKEN_KEY, persistInSession && cleanAdmin ? cleanAdmin : null, 'session');
  } else if (!persistInSession) {
    writeKey(SESSION_ADMIN_TOKEN_KEY, null, 'session');
  } else if (memoryCredentials.adminToken) {
    writeKey(SESSION_ADMIN_TOKEN_KEY, memoryCredentials.adminToken, 'session');
  }

  if (extra && Object.prototype.hasOwnProperty.call(extra, 'analystName')) {
    const cleanAnalyst = String(extra.analystName || '').trim() || DEFAULT_ANALYST_NAME;
    writeKey('tgam_soc_analyst_name', cleanAnalyst, 'local');
  }

  if (credentialsChanged) {
    notifyCredentialChange();
  }
};

export const clearCredentials = () => {
  scrubObsoleteCredentials();
  const hadCreds = Boolean(memoryCredentials.token || memoryCredentials.adminToken || readKey(SESSION_OP_TOKEN_KEY, 'session') || readKey(SESSION_ADMIN_TOKEN_KEY, 'session'));
  memoryCredentials.token = '';
  memoryCredentials.adminToken = '';
  writeKey(SESSION_OP_TOKEN_KEY, null, 'session');
  writeKey(SESSION_ADMIN_TOKEN_KEY, null, 'session');
  writeKey(SESSION_PERSIST_PREF_KEY, null, 'session');
  if (hadCreds) {
    notifyCredentialChange();
  }
};

export const resetApiConfig = () => {
  writeKey('tgam_soc_api_base', null, 'local');
  writeKey('tgam_soc_analyst_name', null, 'local');
  clearCredentials();
};

export class ApiError extends Error {
  constructor(message, status, data = null, category = null, code = null) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
    this.data = data;
    this.category = category || classifyHttpStatus(status);
    this.code = code || null;
  }
}

function classifyHttpStatus(status) {
  if (status === 401) return 'AUTH_REQUIRED';
  if (status === 403) return 'FORBIDDEN';
  if (status === 409) return 'CONFLICT';
  if (status === 422) return 'VALIDATION';
  if (status === 429) return 'RATE_LIMITED';
  if (status === 501) return 'NOT_IMPLEMENTED';
  if (status === 503) return 'UNAVAILABLE';
  if (status === 408 || status === 0) return 'NETWORK';
  return 'HTTP_ERROR';
}

function isIdempotentMethod(method) {
  const m = String(method || 'GET').toUpperCase();
  return m === 'GET' || m === 'HEAD' || m === 'OPTIONS';
}

async function request(endpoint, options = {}) {
  const requestCredentialEpoch = credentialEpoch;
  const { baseUrl: cfgBaseUrl, token: cfgToken, adminToken: cfgAdminToken } = getApiConfig();
  const baseUrl = String(options.baseUrl ?? cfgBaseUrl).replace(/\/+$/, '');
  const url = `${baseUrl}${endpoint}`;

  let activeToken = '';
  if (options.tokenOverride !== undefined) {
    activeToken = String(options.tokenOverride || '').trim();
  } else if (options.useAdminToken) {
    activeToken = cfgAdminToken;
    if (!activeToken) {
      throw new ApiError(
        'Admin Bearer token is required for this operation. Operator tokens are never substituted.',
        401,
        null,
        'AUTH_REQUIRED',
        'ADMIN_AUTH_REQUIRED'
      );
    }
  } else {
    activeToken = cfgToken;
    if (!activeToken) {
      throw new ApiError(
        'Authentication required: configure an Operator Bearer token in Settings.',
        401,
        null,
        'AUTH_REQUIRED',
        'OPERATOR_AUTH_REQUIRED'
      );
    }
  }

  const externalSignal = options.signal;
  if (externalSignal?.aborted) {
    throw new DOMException('Request aborted', 'AbortError');
  }

  const method = String(options.method || 'GET').toUpperCase();
  const headers = {
    'Content-Type': 'application/json',
    'Accept': 'application/json',
    'Authorization': `Bearer ${activeToken}`,
    ...options.headers,
  };

  // Never automatically retry non-idempotent mutations unless explicitly overridden
  const maxAttempts = options.retries !== undefined
    ? options.retries
    : (isIdempotentMethod(method) ? 2 : 1);

  let lastError = null;

  for (let attempt = 1; attempt <= maxAttempts; attempt++) {
    if (externalSignal?.aborted || requestCredentialEpoch !== credentialEpoch) {
      throw new DOMException('Request aborted due to cancellation or credential change', 'AbortError');
    }

    const controller = new AbortController();
    const onExternalAbort = () => controller.abort(externalSignal?.reason);
    if (externalSignal) {
      externalSignal.addEventListener('abort', onExternalAbort, { once: true });
    }
    const unsubCred = subscribeCredentialChange(() => {
      controller.abort('Credential changed');
    });

    const timeoutId = setTimeout(() => controller.abort(), options.timeout || 12000);
    try {
      const fetchOptions = { ...options };
      delete fetchOptions.retries;
      delete fetchOptions.timeout;
      delete fetchOptions.useAdminToken;
      delete fetchOptions.throwOn404;
      delete fetchOptions.baseUrl;
      delete fetchOptions.tokenOverride;

      const response = await fetch(url, {
        ...fetchOptions,
        method,
        headers,
        signal: controller.signal,
      });

      if (requestCredentialEpoch !== credentialEpoch) {
        throw new DOMException('Response discarded due to credential change', 'AbortError');
      }

      if (response.status === 401) {
        throw new ApiError(
          'Unauthorized (HTTP 401): Invalid or expired API Bearer token.',
          401,
          null,
          'AUTH_REQUIRED'
        );
      }

      if (response.status === 403) {
        let detail = 'Forbidden (HTTP 403): Insufficient role or action disabled by backend policy.';
        try {
          const errJson = await response.json();
          if (errJson?.detail) detail = String(errJson.detail);
        } catch {
          // keep default
        }
        throw new ApiError(detail, 403, null, 'FORBIDDEN');
      }

      if (response.status === 404 && !options.throwOn404) {
        return null;
      }

      if (!response.ok) {
        let errorDetail = `HTTP ${response.status} ${response.statusText}`;
        let errorData = null;
        try {
          errorData = await response.json();
          if (errorData && errorData.detail) {
            errorDetail = typeof errorData.detail === 'string'
              ? errorData.detail
              : JSON.stringify(errorData.detail);
          }
        } catch {
          // use default error detail
        }
        let code = null;
        if (response.status === 503 && errorDetail.includes('SOC_ML_REGISTRY_DIR')) {
          code = 'ML_REGISTRY_UNCONFIGURED';
        }
        throw new ApiError(errorDetail, response.status, errorData, classifyHttpStatus(response.status), code);
      }

      return await response.json();
    } catch (err) {
      if (externalSignal?.aborted || requestCredentialEpoch !== credentialEpoch || err?.name === 'AbortError' && controller.signal.reason === 'Credential changed') {
        throw new DOMException('Request aborted', 'AbortError');
      }
      if (err instanceof ApiError) throw err;
      lastError = err;
      if (attempt < maxAttempts) {
        await new Promise((resolve) => setTimeout(resolve, 150));
        continue;
      }
    } finally {
      clearTimeout(timeoutId);
      unsubCred();
      if (externalSignal) {
        externalSignal.removeEventListener('abort', onExternalAbort);
      }
    }
  }

  if (lastError?.name === 'AbortError') {
    throw new ApiError('Request timed out while connecting to SOC backend.', 408, null, 'NETWORK');
  }
  throw new ApiError(
    `Cannot connect to SOC backend at ${baseUrl}. Ensure backend is running. (${lastError?.message || 'Network error'})`,
    0,
    null,
    'NETWORK'
  );
}

export const api = {
  // Connectivity
  async testConnection(options = {}) {
    return await request('/api/v1/incidents', { timeout: 5000, ...options });
  },

  // System / Reasoning Health
  async getReasoningHealth(options = {}) {
    return await request('/api/v1/reasoning/health', { timeout: 5000, ...options });
  },

  // Integrity Conflicts & Epoch Gap Resolution
  async getConflicts(options = {}) {
    const { incidentId, ...requestOptions } = options;
    const query = incidentId ? `?incident_id=${encodeURIComponent(incidentId)}` : '';
    const res = await request(`/api/v1/conflicts${query}`, requestOptions);
    return res || [];
  },

  async getConflict(eventId, options = {}) {
    return await request(`/api/v1/conflicts/${encodeURIComponent(eventId)}`, options);
  },

  async resolveEpochGap(agentId, channel, targetEpoch, resolutionReason = 'Administrative gap resolution via SOC console', options = {}) {
    return await request(`/api/v1/agents/${encodeURIComponent(agentId)}/channels/${encodeURIComponent(channel)}/resolve_gap`, {
      method: 'POST',
      useAdminToken: true,
      body: JSON.stringify({
        target_epoch: Number(targetEpoch),
        resolution_reason: resolutionReason,
      }),
      ...options,
    });
  },

  // Incident endpoints
  async getIncidents(options = {}) {
    const res = await request('/api/v1/incidents', options);
    return res || [];
  },

  async getIncident(incidentId, options = {}) {
    return await request(`/api/v1/incidents/${encodeURIComponent(incidentId)}`, options);
  },

  async getIncidentEvidence(incidentId, options = {}) {
    const res = await request(`/api/v1/incidents/${encodeURIComponent(incidentId)}/evidence`, options);
    return res || [];
  },

  async getIncidentEntities(incidentId, options = {}) {
    const res = await request(`/api/v1/incidents/${encodeURIComponent(incidentId)}/entities`, options);
    return res || [];
  },

  async getIncidentMitre(incidentId, options = {}) {
    const res = await request(`/api/v1/incidents/${encodeURIComponent(incidentId)}/mitre`, options);
    return res || [];
  },

  async getIncidentAssessment(incidentId, options = {}) {
    return await request(`/api/v1/incidents/${encodeURIComponent(incidentId)}/assessment`, options);
  },

  async getIncidentAnalysis(incidentId, options = {}) {
    return await request(`/api/v1/incidents/${encodeURIComponent(incidentId)}/analysis`, options);
  },

  async getIncidentDecision(incidentId, options = {}) {
    return await request(`/api/v1/incidents/${encodeURIComponent(incidentId)}/decision`, options);
  },

  async getIncidentHistory(incidentId, options = {}) {
    return await request(`/api/v1/incidents/${encodeURIComponent(incidentId)}/history`, options);
  },

  // Governed Response & Rollback APIs
  async getGovernancePolicy(options = {}) {
    return await request('/api/v1/governance/policy', options);
  },

  async getIncidentGovernance(incidentId, options = {}) {
    return await request(`/api/v1/incidents/${encodeURIComponent(incidentId)}/governance`, options);
  },

  async approveGovernanceMitigation(incidentId, payload = {}, options = {}) {
    const normalizedPayload = { ...payload };
    if (normalizedPayload.action === undefined && normalizedPayload.action_type !== undefined) {
      normalizedPayload.action = normalizedPayload.action_type;
    }
    if (normalizedPayload.reason === undefined && normalizedPayload.notes !== undefined) {
      normalizedPayload.reason = normalizedPayload.notes;
    }
    delete normalizedPayload.action_type;
    delete normalizedPayload.notes;

    return await request(`/api/v1/incidents/${encodeURIComponent(incidentId)}/governance/approve`, {
      method: 'POST',
      body: JSON.stringify(normalizedPayload),
      ...options,
    });
  },

  async rejectGovernanceMitigation(incidentId, payload = {}, options = {}) {
    return await request(`/api/v1/incidents/${encodeURIComponent(incidentId)}/governance/reject`, {
      method: 'POST',
      body: JSON.stringify(payload),
      ...options,
    });
  },

  async requestGovernedRollback(incidentId, payload = {}, options = {}) {
    return await request(`/api/v1/incidents/${encodeURIComponent(incidentId)}/governance/rollback`, {
      method: 'POST',
      body: JSON.stringify(payload),
      ...options,
    });
  },

  // Governance override endpoint is documented as 501 Not Implemented by backend architecture.
  async submitOverrideAttempt(incidentId, action, reason, options = {}) {
    return await request(`/api/v1/incidents/${encodeURIComponent(incidentId)}/governance/override`, {
      method: 'POST',
      body: JSON.stringify({ action, reason }),
      ...options,
    });
  },

  // Telemetry Device Management & Read-Only Diagnostic Commands
  async getEndpoints(options = {}) {
    const res = await request('/api/v1/endpoints', options);
    return res || [];
  },

  async deleteEndpoint(agentId, options = {}) {
    return await request(`/api/v1/endpoints/${encodeURIComponent(agentId)}`, {
      method: 'DELETE',
      throwOn404: true,
      ...options,
    });
  },

  async sendEndpointCommand(agentId, commandType, parameters = {}, options = {}) {
    return await request(`/api/v1/endpoints/${encodeURIComponent(agentId)}/commands`, {
      method: 'POST',
      body: JSON.stringify({ command_type: commandType, parameters }),
      ...options,
    });
  },

  async getEndpointCommands(agentId, options = {}) {
    const { limit, ...requestOptions } = options;
    const query = limit ? `?limit=${encodeURIComponent(limit)}` : '';
    const res = await request(`/api/v1/endpoints/${encodeURIComponent(agentId)}/commands${query}`, requestOptions);
    return res || [];
  },

  // MITRE ATT&CK Matrix Heatmap Fleet Overview
  async getMitreMatrix(options = {}) {
    const res = await request('/api/v1/mitre/matrix', options);
    return res || [];
  },

  // Native ML Registry, Shadow Scoring & Drift Monitoring
  async getMlRegistryModels(options = {}) {
    return await request('/api/v1/ml/registry/models', options);
  },

  async getMlRegistryAudit(limit = 100, options = {}) {
    const safeLimit = Math.max(1, Math.min(Number(limit) || 100, 1000));
    return await request(`/api/v1/ml/registry/audit?limit=${safeLimit}`, options);
  },

  async compareMlModels(payload, options = {}) {
    return await request('/api/v1/ml/registry/compare', {
      method: 'POST',
      body: JSON.stringify(payload),
      ...options,
    });
  },

  async promoteMlModel(payload, options = {}) {
    // Safety invariant: operational model activation remains disabled in W7.
    const safePayload = { ...payload, activate_operational: false };
    return await request('/api/v1/ml/registry/promote', {
      method: 'POST',
      useAdminToken: true,
      body: JSON.stringify(safePayload),
      ...options,
    });
  },

  async rollbackMlModel(payload, options = {}) {
    return await request('/api/v1/ml/registry/rollback', {
      method: 'POST',
      useAdminToken: true,
      body: JSON.stringify(payload),
      ...options,
    });
  },

  async getMlShadowScores(filters = {}, options = {}) {
    const params = new URLSearchParams();
    if (filters.osName) params.set('os_name', filters.osName);
    if (filters.agentId) params.set('agent_id', filters.agentId);
    if (filters.limit) params.set('limit', String(Math.max(1, Math.min(Number(filters.limit) || 100, 1000))));
    const qs = params.toString();
    return await request(`/api/v1/ml/shadow-scores${qs ? `?${qs}` : ''}`, options);
  },

  async getMlDriftSummary(params = {}, options = {}) {
    const qs = new URLSearchParams();
    if (params.osName) qs.set('os_name', params.osName);
    if (params.agentId) qs.set('agent_id', params.agentId);
    if (params.featureFamily) qs.set('feature_family', params.featureFamily);
    if (params.windowHours !== undefined) qs.set('window_hours', String(params.windowHours));
    if (params.maxObservations !== undefined) qs.set('max_observations', String(params.maxObservations));
    if (params.minSamples !== undefined) qs.set('min_samples', String(params.minSamples));
    if (params.baselineId) qs.set('baseline_id', params.baselineId);
    const query = qs.toString();
    return await request(`/api/v1/ml/drift-summary${query ? `?${query}` : ''}`, options);
  },

  // Adaptive Detector Reliability, Calibration & Feedback
  async getDetectorReliability(params = {}, options = {}) {
    const qs = new URLSearchParams();
    if (params.detectorKey) qs.set('detector_key', params.detectorKey);
    if (params.includeCalibration) qs.set('include_calibration', 'true');
    const query = qs.toString();
    return await request(`/api/v1/governance/detector-reliability${query ? `?${query}` : ''}`, options);
  },

  async submitDetectorFeedback(payload, options = {}) {
    return await request('/api/v1/governance/detector-feedback', {
      method: 'POST',
      body: JSON.stringify(payload),
      ...options,
    });
  },

  async submitMlFeedback(payload, options = {}) {
    return await request('/api/v1/ml/feedback', {
      method: 'POST',
      useAdminToken: true,
      body: JSON.stringify(payload),
      ...options,
    });
  },

  // W13/W14: Endpoint Stats, Threat Intelligence & SOC Manager Health
  async getEndpointStats(agentId, options = {}) {
    return await request(`/api/v1/endpoints/${encodeURIComponent(agentId)}/stats`, options);
  },

  async getThreatIntelIocs(params = {}, options = {}) {
    const qs = new URLSearchParams();
    if (params.iocType) qs.set('ioc_type', params.iocType);
    if (params.limit) qs.set('limit', String(params.limit));
    const query = qs.toString();
    return await request(`/api/v1/threat-intel/iocs${query ? `?${query}` : ''}`, options);
  },

  async ingestThreatIntelStixBundle(bundle, source = 'stix_bundle', options = {}) {
    const qs = new URLSearchParams({ source });
    return await request(`/api/v1/threat-intel/stix-bundle?${qs.toString()}`, {
      method: 'POST',
      body: JSON.stringify(bundle),
      ...options,
    });
  },

  async refreshThreatIntelFeed(options = {}) {
    return await request('/api/v1/threat-intel/refresh', {
      method: 'POST',
      ...options,
    });
  },

  async getIncidentThreatIntel(incidentId, options = {}) {
    return await request(`/api/v1/incidents/${encodeURIComponent(incidentId)}/threat-intel`, options);
  },

  async getIncidentHybridStatus(incidentId, options = {}) {
    return await request(`/api/v1/incidents/${encodeURIComponent(incidentId)}/hybrid-status`, options);
  },

  async getThreatCategories(options = {}) {
    return await request('/api/v1/threat-categories', options);
  },

  async getIncidentThreatCategories(incidentId, options = {}) {
    return await request(`/api/v1/incidents/${encodeURIComponent(incidentId)}/threat-categories`, options);
  },

  async getManagerHealth(options = {}) {
    return await request('/api/v1/manager/health', options);
  },

  // W26: Threat Memory (f12), Threat Graph (NetworkX), Storage Diagnostics
  async getThreatMemory(params = {}, options = {}) {
    const qs = new URLSearchParams();
    if (params.status) qs.set('status', params.status);
    if (params.limit) qs.set('limit', String(params.limit));
    const query = qs.toString();
    return await request(`/api/v1/threat-memory${query ? `?${query}` : ''}`, options);
  },

  async getIncidentThreatMemory(incidentId, topK = 5, options = {}) {
    return await request(`/api/v1/incidents/${encodeURIComponent(incidentId)}/threat-memory?top_k=${encodeURIComponent(String(topK))}`, options);
  },

  async invalidateThreatMemory(memoryId, reason = 'analyst_invalidation', options = {}) {
    return await request(`/api/v1/threat-memory/${encodeURIComponent(memoryId)}/invalidate`, {
      method: 'POST',
      body: JSON.stringify({ reason }),
      ...options,
    });
  },

  async getIncidentThreatGraph(incidentId, options = {}) {
    return await request(`/api/v1/incidents/${encodeURIComponent(incidentId)}/graph`, options);
  },

  async getThreatGraphSummary(limit = 25, options = {}) {
    return await request(`/api/v1/threat-graph/summary?limit=${encodeURIComponent(String(limit))}`, options);
  },

  async getStorageInfo(options = {}) {
    return await request('/api/v1/system/storage-info', options);
  },
};
