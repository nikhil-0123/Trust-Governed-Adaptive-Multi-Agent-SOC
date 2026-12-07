// TGAM-SOC Central API Client
// Connects to backend FastAPI server using Bearer Token Authentication

const DEFAULT_BASE_URL = (typeof import.meta !== 'undefined' && import.meta.env?.VITE_SOC_API_URL) || 'http://localhost:8000';
const DEFAULT_TOKEN = (typeof import.meta !== 'undefined' && import.meta.env?.VITE_SOC_API_TOKEN) || 'dev-token-123';
const DEFAULT_ANALYST_NAME = 'SOC Analyst';

const memorySessionStore = {};

function getStorage(kind) {
  try {
    const store = kind === 'session' ? globalThis.sessionStorage : globalThis.localStorage;
    if (store && typeof store.getItem === 'function') return store;
  } catch {
    // Ignore storage access errors
  }
  return null;
}

function readKey(key, kind = 'local') {
  const store = getStorage(kind);
  if (store) return store.getItem(key);
  return kind === 'session' ? (memorySessionStore[key] || null) : null;
}

function writeKey(key, value, kind = 'local') {
  const store = getStorage(kind);
  if (store) {
    if (value) store.setItem(key, String(value).trim());
    else store.removeItem(key);
    return;
  }
  if (kind === 'session') {
    if (value) memorySessionStore[key] = String(value).trim();
    else delete memorySessionStore[key];
  }
}

export const getApiConfig = () => {
  const baseUrl = readKey('tgam_soc_api_base', 'local') || DEFAULT_BASE_URL;
  const token = readKey('tgam_soc_api_token', 'local') || DEFAULT_TOKEN;
  const adminToken = readKey('tgam_soc_admin_token', 'session') || '';
  const analystName = readKey('tgam_soc_analyst_name', 'local') || DEFAULT_ANALYST_NAME;
  return { baseUrl: baseUrl.replace(/\/+$/, ''), token, adminToken, analystName };
};

export const setApiConfig = (baseUrl, token, extra = {}) => {
  if (baseUrl) writeKey('tgam_soc_api_base', String(baseUrl).replace(/\/+$/, ''), 'local');
  if (token) writeKey('tgam_soc_api_token', token, 'local');
  if (extra && Object.prototype.hasOwnProperty.call(extra, 'adminToken')) {
    writeKey('tgam_soc_admin_token', extra.adminToken, 'session');
  }
  if (extra && Object.prototype.hasOwnProperty.call(extra, 'analystName')) {
    writeKey('tgam_soc_analyst_name', extra.analystName, 'local');
  }
};

export const resetApiConfig = () => {
  writeKey('tgam_soc_api_base', null, 'local');
  writeKey('tgam_soc_api_token', null, 'local');
  writeKey('tgam_soc_admin_token', null, 'session');
  writeKey('tgam_soc_analyst_name', null, 'local');
};

class ApiError extends Error {
  constructor(message, status, data) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
    this.data = data;
  }
}

async function request(endpoint, options = {}) {
  const { baseUrl: cfgBaseUrl, token: cfgToken, adminToken: cfgAdminToken } = getApiConfig();
  const baseUrl = String(options.baseUrl ?? cfgBaseUrl).replace(/\/+$/, '');
  const url = `${baseUrl}${endpoint}`;
  const activeToken = options.tokenOverride !== undefined
    ? String(options.tokenOverride).trim()
    : (options.useAdminToken ? (cfgAdminToken || cfgToken) : cfgToken);
  const externalSignal = options.signal;

  if (externalSignal?.aborted) {
    throw new DOMException('Request aborted', 'AbortError');
  }

  const headers = {
    'Content-Type': 'application/json',
    'Accept': 'application/json',
    ...(activeToken ? { 'Authorization': `Bearer ${activeToken}` } : {}),
    ...options.headers,
  };

  const maxAttempts = options.retries !== undefined ? options.retries : 2;
  let lastError = null;

  for (let attempt = 1; attempt <= maxAttempts; attempt++) {
    if (externalSignal?.aborted) {
      throw new DOMException('Request aborted', 'AbortError');
    }
    const controller = new AbortController();
    const onExternalAbort = () => controller.abort(externalSignal?.reason);
    if (externalSignal) {
      externalSignal.addEventListener('abort', onExternalAbort, { once: true });
    }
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
        headers,
        signal: controller.signal,
      });

      if (response.status === 401) {
        throw new ApiError('Unauthorized: Invalid or missing API Bearer token.', 401);
      }

      if (response.status === 404 && !options.throwOn404) {
        return null;
      }

      if (!response.ok) {
        let errorDetail = `HTTP ${response.status} ${response.statusText}`;
        try {
          const errorJson = await response.json();
          if (errorJson && errorJson.detail) {
            errorDetail = errorJson.detail;
          }
        } catch {
          // use default error detail
        }
        throw new ApiError(errorDetail, response.status);
      }

      return await response.json();
    } catch (err) {
      if (externalSignal?.aborted) {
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
      if (externalSignal) {
        externalSignal.removeEventListener('abort', onExternalAbort);
      }
    }
  }

  if (lastError?.name === 'AbortError') {
    throw new ApiError('Request timed out while connecting to SOC backend.', 408);
  }
  throw new ApiError(
    `Cannot connect to SOC backend at ${baseUrl}. Ensure backend is running. (${lastError?.message || 'Network error'})`,
    0
  );
}

export const api = {
  // Test connectivity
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

  // Governed Response & Mitigation APIs
  async getGovernancePolicy(options = {}) {
    return await request('/api/v1/governance/policy', options);
  },

  async getIncidentGovernance(incidentId, options = {}) {
    return await request(`/api/v1/incidents/${encodeURIComponent(incidentId)}/governance`, options);
  },

  async approveGovernanceMitigation(incidentId, payload = {}) {
    return await request(`/api/v1/incidents/${encodeURIComponent(incidentId)}/governance/approve`, {
      method: 'POST',
      body: JSON.stringify(payload),
    });
  },

  async rejectGovernanceMitigation(incidentId, payload = {}) {
    return await request(`/api/v1/incidents/${encodeURIComponent(incidentId)}/governance/reject`, {
      method: 'POST',
      body: JSON.stringify(payload),
    });
  },

  // Governance override endpoint is documented as 501 Not Implemented by backend architecture.
  // We expose this helper solely to test/verify the backend's 501 rejection policy.
  async submitOverrideAttempt(incidentId, action, reason) {
    return await request(`/api/v1/incidents/${encodeURIComponent(incidentId)}/governance/override`, {
      method: 'POST',
      body: JSON.stringify({ action, reason }),
    });
  },

  // Telemetry Device Management & Remote Commands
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
    const res = await request(`/api/v1/endpoints/${encodeURIComponent(agentId)}/commands`, options);
    return res || [];
  },

  // MITRE ATT&CK Matrix Heatmap Fleet Overview
  async getMitreMatrix(options = {}) {
    const res = await request('/api/v1/mitre/matrix', options);
    return res || [];
  }
};
