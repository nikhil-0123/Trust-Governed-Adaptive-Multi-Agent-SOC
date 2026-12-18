// Pure state transitions for SOC incident, endpoint, and reasoning-health polling reliability.

export function createInitialPollingState() {
  return {
    incidents: [],
    endpoints: null, // null = not yet loaded / unavailable; [] = loaded empty
    reasoningHealth: null,
    hasLoaded: false,
    isLoading: true,
    isRefreshing: false,
    backendConnected: null,
    syncStatus: 'checking', // 'checking' | 'fresh' | 'stale' | 'disconnected' | 'failed'
    initialError: null,
    syncError: null,
    lastSuccessfulSyncAt: null,
    lastLatencyMs: null,
    latestRequestId: 0,
  };
}

export function beginPollingRequest(state, isBackground) {
  const nextRequestId = state.latestRequestId + 1;
  return {
    nextRequestId,
    state: {
      ...state,
      isLoading: !isBackground && !state.hasLoaded,
      isRefreshing: isBackground || state.hasLoaded,
      initialError: !state.hasLoaded ? null : state.initialError,
      latestRequestId: nextRequestId,
    },
  };
}

export function applyPollingSuccess(state, requestId, { incidents, endpoints = undefined, reasoningHealth, syncedAt, latencyMs = null }) {
  if (requestId < state.latestRequestId) {
    return state; // Ignore obsolete response
  }
  const safeIncidents = Array.isArray(incidents) ? incidents : [];
  const nextEndpoints = endpoints === undefined ? state.endpoints : (Array.isArray(endpoints) ? endpoints : null);
  return {
    ...state,
    incidents: safeIncidents,
    endpoints: nextEndpoints,
    reasoningHealth: reasoningHealth || null,
    hasLoaded: true,
    isLoading: false,
    isRefreshing: false,
    backendConnected: true,
    syncStatus: 'fresh',
    initialError: null,
    syncError: null,
    lastSuccessfulSyncAt: syncedAt || new Date().toISOString(),
    lastLatencyMs: typeof latencyMs === 'number' && Number.isFinite(latencyMs) ? Math.round(latencyMs) : state.lastLatencyMs,
  };
}

export function applyPollingFailure(state, requestId, errorMessage) {
  if (requestId < state.latestRequestId) {
    return state; // Ignore obsolete failure
  }
  const message = errorMessage || 'Error fetching incidents from backend.';
  const isNetworkFailure =
    message.toLowerCase().includes('cannot connect') ||
    message.toLowerCase().includes('network') ||
    message.toLowerCase().includes('timed out');

  if (state.hasLoaded) {
    return {
      ...state,
      // Preserve previously loaded valid incidents/endpoints and surface explicit stale/disconnected state
      reasoningHealth: null,
      isLoading: false,
      isRefreshing: false,
      backendConnected: false,
      syncStatus: isNetworkFailure ? 'disconnected' : 'stale',
      syncError: message,
    };
  }

  return {
    ...state,
    incidents: [],
    endpoints: null,
    reasoningHealth: null,
    hasLoaded: false,
    isLoading: false,
    isRefreshing: false,
    backendConnected: false,
    syncStatus: 'failed',
    initialError: message,
    syncError: message,
  };
}
