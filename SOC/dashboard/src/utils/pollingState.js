// Pure state transitions for SOC incident polling reliability and stale-data tracking.

export function createInitialPollingState() {
  return {
    incidents: [],
    reasoningHealth: null,
    hasLoaded: false,
    isLoading: true,
    isRefreshing: false,
    backendConnected: null,
    syncStatus: 'checking', // 'checking' | 'fresh' | 'stale' | 'disconnected' | 'failed'
    initialError: null,
    syncError: null,
    lastSuccessfulSyncAt: null,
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

export function applyPollingSuccess(state, requestId, { incidents, reasoningHealth, syncedAt }) {
  if (requestId < state.latestRequestId) {
    return state; // Ignore obsolete response
  }
  const safeIncidents = Array.isArray(incidents) ? incidents : [];
  return {
    ...state,
    incidents: safeIncidents,
    reasoningHealth: reasoningHealth || null,
    hasLoaded: true,
    isLoading: false,
    isRefreshing: false,
    backendConnected: true,
    syncStatus: 'fresh',
    initialError: null,
    syncError: null,
    lastSuccessfulSyncAt: syncedAt || new Date().toISOString(),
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
      // Preserve previously loaded valid incidents and surface explicit stale/disconnected state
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
