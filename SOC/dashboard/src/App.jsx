import React, { useState, useEffect, useCallback, useRef, Suspense, lazy } from 'react';
import { Header } from './components/layout/Header';
import { Navigation } from './components/layout/Navigation';
import { ErrorBoundary } from './components/common/ErrorBoundary';
import { LoadingSkeleton } from './components/common/LoadingSkeleton';
import { DegradedState } from './components/common/DegradedState';
import { api, subscribeCredentialChange } from './api/client';
import {
  createInitialPollingState,
  beginPollingRequest,
  applyPollingSuccess,
  applyPollingFailure,
} from './utils/pollingState';
import { formatUtcTimestamp } from './utils/timestamps';
import { getStoredTheme, toggleTheme as toggleStoredTheme } from './utils/theme';
import {
  normalizeTabId,
  TAB_LABELS,
  getStoredSidebarCollapsed,
  setStoredSidebarCollapsed,
} from './utils/navigationState';

const OverviewPage = lazy(() => import('./pages/OverviewPage').then((m) => ({ default: m.OverviewPage })));
const IncidentsPage = lazy(() => import('./pages/IncidentsPage').then((m) => ({ default: m.IncidentsPage })));
const InvestigationPage = lazy(() => import('./pages/InvestigationPage').then((m) => ({ default: m.InvestigationPage })));
const AiMlPage = lazy(() => import('./pages/AiMlPage').then((m) => ({ default: m.AiMlPage })));
const GovernancePage = lazy(() => import('./pages/GovernancePage').then((m) => ({ default: m.GovernancePage })));
const EndpointsPage = lazy(() => import('./pages/EndpointsPage').then((m) => ({ default: m.EndpointsPage })));
const MitrePage = lazy(() => import('./pages/MitrePage').then((m) => ({ default: m.MitrePage })));
const SystemHealthPage = lazy(() => import('./pages/SystemHealthPage').then((m) => ({ default: m.SystemHealthPage })));
const SettingsModal = lazy(() => import('./components/layout/SettingsModal').then((m) => ({ default: m.SettingsModal })));

function readInitialUrlState() {
  if (typeof window === 'undefined') return { tab: 'overview', incident: null };
  const params = new URLSearchParams(window.location.search);
  return {
    tab: normalizeTabId(params.get('tab')),
    incident: params.get('incident') || null,
  };
}

export function App() {
  const initial = readInitialUrlState();
  const [activeTab, setActiveTabState] = useState(initial.tab);
  const [pollingState, setPollingState] = useState(createInitialPollingState);
  const [selectedIncidentId, setSelectedIncidentId] = useState(initial.incident);
  const [isSettingsOpen, setIsSettingsOpen] = useState(false);
  const [theme, setTheme] = useState(getStoredTheme);
  const [isSidebarCollapsed, setIsSidebarCollapsed] = useState(getStoredSidebarCollapsed);
  const activeFetchControllerRef = useRef(null);
  const latestRequestIdRef = useRef(0);

  const setActiveTab = useCallback((nextTab) => {
    setActiveTabState(normalizeTabId(nextTab));
  }, []);

  const syncUrlParams = useCallback((tab, incidentId) => {
    if (typeof window === 'undefined') return;
    const url = new URL(window.location.href);
    url.searchParams.set('tab', tab);
    if (incidentId) url.searchParams.set('incident', incidentId);
    else url.searchParams.delete('incident');
    window.history.replaceState({}, '', url.toString());
  }, []);

  const fetchIncidentsData = useCallback(async (isBackground = false) => {
    if (activeFetchControllerRef.current) {
      activeFetchControllerRef.current.abort();
    }
    const controller = new AbortController();
    activeFetchControllerRef.current = controller;

    const requestId = latestRequestIdRef.current + 1;
    latestRequestIdRef.current = requestId;
    setPollingState((prev) => beginPollingRequest(prev, isBackground).state);

    const startedAt = Date.now();
    try {
      const [data, endpointsRes, healthRes] = await Promise.all([
        api.getIncidents({ signal: controller.signal }),
        api.getEndpoints({ signal: controller.signal }).catch(() => null),
        api.getReasoningHealth({ signal: controller.signal }).catch(() => null),
      ]);
      if (controller.signal.aborted || requestId !== latestRequestIdRef.current) return;

      const safeData = Array.isArray(data) ? data : [];
      const syncedAt = new Date().toISOString();
      const latencyMs = Date.now() - startedAt;
      setPollingState((prev) =>
        applyPollingSuccess(prev, requestId, {
          incidents: safeData,
          endpoints: endpointsRes,
          reasoningHealth: healthRes,
          syncedAt,
          latencyMs,
        })
      );

      if (safeData.length > 0) {
        setSelectedIncidentId((prev) => {
          if (!prev || !safeData.some((i) => i.incident_id === prev)) {
            return safeData[0].incident_id;
          }
          return prev;
        });
      }
    } catch (err) {
      if (err?.name === 'AbortError' || controller.signal.aborted || requestId !== latestRequestIdRef.current) {
        return;
      }
      setPollingState((prev) =>
        applyPollingFailure(prev, requestId, err?.message || 'Error fetching incidents from backend.')
      );
    }
  }, []);

  useEffect(() => {
    syncUrlParams(activeTab, selectedIncidentId);
  }, [activeTab, selectedIncidentId, syncUrlParams]);

  useEffect(() => {
    const initialTimer = setTimeout(() => {
      fetchIncidentsData();
    }, 0);

    const interval = setInterval(() => {
      if (typeof document !== 'undefined' && document.hidden) return;
      fetchIncidentsData(true);
    }, 12000);

    const handleVisibility = () => {
      if (typeof document !== 'undefined' && !document.hidden) {
        fetchIncidentsData(true);
      }
    };
    document.addEventListener('visibilitychange', handleVisibility);

    const unsubscribeCreds = subscribeCredentialChange(() => {
      if (activeFetchControllerRef.current) {
        activeFetchControllerRef.current.abort();
      }
      fetchIncidentsData(false);
    });

    return () => {
      clearTimeout(initialTimer);
      clearInterval(interval);
      document.removeEventListener('visibilitychange', handleVisibility);
      unsubscribeCreds();
      if (activeFetchControllerRef.current) {
        activeFetchControllerRef.current.abort();
      }
    };
  }, [fetchIncidentsData]);

  const handleSelectIncident = useCallback((incidentId) => {
    setSelectedIncidentId(incidentId);
  }, []);

  const handleNavigate = useCallback((tab) => {
    setActiveTab(tab);
  }, [setActiveTab]);

  const handleRefresh = useCallback(() => {
    fetchIncidentsData(true);
  }, [fetchIncidentsData]);

  const handleRetryInitial = useCallback(() => {
    fetchIncidentsData(false);
  }, [fetchIncidentsData]);

  const handleOpenSettings = useCallback(() => {
    setIsSettingsOpen(true);
  }, []);

  const handleCloseSettings = useCallback(() => {
    setIsSettingsOpen(false);
  }, []);

  const handleReturnOverview = useCallback(() => {
    setActiveTab('overview');
  }, [setActiveTab]);

  const handleToggleTheme = useCallback(() => {
    setTheme((prev) => toggleStoredTheme(prev));
  }, []);

  const handleToggleSidebar = useCallback(() => {
    setIsSidebarCollapsed((prev) => setStoredSidebarCollapsed(!prev));
  }, []);

  const {
    incidents,
    endpoints,
    reasoningHealth,
    hasLoaded,
    isLoading,
    isRefreshing,
    backendConnected,
    syncStatus,
    initialError,
    syncError,
    lastSuccessfulSyncAt,
    lastLatencyMs,
  } = pollingState;

  const handleRetryBoundary = useCallback(() => {
    fetchIncidentsData(hasLoaded);
  }, [fetchIncidentsData, hasLoaded]);

  const isStaleSyncWarning = hasLoaded && (syncStatus === 'stale' || syncStatus === 'disconnected');

  return (
    <div className="min-h-screen bg-soc-bg text-soc-textMain flex flex-col font-sans selection:bg-cyan-500/20 selection:text-cyan-200">
      <Header
        backendConnected={backendConnected}
        syncStatus={syncStatus}
        lastSuccessfulSyncAt={lastSuccessfulSyncAt}
        reasoningHealth={reasoningHealth}
        theme={theme}
        onToggleTheme={handleToggleTheme}
        onRefresh={handleRefresh}
        isRefreshing={isRefreshing}
        onOpenSettings={handleOpenSettings}
      />

      <div className="flex-1 flex flex-col lg:flex-row min-h-0">
        <Navigation
          activeTab={activeTab}
          setActiveTab={setActiveTab}
          incidentCount={incidents.length}
          selectedIncidentId={selectedIncidentId}
          isCollapsed={isSidebarCollapsed}
          onToggleCollapse={handleToggleSidebar}
        />

        <main className="flex-1 min-w-0 max-w-7xl w-full mx-auto px-4 sm:px-6 lg:px-8 py-6">
          {isStaleSyncWarning && (
            <div className="mb-4">
              <DegradedState
                title={syncStatus === 'disconnected' ? 'Backend Disconnected — Showing Stale Cached Telemetry' : 'Background Synchronization Failed — Showing Stale Telemetry'}
                detail={`${syncError} | Last successful sync: ${formatUtcTimestamp(lastSuccessfulSyncAt)}`}
                onRetry={handleRefresh}
              />
            </div>
          )}

          <div
            role="tabpanel"
            id={`soc-tabpanel-${activeTab}`}
            aria-labelledby={`soc-tab-${activeTab}`}
            tabIndex={0}
            className="focus:outline-none"
          >
            <ErrorBoundary
              key={activeTab}
              resetValue={selectedIncidentId}
              scopeName={TAB_LABELS[activeTab] || 'Console View'}
              onRetry={handleRetryBoundary}
              onReturnOverview={handleReturnOverview}
            >
              <Suspense fallback={<LoadingSkeleton count={4} type="card" />}>
                {activeTab === 'overview' && (
                  <OverviewPage
                    incidents={incidents}
                    endpoints={endpoints}
                    reasoningHealth={reasoningHealth}
                    isLoading={isLoading}
                    error={initialError}
                    syncStatus={syncStatus}
                    lastSuccessfulSyncAt={lastSuccessfulSyncAt}
                    onRetry={handleRetryInitial}
                    onOpenSettings={handleOpenSettings}
                    onSelectIncident={handleSelectIncident}
                    onNavigate={handleNavigate}
                  />
                )}

                {activeTab === 'incidents' && (
                  <IncidentsPage
                    incidents={incidents}
                    isLoading={isLoading}
                    isRefreshing={isRefreshing}
                    error={initialError}
                    onRetry={handleRetryInitial}
                    onRefresh={handleRefresh}
                    onOpenSettings={handleOpenSettings}
                    selectedIncidentId={selectedIncidentId}
                    onSelectIncident={handleSelectIncident}
                    onNavigate={handleNavigate}
                  />
                )}

                {activeTab === 'investigation' && (
                  <InvestigationPage
                    incidents={incidents}
                    selectedIncidentId={selectedIncidentId}
                    onSelectIncident={handleSelectIncident}
                    onNavigate={handleNavigate}
                    onOpenSettings={handleOpenSettings}
                  />
                )}

                {activeTab === 'ml-intelligence' && (
                  <AiMlPage
                    incidents={incidents}
                    selectedIncidentId={selectedIncidentId}
                    onSelectIncident={handleSelectIncident}
                    onOpenSettings={handleOpenSettings}
                    reasoningHealth={reasoningHealth}
                  />
                )}

                {activeTab === 'governance' && (
                  <GovernancePage
                    incidents={incidents}
                    selectedIncidentId={selectedIncidentId}
                    onSelectIncident={handleSelectIncident}
                    onOpenSettings={handleOpenSettings}
                  />
                )}

                {activeTab === 'mitre' && (
                  <MitrePage
                    incidents={incidents}
                    onSelectIncident={handleSelectIncident}
                    onNavigate={handleNavigate}
                    onOpenSettings={handleOpenSettings}
                  />
                )}

                {activeTab === 'endpoints' && (
                  <EndpointsPage
                    endpoints={endpoints}
                    isLoading={isLoading}
                    isRefreshing={isRefreshing}
                    error={initialError}
                    onRefresh={handleRefresh}
                    onNavigate={handleNavigate}
                    onOpenSettings={handleOpenSettings}
                  />
                )}

                {activeTab === 'system-health' && (
                  <SystemHealthPage
                    endpoints={endpoints}
                    reasoningHealth={reasoningHealth}
                    backendConnected={backendConnected}
                    syncStatus={syncStatus}
                    lastSuccessfulSyncAt={lastSuccessfulSyncAt}
                    lastLatencyMs={lastLatencyMs}
                    onRefreshParent={handleRefresh}
                    onOpenSettings={handleOpenSettings}
                    onNavigate={handleNavigate}
                  />
                )}
              </Suspense>
            </ErrorBoundary>
          </div>
        </main>
      </div>

      <footer className="border-t border-soc-border bg-soc-surface py-4 text-center text-xs text-soc-textMuted font-mono">
        <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 flex flex-col sm:flex-row items-center justify-between gap-2">
          <span>TGAM-SOC — Trust-Governed Adaptive Multi-Agent SOC for IT Cyber Defense</span>
          <span>Append-Only Governance • Zero Fabricated Data • Real Containment Disabled</span>
        </div>
      </footer>

      {isSettingsOpen && (
        <Suspense fallback={null}>
          <SettingsModal
            isOpen={isSettingsOpen}
            onClose={handleCloseSettings}
            onConfigSaved={handleRetryBoundary}
          />
        </Suspense>
      )}
    </div>
  );
}

export default App;
