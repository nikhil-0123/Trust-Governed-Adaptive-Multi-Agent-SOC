import React, { useState, useEffect, useCallback, useRef, Suspense, lazy } from 'react';
import { AlertTriangle, RefreshCw } from 'lucide-react';
import { Header } from './components/layout/Header';
import { Navigation } from './components/layout/Navigation';
import { ErrorBoundary } from './components/common/ErrorBoundary';
import { LoadingSkeleton } from './components/common/LoadingSkeleton';
import { api } from './api/client';

const OverviewPage = lazy(() => import('./pages/OverviewPage').then((m) => ({ default: m.OverviewPage })));
const IncidentsPage = lazy(() => import('./pages/IncidentsPage').then((m) => ({ default: m.IncidentsPage })));
const InvestigationPage = lazy(() => import('./pages/InvestigationPage').then((m) => ({ default: m.InvestigationPage })));
const AnalysisPage = lazy(() => import('./pages/AnalysisPage').then((m) => ({ default: m.AnalysisPage })));
const GovernancePage = lazy(() => import('./pages/GovernancePage').then((m) => ({ default: m.GovernancePage })));
const EndpointsPage = lazy(() => import('./pages/EndpointsPage').then((m) => ({ default: m.EndpointsPage })));
const MitrePage = lazy(() => import('./pages/MitrePage').then((m) => ({ default: m.MitrePage })));
const SettingsModal = lazy(() => import('./components/layout/SettingsModal').then((m) => ({ default: m.SettingsModal })));
import {
  createInitialPollingState,
  beginPollingRequest,
  applyPollingSuccess,
  applyPollingFailure,
} from './utils/pollingState';
import { formatSafeDate } from './utils/governanceState';

const VALID_TABS = new Set(['overview', 'incidents', 'investigation', 'analysis', 'governance', 'mitre', 'endpoints']);

const TAB_LABELS = {
  overview: 'SOC Overview',
  incidents: 'Incidents',
  investigation: 'Investigation',
  analysis: 'AI Analysis',
  governance: 'Trust & Governance',
  mitre: 'MITRE ATT&CK',
  endpoints: 'Endpoints',
};

function readInitialUrlState() {
  if (typeof window === 'undefined') return { tab: 'overview', incident: null };
  const params = new URLSearchParams(window.location.search);
  const rawTab = params.get('tab');
  return {
    tab: rawTab && VALID_TABS.has(rawTab) ? rawTab : 'overview',
    incident: params.get('incident') || null,
  };
}

export function App() {
  const initial = readInitialUrlState();
  const [activeTab, setActiveTab] = useState(initial.tab);
  const [pollingState, setPollingState] = useState(createInitialPollingState);
  const [selectedIncidentId, setSelectedIncidentId] = useState(initial.incident);
  const [isSettingsOpen, setIsSettingsOpen] = useState(false);
  const activeFetchControllerRef = useRef(null);
  const latestRequestIdRef = useRef(0);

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

    try {
      const [data, healthRes] = await Promise.all([
        api.getIncidents({ signal: controller.signal }),
        api.getReasoningHealth({ signal: controller.signal }).catch(() => null),
      ]);
      if (controller.signal.aborted || requestId !== latestRequestIdRef.current) return;

      const safeData = Array.isArray(data) ? data : [];
      const syncedAt = new Date().toISOString();
      setPollingState((prev) =>
        applyPollingSuccess(prev, requestId, {
          incidents: safeData,
          reasoningHealth: healthRes,
          syncedAt,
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

    return () => {
      clearTimeout(initialTimer);
      clearInterval(interval);
      document.removeEventListener('visibilitychange', handleVisibility);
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
  }, []);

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
  }, []);

  const {
    incidents,
    reasoningHealth,
    hasLoaded,
    isLoading,
    isRefreshing,
    backendConnected,
    syncStatus,
    initialError,
    syncError,
    lastSuccessfulSyncAt,
  } = pollingState;

  const handleRetryBoundary = useCallback(() => {
    fetchIncidentsData(hasLoaded);
  }, [fetchIncidentsData, hasLoaded]);

  const isStaleSyncWarning = hasLoaded && (syncStatus === 'stale' || syncStatus === 'disconnected');

  return (
    <div className="min-h-screen bg-soc-bg text-soc-textMain flex flex-col font-sans selection:bg-cyan-500/20 selection:text-cyan-200">
      {/* Header */}
      <Header
        backendConnected={backendConnected}
        syncStatus={syncStatus}
        lastSuccessfulSyncAt={lastSuccessfulSyncAt}
        reasoningHealth={reasoningHealth}
        onRefresh={handleRefresh}
        isRefreshing={isRefreshing}
        onOpenSettings={handleOpenSettings}
      />

      {/* Navigation */}
      <Navigation
        activeTab={activeTab}
        setActiveTab={setActiveTab}
        incidentCount={incidents.length}
        selectedIncidentId={selectedIncidentId}
      />

      {/* Main Content Area */}
      <main className="flex-1 max-w-7xl w-full mx-auto px-4 sm:px-6 lg:px-8 py-6">
        {isStaleSyncWarning && (
          <div
            role="status"
            className="mb-4 p-3.5 rounded-lg bg-amber-950/30 border border-amber-700/60 text-amber-200 text-xs flex flex-col sm:flex-row sm:items-center justify-between gap-3"
          >
            <div className="flex items-start gap-2.5">
              <AlertTriangle className="w-4 h-4 text-amber-400 shrink-0 mt-0.5" />
              <div>
                <span className="font-semibold text-amber-300">
                  {syncStatus === 'disconnected' ? 'Backend Disconnected — Showing Stale Cached Telemetry:' : 'Background Synchronization Failed — Showing Stale Telemetry:'}
                </span>{' '}
                <span>{syncError}</span>
                <span className="block font-mono text-[11px] text-amber-300/80 mt-0.5 tabular-nums">
                  Last successful sync: {formatSafeDate(lastSuccessfulSyncAt)}
                </span>
              </div>
            </div>
            <div className="flex items-center gap-2 shrink-0">
              <button
                type="button"
                onClick={handleRefresh}
                disabled={isRefreshing}
                className="px-3 py-1.5 rounded-lg bg-amber-900/50 hover:bg-amber-800/60 text-amber-100 border border-amber-600/60 font-mono text-xs flex items-center gap-1.5 transition-colors duration-150 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400 active:scale-[0.98] disabled:opacity-50"
              >
                <RefreshCw className={`w-3.5 h-3.5 ${isRefreshing ? 'animate-spin motion-reduce:animate-none' : ''}`} />
                <span>Retry Sync</span>
              </button>
              <button
                type="button"
                onClick={handleOpenSettings}
                className="px-3 py-1.5 rounded-lg bg-slate-900 hover:bg-slate-800 text-slate-200 border border-slate-700 font-mono text-xs transition-colors duration-150 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400 active:scale-[0.98]"
              >
                Settings
              </button>
            </div>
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
              error={initialError}
              onRetry={handleRetryInitial}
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

          {activeTab === 'analysis' && (
            <AnalysisPage
              incidents={incidents}
              selectedIncidentId={selectedIncidentId}
              onSelectIncident={handleSelectIncident}
              onOpenSettings={handleOpenSettings}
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
              onSelectIncident={handleSelectIncident}
              onNavigate={handleNavigate}
              onOpenSettings={handleOpenSettings}
            />
          )}

          {activeTab === 'endpoints' && (
            <EndpointsPage
              incidents={incidents}
              onNavigate={handleNavigate}
              onOpenSettings={handleOpenSettings}
            />
          )}
          </Suspense>
        </ErrorBoundary>
        </div>
      </main>

      {/* Footer */}
      <footer className="border-t border-soc-border bg-soc-surface/40 py-4 text-center text-xs text-slate-400 font-mono">
        <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 flex flex-col sm:flex-row items-center justify-between gap-2">
          <span>TGAM-SOC — Trust-Governed Adaptive Multi-Agent SOC for IT Cyber Defense</span>
          <span>Append-Only Governance • Zero Fabricated Data • Live API Synchronized</span>
        </div>
      </footer>

      {/* Settings Modal */}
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
