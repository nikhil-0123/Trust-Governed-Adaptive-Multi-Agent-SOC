import React, { useState, useEffect, useCallback, useRef } from 'react';
import { Header } from './components/layout/Header';
import { Navigation } from './components/layout/Navigation';
import { SettingsModal } from './components/layout/SettingsModal';
import { OverviewPage } from './pages/OverviewPage';
import { IncidentsPage } from './pages/IncidentsPage';
import { InvestigationPage } from './pages/InvestigationPage';
import { AnalysisPage } from './pages/AnalysisPage';
import { GovernancePage } from './pages/GovernancePage';
import { EndpointsPage } from './pages/EndpointsPage';
import { MitrePage } from './pages/MitrePage';
import { api } from './api/client';

const VALID_TABS = new Set(['overview', 'incidents', 'investigation', 'analysis', 'governance', 'mitre', 'endpoints']);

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
  const [incidents, setIncidents] = useState([]);
  const [selectedIncidentId, setSelectedIncidentId] = useState(initial.incident);
  const [reasoningHealth, setReasoningHealth] = useState(null);
  const [isLoading, setIsLoading] = useState(true);
  const [isRefreshing, setIsRefreshing] = useState(false);
  const [error, setError] = useState(null);
  const [backendConnected, setBackendConnected] = useState(null);
  const [isSettingsOpen, setIsSettingsOpen] = useState(false);
  const activeFetchControllerRef = useRef(null);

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

    if (!isBackground) setIsLoading(true);
    else setIsRefreshing(true);
    setError(null);

    try {
      const [data, healthRes] = await Promise.all([
        api.getIncidents({ signal: controller.signal }),
        api.getReasoningHealth({ signal: controller.signal }).catch(() => null),
      ]);
      if (controller.signal.aborted) return;

      setIncidents(data || []);
      setReasoningHealth(healthRes);
      setBackendConnected(true);

      if (data && data.length > 0) {
        setSelectedIncidentId((prev) => {
          if (!prev || !data.some(i => i.incident_id === prev)) {
            return data[0].incident_id;
          }
          return prev;
        });
      }
    } catch (err) {
      if (err?.name === 'AbortError') return;
      setError(err.message || 'Error fetching incidents from backend.');
      setBackendConnected(false);
      setReasoningHealth(null);
    } finally {
      if (!controller.signal.aborted) {
        setIsLoading(false);
        setIsRefreshing(false);
      }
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

  const handleSelectIncident = (incidentId) => {
    setSelectedIncidentId(incidentId);
  };

  const handleNavigate = (tab) => {
    setActiveTab(tab);
  };

  return (
    <div className="min-h-screen bg-soc-bg text-soc-textMain flex flex-col font-sans selection:bg-cyan-500/20 selection:text-cyan-200">
      {/* Header */}
      <Header
        backendConnected={backendConnected}
        reasoningHealth={reasoningHealth}
        onRefresh={() => fetchIncidentsData(true)}
        isRefreshing={isRefreshing}
        onOpenSettings={() => setIsSettingsOpen(true)}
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
        {activeTab === 'overview' && (
          <OverviewPage
            incidents={incidents}
            isLoading={isLoading}
            error={error}
            onRetry={() => fetchIncidentsData()}
            onOpenSettings={() => setIsSettingsOpen(true)}
            onSelectIncident={handleSelectIncident}
            onNavigate={handleNavigate}
          />
        )}

        {activeTab === 'incidents' && (
          <IncidentsPage
            incidents={incidents}
            isLoading={isLoading}
            error={error}
            onRetry={() => fetchIncidentsData()}
            onOpenSettings={() => setIsSettingsOpen(true)}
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
            onOpenSettings={() => setIsSettingsOpen(true)}
          />
        )}

        {activeTab === 'analysis' && (
          <AnalysisPage
            incidents={incidents}
            selectedIncidentId={selectedIncidentId}
            onSelectIncident={handleSelectIncident}
            onOpenSettings={() => setIsSettingsOpen(true)}
          />
        )}

        {activeTab === 'governance' && (
          <GovernancePage
            incidents={incidents}
            selectedIncidentId={selectedIncidentId}
            onSelectIncident={handleSelectIncident}
            onOpenSettings={() => setIsSettingsOpen(true)}
          />
        )}

        {activeTab === 'mitre' && (
          <MitrePage
            onSelectIncident={handleSelectIncident}
            onNavigate={handleNavigate}
            onOpenSettings={() => setIsSettingsOpen(true)}
          />
        )}

        {activeTab === 'endpoints' && (
          <EndpointsPage
            incidents={incidents}
            onNavigate={handleNavigate}
            onOpenSettings={() => setIsSettingsOpen(true)}
          />
        )}
      </main>

      {/* Footer */}
      <footer className="border-t border-soc-border bg-soc-surface/40 py-4 text-center text-xs text-slate-500 font-mono">
        <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 flex flex-col sm:flex-row items-center justify-between gap-2">
          <span>TGAM-SOC — Trust-Governed Adaptive Multi-Agent SOC for IT Cyber Defense</span>
          <span>Append-Only Governance • Zero Fabricated Data • Live API Synchronized</span>
        </div>
      </footer>

      {/* Settings Modal */}
      <SettingsModal
        isOpen={isSettingsOpen}
        onClose={() => setIsSettingsOpen(false)}
        onConfigSaved={() => fetchIncidentsData()}
      />
    </div>
  );
}

export default App;
