import React, { useState, useEffect, useCallback, useRef } from 'react';
import {
  BrainCircuit,
  Database,
  FlaskConical,
  Activity,
  GitBranch,
  Scale,
  TrendingUp,
  MessageSquarePlus
} from 'lucide-react';
import { api, subscribeCredentialChange } from '../api/client';
import { PageHeader } from '../components/common/PageHeader';
import { AnalysisPage } from './AnalysisPage';
import { ModelRegistryPanel } from '../components/ml/ModelRegistryPanel';
import { ResearchEvaluationPanel } from '../components/ml/ResearchEvaluationPanel';
import { ShadowScoringPanel } from '../components/ml/ShadowScoringPanel';
import { ModelLifecyclePanel } from '../components/ml/ModelLifecyclePanel';
import { ReliabilityCalibrationPanel } from '../components/ml/ReliabilityCalibrationPanel';
import { DriftMonitorPanel } from '../components/ml/DriftMonitorPanel';
import { MlFeedbackPanel } from '../components/ml/MlFeedbackPanel';

const DEFAULT_SHADOW_FILTERS = Object.freeze({ osName: '', agentId: '', limit: 50 });
const DEFAULT_DRIFT_FILTERS = Object.freeze({ agentId: '', featureFamily: '', baselineId: '', windowHours: 24 });

const WORKSPACE_TABS = [
  { id: 'llm-reasoning', label: 'LLM Reasoning', icon: BrainCircuit },
  { id: 'ml-registry', label: 'Native ML Registry', icon: Database },
  { id: 'research-eval', label: 'Research Evaluation', icon: FlaskConical },
  { id: 'shadow-scoring', label: 'Shadow Scoring', icon: Activity },
  { id: 'lifecycle-audit', label: 'Lifecycle & Audit', icon: GitBranch },
  { id: 'reliability-calibration', label: 'Reliability & Calibration', icon: Scale },
  { id: 'drift-monitoring', label: 'Drift Monitoring', icon: TrendingUp },
  { id: 'ml-feedback', label: 'ML Feedback', icon: MessageSquarePlus }
];

export function AiMlPage({
  incidents = [],
  selectedIncidentId,
  onSelectIncident,
  onOpenSettings,
  reasoningHealth = null
}) {
  const [activeSubTab, setActiveSubTab] = useState('llm-reasoning');

  // Independent states for ML Registry, Audit, and Shadow Scores
  const [registryPayload, setRegistryPayload] = useState(null);
  const [registryError, setRegistryError] = useState(null);
  const [registryLoading, setRegistryLoading] = useState(false);

  const [auditPayload, setAuditPayload] = useState(null);
  const [auditError, setAuditError] = useState(null);

  const [shadowPayload, setShadowPayload] = useState(null);
  const [shadowError, setShadowError] = useState(null);
  const [shadowLoading, setShadowLoading] = useState(false);
  const [shadowFilters, setShadowFilters] = useState(DEFAULT_SHADOW_FILTERS);

  const [reliabilityPayload, setReliabilityPayload] = useState(null);
  const [reliabilityError, setReliabilityError] = useState(null);
  const [reliabilityLoading, setReliabilityLoading] = useState(false);

  const [driftPayload, setDriftPayload] = useState(null);
  const [driftError, setDriftError] = useState(null);
  const [driftLoading, setDriftLoading] = useState(false);
  const [driftFilters, setDriftFilters] = useState(DEFAULT_DRIFT_FILTERS);

  const registryAbortRef = useRef(null);
  const shadowAbortRef = useRef(null);
  const reliabilityAbortRef = useRef(null);
  const driftAbortRef = useRef(null);
  const requestEpochRef = useRef(0);

  const fetchRegistryAndAudit = useCallback(async () => {
    if (registryAbortRef.current) registryAbortRef.current.abort();
    const controller = new AbortController();
    registryAbortRef.current = controller;
    const reqEpoch = ++requestEpochRef.current;

    setRegistryLoading(true);
    setRegistryError(null);
    setAuditError(null);

    const [modelsRes, auditRes] = await Promise.allSettled([
      api.getMlRegistryModels({ signal: controller.signal }),
      api.getMlRegistryAudit(100, { signal: controller.signal })
    ]);

    if (controller.signal.aborted || reqEpoch !== requestEpochRef.current) return;

    if (modelsRes.status === 'fulfilled') {
      setRegistryPayload(modelsRes.value);
      setRegistryError(null);
    } else {
      setRegistryPayload(null);
      setRegistryError(modelsRes.reason);
    }

    if (auditRes.status === 'fulfilled') {
      setAuditPayload(auditRes.value);
      setAuditError(null);
    } else {
      setAuditPayload(null);
      setAuditError(auditRes.reason);
    }

    setRegistryLoading(false);
  }, []);

  const fetchShadowScores = useCallback(async (activeFilters = DEFAULT_SHADOW_FILTERS) => {
    if (shadowAbortRef.current) shadowAbortRef.current.abort();
    const controller = new AbortController();
    shadowAbortRef.current = controller;
    const reqEpoch = requestEpochRef.current;

    setShadowLoading(true);
    setShadowError(null);

    try {
      const res = await api.getMlShadowScores(
        {
          osName: activeFilters.osName || undefined,
          agentId: activeFilters.agentId?.trim() || undefined,
          limit: activeFilters.limit || 50
        },
        { signal: controller.signal }
      );
      if (!controller.signal.aborted && reqEpoch === requestEpochRef.current) {
        setShadowPayload(res);
      }
    } catch (err) {
      if (err?.name === 'AbortError' || controller.signal.aborted) return;
      setShadowPayload(null);
      setShadowError(err);
    } finally {
      if (!controller.signal.aborted) setShadowLoading(false);
    }
  }, []);

  const fetchReliability = useCallback(async () => {
    if (reliabilityAbortRef.current) reliabilityAbortRef.current.abort();
    const controller = new AbortController();
    reliabilityAbortRef.current = controller;
    const reqEpoch = requestEpochRef.current;

    setReliabilityLoading(true);
    setReliabilityError(null);
    try {
      const res = await api.getDetectorReliability({ includeCalibration: true }, { signal: controller.signal });
      if (!controller.signal.aborted && reqEpoch === requestEpochRef.current) {
        setReliabilityPayload(res);
      }
    } catch (err) {
      if (err?.name === 'AbortError' || controller.signal.aborted) return;
      setReliabilityPayload(null);
      setReliabilityError(err);
    } finally {
      if (!controller.signal.aborted) setReliabilityLoading(false);
    }
  }, []);

  const fetchDriftSummary = useCallback(async (activeFilters = DEFAULT_DRIFT_FILTERS) => {
    if (driftAbortRef.current) driftAbortRef.current.abort();
    const controller = new AbortController();
    driftAbortRef.current = controller;
    const reqEpoch = requestEpochRef.current;

    setDriftLoading(true);
    setDriftError(null);
    try {
      const res = await api.getMlDriftSummary(
        {
          agentId: activeFilters.agentId?.trim() || undefined,
          featureFamily: activeFilters.featureFamily || undefined,
          baselineId: activeFilters.baselineId?.trim() || undefined,
          windowHours: activeFilters.windowHours || 24
        },
        { signal: controller.signal }
      );
      if (!controller.signal.aborted && reqEpoch === requestEpochRef.current) {
        setDriftPayload(res);
      }
    } catch (err) {
      if (err?.name === 'AbortError' || controller.signal.aborted) return;
      setDriftPayload(null);
      setDriftError(err);
    } finally {
      if (!controller.signal.aborted) setDriftLoading(false);
    }
  }, []);

  useEffect(() => {
    const unsubscribe = subscribeCredentialChange(() => {
      requestEpochRef.current += 1;
      if (registryAbortRef.current) registryAbortRef.current.abort();
      if (shadowAbortRef.current) shadowAbortRef.current.abort();
      if (reliabilityAbortRef.current) reliabilityAbortRef.current.abort();
      if (driftAbortRef.current) driftAbortRef.current.abort();
      setRegistryPayload(null);
      setRegistryError(null);
      setAuditPayload(null);
      setAuditError(null);
      setShadowPayload(null);
      setShadowError(null);
      setReliabilityPayload(null);
      setReliabilityError(null);
      setDriftPayload(null);
      setDriftError(null);
    });
    return unsubscribe;
  }, []);

  useEffect(() => {
    const timer = setTimeout(() => {
      fetchRegistryAndAudit();
      fetchShadowScores();
      fetchReliability();
      fetchDriftSummary();
    }, 0);
    return () => {
      clearTimeout(timer);
      if (registryAbortRef.current) registryAbortRef.current.abort();
      if (shadowAbortRef.current) shadowAbortRef.current.abort();
      if (reliabilityAbortRef.current) reliabilityAbortRef.current.abort();
      if (driftAbortRef.current) driftAbortRef.current.abort();
    };
    // Initial mount load only; filter queries run explicitly via Apply/Evaluate/Refresh buttons.
  }, [fetchRegistryAndAudit, fetchShadowScores, fetchReliability, fetchDriftSummary]);

  return (
    <div className="space-y-6">
      <PageHeader
        title="AI Reasoning & Native ML Intelligence"
        subtitle="Advisory multi-agent reasoning, operational ML registry state, frozen W6 research evaluation, and shadow scoring diagnostics."
      />

      {/* Sub-Navigation Tabs */}
      <div
        role="tablist"
        aria-label="AI and ML Workspace Sections"
        className="flex flex-wrap gap-2 p-1.5 rounded-xl bg-soc-card border border-soc-border"
      >
        {WORKSPACE_TABS.map((tab) => {
          const Icon = tab.icon;
          const isActive = activeSubTab === tab.id;
          return (
            <button
              key={tab.id}
              role="tab"
              type="button"
              aria-selected={isActive}
              onClick={() => setActiveSubTab(tab.id)}
              className={`px-3.5 py-2 rounded-lg text-xs font-mono font-semibold flex items-center gap-2 transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[var(--soc-focus)] ${
                isActive
                  ? 'soc-btn-primary bg-cyan-700 hover:bg-cyan-800 text-white'
                  : 'text-soc-text-secondary hover:text-soc-text-main hover:bg-soc-panel'
              }`}
            >
              <Icon className="w-4 h-4 shrink-0" />
              <span>{tab.label}</span>
            </button>
          );
        })}
      </div>

      {/* Active Sub-View */}
      <div role="tabpanel">
        {activeSubTab === 'llm-reasoning' && (
          <AnalysisPage
            incidents={incidents}
            selectedIncidentId={selectedIncidentId}
            onSelectIncident={onSelectIncident}
            onOpenSettings={onOpenSettings}
            reasoningHealth={reasoningHealth}
          />
        )}

        {activeSubTab === 'ml-registry' && (
          <ModelRegistryPanel
            registryPayload={registryPayload}
            registryError={registryError}
            isLoading={registryLoading}
            onRefresh={fetchRegistryAndAudit}
            onOpenSettings={onOpenSettings}
          />
        )}

        {activeSubTab === 'research-eval' && <ResearchEvaluationPanel />}

        {activeSubTab === 'shadow-scoring' && (
          <ShadowScoringPanel
            shadowPayload={shadowPayload}
            shadowError={shadowError}
            isLoading={shadowLoading}
            registryPayload={registryPayload}
            registryError={registryError}
            filters={shadowFilters}
            onFiltersChange={setShadowFilters}
            onRefresh={() => fetchShadowScores(shadowFilters)}
          />
        )}

        {activeSubTab === 'lifecycle-audit' && (
          <ModelLifecyclePanel
            registryPayload={registryPayload}
            registryError={registryError}
            auditPayload={auditPayload}
            auditError={auditError}
            isLoading={registryLoading}
            onRefresh={fetchRegistryAndAudit}
          />
        )}

        {activeSubTab === 'reliability-calibration' && (
          <ReliabilityCalibrationPanel
            reliabilityPayload={reliabilityPayload}
            reliabilityError={reliabilityError}
            isLoading={reliabilityLoading}
            onRefresh={fetchReliability}
          />
        )}

        {activeSubTab === 'drift-monitoring' && (
          <DriftMonitorPanel
            driftPayload={driftPayload}
            driftError={driftError}
            isLoading={driftLoading}
            filters={driftFilters}
            onFiltersChange={setDriftFilters}
            onRefresh={() => fetchDriftSummary(driftFilters)}
          />
        )}

        {activeSubTab === 'ml-feedback' && (
          <MlFeedbackPanel
            registryPayload={registryPayload}
            registryError={registryError}
            shadowPayload={shadowPayload}
            onFeedbackSubmitted={() => {
              fetchReliability();
              fetchDriftSummary(driftFilters);
            }}
            onOpenSettings={onOpenSettings}
          />
        )}
      </div>
    </div>
  );
}

export default AiMlPage;
