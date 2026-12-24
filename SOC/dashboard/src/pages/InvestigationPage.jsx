import React, { useState, useEffect, useCallback, useRef, useMemo } from 'react';
import {
  Users,
  Clock,
  Crosshair,
  FileCode,
  Scale,
  ShieldCheck,
  BrainCircuit,
  MessageSquarePlus,
  RefreshCw,
  ChevronDown,
  ChevronRight,
  AlertTriangle,
  Info,
} from 'lucide-react';
import { api, getApiConfig, subscribeCredentialChange } from '../api/client';
import { PageHeader } from '../components/common/PageHeader';
import { SectionHeader } from '../components/common/SectionHeader';
import { MetricCard } from '../components/common/MetricCard';
import {
  SeverityBadge,
  StatusBadge,
  ProvenanceBadge,
  DecisionBadge,
} from '../components/common/Badges';
import { LoadingSkeleton } from '../components/common/LoadingSkeleton';
import { EmptyState } from '../components/common/EmptyState';
import { UnavailableState } from '../components/common/UnavailableState';
import { DegradedState } from '../components/common/DegradedState';
import { ConfirmationDialog } from '../components/common/ConfirmationDialog';
import { JsonModal } from '../components/common/JsonModal';
import { Timestamp } from '../components/common/Timestamp';
import { formatScorePercent } from '../utils/governanceState';
import {
  TRUST_RISK_FORMULAS,
  classifyEvidenceProvenance,
  sortEvidenceDeterministically,
  summarizeEvidenceCorrelation,
  parseAssessmentDetails,
  evaluateFeedbackEligibility,
} from '../utils/investigationData';

const WORKSPACE_TABS = [
  { id: 'evidence', label: 'Evidence & Timeline', icon: Clock },
  { id: 'assessment', label: 'Trust & Risk', icon: ShieldCheck },
  { id: 'mitre-ai', label: 'MITRE & AI Reasoning', icon: BrainCircuit },
  { id: 'feedback', label: 'Analyst Feedback', icon: MessageSquarePlus },
];

export function InvestigationPage({
  incidents = [],
  selectedIncidentId,
  onSelectIncident,
  onNavigate,
}) {
  const [activeSubTab, setActiveSubTab] = useState('evidence');
  const [state, setState] = useState({
    evidence: [],
    entities: [],
    mitre: [],
    assessment: null,
    analysis: null,
    governance: null,
    threatIntel: { matches: [], advisory_only: true, overrides_governance: false },
    threatMemory: { matches: [], advisory_only: true, authorizes_response: false },
    threatGraph: { nodes: [], edges: [], stats: null, engine: null },
    hybridStatus: { fused_detections: [] },
    threatCategories: { categories: [], apt_correlation: null },
    errors: {},
  });
  const [isLoading, setIsLoading] = useState(false);
  const [expandedIds, setExpandedIds] = useState(new Set());
  const [activeJson, setActiveJson] = useState(null);

  // Analyst Feedback form state
  const [feedbackDetectorId, setFeedbackDetectorId] = useState('');
  const [feedbackOutcome, setFeedbackOutcome] = useState('TP');
  const [feedbackJustification, setFeedbackJustification] = useState('');
  const [isConfirmOpen, setIsConfirmOpen] = useState(false);
  const [isSubmittingFeedback, setIsSubmittingFeedback] = useState(false);
  const [feedbackStatus, setFeedbackStatus] = useState(null);

  const abortRef = useRef(null);
  const latestRequestIdRef = useRef(0);

  const safeIncidents = Array.isArray(incidents) ? incidents : [];
  const activeIncident = safeIncidents.find((i) => i?.incident_id === selectedIncidentId) || safeIncidents[0] || null;

  const loadInvestigationData = useCallback(async (incidentId) => {
    if (!incidentId) return;
    if (abortRef.current) abortRef.current.abort();
    const controller = new AbortController();
    abortRef.current = controller;

    const reqId = latestRequestIdRef.current + 1;
    latestRequestIdRef.current = reqId;
    setIsLoading(true);
    setFeedbackStatus(null);

    try {
      const [evRes, entRes, mitRes, assRes, anRes, govRes, tiRes, memRes, graphRes, hybRes, catRes] = await Promise.allSettled([
        api.getIncidentEvidence(incidentId, { signal: controller.signal }),
        api.getIncidentEntities(incidentId, { signal: controller.signal }),
        api.getIncidentMitre(incidentId, { signal: controller.signal }),
        api.getIncidentAssessment(incidentId, { signal: controller.signal }),
        api.getIncidentAnalysis(incidentId, { signal: controller.signal }),
        api.getIncidentGovernance(incidentId, { signal: controller.signal }),
        api.getIncidentThreatIntel(incidentId, { signal: controller.signal }),
        api.getIncidentThreatMemory(incidentId, 5, { signal: controller.signal }),
        api.getIncidentThreatGraph(incidentId, { signal: controller.signal }),
        api.getIncidentHybridStatus(incidentId, { signal: controller.signal }),
        api.getIncidentThreatCategories(incidentId, { signal: controller.signal }),
      ]);

      if (controller.signal.aborted || reqId !== latestRequestIdRef.current) return;

      const errors = {};
      const extract = (res, fallback, key) => {
        if (res.status === 'fulfilled') return res.value ?? fallback;
        if (res.reason?.name !== 'AbortError') {
          errors[key] = res.reason?.message || `Failed to load ${key}`;
        }
        return fallback;
      };

      const evidence = extract(evRes, [], 'evidence');
      setState({
        evidence: Array.isArray(evidence) ? evidence : [],
        entities: extract(entRes, [], 'entities') || [],
        mitre: extract(mitRes, [], 'mitre') || [],
        assessment: extract(assRes, null, 'assessment'),
        analysis: extract(anRes, null, 'analysis'),
        governance: extract(govRes, null, 'governance'),
        threatIntel: extract(tiRes, { matches: [], advisory_only: true, overrides_governance: false }, 'threatIntel'),
        threatMemory: extract(memRes, { matches: [], advisory_only: true, authorizes_response: false }, 'threatMemory'),
        threatGraph: extract(graphRes, { nodes: [], edges: [], stats: null, engine: null }, 'threatGraph'),
        hybridStatus: extract(hybRes, { fused_detections: [] }, 'hybridStatus'),
        threatCategories: extract(catRes, { categories: [], apt_correlation: null }, 'threatCategories'),
        errors,
      });

      if (Array.isArray(evidence) && evidence.length > 0) {
        setFeedbackDetectorId((prev) =>
          evidence.some((e) => e.detection_event_id === prev) ? prev : evidence[0].detection_event_id
        );
      } else {
        setFeedbackDetectorId('');
      }
    } finally {
      if (!controller.signal.aborted && reqId === latestRequestIdRef.current) {
        setIsLoading(false);
      }
    }
  }, []);

  useEffect(() => {
    if (!activeIncident?.incident_id) return;
    const timer = setTimeout(() => {
      loadInvestigationData(activeIncident.incident_id);
    }, 0);
    return () => {
      clearTimeout(timer);
      if (abortRef.current) abortRef.current.abort();
    };
  }, [activeIncident?.incident_id, loadInvestigationData]);

  useEffect(() => {
    const unsub = subscribeCredentialChange(() => {
      if (abortRef.current) abortRef.current.abort();
      if (activeIncident?.incident_id) {
        loadInvestigationData(activeIncident.incident_id);
      }
    });
    return unsub;
  }, [activeIncident?.incident_id, loadInvestigationData]);

  const sortedEvidence = useMemo(() => sortEvidenceDeterministically(state.evidence), [state.evidence]);
  const correlation = useMemo(() => summarizeEvidenceCorrelation(sortedEvidence), [sortedEvidence]);
  const parsedAssessment = useMemo(() => parseAssessmentDetails(state.assessment), [state.assessment]);
  const feedbackEligibility = useMemo(() => evaluateFeedbackEligibility(sortedEvidence), [sortedEvidence]);

  const parsedAnalysis = useMemo(() => {
    const raw = state.analysis?.analysis_output;
    if (!raw) return null;
    if (typeof raw === 'object') return raw;
    try {
      return JSON.parse(raw);
    } catch {
      return null;
    }
  }, [state.analysis]);

  const toggleExpand = (id) => {
    setExpandedIds((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  };

  const handleConfirmFeedback = async () => {
    if (!activeIncident || !feedbackDetectorId || isSubmittingFeedback) return;
    setIsSubmittingFeedback(true);
    setFeedbackStatus(null);
    try {
      const { analystName } = getApiConfig();
      const res = await api.submitDetectorFeedback({
        incident_id: activeIncident.incident_id,
        detection_event_id: feedbackDetectorId,
        outcome: feedbackOutcome,
        analyst_id: analystName || 'SOC Analyst',
        justification: feedbackJustification.trim(),
      });
      setIsConfirmOpen(false);
      setFeedbackJustification('');
      setFeedbackStatus({
        type: 'success',
        message: `Feedback recorded (${res?.outcome || feedbackOutcome}, provenance: ${res?.provenance_class || 'verified'}).`,
      });
      loadInvestigationData(activeIncident.incident_id);
    } catch (err) {
      setIsConfirmOpen(false);
      setFeedbackStatus({
        type: 'error',
        message: err?.message || 'Feedback submission rejected by backend.',
      });
    } finally {
      setIsSubmittingFeedback(false);
    }
  };

  if (!activeIncident) {
    return (
      <EmptyState
        title="No Incident Selected"
        description="Select an incident from the Incidents queue or Overview tab to begin forensic investigation."
      />
    );
  }

  const partialErrorKeys = Object.keys(state.errors || {});

  return (
    <div className="space-y-6">
      <PageHeader
        title={activeIncident.incident_id}
        subtitle={`First seen: ${activeIncident.first_seen || 'Unavailable'} • Last seen: ${activeIncident.last_seen || 'Unavailable'}`}
        badges={
          <>
            <SeverityBadge severity={activeIncident.max_severity} />
            <StatusBadge status={activeIncident.status} />
            {activeIncident.governance_decision && <DecisionBadge decision={activeIncident.governance_decision} />}
          </>
        }
        actions={
          <div className="flex flex-wrap items-center gap-2">
            <select
              id="investigation-case-select"
              value={activeIncident.incident_id}
              onChange={(e) => onSelectIncident(e.target.value)}
              aria-label="Select investigation incident"
              className="px-3 py-1.5 text-xs bg-soc-panel border border-soc-border rounded-lg text-soc-textMain font-mono focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400"
            >
              {safeIncidents.map((inc) => (
                <option key={inc.incident_id} value={inc.incident_id}>
                  {inc.incident_id} ({inc.max_severity})
                </option>
              ))}
            </select>
            <button
              type="button"
              onClick={() => loadInvestigationData(activeIncident.incident_id)}
              disabled={isLoading}
              className="px-3 py-1.5 rounded-lg bg-soc-panel hover:bg-soc-border text-xs font-mono text-soc-textMain border border-soc-border flex items-center gap-1.5"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${isLoading ? 'animate-spin motion-reduce:animate-none text-cyan-400' : ''}`} />
              <span>Refresh</span>
            </button>
            {onNavigate && (
              <button
                type="button"
                onClick={() => onNavigate('governance')}
                className="px-3 py-1.5 rounded-lg bg-amber-950/60 hover:bg-amber-900/60 text-amber-200 border border-amber-700/60 text-xs font-mono flex items-center gap-1.5"
              >
                <Scale className="w-3.5 h-3.5 text-amber-400" />
                <span>Governance</span>
              </button>
            )}
          </div>
        }
      />

      {partialErrorKeys.length > 0 && (
        <DegradedState
          title="Partial Investigation Data Unavailable"
          detail={`Some sub-resources failed or are unavailable: ${partialErrorKeys.map((k) => `${k} (${state.errors[k]})`).join('; ')}`}
          onRetry={() => loadInvestigationData(activeIncident.incident_id)}
        />
      )}

      {/* Workspace Sub-Navigation */}
      <div role="tablist" aria-label="Investigation Workspace Sections" className="flex flex-wrap gap-2 border-b border-soc-border pb-3">
        {WORKSPACE_TABS.map((tab) => {
          const Icon = tab.icon;
          const active = activeSubTab === tab.id;
          return (
            <button
              key={tab.id}
              type="button"
              role="tab"
              aria-selected={active}
              onClick={() => setActiveSubTab(tab.id)}
              className={`inline-flex items-center gap-2 px-3 py-1.5 rounded-lg text-xs font-medium border transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400 ${
                active
                  ? 'bg-cyan-500/15 text-cyan-400 border-cyan-500/40'
                  : 'bg-soc-card text-soc-textMuted border-soc-border hover:text-soc-textMain'
              }`}
            >
              <Icon className="w-3.5 h-3.5" aria-hidden="true" />
              <span>{tab.label}</span>
            </button>
          );
        })}
      </div>

      {isLoading ? (
        <LoadingSkeleton count={4} type="row" />
      ) : (
        <>
          {/* TAB 1: Evidence & Timeline */}
          {activeSubTab === 'evidence' && (
            <div className="space-y-6">
              {Array.isArray(state.threatCategories?.categories) && state.threatCategories.categories.length > 0 && (
                <div className="bg-soc-card border border-soc-border rounded-xl p-4 space-y-2.5">
                  <div className="flex items-center justify-between gap-2 flex-wrap">
                    <h3 className="text-xs font-semibold uppercase tracking-wider text-soc-textMain">
                      Observed Threat Categories
                    </h3>
                    {state.threatCategories.apt_correlation?.apt_detected && (
                      <span className="px-2 py-0.5 rounded text-[11px] font-mono bg-rose-950/60 text-rose-300 border border-rose-700/60">
                        APT MULTI-STAGE CORRELATION ({state.threatCategories.apt_correlation.distinct_stage_count} stages)
                      </span>
                    )}
                  </div>
                  <div className="flex flex-wrap gap-2">
                    {state.threatCategories.categories.map((cat) => (
                      <span
                        key={cat.category}
                        className={`px-2.5 py-1 rounded-lg text-xs font-mono border ${
                          cat.verified_detection_count > 0
                            ? 'bg-cyan-950/40 text-cyan-300 border-cyan-700/50'
                            : 'bg-amber-950/40 text-amber-300 border-amber-700/50'
                        }`}
                      >
                        {cat.category} · {cat.verified_detection_count > 0 ? `${cat.verified_detection_count} verified` : `${cat.indicator_only_count} indicator-only`}
                      </span>
                    ))}
                  </div>
                </div>
              )}
              {Array.isArray(state.hybridStatus?.fused_detections) &&
                state.hybridStatus.fused_detections.some((d) => d?.ml_corroboration || (d?.combined_mode && d.combined_mode !== 'RULE_ONLY')) && (
                  <div className="bg-soc-card border border-soc-border rounded-xl p-4 space-y-3">
                    <div className="flex items-center justify-between gap-2 flex-wrap">
                      <h3 className="text-xs font-semibold uppercase tracking-wider text-soc-textMain">
                        Endpoint Hybrid Rule &amp; ML Provenance
                      </h3>
                      <span className="text-[11px] font-mono text-soc-textMuted">
                        Observed rules and ML inference remain distinct (no double-counting)
                      </span>
                    </div>
                    <div className="space-y-2">
                      {state.hybridStatus.fused_detections
                        .filter((d) => d?.ml_corroboration || (d?.combined_mode && d.combined_mode !== 'RULE_ONLY'))
                        .map((d) => {
                          const ml = d.ml_corroboration || {};
                          const isExp = Boolean(ml.experimental_ml_only || d.combined_mode === 'EXPERIMENTAL_DEMO_ONLY');
                          return (
                            <div key={d.detection_event_id} className="p-2.5 rounded-lg border border-soc-border bg-soc-panel/60 text-xs flex flex-wrap items-center justify-between gap-2">
                              <div className="font-mono text-soc-textMain">
                                <span className="font-semibold">{d.detection_type}</span>
                                {' · '}
                                <span className="text-cyan-400">{d.combined_mode}</span>
                                {ml.model_id ? ` · ${ml.model_id} v${ml.model_version || '?'}` : ''}
                                {ml.feature_schema ? ` (${ml.feature_schema})` : ''}
                              </div>
                              <div className="flex items-center gap-2 font-mono text-[11px]">
                                {ml.model_score !== undefined && ml.model_score !== null && (
                                  <span className="text-soc-textMuted">score={Number(ml.model_score).toFixed(4)}</span>
                                )}
                                {ml.qualification_state && (
                                  <span className="px-2 py-0.5 rounded border border-soc-border text-soc-textSecondary">
                                    {ml.qualification_state} / {ml.lifecycle_state || 'UNKNOWN'}
                                  </span>
                                )}
                                <span className={`px-2 py-0.5 rounded border ${isExp ? 'border-amber-500/50 text-amber-300 bg-amber-950/40' : ml.advisory_only ? 'border-slate-500/50 text-slate-300' : 'border-emerald-500/50 text-emerald-300'}`}>
                                  {isExp ? 'EXPERIMENTAL / NON-AUTHORITATIVE' : ml.advisory_only ? 'ADVISORY / SHADOW' : 'QUALIFIED HYBRID'}
                                </span>
                              </div>
                            </div>
                          );
                        })}
                    </div>
                  </div>
                )}
              <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
                <MetricCard title="Raw Detections" value={correlation.totalEvents} subtitle="Ordered by event timestamp" color="cyan" />
                <MetricCard title="Source Event Groups" value={correlation.uniqueSourceGroups} subtitle="Grouped by (agent_id, source_event_id)" color="emerald" />
                <MetricCard title="Overlapping Groups" value={correlation.overlappingGroups} subtitle="Multiple detections on same source" color="amber" />
                <MetricCard title="Correlated Entities" value={state.entities.length} subtitle="Users, hosts, IPs, processes" color="purple" />
              </div>

              {/* Entities */}
              <div className="p-5 rounded-xl bg-soc-card border border-soc-border space-y-3">
                <SectionHeader title="Correlated Entities" count={state.entities.length} icon={Users} />
                {state.entities.length === 0 ? (
                  <EmptyState title="No Correlated Entities" description="No user, host, IP, or process entities mapped." />
                ) : (
                  <div className="flex flex-wrap gap-2">
                    {state.entities.map((ent, idx) => (
                      <div key={idx} className="px-3 py-1.5 rounded-lg bg-soc-panel border border-soc-border flex items-center gap-2 text-xs font-mono">
                        <span className="text-[10px] uppercase font-bold text-cyan-400">{ent.entity_type}</span>
                        <span className="text-soc-textMain font-semibold">{ent.entity_value}</span>
                      </div>
                    ))}
                  </div>
                )}
              </div>

              {/* Evidence Timeline */}
              <div className="p-5 rounded-xl bg-soc-card border border-soc-border space-y-4">
                <SectionHeader
                  title="Durable Evidence Timeline"
                  subtitle="Sorted by observation timestamp."
                  count={sortedEvidence.length}
                  icon={Clock}
                />

                {sortedEvidence.length === 0 ? (
                  <EmptyState title="No Evidence Events" description="No detection events are bound to this incident." />
                ) : (
                  <div className="space-y-3">
                    {sortedEvidence.map((ev) => {
                      const isExpanded = expandedIds.has(ev.detection_event_id);
                      const prov = classifyEvidenceProvenance(ev);
                      const inner = ev.evidence && typeof ev.evidence === 'object' ? ev.evidence : {};
                      const detectorRev = inner.detector_revision || inner.rules_digest || 'Unavailable';
                      const channel = inner.channel || inner.log_name || 'Unavailable';

                      return (
                        <div key={ev.detection_event_id} className="p-4 rounded-xl bg-soc-panel border border-soc-border space-y-2.5">
                          <div className="flex flex-wrap items-center justify-between gap-2">
                            <div className="flex flex-wrap items-center gap-2">
                              <SeverityBadge severity={ev.severity} />
                              <span className="font-mono text-xs font-bold text-soc-textMain">{ev.detection_type}</span>
                              <ProvenanceBadge origin={prov} />
                              <span className="text-[11px] font-mono text-cyan-400">
                                Conf: {formatScorePercent(ev.confidence) || 'Unavailable'}
                              </span>
                            </div>

                            <div className="flex items-center gap-2">
                              <button
                                type="button"
                                onClick={() => toggleExpand(ev.detection_event_id)}
                                aria-expanded={isExpanded}
                                className="inline-flex items-center gap-1 px-2 py-1 rounded bg-soc-card border border-soc-border text-[11px] font-mono text-soc-textMain"
                              >
                                {isExpanded ? <ChevronDown className="w-3 h-3" /> : <ChevronRight className="w-3 h-3" />}
                                <span>{isExpanded ? 'Hide Details' : 'Details'}</span>
                              </button>
                              <button
                                type="button"
                                onClick={() => setActiveJson({ title: `Detection ${ev.detection_event_id}`, data: ev })}
                                className="inline-flex items-center gap-1 px-2 py-1 rounded bg-soc-card border border-soc-border text-[11px] font-mono text-soc-textMain"
                              >
                                <FileCode className="w-3 h-3 text-cyan-400" />
                                <span>JSON</span>
                              </button>
                            </div>
                          </div>

                          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-2 text-[11px] font-mono text-soc-textMuted">
                            <div>Event Time: <Timestamp value={ev.timestamp} mode="utc" /></div>
                            <div>Agent / Host: <span className="text-soc-textMain">{ev.hostname} ({ev.agent_id})</span></div>
                            <div>Detector: <span className="text-soc-textMain">{ev.detector_name} v{ev.detector_version || '1.0.0'}</span></div>
                            <div>Source Event ID: <span className="text-soc-textSecondary break-all">{ev.source_event_id || 'Unavailable'}</span></div>
                            <div>Channel: <span className="text-soc-textSecondary">{channel}</span></div>
                            <div>Revision: <span className="text-soc-textSecondary">{String(detectorRev).slice(0, 16)}</span></div>
                          </div>

                          {isExpanded && (
                            <pre className="p-3 rounded-lg bg-soc-card border border-soc-border text-[11px] font-mono text-soc-textSecondary overflow-x-auto whitespace-pre-wrap break-words">
                              {JSON.stringify(inner, null, 2)}
                            </pre>
                          )}
                        </div>
                      );
                    })}
                  </div>
                )}
              </div>
            </div>
          )}

          {/* TAB 2: Trust & Risk Assessment */}
          {activeSubTab === 'assessment' && (
            <div className="space-y-6">
              {!parsedAssessment ? (
                <UnavailableState
                  title="Assessment Unavailable"
                  statusCode={state.errors.assessment ? 'UNAVAILABLE' : 'PENDING'}
                  reason={state.errors.assessment || 'Trust and Risk assessment has not yet been generated for this incident.'}
                />
              ) : (
                <>
                  <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
                    <MetricCard
                      title="Trust Score"
                      value={parsedAssessment.trustScore !== null ? formatScorePercent(parsedAssessment.trustScore) : null}
                      subtitle={`Formula: ${parsedAssessment.trustFormulaVersion}`}
                      color="emerald"
                    />
                    <MetricCard
                      title="Risk Score"
                      value={parsedAssessment.riskScore !== null ? formatScorePercent(parsedAssessment.riskScore) : null}
                      subtitle={`Formula: ${parsedAssessment.formulaVersion}`}
                      color="rose"
                    />
                    <MetricCard
                      title="Independent Evidence (n)"
                      value={parsedAssessment.deduplicatedEvidenceCount}
                      subtitle={`Raw detections: ${parsedAssessment.rawDetectionCount ?? 'Unavailable'}`}
                      color="cyan"
                    />
                    <MetricCard
                      title="MITRE Diversity (d)"
                      value={parsedAssessment.rawFactorInputs?.Distinct_C_Count ?? null}
                      subtitle={`C_effective: ${parsedAssessment.rawFactorInputs?.C_effective ?? 'Unavailable'}`}
                      color="purple"
                    />
                  </div>

                  <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
                    <div className="p-5 rounded-xl bg-soc-card border border-soc-border space-y-3 text-xs font-mono">
                      <SectionHeader title="Backend Assessment Snapshot" icon={ShieldCheck} />
                      <div className="flex justify-between py-1 border-b border-soc-border">
                        <span className="text-soc-textMuted">Assessment Status:</span>
                        <span className="text-soc-textMain">{parsedAssessment.status}</span>
                      </div>
                      <div className="flex justify-between py-1 border-b border-soc-border">
                        <span className="text-soc-textMuted">Input Policy Revision:</span>
                        <span className="text-soc-textMain">{parsedAssessment.inputPolicyRevision}</span>
                      </div>
                      <div className="flex justify-between py-1 border-b border-soc-border">
                        <span className="text-soc-textMuted">Overlap Groups:</span>
                        <span className="text-soc-textMain">{parsedAssessment.overlapGroups.length}</span>
                      </div>
                      <div className="flex justify-between py-1 border-b border-soc-border">
                        <span className="text-soc-textMuted">Confidence Coverage:</span>
                        <span className="text-soc-textMain">
                          {parsedAssessment.confidenceCoverage !== null ? formatScorePercent(parsedAssessment.confidenceCoverage) : 'Unavailable'}
                        </span>
                      </div>
                      <div className="flex justify-between py-1 border-b border-soc-border">
                        <span className="text-soc-textMuted">Normalized Severity (S):</span>
                        <span className="text-soc-textMain">
                          {parsedAssessment.rawFactorInputs?.S || 'Unavailable'} ({parsedAssessment.rawFactorInputs?.S_normalized ?? 'Unavailable'})
                        </span>
                      </div>
                      {parsedAssessment.missingnessReasons.length > 0 && (
                        <div className="p-2.5 rounded bg-amber-950/30 border border-amber-700/50 text-amber-200">
                          Warnings: {parsedAssessment.missingnessReasons.join(', ')}
                        </div>
                      )}
                    </div>

                    <div className="p-5 rounded-xl bg-soc-card border border-soc-border space-y-3 text-xs">
                      <SectionHeader title="Implemented Formulas & Transparency" icon={Info} />
                      <div className="p-3 rounded-lg bg-soc-panel border border-soc-border font-mono space-y-1.5">
                        <p className="text-emerald-400">{TRUST_RISK_FORMULAS.trustEquation}</p>
                        <p className="text-rose-400">{TRUST_RISK_FORMULAS.riskEquation}</p>
                      </div>
                      <ul className="space-y-1 text-soc-textSecondary list-disc list-inside">
                        {TRUST_RISK_FORMULAS.disclaimers.map((d, i) => (
                          <li key={i}>{d}</li>
                        ))}
                      </ul>
                    </div>
                  </div>
                </>
              )}
            </div>
          )}

          {/* TAB 3: MITRE & AI Reasoning */}
          {activeSubTab === 'mitre-ai' && (
            <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
              <div className="p-5 rounded-xl bg-soc-card border border-soc-border space-y-4">
                <SectionHeader title="Authoritative MITRE ATT&CK Mappings" count={state.mitre.length} icon={Crosshair} />
                {state.mitre.length === 0 ? (
                  <UnavailableState
                    title="UNMAPPED"
                    statusCode="NO AUTHORITATIVE TECHNIQUE"
                    reason="No evidence predicates satisfied an authoritative ATT&CK mapping. UNMAPPED does not imply benign."
                  />
                ) : (
                  <div className="space-y-2.5">
                    {state.mitre.map((m) => (
                      <div key={m.context_id} className="p-3 rounded-lg bg-soc-panel border border-soc-border text-xs space-y-1">
                        <div className="flex items-center gap-2">
                          <span className="font-mono font-bold text-rose-400">{m.technique_id}</span>
                          <span className="font-semibold text-soc-textMain">{m.technique_name}</span>
                        </div>
                        <p className="font-mono text-[11px] text-soc-textMuted">
                          Tactic: {m.tactic} • Method: {m.mapping_method} • {m.mitre_version}
                        </p>
                      </div>
                    ))}
                  </div>
                )}
              </div>

              <div className="p-5 rounded-xl bg-soc-card border border-soc-border space-y-4">
                <SectionHeader title="AI Reasoning & Verification (Advisory)" icon={BrainCircuit} />
                {!parsedAnalysis ? (
                  <UnavailableState
                    title="Reasoning Unavailable"
                    reason={state.errors.analysis || 'No multi-agent reasoning output recorded for this incident.'}
                  />
                ) : (
                  <div className="space-y-3 text-xs">
                    <div className="p-3 rounded-lg bg-soc-panel border border-soc-border font-mono flex flex-wrap gap-3">
                      <span>Verified: <strong className="text-emerald-400">{parsedAnalysis.verified_claims?.length || 0}</strong></span>
                      <span>Rejected: <strong className="text-rose-400">{parsedAnalysis.rejected_claims?.length || 0}</strong></span>
                      <span>Unsupported: <strong className="text-amber-400">{parsedAnalysis.unsupported_claims?.length || 0}</strong></span>
                    </div>
                    <p className="text-soc-textMuted">
                      LLM claims and proposed MITRE tags remain advisory only and cannot override authoritative Trust, Risk, or Governance decisions.
                    </p>
                    <button
                      type="button"
                      onClick={() => onNavigate && onNavigate('ml-intelligence')}
                      className="px-3 py-1.5 rounded-lg bg-soc-panel hover:bg-soc-border border border-soc-border text-xs font-mono text-cyan-400"
                    >
                      Open Full AI &amp; ML Workspace
                    </button>
                  </div>
                )}
              </div>

              <div className="p-5 rounded-xl bg-soc-card border border-soc-border space-y-4 lg:col-span-2">
                <SectionHeader
                  title="Threat Intelligence IOC Matches (Advisory Only)"
                  subtitle="Matched indicators never override deterministic governance decisions"
                  icon={ShieldCheck}
                />
                {state.errors.threatIntel ? (
                  <UnavailableState
                    title="Threat Intelligence Unavailable"
                    reason={state.errors.threatIntel}
                  />
                ) : !Array.isArray(state.threatIntel?.matches) || state.threatIntel.matches.length === 0 ? (
                  <EmptyState
                    title="No Active IOC Matches"
                    description="No stored or live non-expired STIX/IOC indicators matched this incident's evidence."
                  />
                ) : (
                  <div className="space-y-2 text-xs font-mono">
                    {state.threatIntel.matches.map((m) => (
                      <div key={`${m.detection_event_id}-${m.ioc_id}`} className="p-3 rounded-lg bg-soc-panel border border-soc-border flex flex-wrap items-center justify-between gap-2">
                        <div className="space-y-0.5">
                          <span className="text-amber-400 font-bold uppercase mr-2">{m.ioc_type}</span>
                          <span className="text-soc-textMain break-all">{m.ioc_value}</span>
                          <div className="text-[10px] text-soc-textMuted">
                            Source: {m.source} • Event: {m.detection_event_id?.slice(0, 12)}...
                            {m.expires_at ? ` • Expires: ${m.expires_at}` : ' • No expiry'}
                          </div>
                        </div>
                        <span className="px-2 py-0.5 rounded border border-amber-500/30 bg-amber-500/10 text-amber-300 text-[10px]">
                          Conf {Math.round((m.confidence ?? 0) * 100)}% • Advisory
                        </span>
                      </div>
                    ))}
                  </div>
                )}
              </div>

              {/* W26-B: Trust-Validated Threat Memory Matches */}
              <div className="p-5 rounded-xl bg-soc-card border border-soc-border space-y-4">
                <SectionHeader
                  title="Similar Verified Incidents (Threat Memory f12)"
                  subtitle="Trust-gated historical knowledge (advisory only; never authorizes response)"
                  icon={BrainCircuit}
                />
                {!Array.isArray(state.threatMemory?.matches) || state.threatMemory.matches.length === 0 ? (
                  <EmptyState
                    title="No Similar Verified Memories"
                    description="No active trust-validated historical entries matched this incident."
                  />
                ) : (
                  <div className="space-y-2 text-xs font-mono">
                    {state.threatMemory.matches.map((m) => (
                      <div key={m.memory_id} className="p-3 rounded-lg bg-soc-panel border border-soc-border space-y-1">
                        <div className="flex items-center justify-between gap-2">
                          <span className="text-cyan-400 font-bold">v{m.version} • {m.source_incident_id?.slice(0, 12)}</span>
                          <span className="text-emerald-400">Rel {Math.round((m.relevance ?? 0) * 100)}%</span>
                        </div>
                        <p className="text-soc-textMain font-sans">{m.summary}</p>
                        <div className="text-[10px] text-soc-textMuted">
                          Trust {Math.round((m.trust_score ?? 0) * 100)}% • {m.verification_status} • Advisory
                        </div>
                      </div>
                    ))}
                  </div>
                )}
              </div>

              {/* W26-C: Evidence-Backed Threat Graph Explorer */}
              <div className="p-5 rounded-xl bg-soc-card border border-soc-border space-y-4">
                <SectionHeader
                  title="Evidence-Backed Threat Graph"
                  subtitle={`Engine: ${state.threatGraph?.engine || 'unavailable'} • Observed vs inferred edges`}
                  icon={Crosshair}
                />
                {!Array.isArray(state.threatGraph?.nodes) || state.threatGraph.nodes.length === 0 ? (
                  <EmptyState
                    title="No Graph Entities"
                    description="No evidence-backed entities extracted for this incident."
                  />
                ) : (
                  <div className="space-y-3 text-xs font-mono">
                    <div className="flex flex-wrap gap-3 text-[11px]">
                      <span>Nodes: <strong className="text-cyan-400">{state.threatGraph.stats?.node_count ?? state.threatGraph.nodes.length}</strong></span>
                      <span>Observed edges: <strong className="text-emerald-400">{state.threatGraph.stats?.observed_edges ?? 0}</strong></span>
                      <span>Inferred edges: <strong className="text-amber-400">{state.threatGraph.stats?.inferred_edges ?? 0}</strong></span>
                    </div>
                    <div className="max-h-48 overflow-y-auto space-y-1">
                      {(state.threatGraph.edges || []).slice(0, 25).map((edge, idx) => (
                        <div key={`${edge.source}-${edge.target}-${idx}`} className="px-2.5 py-1.5 rounded bg-soc-panel border border-soc-border flex items-center justify-between gap-2 text-[11px]">
                          <span className="text-soc-textMain truncate">{edge.source} —[{edge.relation}]→ {edge.target}</span>
                          <span className={edge.edge_kind === 'observed' ? 'text-emerald-400 shrink-0' : 'text-amber-400 shrink-0'}>
                            {edge.edge_kind}
                          </span>
                        </div>
                      ))}
                    </div>
                  </div>
                )}
              </div>
            </div>
          )}

          {/* TAB 4: Analyst Feedback */}
          {activeSubTab === 'feedback' && (
            <div className="p-5 rounded-xl bg-soc-card border border-soc-border space-y-4 max-w-2xl">
              <SectionHeader
                title="Detector Outcome Feedback"
                subtitle="POST /api/v1/governance/detector-feedback (advisory reliability ledger; never alters containment directly)"
                icon={MessageSquarePlus}
              />

              <div className={`p-3 rounded-lg border text-xs flex items-start gap-2 ${
                feedbackEligibility.eligibleForOperationalFeedback
                  ? 'bg-emerald-950/30 border-emerald-700/50 text-emerald-200'
                  : 'bg-amber-950/30 border-amber-700/50 text-amber-200'
              }`}>
                <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5" />
                <div>
                  <span className="font-mono font-bold block">Provenance Class: {feedbackEligibility.provenanceClass}</span>
                  <span>{feedbackEligibility.reason}</span>
                </div>
              </div>

              {feedbackStatus && (
                <div role="status" className={`p-3 rounded-lg border text-xs font-mono ${
                  feedbackStatus.type === 'success'
                    ? 'bg-emerald-950/40 border-emerald-700 text-emerald-300'
                    : 'bg-rose-950/40 border-rose-700 text-rose-300'
                }`}>
                  {feedbackStatus.message}
                </div>
              )}

              <div className="space-y-3 text-xs">
                <div>
                  <label htmlFor="fb-detector-select" className="block font-medium text-soc-textSecondary mb-1">Detection Event</label>
                  <select
                    id="fb-detector-select"
                    value={feedbackDetectorId}
                    onChange={(e) => setFeedbackDetectorId(e.target.value)}
                    className="w-full px-3 py-2 bg-soc-panel border border-soc-border rounded-lg text-soc-textMain font-mono"
                  >
                    {sortedEvidence.map((ev) => (
                      <option key={ev.detection_event_id} value={ev.detection_event_id}>
                        {ev.detector_name} ({ev.detection_type}) — {ev.detection_event_id.slice(0, 12)}...
                      </option>
                    ))}
                  </select>
                </div>

                <div>
                  <label htmlFor="fb-outcome-select" className="block font-medium text-soc-textSecondary mb-1">Outcome Label</label>
                  <select
                    id="fb-outcome-select"
                    value={feedbackOutcome}
                    onChange={(e) => setFeedbackOutcome(e.target.value)}
                    className="w-full px-3 py-2 bg-soc-panel border border-soc-border rounded-lg text-soc-textMain font-mono"
                  >
                    <option value="TP">TP (True Positive)</option>
                    <option value="FP">FP (False Positive)</option>
                    <option value="INCONCLUSIVE">INCONCLUSIVE</option>
                  </select>
                </div>

                <div>
                  <label htmlFor="fb-justification" className="block font-medium text-soc-textSecondary mb-1">Justification *</label>
                  <textarea
                    id="fb-justification"
                    rows={3}
                    value={feedbackJustification}
                    onChange={(e) => setFeedbackJustification(e.target.value)}
                    placeholder="Document observed evidence supporting this adjudication..."
                    className="w-full px-3 py-2 bg-soc-panel border border-soc-border rounded-lg text-soc-textMain font-mono"
                  />
                </div>

                <p className="text-[11px] text-soc-textMuted">
                  Attribution uses configured <span className="font-mono">SHARED_TOKEN_PRINCIPAL</span> and does not prove independent human reviewer identity.
                </p>

                <button
                  type="button"
                  disabled={!feedbackDetectorId || !feedbackJustification.trim() || isSubmittingFeedback}
                  onClick={() => setIsConfirmOpen(true)}
                  className="soc-btn-primary px-4 py-2 rounded-lg bg-cyan-700 hover:bg-cyan-800 disabled:opacity-50 text-white font-mono text-xs font-semibold"
                >
                  Submit Feedback
                </button>
              </div>
            </div>
          )}
        </>
      )}

      {activeJson && (
        <JsonModal
          isOpen={Boolean(activeJson)}
          onClose={() => setActiveJson(null)}
          title={activeJson.title}
          data={activeJson.data}
        />
      )}

      <ConfirmationDialog
        isOpen={isConfirmOpen}
        title="Confirm Detector Feedback Submission"
        description={`Submit ${feedbackOutcome} for detection ${feedbackDetectorId}? Backend provenance and SHARED_TOKEN_PRINCIPAL checks remain authoritative.`}
        confirmLabel="Confirm Submission"
        variant="info"
        isBusy={isSubmittingFeedback}
        onConfirm={handleConfirmFeedback}
        onCancel={() => !isSubmittingFeedback && setIsConfirmOpen(false)}
      />
    </div>
  );
}
