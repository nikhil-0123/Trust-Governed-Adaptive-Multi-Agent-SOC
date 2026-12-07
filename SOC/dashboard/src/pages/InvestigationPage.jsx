import React, { useState, useEffect, useCallback, useRef } from 'react';
import {
  Users, Clock, Crosshair, FileCode, Scale
} from 'lucide-react';
import { api } from '../api/client';
import { SeverityBadge, OsBadge } from '../components/common/Badges';
import { LoadingSkeleton } from '../components/common/LoadingSkeleton';
import { ErrorState } from '../components/common/ErrorState';
import { EmptyState } from '../components/common/EmptyState';
import { JsonModal } from '../components/common/JsonModal';
import { formatSafeDate, formatScorePercent } from '../utils/governanceState';

export function InvestigationPage({
  incidents,
  selectedIncidentId,
  onSelectIncident,
  onNavigate,
  onOpenSettings
}) {
  const [evidenceList, setEvidenceList] = useState([]);
  const [entitiesList, setEntitiesList] = useState([]);
  const [mitreList, setMitreList] = useState([]);
  const [isLoading, setIsLoading] = useState(false);
  const [error, setError] = useState(null);
  const [activeJson, setActiveJson] = useState(null);
  const abortRef = useRef(null);

  const safeIncidents = Array.isArray(incidents) ? incidents : [];
  const activeIncident = safeIncidents.find(i => i?.incident_id === selectedIncidentId) || safeIncidents[0] || null;

  const loadInvestigationData = useCallback(async (incidentId) => {
    if (abortRef.current) abortRef.current.abort();
    const controller = new AbortController();
    abortRef.current = controller;

    setIsLoading(true);
    setError(null);
    try {
      const [evRes, entRes, mitRes] = await Promise.all([
        api.getIncidentEvidence(incidentId, { signal: controller.signal }),
        api.getIncidentEntities(incidentId, { signal: controller.signal }),
        api.getIncidentMitre(incidentId, { signal: controller.signal }),
      ]);
      if (!controller.signal.aborted) {
        setEvidenceList(evRes || []);
        setEntitiesList(entRes || []);
        setMitreList(mitRes || []);
      }
    } catch (err) {
      if (err?.name === 'AbortError') return;
      setError(err.message || 'Failed to load investigation data.');
    } finally {
      if (!controller.signal.aborted) {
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

  if (!activeIncident) {
    return (
      <EmptyState
        title="No Incident Selected"
        description="Select an incident from the Incidents table or Overview tab to begin forensic investigation."
      />
    );
  }

  return (
    <div className="space-y-6">
      {/* Incident Selection and Context Banner */}
      <div className="p-4 rounded-xl bg-soc-card border border-soc-border flex flex-col md:flex-row items-start md:items-center justify-between gap-4">
        <div className="space-y-1 min-w-0">
          <h2 className="text-base font-bold font-mono text-white flex flex-wrap items-center gap-2">
            <span>{activeIncident.incident_id}</span>
            <SeverityBadge severity={activeIncident.max_severity} />
          </h2>
          <p className="text-xs text-slate-400 font-mono tabular-nums">
            First seen: {formatSafeDate(activeIncident.first_seen)} • Last seen: {formatSafeDate(activeIncident.last_seen)}
          </p>
        </div>

        {/* Incident Switcher & Governance Route */}
        <div className="flex flex-wrap items-center gap-2">
          <label htmlFor="investigation-case-select" className="text-xs text-slate-400 font-mono">Switch Case:</label>
          <select
            id="investigation-case-select"
            name="investigationCaseId"
            value={activeIncident.incident_id}
            onChange={(e) => onSelectIncident(e.target.value)}
            aria-label="Select investigation incident"
            className="px-3 py-1.5 text-xs bg-slate-900 border border-slate-700 rounded-lg text-white font-mono focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400"
          >
            {safeIncidents.map((inc) => (
              <option key={inc.incident_id} value={inc.incident_id}>
                {inc.incident_id} ({inc.max_severity})
              </option>
            ))}
          </select>
          {onNavigate && (
            <button
              type="button"
              onClick={() => onNavigate('governance')}
              className="px-3 py-1.5 rounded-lg bg-amber-950/60 hover:bg-amber-900/60 text-amber-200 border border-amber-700/60 text-xs font-mono flex items-center gap-1.5 transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400 active:scale-[0.98]"
              title="Containment actions are governed exclusively through Trust & Governance approval"
            >
              <Scale className="w-3.5 h-3.5 text-amber-400" />
              <span>Review in Trust &amp; Governance</span>
            </button>
          )}
        </div>
      </div>

      {isLoading ? (
        <div className="space-y-4">
          <LoadingSkeleton count={3} type="row" />
          <LoadingSkeleton count={4} type="table" />
        </div>
      ) : error ? (
        <ErrorState
          error={error}
          onRetry={() => loadInvestigationData(activeIncident.incident_id)}
          onOpenSettings={onOpenSettings}
          title="Investigation Data Fetch Failed"
        />
      ) : (
        <>
          {/* Top Row: Correlated Entities & MITRE ATT&CK */}
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
            {/* Correlated Entities */}
            <div className="p-5 rounded-xl bg-soc-card border border-soc-border space-y-4">
              <div className="flex items-center justify-between pb-3 border-b border-slate-800">
                <h3 className="text-sm font-semibold text-white flex items-center gap-2">
                  <Users className="w-4 h-4 text-cyan-400" />
                  Correlated Incident Entities
                </h3>
                <span className="text-xs font-mono tabular-nums text-slate-400">{entitiesList.length} Entities</span>
              </div>

              {entitiesList.length === 0 ? (
                <EmptyState
                  title="No Correlated Entities"
                  description="No user, host, IP, or process entities have been mapped to this incident."
                />
              ) : (
                <div className="flex flex-wrap gap-2">
                  {entitiesList.map((ent, idx) => (
                    <div
                      key={idx}
                      className="px-3 py-1.5 rounded-lg bg-slate-900/90 border border-slate-700/70 flex items-center gap-2 text-xs font-mono group hover:border-slate-500 transition-colors"
                    >
                      <span className="text-[10px] uppercase font-bold text-cyan-400 bg-cyan-950 px-1 py-0.5 rounded border border-cyan-800/40">
                        {ent.entity_type}
                      </span>
                      <span className="text-white font-semibold">{ent.entity_value}</span>
                      {onNavigate && (
                        <button
                          type="button"
                          onClick={() => onNavigate('governance')}
                          title="Mitigation actions are governed strictly through Trust & Governance approval"
                          className="ml-1 px-1.5 py-0.5 rounded bg-amber-950/60 hover:bg-amber-900/60 border border-amber-800/60 text-amber-300 hover:text-white text-[10px] flex items-center gap-1 transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400"
                        >
                          <Scale className="w-2.5 h-2.5 text-amber-400" />
                          <span>Govern</span>
                        </button>
                      )}
                    </div>
                  ))}
                </div>
              )}
            </div>

            {/* MITRE ATT&CK Mapping */}
            <div className="p-5 rounded-xl bg-soc-card border border-soc-border space-y-4">
              <div className="flex items-center justify-between pb-3 border-b border-slate-800">
                <h3 className="text-sm font-semibold text-white flex items-center gap-2">
                  <Crosshair className="w-4 h-4 text-rose-400" />
                  MITRE ATT&CK Threat Mapping
                </h3>
                <span className="text-xs font-mono tabular-nums text-slate-400">{mitreList.length} Techniques</span>
              </div>

              {mitreList.length === 0 ? (
                <EmptyState
                  title="No MITRE Techniques Mapped"
                  description="Threat context worker has not yet associated MITRE ATT&CK tactics with this evidence."
                />
              ) : (
                <div className="space-y-2">
                  {mitreList.map((m) => (
                    <div
                      key={m.context_id}
                      className="p-3 rounded-lg bg-slate-900/80 border border-slate-800 flex items-center justify-between gap-3 text-xs"
                    >
                      <div className="space-y-1">
                        <div className="flex items-center gap-2">
                          <span className="font-mono text-xs font-bold text-rose-400 bg-rose-950/60 px-2 py-0.5 rounded border border-rose-800/50">
                            {m.technique_id}
                          </span>
                          <span className="text-slate-200 font-medium">{m.technique_name}</span>
                        </div>
                        <div className="text-[11px] text-slate-400 font-mono flex items-center gap-2">
                          <span>Tactic: {m.tactic}</span>
                          <span>•</span>
                          <span>Method: {m.mapping_method}</span>
                          <span>•</span>
                          <span>v{m.mitre_version}</span>
                        </div>
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </div>
          </div>

          {/* Evidence Timeline */}
          <div className="p-5 rounded-xl bg-soc-card border border-soc-border space-y-4">
            <div className="flex items-center justify-between pb-3 border-b border-slate-800">
              <div>
                <h3 className="text-sm font-semibold text-white flex items-center gap-2">
                  <Clock className="w-4 h-4 text-cyan-400" />
                  Durable Evidence Timeline
                </h3>
                <p className="text-xs text-slate-400">Sequence of raw normalized detection events associated with this incident</p>
              </div>
              <span className="text-xs font-mono tabular-nums text-slate-400">{evidenceList.length} Events</span>
            </div>

            {evidenceList.length === 0 ? (
              <EmptyState
                title="No Evidence Events"
                description="No detection events are bound to this incident record."
              />
            ) : (
              <div className="space-y-3">
                {evidenceList.map((ev, i) => (
                  <div
                    key={ev.detection_event_id || i}
                    className="p-4 rounded-xl bg-slate-900/60 border border-slate-800/80 hover:border-slate-700 transition-colors space-y-2.5"
                  >
                    <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="font-mono text-xs tabular-nums text-slate-400 bg-slate-800 px-2 py-0.5 rounded">
                          #{i + 1}
                        </span>
                        <span className="font-mono text-xs font-bold text-cyan-300">
                          {ev.detector_name || ev.detection_type}
                        </span>
                        <SeverityBadge severity={ev.severity} />
                        <OsBadge os={ev.os} />
                      </div>

                      <div className="flex flex-wrap items-center gap-3 text-xs font-mono tabular-nums text-slate-400">
                        <span>Confidence: <strong className="text-cyan-300">{formatScorePercent(ev?.confidence) ?? 'Unavailable'}</strong></span>
                        <span>•</span>
                        <span>{formatSafeDate(ev?.timestamp)}</span>
                        <button
                          type="button"
                          onClick={() => setActiveJson({ title: `Evidence Event: ${ev.detection_event_id}`, data: ev })}
                          className="p-1.5 rounded bg-slate-800 hover:bg-slate-700 text-cyan-400 border border-slate-700 flex items-center gap-1 text-[11px] transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400"
                          title="View raw normalized event JSON"
                        >
                          <FileCode className="w-3.5 h-3.5" />
                          <span>JSON</span>
                        </button>
                      </div>
                    </div>

                    <div className="grid grid-cols-1 sm:grid-cols-3 gap-2 text-xs font-mono pt-2 border-t border-slate-800/60 text-slate-300">
                      <div>
                        <span className="text-slate-400 block text-[10px]">EVENT ID:</span>
                        <span className="text-slate-200 truncate block" title={ev.detection_event_id}>{ev.detection_event_id}</span>
                      </div>
                      <div>
                        <span className="text-slate-400 block text-[10px]">AGENT / HOST:</span>
                        <span className="text-slate-200">{ev.agent_id} ({ev.hostname})</span>
                      </div>
                      <div>
                        <span className="text-slate-400 block text-[10px]">SOURCE EVENT ID:</span>
                        <span className="text-slate-200">{ev.source_event_id}</span>
                      </div>
                    </div>

                    {/* Evidence attributes preview */}
                    {ev.evidence && Object.keys(ev.evidence).length > 0 && (
                      <div className="p-2.5 rounded bg-black/40 border border-slate-800 text-[11px] font-mono text-emerald-400/90 overflow-x-auto">
                        <span className="text-slate-400 text-[10px] block mb-1">EVIDENCE PAYLOAD PREVIEW:</span>
                        <pre className="whitespace-pre-wrap break-all">{JSON.stringify(ev.evidence, null, 2)}</pre>
                      </div>
                    )}
                  </div>
                ))}
              </div>
            )}
          </div>
        </>
      )}

      {/* JSON Viewer Modal */}
      <JsonModal
        isOpen={Boolean(activeJson)}
        onClose={() => setActiveJson(null)}
        title={activeJson?.title}
        data={activeJson?.data}
      />
    </div>
  );
}
