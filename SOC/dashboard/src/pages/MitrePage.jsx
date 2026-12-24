import React, { useState, useEffect, useCallback, useMemo, useRef } from 'react';
import { ShieldAlert, RefreshCw, ArrowRight, Info, X } from 'lucide-react';
import { api } from '../api/client';
import { PageHeader } from '../components/common/PageHeader';
import { MetricCard } from '../components/common/MetricCard';
import { FilterBar } from '../components/common/FilterBar';
import { LoadingSkeleton } from '../components/common/LoadingSkeleton';
import { ErrorState } from '../components/common/ErrorState';
import { EmptyState } from '../components/common/EmptyState';
import { useModalFocusTrap } from '../utils/useModalFocusTrap';
import { PINNED_MITRE_METADATA, buildMitreMatrixView } from '../utils/mitreCatalog';

export function MitrePage({
  incidents = [],
  onSelectIncident,
  onNavigate,
  onOpenSettings,
}) {
  const [matrixData, setMatrixData] = useState([]);
  const [isLoading, setIsLoading] = useState(true);
  const [isRefreshing, setIsRefreshing] = useState(false);
  const [error, setError] = useState(null);
  const [selectedTechnique, setSelectedTechnique] = useState(null);
  const [filterQuery, setFilterQuery] = useState('');
  const [tiState, setTiState] = useState({ loading: false, iocs: [], error: null, statusMsg: null });
  const [memState, setMemState] = useState({ loading: false, entries: [], error: null });
  const [catState, setCatState] = useState({ categories: [], error: null });
  const [stixInput, setStixInput] = useState('');
  const [isTiBusy, setIsTiBusy] = useState(false);
  const abortRef = useRef(null);
  const techniqueDialogRef = useRef(null);
  const techniqueCloseBtnRef = useRef(null);

  useEffect(() => {
    api.getThreatCategories().then((res) => {
      setCatState({ categories: Array.isArray(res?.categories) ? res.categories : [], error: null });
    }).catch((err) => {
      setCatState({ categories: [], error: err?.message || 'Unavailable' });
    });
  }, []);

  const loadThreatIntel = useCallback(async () => {
    setTiState((prev) => ({ ...prev, loading: true, error: null }));
    try {
      const res = await api.getThreatIntelIocs({ limit: 100 });
      setTiState((prev) => ({
        ...prev,
        loading: false,
        iocs: Array.isArray(res?.iocs) ? res.iocs : [],
        error: null,
      }));
    } catch (err) {
      setTiState((prev) => ({
        ...prev,
        loading: false,
        error: err?.message || 'Unable to load threat intelligence IOCs.',
      }));
    }
  }, []);

  const loadThreatMemory = useCallback(async () => {
    setMemState((prev) => ({ ...prev, loading: true, error: null }));
    try {
      const res = await api.getThreatMemory({ status: 'ACTIVE', limit: 50 });
      setMemState({ loading: false, entries: Array.isArray(res?.entries) ? res.entries : [], error: null });
    } catch (err) {
      setMemState({ loading: false, entries: [], error: err?.message || 'Unable to load threat memory.' });
    }
  }, []);

  const handleInvalidateMemory = async (memoryId) => {
    try {
      await api.invalidateThreatMemory(memoryId, 'analyst_dashboard_invalidation');
      await loadThreatMemory();
    } catch (err) {
      setMemState((prev) => ({ ...prev, error: err?.message || 'Failed to invalidate memory entry.' }));
    }
  };

  useEffect(() => {
    const t = setTimeout(() => {
      loadThreatIntel();
      loadThreatMemory();
    }, 0);
    return () => clearTimeout(t);
  }, [loadThreatIntel, loadThreatMemory]);

  const handleImportStix = async () => {
    setIsTiBusy(true);
    setTiState((prev) => ({ ...prev, statusMsg: null, error: null }));
    try {
      const parsed = JSON.parse(stixInput);
      const res = await api.ingestThreatIntelStixBundle(parsed, 'dashboard_stix_import');
      setStixInput('');
      setTiState((prev) => ({
        ...prev,
        statusMsg: `Imported ${res?.ingested ?? 0} IOC(s), skipped ${res?.skipped ?? 0}.`,
      }));
      await loadThreatIntel();
    } catch (err) {
      setTiState((prev) => ({
        ...prev,
        error: err?.message || 'Failed to parse or ingest STIX 2.1 bundle.',
      }));
    } finally {
      setIsTiBusy(false);
    }
  };

  const handleRefreshTaxii = async () => {
    setIsTiBusy(true);
    setTiState((prev) => ({ ...prev, statusMsg: null, error: null }));
    try {
      const res = await api.refreshThreatIntelFeed();
      setTiState((prev) => ({
        ...prev,
        statusMsg: res?.status === 'UNCONFIGURED'
          ? 'TAXII feed unconfigured (set TAXII_COLLECTION_URL on backend).'
          : `TAXII refresh: ${res?.status || 'OK'} (${res?.ingested ?? 0} ingested, ${res?.skipped ?? 0} skipped).`,
      }));
      await loadThreatIntel();
    } catch (err) {
      setTiState((prev) => ({
        ...prev,
        error: err?.message || 'TAXII refresh failed.',
      }));
    } finally {
      setIsTiBusy(false);
    }
  };

  useModalFocusTrap({
    isOpen: Boolean(selectedTechnique),
    onClose: () => setSelectedTechnique(null),
    dialogRef: techniqueDialogRef,
    initialFocusRef: techniqueCloseBtnRef,
  });

  const loadMitreMatrix = useCallback(async (isBackground = false) => {
    if (abortRef.current) abortRef.current.abort();
    const controller = new AbortController();
    abortRef.current = controller;

    if (!isBackground) setIsLoading(true);
    else setIsRefreshing(true);
    setError(null);
    try {
      const data = await api.getMitreMatrix({ signal: controller.signal });
      if (!controller.signal.aborted) {
        setMatrixData(Array.isArray(data) ? data : []);
      }
    } catch (err) {
      if (err?.name === 'AbortError') return;
      setError(err.message || 'Failed to fetch MITRE matrix data');
    } finally {
      if (!controller.signal.aborted) {
        setIsLoading(false);
        setIsRefreshing(false);
      }
    }
  }, []);

  useEffect(() => {
    const initialTimer = setTimeout(() => {
      loadMitreMatrix(false);
    }, 0);
    return () => {
      clearTimeout(initialTimer);
      if (abortRef.current) abortRef.current.abort();
    };
  }, [loadMitreMatrix]);

  const view = useMemo(
    () => buildMitreMatrixView(matrixData, incidents),
    [matrixData, incidents]
  );

  const q = filterQuery.trim().toLowerCase();

  return (
    <div className="space-y-6">
      <PageHeader
        title="MITRE ATT&CK® Pinned Catalog & Coverage"
        subtitle="Authoritative evidence-gated mappings only. LLM advisory suggestions and UNMAPPED incidents are kept separate."
        badges={
          <span className="px-2 py-0.5 rounded text-[11px] font-mono bg-rose-950/60 text-rose-300 border border-rose-800/60">
            ATT&amp;CK {PINNED_MITRE_METADATA.mitreVersion} • Catalog v{PINNED_MITRE_METADATA.catalogVersion}
          </span>
        }
        actions={
          <button
            type="button"
            onClick={() => loadMitreMatrix(false)}
            disabled={isLoading || isRefreshing}
            className="px-3 py-1.5 rounded-lg bg-soc-panel hover:bg-soc-border text-xs font-mono text-soc-textMain border border-soc-border flex items-center gap-1.5 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${(isLoading || isRefreshing) ? 'animate-spin motion-reduce:animate-none text-rose-400' : ''}`} />
            <span>Refresh Matrix</span>
          </button>
        }
      />

      <div className="p-3.5 rounded-xl bg-soc-card border border-soc-border text-xs text-soc-textSecondary flex items-start gap-2.5">
        <Info className="w-4 h-4 text-cyan-400 shrink-0 mt-0.5" aria-hidden="true" />
        <p>
          A mapped technique reflects an observed detector rule or evidence predicate—it does not prove successful compromise. <span className="font-mono text-soc-textMain">UNMAPPED</span> means insufficient mapping evidence, not benign activity. This pinned catalog subset does not represent complete Enterprise ATT&amp;CK coverage.
        </p>
      </div>

      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        <MetricCard title="Observed Techniques" value={view.observedTechniqueCount} subtitle="Authoritative backend hits" color="rose" />
        <MetricCard title="Pinned Catalog Size" value={view.catalogTechniqueCount} subtitle={`ATT&CK ${PINNED_MITRE_METADATA.mitreVersion} subset`} color="cyan" />
        <MetricCard title="Mapped Incidents" value={view.mappedIncidentCount} subtitle="With >= 1 authoritative technique" color="amber" />
        <MetricCard title="UNMAPPED Incidents" value={view.unmappedCount} subtitle="Within returned incident window" color="purple" />
      </div>

      <FilterBar
        searchValue={filterQuery}
        onSearchChange={setFilterQuery}
        searchPlaceholder="Filter technique ID, name, or tactic..."
        searchLabel="Filter MITRE ATT&CK techniques"
      />

      {isLoading ? (
        <LoadingSkeleton count={4} type="card" />
      ) : error ? (
        <ErrorState error={error} onRetry={() => loadMitreMatrix(false)} onOpenSettings={onOpenSettings} title="MITRE Matrix Unavailable" />
      ) : (
        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 xl:grid-cols-4 gap-4">
          {view.tacticColumns.map((tactic) => {
            const visibleTechs = tactic.techniques.filter(
              (tech) =>
                !q ||
                tech.id.toLowerCase().includes(q) ||
                tech.name.toLowerCase().includes(q) ||
                tactic.name.toLowerCase().includes(q)
            );
            if (visibleTechs.length === 0) return null;

            return (
              <div key={tactic.id} className="p-4 rounded-xl bg-soc-card border border-soc-border space-y-3">
                <div className="pb-2 border-b border-soc-border flex items-center justify-between">
                  <h2 className="text-xs font-mono font-bold uppercase tracking-wider text-soc-textMain">{tactic.name}</h2>
                  <span className="text-[11px] font-mono text-soc-textMuted">{visibleTechs.length}</span>
                </div>

                <div className="space-y-2">
                  {visibleTechs.map((tech) => {
                    const hit = view.detectionMap[tech.id];
                    const count = hit?.incident_count ?? 0;

                    return (
                      <button
                        key={tech.id}
                        type="button"
                        onClick={() => setSelectedTechnique({ ...tech, tactic: tactic.name, hit })}
                        className={`w-full text-left p-2.5 rounded-lg border transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400 ${
                          hit
                            ? 'bg-rose-950/30 border-rose-700/60 hover:border-rose-500'
                            : 'bg-soc-panel border-soc-border hover:border-cyan-500/40'
                        }`}
                      >
                        <div className="flex items-center justify-between gap-2">
                          <span className={`font-mono text-xs font-bold ${hit ? 'text-rose-400' : 'text-cyan-400'}`}>
                            {tech.id}
                          </span>
                          <span className="text-[10px] font-mono tabular-nums px-1.5 py-0.5 rounded bg-soc-card border border-soc-border text-soc-textSecondary">
                            {count} inc
                          </span>
                        </div>
                        <p className="text-xs font-medium text-soc-textMain mt-1">{tech.name}</p>
                        <p className="text-[11px] text-soc-textMuted mt-0.5">{tech.note}</p>
                      </button>
                    );
                  })}
                </div>
              </div>
            );
          })}
        </div>
      )}

      {selectedTechnique && (
        <div role="dialog" aria-modal="true" aria-labelledby="mitre-tech-title" className="fixed inset-0 bg-black/80 backdrop-blur-sm z-50 flex items-center justify-center p-4">
          <div ref={techniqueDialogRef} tabIndex={-1} className="bg-soc-surface border border-soc-border rounded-xl w-full max-w-lg p-5 space-y-4 shadow-2xl focus:outline-none">
            <div className="flex items-start justify-between gap-2 border-b border-soc-border pb-3">
              <div>
                <h3 id="mitre-tech-title" className="text-sm font-bold text-soc-textMain flex items-center gap-2">
                  <ShieldAlert className="w-4 h-4 text-rose-400" />
                  <span className="font-mono">{selectedTechnique.id}</span>
                  <span>{selectedTechnique.name}</span>
                </h3>
                <p className="text-xs text-soc-textMuted mt-0.5 font-mono">
                  Tactic: {selectedTechnique.tactic} • Source: {selectedTechnique.source}
                </p>
              </div>
              <button ref={techniqueCloseBtnRef} type="button" onClick={() => setSelectedTechnique(null)} aria-label="Close technique details" className="p-1 rounded text-soc-textMuted hover:text-soc-textMain">
                <X className="w-4 h-4" />
              </button>
            </div>

            <p className="text-xs text-soc-textSecondary">{selectedTechnique.note}</p>

            <div className="space-y-2">
              {(() => {
                const matchedIds = Array.isArray(selectedTechnique.hit?.incident_ids)
                  ? selectedTechnique.hit.incident_ids
                  : Array.isArray(selectedTechnique.hit?.incidents)
                    ? selectedTechnique.hit.incidents
                    : [];
                return (
                  <>
                    <span className="text-[11px] font-mono uppercase text-soc-textMuted block">
                      Matching Incidents ({matchedIds.length})
                    </span>
                    {matchedIds.length === 0 ? (
                      <EmptyState title="No Observed Incidents" description="This catalog technique has not been matched in current incident records." />
                    ) : (
                      <div className="max-h-48 overflow-y-auto space-y-1.5">
                        {matchedIds.map((incId) => (
                          <button
                            key={incId}
                            type="button"
                            onClick={() => {
                              setSelectedTechnique(null);
                              if (onSelectIncident) onSelectIncident(incId);
                              if (onNavigate) onNavigate('investigation');
                            }}
                            className="w-full flex items-center justify-between px-3 py-2 rounded-lg bg-soc-panel hover:bg-soc-border border border-soc-border text-xs font-mono text-cyan-400"
                          >
                            <span>{incId}</span>
                            <ArrowRight className="w-3.5 h-3.5" />
                          </button>
                        ))}
                      </div>
                    )}
                  </>
                );
              })()}
            </div>
          </div>
        </div>
      )}

      {/* Threat Intelligence Management Panel (W16) */}
      <div className="p-5 rounded-xl bg-soc-card border border-soc-border space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="text-sm font-bold text-soc-textMain">Threat Intelligence IOC Store (Advisory Only)</h2>
            <p className="text-xs text-soc-textMuted font-mono">
              STIX 2.1 local import &amp; optional TAXII 2.1 feed refresh. Matches never override governance.
            </p>
          </div>
          <div className="flex items-center gap-2">
            <button
              type="button"
              disabled={isTiBusy}
              onClick={handleRefreshTaxii}
              className="px-3 py-1.5 rounded-lg bg-soc-panel hover:bg-soc-border border border-soc-border text-xs font-mono text-cyan-400 disabled:opacity-50"
            >
              Refresh TAXII Feed
            </button>
            <button
              type="button"
              disabled={tiState.loading}
              onClick={loadThreatIntel}
              className="px-3 py-1.5 rounded-lg bg-soc-panel hover:bg-soc-border border border-soc-border text-xs font-mono text-soc-textMain disabled:opacity-50"
            >
              Reload IOCs
            </button>
          </div>
        </div>

        <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
          <div className="space-y-2">
            <label htmlFor="stix-bundle-input" className="text-[11px] font-mono uppercase text-soc-textMuted block">
              Import STIX 2.1 Bundle (JSON)
            </label>
            <textarea
              id="stix-bundle-input"
              rows={4}
              value={stixInput}
              onChange={(e) => setStixInput(e.target.value)}
              placeholder='{"type":"bundle","id":"bundle--...","objects":[...]}'
              className="w-full rounded-lg bg-soc-panel border border-soc-border p-2.5 text-xs font-mono text-soc-textMain focus:outline-none focus:border-cyan-500"
            />
            <button
              type="button"
              disabled={isTiBusy || !stixInput.trim()}
              onClick={handleImportStix}
              className="w-full px-3 py-1.5 rounded-lg bg-cyan-600/20 hover:bg-cyan-600/30 border border-cyan-500/40 text-xs font-mono text-cyan-300 disabled:opacity-50"
            >
              Ingest STIX Bundle
            </button>
          </div>

          <div className="lg:col-span-2 space-y-2">
            {tiState.statusMsg && (
              <div className="px-3 py-2 rounded-lg bg-emerald-500/10 border border-emerald-500/30 text-xs font-mono text-emerald-300">
                {tiState.statusMsg}
              </div>
            )}
            {tiState.error && (
              <div className="px-3 py-2 rounded-lg bg-rose-500/10 border border-rose-500/30 text-xs font-mono text-rose-300">
                {tiState.error}
              </div>
            )}
            {tiState.loading ? (
              <LoadingSkeleton count={2} type="table" />
            ) : tiState.iocs.length === 0 ? (
              <EmptyState
                title="No IOCs Stored"
                description="Import a local STIX 2.1 bundle or configure TAXII_COLLECTION_URL on the backend."
              />
            ) : (
              <div className="max-h-56 overflow-y-auto border border-soc-border rounded-lg">
                <table className="w-full text-left text-xs font-mono">
                  <thead className="bg-soc-panel text-soc-textMuted border-b border-soc-border">
                    <tr>
                      <th className="px-3 py-2">Type</th>
                      <th className="px-3 py-2">Indicator</th>
                      <th className="px-3 py-2">Source</th>
                      <th className="px-3 py-2">Conf</th>
                      <th className="px-3 py-2">Expiry</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-soc-border">
                    {tiState.iocs.map((ioc) => (
                      <tr key={ioc.ioc_id}>
                        <td className="px-3 py-1.5 text-amber-400 uppercase">{ioc.ioc_type}</td>
                        <td className="px-3 py-1.5 text-soc-textMain break-all">{ioc.ioc_value}</td>
                        <td className="px-3 py-1.5 text-soc-textSecondary">{ioc.source}</td>
                        <td className="px-3 py-1.5 tabular-nums text-soc-textMain">{Math.round((ioc.confidence ?? 0) * 100)}%</td>
                        <td className="px-3 py-1.5 text-soc-textMuted">{ioc.expires_at || 'None'}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </div>
      </div>

      {/* W28: Trust-Validated Threat Memory (f12) Management Panel */}
      <div className="p-5 rounded-xl bg-soc-card border border-soc-border space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="text-sm font-bold text-soc-textMain">Trust-Validated Threat Memory (f12)</h2>
            <p className="text-xs text-soc-textMuted font-mono">
              Active verified historical entries (advisory only; never authorizes containment).
            </p>
          </div>
          <button
            type="button"
            disabled={memState.loading}
            onClick={loadThreatMemory}
            className="px-3 py-1.5 rounded-lg bg-soc-panel hover:bg-soc-border border border-soc-border text-xs font-mono text-soc-textMain disabled:opacity-50"
          >
            Reload Memory
          </button>
        </div>
        {memState.error && (
          <div className="px-3 py-2 rounded-lg bg-rose-500/10 border border-rose-500/30 text-xs font-mono text-rose-300">
            {memState.error}
          </div>
        )}
        {memState.loading ? (
          <LoadingSkeleton count={2} type="table" />
        ) : memState.entries.length === 0 ? (
          <EmptyState
            title="No Active Memory Entries"
            description="Verified, high-trust incident summaries are admitted automatically after reasoning."
          />
        ) : (
          <div className="max-h-56 overflow-y-auto space-y-2 text-xs font-mono">
            {memState.entries.map((entry) => (
              <div key={entry.memory_id} className="p-3 rounded-lg bg-soc-panel border border-soc-border flex flex-wrap items-center justify-between gap-2">
                <div className="space-y-0.5 min-w-0">
                  <div className="text-cyan-400">v{entry.version} • {entry.source_incident_id} • Trust {Math.round((entry.trust_score ?? 0) * 100)}%</div>
                  <div className="text-soc-textMain font-sans truncate">{entry.summary}</div>
                </div>
                <button
                  type="button"
                  onClick={() => handleInvalidateMemory(entry.memory_id)}
                  className="px-2.5 py-1 rounded border border-rose-500/40 bg-rose-500/10 hover:bg-rose-500/20 text-rose-300 text-[11px] shrink-0"
                >
                  Invalidate
                </button>
              </div>
            ))}
          </div>
        )}
      </div>

      {/* 18 Approved Threat Categories Coverage Matrix */}
      <div className="p-5 rounded-xl bg-soc-card border border-soc-border space-y-3">
        <div className="flex items-center justify-between gap-2 flex-wrap">
          <div>
            <h3 className="text-sm font-semibold text-soc-textMain">18 Approved Cyber Threat Categories</h3>
            <p className="text-xs text-soc-textMuted">Endpoint rules, ML shadow/hybrid provenance, multi-stage APT correlation, and AI/ML security guards.</p>
          </div>
          <span className="px-2 py-0.5 rounded text-[11px] font-mono bg-soc-panel border border-soc-border text-soc-textSecondary">
            {catState.categories.length} categories
          </span>
        </div>
        {catState.categories.length > 0 && (
          <div className="max-h-72 overflow-y-auto space-y-1.5 text-xs">
            {catState.categories.map((c) => (
              <div key={c.id} className="p-2.5 rounded-lg bg-soc-panel border border-soc-border flex flex-wrap items-center justify-between gap-2">
                <div className="min-w-0">
                  <span className="font-semibold text-soc-textMain">{c.id}. {c.category}</span>
                  <span className="text-soc-textMuted ml-2 font-mono text-[11px]">[{(c.supported_os || []).join(', ')}]</span>
                  <div className="text-[11px] text-soc-textMuted truncate">{c.limitations}</div>
                </div>
                <div className="flex items-center gap-2 font-mono text-[11px] shrink-0">
                  <span className="text-cyan-400">{(c.mitre_techniques || []).join(', ') || 'AI/ML Guard'}</span>
                  <span className={`px-2 py-0.5 rounded border ${c.status === 'IMPLEMENTED_TEST_VERIFIED' ? 'border-emerald-500/40 text-emerald-300' : 'border-amber-500/40 text-amber-300'}`}>
                    {c.status}
                  </span>
                </div>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}
