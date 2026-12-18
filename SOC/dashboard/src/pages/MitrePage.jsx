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
  const abortRef = useRef(null);
  const techniqueDialogRef = useRef(null);
  const techniqueCloseBtnRef = useRef(null);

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
    </div>
  );
}
