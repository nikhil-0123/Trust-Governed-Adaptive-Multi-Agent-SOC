import React, { useState, useMemo } from 'react';
import { Database, RefreshCw, ShieldAlert, Cpu, CheckCircle2, XCircle } from 'lucide-react';
import { SectionHeader } from '../common/SectionHeader';
import { FilterBar } from '../common/FilterBar';
import { DataTable } from '../common/DataTable';
import { LifecycleBadge, StatusBadge } from '../common/Badges';
import { UnavailableState } from '../common/UnavailableState';
import { EmptyState } from '../common/EmptyState';
import { LoadingSkeleton } from '../common/LoadingSkeleton';
import { Timestamp } from '../common/Timestamp';
import {
  classifyRegistryState,
  normalizeRegistryModels,
  filterRegistryModels
} from '../../utils/mlIntelligence';

export function ModelRegistryPanel({
  registryPayload,
  registryError,
  isLoading,
  onRefresh,
  onOpenSettings
}) {
  const [search, setSearch] = useState('');
  const [osFilter, setOsFilter] = useState('ALL');
  const [typeFilter, setTypeFilter] = useState('ALL');
  const [lifecycleFilter, setLifecycleFilter] = useState('ALL');
  const [selectedKey, setSelectedKey] = useState(null);

  const registryClass = useMemo(
    () => classifyRegistryState(registryPayload, registryError),
    [registryPayload, registryError]
  );

  const normalizedModels = useMemo(
    () => normalizeRegistryModels(registryPayload),
    [registryPayload]
  );

  const filteredModels = useMemo(
    () =>
      filterRegistryModels(normalizedModels, {
        search,
        os: osFilter,
        modelType: typeFilter,
        lifecycle: lifecycleFilter
      }),
    [normalizedModels, search, osFilter, typeFilter, lifecycleFilter]
  );

  const selectedModel = useMemo(
    () => filteredModels.find((m) => m.key === selectedKey) || filteredModels[0] || null,
    [filteredModels, selectedKey]
  );

  const distinctTypes = useMemo(() => {
    const set = new Set(normalizedModels.map((m) => m.model_type).filter(Boolean));
    return ['ALL', ...Array.from(set)];
  }, [normalizedModels]);

  const columns = [
    {
      key: 'model_id',
      label: 'Model',
      render: (row) => (
        <div className="min-w-0">
          <div className="font-mono text-xs font-semibold text-soc-text-main truncate">{row.model_id}</div>
          <div className="font-mono text-[11px] text-soc-text-muted">v{row.model_version}</div>
        </div>
      )
    },
    {
      key: 'os',
      label: 'OS',
      render: (row) => <span className="font-mono text-xs uppercase text-soc-text-secondary">{row.os}</span>
    },
    {
      key: 'model_type',
      label: 'Type',
      render: (row) => <span className="font-mono text-xs text-soc-text-secondary">{row.model_type}</span>
    },
    {
      key: 'lifecycle_state',
      label: 'Lifecycle',
      render: (row) => <LifecycleBadge state={row.lifecycle_state} />
    },
    {
      key: 'validation_status',
      label: 'Qualification',
      render: (row) => <StatusBadge status={row.validation_status} />
    },
    {
      key: 'execution_mode',
      label: 'Execution / Active',
      render: (row) => (
        <div className="flex flex-wrap items-center gap-1.5 font-mono text-[11px]">
          <span
            className={`px-2 py-0.5 rounded border ${
              row.execution_mode === 'disabled'
                ? 'bg-slate-500/10 text-soc-text-muted border-soc-border'
                : 'bg-cyan-500/10 text-cyan-600 dark:text-cyan-300 border-cyan-500/30'
            }`}
          >
            {row.execution_mode}
          </span>
          {row.is_active ? (
            <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-emerald-500/15 text-emerald-700 dark:text-emerald-300 border border-emerald-500/40 font-semibold">
              <CheckCircle2 className="w-3 h-3" />
              ACTIVE
            </span>
          ) : (
            <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-soc-panel text-soc-text-muted border border-soc-border">
              <XCircle className="w-3 h-3" />
              INACTIVE
            </span>
          )}
        </div>
      )
    }
  ];

  return (
    <div className="space-y-5">
      <SectionHeader
        title="Native ML Model Registry"
        subtitle="Live inventory from GET /api/v1/ml/registry/models. Operational production registry must remain empty until qualification and owner approval."
        actions={
          <button
            type="button"
            onClick={onRefresh}
            disabled={isLoading}
            className="px-3 py-1.5 rounded-lg bg-soc-surface hover:bg-soc-panel text-xs font-mono text-soc-text-main border border-soc-border flex items-center gap-1.5 transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[var(--soc-focus)]"
          >
            <RefreshCw className={`w-3.5 h-3.5 text-cyan-500 ${isLoading ? 'animate-spin motion-reduce:animate-none' : ''}`} />
            Refresh Registry
          </button>
        }
      />

      {isLoading && !registryPayload && !registryError ? (
        <LoadingSkeleton count={3} type="card" />
      ) : registryClass.state === 'UNCONFIGURED' ? (
        <UnavailableState
          title="Native ML Registry Unconfigured"
          statusCode="ML_REGISTRY_UNCONFIGURED"
          reason={registryClass.message}
          actionLabel="Open Auth Settings"
          onAction={onOpenSettings}
        />
      ) : registryClass.state === 'UNAVAILABLE' ? (
        <UnavailableState
          title="Native ML Registry Unavailable"
          statusCode="ML_REGISTRY_UNAVAILABLE"
          reason={registryClass.message}
          actionLabel="Retry Registry"
          onAction={onRefresh}
        />
      ) : registryClass.state === 'CONFIGURED_EMPTY' ? (
        <div className="space-y-4">
          <div className="p-4 rounded-xl bg-amber-500/10 border border-amber-500/40 flex items-start gap-3">
            <ShieldAlert className="w-5 h-5 text-amber-500 shrink-0 mt-0.5" />
            <div className="space-y-1 text-xs">
              <div className="font-mono font-bold text-amber-700 dark:text-amber-300 uppercase">
                CONFIGURED_EMPTY_REGISTRY — 0 Active Production ML Models
              </div>
              <p className="text-soc-text-secondary leading-relaxed">
                The backend registry directory is configured, and zero models are registered. Empty registry means no ML anomaly detection is active — not healthy ML detection. Deterministic endpoint rules remain authoritative.
              </p>
            </div>
          </div>
          <EmptyState
            title="Zero Registered Models"
            description="No native ML models are registered in the operational registry. See the Research Model Evaluation tab for frozen offline B3/B4 Isolation Forest results."
          />
        </div>
      ) : (
        <div className="space-y-4">
          <FilterBar
            searchValue={search}
            onSearchChange={setSearch}
            searchPlaceholder="Search model ID, version, type, schema..."
            filters={[
              {
                id: 'registry-os-filter',
                label: 'OS',
                value: osFilter,
                onChange: setOsFilter,
                options: [
                  { value: 'ALL', label: 'All OS' },
                  { value: 'windows', label: 'Windows' },
                  { value: 'ubuntu', label: 'Ubuntu' }
                ]
              },
              {
                id: 'registry-type-filter',
                label: 'Type',
                value: typeFilter,
                onChange: setTypeFilter,
                options: distinctTypes.map((t) => ({ value: t, label: t === 'ALL' ? 'All Types' : t }))
              },
              {
                id: 'registry-lifecycle-filter',
                label: 'Lifecycle',
                value: lifecycleFilter,
                onChange: setLifecycleFilter,
                options: [
                  { value: 'ALL', label: 'All States' },
                  { value: 'EXPERIMENTAL', label: 'EXPERIMENTAL' },
                  { value: 'SHADOW', label: 'SHADOW' },
                  { value: 'REVIEW_REQUIRED', label: 'REVIEW_REQUIRED' },
                  { value: 'QUALIFIED', label: 'QUALIFIED' },
                  { value: 'APPROVED', label: 'APPROVED' },
                  { value: 'RETIRED', label: 'RETIRED' }
                ]
              }
            ]}
            onReset={() => {
              setSearch('');
              setOsFilter('ALL');
              setTypeFilter('ALL');
              setLifecycleFilter('ALL');
            }}
          />

          <div className="grid grid-cols-1 xl:grid-cols-3 gap-5">
            <div className="xl:col-span-2">
              <DataTable
                columns={columns}
                rows={filteredModels}
                keyField="key"
                selectedRowKey={selectedModel?.key}
                onRowClick={(row) => setSelectedKey(row.key)}
                emptyMessage="No registered models match the active filters."
              />
            </div>

            <div className="p-5 rounded-xl bg-soc-card border border-soc-border space-y-4">
              <div className="flex items-center justify-between pb-3 border-b border-soc-border">
                <h3 className="text-sm font-semibold text-soc-text-main flex items-center gap-2">
                  <Database className="w-4 h-4 text-cyan-500" />
                  Model Detail & Provenance
                </h3>
                {selectedModel && <LifecycleBadge state={selectedModel.lifecycle_state} />}
              </div>

              {!selectedModel ? (
                <p className="text-xs text-soc-text-muted">Select a model row to inspect full provenance and integrity metadata.</p>
              ) : (
                <dl className="space-y-2.5 text-xs font-mono">
                  <div className="flex justify-between gap-2">
                    <dt className="text-soc-text-muted">Registry Key</dt>
                    <dd className="text-soc-text-main text-right break-all">{selectedModel.key}</dd>
                  </div>
                  <div className="flex justify-between gap-2">
                    <dt className="text-soc-text-muted">Classification</dt>
                    <dd className="text-cyan-600 dark:text-cyan-300 font-semibold">{selectedModel.operationalClassification}</dd>
                  </div>
                  <div className="flex justify-between gap-2">
                    <dt className="text-soc-text-muted">Feature Schema</dt>
                    <dd className="text-soc-text-main text-right break-all">{selectedModel.feature_schema || 'Unavailable'}</dd>
                  </div>
                  <div className="flex justify-between gap-2">
                    <dt className="text-soc-text-muted">Extractor Rev</dt>
                    <dd className="text-soc-text-secondary text-right break-all">
                      {selectedModel.feature_extractor_revision || 'Unavailable'}
                    </dd>
                  </div>
                  <div className="flex justify-between gap-2">
                    <dt className="text-soc-text-muted">Artifact SHA-256</dt>
                    <dd className="text-soc-text-secondary text-right break-all">
                      {selectedModel.artifact_hash || 'Unavailable'}
                    </dd>
                  </div>
                  <div className="flex justify-between gap-2">
                    <dt className="text-soc-text-muted">Dataset SHA-256</dt>
                    <dd className="text-soc-text-secondary text-right break-all">
                      {selectedModel.dataset_sha256 || 'Unavailable'}
                    </dd>
                  </div>
                  <div className="flex justify-between gap-2">
                    <dt className="text-soc-text-muted">Threshold</dt>
                    <dd className="text-soc-text-main text-right">
                      {selectedModel.threshold_policy?.threshold_value !== undefined
                        ? `${selectedModel.threshold_policy.threshold_comparison || '>='} ${selectedModel.threshold_policy.threshold_value}`
                        : 'Unavailable'}
                    </dd>
                  </div>
                  <div className="flex justify-between gap-2">
                    <dt className="text-soc-text-muted">Val / Test FPR</dt>
                    <dd className="text-soc-text-main text-right tabular-nums">
                      {selectedModel.evaluation_report?.val_fpr ?? 'Unavailable'} / {selectedModel.evaluation_report?.test_fpr ?? 'Unavailable'}
                    </dd>
                  </div>
                  <div className="flex justify-between gap-2">
                    <dt className="text-soc-text-muted">Registered</dt>
                    <dd className="text-right">
                      <Timestamp value={selectedModel.registered_at_utc} />
                    </dd>
                  </div>
                  <div className="flex justify-between gap-2">
                    <dt className="text-soc-text-muted">Updated</dt>
                    <dd className="text-right">
                      <Timestamp value={selectedModel.updated_at_utc} />
                    </dd>
                  </div>
                </dl>
              )}

              <div className="p-3 rounded-lg bg-soc-panel border border-soc-border text-[11px] text-soc-text-muted flex items-start gap-2">
                <Cpu className="w-4 h-4 text-cyan-500 shrink-0 mt-0.5" />
                <span>Registry metadata is read-only from the backend. Operational activation remains disabled.</span>
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
