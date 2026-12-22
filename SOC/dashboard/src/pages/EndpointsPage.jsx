import React, { useState, useMemo, useRef, useEffect } from 'react';
import {
  Radio, Terminal, RefreshCw, Zap, Activity,
  ShieldCheck, CheckCircle2, AlertCircle, Trash2, Scale, Layers, X, Monitor
} from 'lucide-react';
import { api } from '../api/client';
import { PageHeader } from '../components/common/PageHeader';
import { SectionHeader } from '../components/common/SectionHeader';
import { MetricCard } from '../components/common/MetricCard';
import { FilterBar } from '../components/common/FilterBar';
import { DataTable } from '../components/common/DataTable';
import { OsBadge, StatusBadge } from '../components/common/Badges';
import { LoadingSkeleton } from '../components/common/LoadingSkeleton';
import { ErrorState } from '../components/common/ErrorState';
import { EmptyState } from '../components/common/EmptyState';
import { UnavailableState } from '../components/common/UnavailableState';
import { ConfirmationDialog } from '../components/common/ConfirmationDialog';
import { Timestamp } from '../components/common/Timestamp';
import { EndpointBoundaryNotice } from '../components/common/ArchitectureNotices';
import { useModalFocusTrap } from '../utils/useModalFocusTrap';
import { executeBulkEndpointDeletion, formatBulkDeletionSummary } from '../utils/endpointDeletion';
import { ENDPOINT_HEALTH } from '../utils/statusSemantics';
import {
  CHANNEL_VISIBILITY_LIMITATION,
  filterAndSortEndpoints,
  summarizeEndpointFleet,
} from '../utils/endpointHealth';

export function EndpointsPage({
  endpoints = null,
  isLoading = false,
  isRefreshing = false,
  error = null,
  onRefresh = null,
  onNavigate,
  onOpenSettings,
}) {
  const [searchTerm, setSearchTerm] = useState('');
  const [osFilter, setOsFilter] = useState('ALL');
  const [healthFilter, setHealthFilter] = useState('ALL');
  const [sortField, setSortField] = useState('last_heartbeat');
  const [sortAsc, setSortAsc] = useState(false);
  const [selectedAgentId, setSelectedAgentId] = useState(null);

  const [actionStatus, setActionStatus] = useState(null);
  const [activeModalAgent, setActiveModalAgent] = useState(null);
  const [commandHistory, setCommandHistory] = useState([]);
  const [isLoadingCommands, setIsLoadingCommands] = useState(false);

  const [gapModalAgent, setGapModalAgent] = useState(null);
  const [gapForm, setGapForm] = useState({ channel: 'Security', targetEpoch: 2, reason: 'Administrative gap resolution after verification.' });
  const [isResolvingGap, setIsResolvingGap] = useState(false);

  const [deleteConfirm, setDeleteConfirm] = useState(null);
  const [isDeletingEndpoints, setIsDeletingEndpoints] = useState(false);
  const [endpointStats, setEndpointStats] = useState({ loading: false, data: null, error: null });

  const cmdAbortRef = useRef(null);
  const statsAbortRef = useRef(null);
  const inFlightDeleteRef = useRef(false);
  const refreshFleetBtnRef = useRef(null);
  const historyDialogRef = useRef(null);
  const historyCloseBtnRef = useRef(null);
  const gapDialogRef = useRef(null);
  const gapCloseBtnRef = useRef(null);

  useEffect(() => {
    return () => {
      if (cmdAbortRef.current) cmdAbortRef.current.abort();
    };
  }, []);

  useModalFocusTrap({
    isOpen: Boolean(activeModalAgent),
    onClose: () => setActiveModalAgent(null),
    dialogRef: historyDialogRef,
    initialFocusRef: historyCloseBtnRef,
    fallbackFocusRef: refreshFleetBtnRef,
  });

  useModalFocusTrap({
    isOpen: Boolean(gapModalAgent),
    onClose: () => setGapModalAgent(null),
    dialogRef: gapDialogRef,
    initialFocusRef: gapCloseBtnRef,
    fallbackFocusRef: refreshFleetBtnRef,
  });

  const safeEndpoints = useMemo(() => (Array.isArray(endpoints) ? endpoints : []), [endpoints]);
  const fleetSummary = useMemo(() => summarizeEndpointFleet(endpoints), [endpoints]);

  const filteredEndpoints = useMemo(
    () => filterAndSortEndpoints(safeEndpoints, {
      search: searchTerm,
      osFilter,
      healthFilter,
      sortField,
      sortAsc,
    }),
    [safeEndpoints, searchTerm, osFilter, healthFilter, sortField, sortAsc]
  );

  const selectedEndpoint = useMemo(
    () => safeEndpoints.find((ep) => ep.agent_id === selectedAgentId) || filteredEndpoints[0] || null,
    [safeEndpoints, filteredEndpoints, selectedAgentId]
  );

  useEffect(() => {
    const targetId = selectedEndpoint?.agent_id;
    if (!targetId) return undefined;
    if (statsAbortRef.current) statsAbortRef.current.abort();
    const controller = new AbortController();
    statsAbortRef.current = controller;
    const timer = setTimeout(() => {
      setEndpointStats({ loading: true, data: null, error: null });
      api.getEndpointStats(targetId, { signal: controller.signal })
        .then((data) => {
          if (!controller.signal.aborted) {
            setEndpointStats({ loading: false, data, error: null });
          }
        })
        .catch((err) => {
          if (!controller.signal.aborted && err?.name !== 'AbortError') {
            setEndpointStats({ loading: false, data: null, error: err?.message || 'Stats unavailable' });
          }
        });
    }, 0);
    return () => {
      clearTimeout(timer);
      controller.abort();
    };
  }, [selectedEndpoint?.agent_id]);

  const toggleSort = (field) => {
    if (sortField === field) {
      setSortAsc((prev) => !prev);
    } else {
      setSortField(field);
      setSortAsc(field !== 'last_heartbeat');
    }
  };

  const fetchCommandHistory = async (agentId) => {
    if (cmdAbortRef.current) cmdAbortRef.current.abort();
    const controller = new AbortController();
    cmdAbortRef.current = controller;
    setIsLoadingCommands(true);
    try {
      const cmds = await api.getEndpointCommands(agentId, { signal: controller.signal });
      if (!controller.signal.aborted) {
        setCommandHistory(cmds);
      }
    } catch (err) {
      if (err?.name === 'AbortError' || controller.signal.aborted) return;
      setCommandHistory([]);
    } finally {
      if (!controller.signal.aborted) {
        setIsLoadingCommands(false);
      }
    }
  };

  const handleSendCommand = async (agentId, commandType) => {
    try {
      setActionStatus({ type: 'info', message: `Dispatching ${commandType} to ${agentId}...` });
      const res = await api.sendEndpointCommand(agentId, commandType);
      setActionStatus({
        type: 'success',
        message: `${commandType} queued (ID: ${res.command_id.slice(0, 8)}). Awaiting next agent heartbeat...`,
      });
      if (activeModalAgent === agentId) {
        fetchCommandHistory(agentId);
      }
    } catch (err) {
      setActionStatus({ type: 'error', message: `Failed to dispatch ${commandType}: ${err.message}` });
    }
  };

  const openCommandAuditModal = (agentId) => {
    setActiveModalAgent(agentId);
    fetchCommandHistory(agentId);
  };

  const openGapModal = (endpoint) => {
    const defaultChannel = (endpoint.os || '').toLowerCase().includes('linux') ? 'auth.log' : 'Security';
    setGapModalAgent(endpoint);
    setGapForm({
      channel: defaultChannel,
      targetEpoch: 2,
      reason: 'Administrative gap resolution via TGAM-SOC console.',
    });
  };

  const handleResolveGap = async (e) => {
    if (e && e.preventDefault) e.preventDefault();
    if (!gapModalAgent) return;
    setIsResolvingGap(true);
    try {
      const res = await api.resolveEpochGap(
        gapModalAgent.agent_id,
        gapForm.channel.trim(),
        Number(gapForm.targetEpoch),
        gapForm.reason.trim()
      );
      setActionStatus({
        type: 'success',
        message: `Epoch gap resolution recorded for ${gapModalAgent.agent_id} (${gapForm.channel} -> epoch ${res?.current_epoch ?? gapForm.targetEpoch}).`,
      });
      setGapModalAgent(null);
    } catch (err) {
      setActionStatus({
        type: 'error',
        message: `Epoch gap resolution failed: ${err.message}. Check Admin Token in Settings.`,
      });
    } finally {
      setIsResolvingGap(false);
    }
  };

  const requestDeleteEndpoint = (endpoint) => {
    if (!endpoint?.agent_id) return;
    setDeleteConfirm({ mode: 'single', targets: [endpoint] });
  };

  const requestPruneOffline = () => {
    const offline = safeEndpoints.filter((ep) => String(ep?.status || '').toUpperCase() !== 'ONLINE');
    if (offline.length === 0) return;
    setDeleteConfirm({ mode: 'prune', targets: offline });
  };

  const handleConfirmDeleteEndpoints = async () => {
    if (!deleteConfirm || isDeletingEndpoints || inFlightDeleteRef.current) return;
    const targets = deleteConfirm.targets || [];
    if (targets.length === 0) {
      setDeleteConfirm(null);
      return;
    }

    inFlightDeleteRef.current = true;
    setIsDeletingEndpoints(true);
    try {
      setActionStatus({
        type: 'info',
        message: `Verifying live endpoint status before removing ${targets.length} endpoint registration(s)...`,
      });
      let liveById = null;
      try {
        const latestRegistered = await api.getEndpoints();
        if (Array.isArray(latestRegistered)) {
          liveById = new Map(latestRegistered.map((item) => [item.agent_id, item]));
        }
      } catch {
        liveById = null;
      }

      const verifiedTargets = targets.map((target) => {
        if (!liveById) return target;
        const live = liveById.get(target.agent_id);
        return live ? { ...target, ...live, isRegistered: true } : target;
      });

      const result = await executeBulkEndpointDeletion(
        verifiedTargets,
        (agentId) => api.deleteEndpoint(agentId),
        { inactiveOnly: true }
      );
      if (result.succeeded.length > 0 && onRefresh) {
        onRefresh();
      }
      setActionStatus(formatBulkDeletionSummary(result, deleteConfirm.mode));
      setDeleteConfirm(null);
    } catch (err) {
      setActionStatus({ type: 'error', message: `Endpoint deletion failed: ${err.message}` });
    } finally {
      inFlightDeleteRef.current = false;
      setIsDeletingEndpoints(false);
    }
  };

  const columns = [
    {
      key: 'hostname',
      label: 'Hostname',
      sortable: true,
      render: (ep) => (
        <div className="min-w-0">
          <span className="font-semibold text-soc-textMain block truncate">{ep.hostname || 'unknown-host'}</span>
          <span className="font-mono text-[11px] text-cyan-400 block truncate max-w-[210px]" title={ep.agent_id}>
            {ep.agent_id}
          </span>
        </div>
      ),
    },
    {
      key: 'os',
      label: 'OS',
      sortable: true,
      render: (ep) => <OsBadge os={ep.os} />,
    },
    {
      key: 'status',
      label: 'Heartbeat Status',
      sortable: true,
      render: (ep) => <StatusBadge status={ep.status} domainMap={ENDPOINT_HEALTH} />,
    },
    {
      key: 'last_heartbeat',
      label: 'Last Heartbeat',
      sortable: true,
      render: (ep) => <Timestamp value={ep.last_heartbeat} mode="utc" showRelative />,
    },
    {
      key: 'agent_version',
      label: 'Version',
      sortable: false,
      render: (ep) => (
        <span className="font-mono text-soc-textSecondary">
          {ep.agent_version ? `v${ep.agent_version}` : 'Unavailable'}
        </span>
      ),
    },
  ];

  const offlineCount = fleetSummary?.offline ?? 0;

  return (
    <div className="space-y-6">
      <PageHeader
        title="Endpoint Management"
        subtitle="Heartbeat-registered Windows and Ubuntu agents (reusing shared application polling; zero N+1 evidence fan-out)."
        actions={
          <div className="flex items-center gap-2">
            {offlineCount > 0 && (
              <button
                type="button"
                onClick={requestPruneOffline}
                disabled={isDeletingEndpoints}
                className="px-3 py-1.5 rounded-lg bg-rose-950/60 hover:bg-rose-900/80 disabled:opacity-50 text-xs font-mono text-rose-300 border border-rose-800/80 flex items-center gap-1.5 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400"
              >
                <Trash2 className="w-3.5 h-3.5 text-rose-400" />
                <span>Prune Inactive ({offlineCount})</span>
              </button>
            )}
            <button
              ref={refreshFleetBtnRef}
              type="button"
              onClick={() => onRefresh && onRefresh()}
              disabled={isLoading || isRefreshing}
              className="px-3 py-1.5 rounded-lg bg-soc-panel hover:bg-soc-border text-xs font-mono text-soc-textMain border border-soc-border flex items-center gap-1.5 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${(isLoading || isRefreshing) ? 'animate-spin motion-reduce:animate-none text-cyan-400' : ''}`} />
              <span>Refresh Fleet</span>
            </button>
          </div>
        }
      />

      <EndpointBoundaryNotice />

      {actionStatus && (
        <div
          role="status"
          aria-live="polite"
          className={`p-3 rounded-lg text-xs font-mono flex items-center justify-between border ${
            actionStatus.type === 'success'
              ? 'bg-emerald-950/60 border-emerald-800 text-emerald-300'
              : actionStatus.type === 'warning'
                ? 'bg-amber-950/60 border-amber-700 text-amber-200'
                : actionStatus.type === 'error'
                  ? 'bg-rose-950/60 border-rose-800 text-rose-300'
                  : 'bg-cyan-950/60 border-cyan-800 text-cyan-300'
          }`}
        >
          <div className="flex items-center gap-2">
            {actionStatus.type === 'success' ? <CheckCircle2 className="w-4 h-4 text-emerald-400" /> : <AlertCircle className="w-4 h-4" />}
            <span>{actionStatus.message}</span>
          </div>
          <button
            type="button"
            aria-label="Dismiss status notification"
            onClick={() => setActionStatus(null)}
            className="text-soc-textMuted hover:text-soc-textMain p-1 rounded"
          >
            <X className="w-3.5 h-3.5" />
          </button>
        </div>
      )}

      {/* Fleet Summary KPIs */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        <MetricCard
          title="Registered Agents"
          value={fleetSummary ? fleetSummary.total : null}
          subtitle={fleetSummary ? `${fleetSummary.windowsCount} Windows • ${fleetSummary.ubuntuCount} Ubuntu` : 'Endpoint list unavailable'}
          icon={Radio}
          color="cyan"
        />
        <MetricCard
          title="Online Heartbeat"
          value={fleetSummary ? fleetSummary.online : null}
          subtitle="Heartbeat within 60s window"
          icon={Monitor}
          color="emerald"
        />
        <MetricCard
          title="Offline / Stale"
          value={fleetSummary ? fleetSummary.offline : null}
          subtitle="No recent heartbeat > 60s"
          icon={AlertCircle}
          color="amber"
        />
        <MetricCard
          title="Channel Coverage"
          value={null}
          subtitle="Not exposed by /api/v1/endpoints"
          icon={Layers}
          color="purple"
        />
      </div>

      {/* Filters */}
      <FilterBar
        searchValue={searchTerm}
        onSearchChange={setSearchTerm}
        searchPlaceholder="Search hostname, agent ID, or IP..."
        searchLabel="Search endpoints"
        summaryText={`${filteredEndpoints.length} / ${safeEndpoints.length} shown`}
        filters={[
          {
            id: 'endpoints-os-filter',
            label: 'Filter by operating system',
            value: osFilter,
            onChange: setOsFilter,
            options: [
              { value: 'ALL', label: 'All OS' },
              { value: 'WINDOWS', label: 'Windows' },
              { value: 'UBUNTU', label: 'Ubuntu / Linux' },
              { value: 'OTHER', label: 'Other OS' },
            ],
          },
          {
            id: 'endpoints-health-filter',
            label: 'Filter by heartbeat health',
            value: healthFilter,
            onChange: setHealthFilter,
            options: [
              { value: 'ALL', label: 'All Health States' },
              { value: 'ONLINE', label: 'Online' },
              { value: 'OFFLINE', label: 'Offline' },
            ],
          },
        ]}
      />

      {isLoading && safeEndpoints.length === 0 ? (
        <LoadingSkeleton count={4} type="table" />
      ) : error ? (
        <ErrorState
          error={error}
          onRetry={onRefresh}
          onOpenSettings={onOpenSettings}
          title="Endpoint Query Error"
        />
      ) : endpoints === null ? (
        <UnavailableState
          title="Endpoint Inventory Unavailable"
          reason="The backend did not return an endpoint inventory payload for the current session."
        />
      ) : safeEndpoints.length === 0 ? (
        <EmptyState
          title="No Endpoints Registered"
          description="Start windows-telemetry to begin receiving agent heartbeats."
          icon={Radio}
        />
      ) : (
        <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
          <div className="lg:col-span-2">
            <DataTable
              columns={columns}
              rows={filteredEndpoints}
              rowKey={(ep) => ep.agent_id}
              sortField={sortField}
              sortAsc={sortAsc}
              onSort={toggleSort}
              selectedKey={selectedEndpoint?.agent_id ?? null}
              onRowActivate={(ep) => setSelectedAgentId(ep.agent_id)}
              caption="Registered endpoints"
            />
          </div>

          {/* Endpoint Detail Panel */}
          <div className="p-5 rounded-xl bg-soc-card border border-soc-border space-y-4">
            {selectedEndpoint ? (
              <>
                <SectionHeader
                  title="Endpoint Details"
                  subtitle={selectedEndpoint.hostname || 'unknown-host'}
                  icon={Monitor}
                />

                <div className="space-y-2 text-xs font-mono">
                  <div className="flex justify-between gap-2">
                    <span className="text-soc-textMuted">Agent ID:</span>
                    <span className="text-cyan-400 break-all text-right">{selectedEndpoint.agent_id}</span>
                  </div>
                  <div className="flex justify-between gap-2">
                    <span className="text-soc-textMuted">Registration:</span>
                    <span className="text-soc-textMain">REGISTERED</span>
                  </div>
                  <div className="flex justify-between gap-2">
                    <span className="text-soc-textMuted">Heartbeat:</span>
                    <StatusBadge status={selectedEndpoint.status} domainMap={ENDPOINT_HEALTH} />
                  </div>
                  <div className="flex justify-between gap-2">
                    <span className="text-soc-textMuted">Last Seen:</span>
                    <Timestamp value={selectedEndpoint.last_heartbeat} mode="utc" showRelative />
                  </div>
                  <div className="flex justify-between gap-2">
                    <span className="text-soc-textMuted">IP Address:</span>
                    <span className="text-soc-textMain">{selectedEndpoint.ip_address || 'Unavailable'}</span>
                  </div>
                  <div className="flex justify-between gap-2">
                    <span className="text-soc-textMuted">Per-Agent Evidence:</span>
                    <span className="text-soc-textMain tabular-nums">
                      {endpointStats.loading
                        ? 'Loading...'
                        : endpointStats.error
                          ? 'Unavailable'
                          : endpointStats.data
                            ? `${endpointStats.data.event_count ?? 0} events / ${endpointStats.data.incident_count ?? 0} incidents`
                            : 'Unavailable'}
                    </span>
                  </div>
                  <div className="flex justify-between gap-2">
                    <span className="text-soc-textMuted">Agent Version:</span>
                    <span className="text-soc-textMain">
                      {endpointStats.data?.agent_version || selectedEndpoint.agent_version || 'Unavailable'}
                    </span>
                  </div>
                </div>

                <UnavailableState
                  title="Per-Channel Telemetry Coverage Unavailable"
                  statusCode="API LIMITATION"
                  reason={CHANNEL_VISIBILITY_LIMITATION}
                />

                {Array.isArray(selectedEndpoint.capabilities) && selectedEndpoint.capabilities.length > 0 && (
                  <div className="space-y-1.5">
                    <span className="text-[11px] font-mono text-soc-textMuted uppercase block">Capabilities</span>
                    <div className="flex flex-wrap gap-1">
                      {selectedEndpoint.capabilities.map((cap, idx) => (
                        <span key={idx} className="text-[10px] font-mono bg-soc-panel text-soc-textSecondary px-1.5 py-0.5 rounded border border-soc-border">
                          {cap}
                        </span>
                      ))}
                    </div>
                  </div>
                )}

                <div className="pt-3 border-t border-soc-border space-y-2">
                  <div className="flex flex-wrap gap-1.5">
                    <button
                      type="button"
                      onClick={() => handleSendCommand(selectedEndpoint.agent_id, 'PING')}
                      className="px-2.5 py-1 bg-soc-panel hover:bg-soc-border text-[11px] font-mono text-soc-textMain rounded border border-soc-border flex items-center gap-1"
                    >
                      <Zap className="w-3 h-3 text-cyan-400" />
                      Ping
                    </button>
                    <button
                      type="button"
                      onClick={() => handleSendCommand(selectedEndpoint.agent_id, 'GET_HEALTH')}
                      className="px-2.5 py-1 bg-soc-panel hover:bg-soc-border text-[11px] font-mono text-soc-textMain rounded border border-soc-border flex items-center gap-1"
                    >
                      <Activity className="w-3 h-3 text-emerald-400" />
                      Health
                    </button>
                    <button
                      type="button"
                      onClick={() => handleSendCommand(selectedEndpoint.agent_id, 'GET_STATUS')}
                      className="px-2.5 py-1 bg-soc-panel hover:bg-soc-border text-[11px] font-mono text-soc-textMain rounded border border-soc-border flex items-center gap-1"
                    >
                      <ShieldCheck className="w-3 h-3 text-purple-400" />
                      Status
                    </button>
                    <button
                      type="button"
                      onClick={() => openCommandAuditModal(selectedEndpoint.agent_id)}
                      className="px-2.5 py-1 bg-soc-panel hover:bg-soc-border text-[11px] font-mono text-soc-textMain rounded border border-soc-border"
                    >
                      History
                    </button>
                  </div>

                  <div className="flex flex-wrap gap-2">
                    {onNavigate && (
                      <button
                        type="button"
                        onClick={() => onNavigate('incidents')}
                        className="flex-1 py-1.5 px-2.5 rounded-lg bg-soc-panel hover:bg-soc-border border border-soc-border text-soc-textMain font-mono text-xs"
                      >
                        Incidents Queue
                      </button>
                    )}
                    {onNavigate && (
                      <button
                        type="button"
                        onClick={() => onNavigate('governance')}
                        className="flex-1 py-1.5 px-2.5 rounded-lg bg-amber-950/50 hover:bg-amber-900/60 border border-amber-800/60 text-amber-200 font-mono text-xs flex items-center justify-center gap-1"
                      >
                        <Scale className="w-3.5 h-3.5 text-amber-400" />
                        Governance
                      </button>
                    )}
                    <button
                      type="button"
                      onClick={() => openGapModal(selectedEndpoint)}
                      className="py-1.5 px-2.5 rounded-lg bg-soc-panel hover:bg-soc-border border border-soc-border text-soc-textMain font-mono text-xs flex items-center gap-1"
                    >
                      <Layers className="w-3.5 h-3.5 text-cyan-400" />
                      Epoch
                    </button>
                    {String(selectedEndpoint.status || '').toUpperCase() !== 'ONLINE' && (
                      <button
                        type="button"
                        onClick={() => requestDeleteEndpoint(selectedEndpoint)}
                        disabled={isDeletingEndpoints}
                        aria-label={`Delete inactive endpoint ${selectedEndpoint.agent_id}`}
                        className="py-1.5 px-2.5 rounded-lg bg-rose-950/50 hover:bg-rose-900/60 border border-rose-800/60 text-rose-300 font-mono text-xs flex items-center gap-1"
                      >
                        <Trash2 className="w-3.5 h-3.5" />
                        Delete
                      </button>
                    )}
                  </div>
                </div>
              </>
            ) : (
              <EmptyState title="No Endpoint Selected" description="Select an endpoint row to inspect details." />
            )}
          </div>
        </div>
      )}

      {/* Command Audit Modal */}
      {activeModalAgent && (
        <div role="dialog" aria-modal="true" aria-labelledby="cmd-history-dialog-title" className="fixed inset-0 bg-black/70 backdrop-blur-sm z-50 flex items-center justify-center p-4">
          <div ref={historyDialogRef} tabIndex={-1} className="bg-soc-surface border border-soc-border rounded-xl w-full max-w-2xl max-h-[85vh] flex flex-col shadow-2xl focus:outline-none">
            <div className="p-4 border-b border-soc-border flex items-center justify-between">
              <h3 id="cmd-history-dialog-title" className="text-sm font-bold text-soc-textMain flex items-center gap-2">
                <Terminal className="w-4 h-4 text-cyan-400" />
                Remote Command History — <span className="font-mono text-cyan-400">{activeModalAgent}</span>
              </h3>
              <div className="flex items-center gap-2">
                <button type="button" aria-label="Refresh remote command history" onClick={() => fetchCommandHistory(activeModalAgent)} className="p-1 text-soc-textMuted hover:text-soc-textMain rounded">
                  <RefreshCw className={`w-4 h-4 ${isLoadingCommands ? 'animate-spin motion-reduce:animate-none' : ''}`} />
                </button>
                <button ref={historyCloseBtnRef} type="button" onClick={() => setActiveModalAgent(null)} className="px-2.5 py-1 text-xs text-soc-textMain bg-soc-panel rounded border border-soc-border">
                  Close
                </button>
              </div>
            </div>
            <div className="p-4 overflow-y-auto space-y-3 flex-1 text-xs font-mono">
              {isLoadingCommands ? (
                <div className="text-center py-6 text-soc-textMuted">Loading command execution audit...</div>
              ) : commandHistory.length === 0 ? (
                <div className="text-center py-6 text-soc-textMuted">No commands dispatched yet.</div>
              ) : (
                commandHistory.map((cmd) => (
                  <div key={cmd.command_id} className="p-3 rounded-lg bg-soc-panel border border-soc-border space-y-2">
                    <div className="flex items-center justify-between">
                      <span className="font-bold text-soc-textMain uppercase">{cmd.command_type}</span>
                      <StatusBadge status={cmd.status} />
                    </div>
                    <div className="text-[11px] text-soc-textMuted flex justify-between">
                      <span>Created: <Timestamp value={cmd.created_at} mode="utc" /></span>
                      <span>Updated: <Timestamp value={cmd.updated_at} mode="utc" /></span>
                    </div>
                    {cmd.result && (
                      <pre className="p-2 rounded bg-soc-card border border-soc-border overflow-x-auto text-[11px] text-emerald-400">
                        {JSON.stringify(cmd.result, null, 2)}
                      </pre>
                    )}
                  </div>
                ))
              )}
            </div>
          </div>
        </div>
      )}

      {/* Epoch Gap Resolution Modal */}
      {gapModalAgent && (
        <div role="dialog" aria-modal="true" aria-labelledby="epoch-gap-dialog-title" className="fixed inset-0 bg-black/80 backdrop-blur-sm z-50 flex items-center justify-center p-4">
          <div ref={gapDialogRef} tabIndex={-1} className="bg-soc-surface border border-soc-border rounded-xl w-full max-w-md shadow-2xl overflow-hidden focus:outline-none">
            <div className="p-4 border-b border-soc-border flex items-center justify-between">
              <h3 id="epoch-gap-dialog-title" className="text-sm font-bold text-soc-textMain">Resolve Channel Epoch Gap</h3>
              <button ref={gapCloseBtnRef} type="button" aria-label="Close epoch resolution modal" onClick={() => setGapModalAgent(null)} className="text-soc-textMuted hover:text-soc-textMain p-1 rounded">
                <X className="w-4 h-4" />
              </button>
            </div>
            <form onSubmit={handleResolveGap} className="p-5 space-y-4 text-xs font-mono">
              <div>
                <label htmlFor="epoch-channel-input" className="block text-soc-textSecondary mb-1">Channel Name *</label>
                <input id="epoch-channel-input" type="text" required value={gapForm.channel} onChange={(e) => setGapForm({ ...gapForm, channel: e.target.value })} className="w-full px-3 py-2 bg-soc-panel border border-soc-border rounded text-soc-textMain" />
              </div>
              <div>
                <label htmlFor="epoch-target-input" className="block text-soc-textSecondary mb-1">Target Epoch *</label>
                <input id="epoch-target-input" type="number" min="1" required value={gapForm.targetEpoch} onChange={(e) => setGapForm({ ...gapForm, targetEpoch: e.target.value })} className="w-full px-3 py-2 bg-soc-panel border border-soc-border rounded text-soc-textMain" />
              </div>
              <div>
                <label htmlFor="epoch-reason-input" className="block text-soc-textSecondary mb-1">Resolution Reason *</label>
                <input id="epoch-reason-input" type="text" required value={gapForm.reason} onChange={(e) => setGapForm({ ...gapForm, reason: e.target.value })} className="w-full px-3 py-2 bg-soc-panel border border-soc-border rounded text-soc-textMain" />
              </div>
              <div className="pt-2 flex justify-end gap-2 border-t border-soc-border">
                <button type="button" onClick={() => setGapModalAgent(null)} className="px-3 py-1.5 bg-soc-panel text-soc-textMain rounded border border-soc-border">Cancel</button>
                <button type="submit" disabled={isResolvingGap} className="soc-btn-primary px-4 py-1.5 bg-cyan-700 hover:bg-cyan-800 text-white font-bold rounded">{isResolvingGap ? 'Resolving...' : 'Resolve Epoch Gap'}</button>
              </div>
            </form>
          </div>
        </div>
      )}

      <ConfirmationDialog
        isOpen={Boolean(deleteConfirm)}
        title={deleteConfirm?.mode === 'prune' ? `Confirm Pruning ${deleteConfirm.targets.length} Inactive Endpoint(s)` : 'Confirm Endpoint Deletion'}
        description="Deleting endpoint registrations permanently removes associated endpoint_commands audit records for those agent IDs."
        confirmLabel={`Confirm Delete (${deleteConfirm?.targets?.length || 0})`}
        variant="danger"
        isBusy={isDeletingEndpoints}
        onConfirm={handleConfirmDeleteEndpoints}
        onCancel={() => !isDeletingEndpoints && setDeleteConfirm(null)}
      />
    </div>
  );
}
