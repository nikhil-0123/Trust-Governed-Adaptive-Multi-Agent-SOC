import React, { useState, useEffect, useCallback, useRef } from 'react';
import {
  Radio, Monitor, Terminal, Info, RefreshCw, Zap, Activity,
  ShieldCheck, CheckCircle2, AlertCircle, Trash2, Scale, Layers, X, AlertTriangle
} from 'lucide-react';
import { api } from '../api/client';
import { OsBadge } from '../components/common/Badges';
import { LoadingSkeleton } from '../components/common/LoadingSkeleton';
import { ErrorState } from '../components/common/ErrorState';
import { EmptyState } from '../components/common/EmptyState';
import { EndpointBoundaryNotice } from '../components/common/ArchitectureNotices';
import { formatSafeTime } from '../utils/governanceState';
import { useModalFocusTrap } from '../utils/useModalFocusTrap';
import { executeBulkEndpointDeletion, formatBulkDeletionSummary } from '../utils/endpointDeletion';

export function EndpointsPage({ incidents, onNavigate, onOpenSettings }) {
  const [endpoints, setEndpoints] = useState([]);
  const [isLoading, setIsLoading] = useState(false);
  const [error, setError] = useState(null);
  const [actionStatus, setActionStatus] = useState(null);
  const [activeModalAgent, setActiveModalAgent] = useState(null);
  const [commandHistory, setCommandHistory] = useState([]);
  const [isLoadingCommands, setIsLoadingCommands] = useState(false);

  // Epoch Gap Resolution State (Admin Token gated)
  const [gapModalAgent, setGapModalAgent] = useState(null);
  const [gapForm, setGapForm] = useState({ channel: 'Security', targetEpoch: 2, reason: 'Administrative gap resolution after verification.' });
  const [isResolvingGap, setIsResolvingGap] = useState(false);

  // Destructive Action Confirmation State
  const [deleteConfirm, setDeleteConfirm] = useState(null); // { mode: 'single' | 'prune', targets: [] }
  const [isDeletingEndpoints, setIsDeletingEndpoints] = useState(false);

  const evidenceCacheRef = useRef(new Map());
  const incidentsRef = useRef(incidents);
  const abortRef = useRef(null);
  const cmdAbortRef = useRef(null);
  const inFlightDeleteRef = useRef(false);

  useEffect(() => {
    incidentsRef.current = incidents;
  }, [incidents]);
  const refreshFleetBtnRef = useRef(null);
  const deleteDialogRef = useRef(null);
  const deleteCancelBtnRef = useRef(null);
  const historyDialogRef = useRef(null);
  const historyCloseBtnRef = useRef(null);
  const gapDialogRef = useRef(null);
  const gapCloseBtnRef = useRef(null);

  const loadEndpoints = useCallback(async (isBackground = false) => {
    if (abortRef.current) abortRef.current.abort();
    const controller = new AbortController();
    abortRef.current = controller;

    if (!isBackground) setIsLoading(true);
    setError(null);
    try {
      const registered = await api.getEndpoints({ signal: controller.signal });
      const currentIncidents = Array.isArray(incidentsRef.current) ? incidentsRef.current : [];
      const incidentSubset = currentIncidents.slice(0, 15);
      const activeKeys = new Set(incidentSubset.map((inc) => `${inc.incident_id}:${inc.updated_at || ''}`));
      for (const cachedKey of evidenceCacheRef.current.keys()) {
        if (!activeKeys.has(cachedKey)) {
          evidenceCacheRef.current.delete(cachedKey);
        }
      }
      const uncached = incidentSubset.filter((inc) => {
        const key = `${inc.incident_id}:${inc.updated_at || ''}`;
        return !evidenceCacheRef.current.has(key);
      });

      if (uncached.length > 0) {
        const fetched = await Promise.all(
          uncached.map(async (inc) => {
            try {
              const ev = await api.getIncidentEvidence(inc.incident_id, { signal: controller.signal });
              return { key: `${inc.incident_id}:${inc.updated_at || ''}`, ev: ev || [] };
            } catch {
              return null;
            }
          })
        );
        if (controller.signal.aborted) return;
        fetched.forEach((entry) => {
          if (entry) evidenceCacheRef.current.set(entry.key, entry.ev);
        });
      }

      const evidenceCounts = {};
      const fallbackMap = {};
      incidentSubset.forEach((inc) => {
        const key = `${inc.incident_id}:${inc.updated_at || ''}`;
        const ev = evidenceCacheRef.current.get(key) || [];
        ev.forEach((e) => {
          if (!e.agent_id) return;
          evidenceCounts[e.agent_id] = (evidenceCounts[e.agent_id] || 0) + 1;
          if (!fallbackMap[e.agent_id]) {
            fallbackMap[e.agent_id] = {
              agent_id: e.agent_id,
              hostname: e.hostname || 'unknown-host',
              os: e.os || 'unknown',
              status: 'UNREGISTERED',
              isRegistered: false,
              last_heartbeat: e.timestamp,
              event_count: 0,
              capabilities: [e.detector_name].filter(Boolean),
            };
          }
          fallbackMap[e.agent_id].event_count++;
        });
      });

      if (controller.signal.aborted) return;
      if (registered && registered.length > 0) {
        setEndpoints(registered.map(ep => ({ ...ep, isRegistered: true, event_count: evidenceCounts[ep.agent_id] || 0 })));
      } else {
        setEndpoints(Object.values(fallbackMap));
      }
    } catch (err) {
      if (err?.name === 'AbortError') return;
      setError(err.message || 'Failed to aggregate endpoint telemetry.');
    } finally {
      if (!controller.signal.aborted) {
        setIsLoading(false);
      }
    }
  }, []);

  useEffect(() => {
    const initialTimer = setTimeout(() => {
      loadEndpoints(false);
    }, 0);
    const interval = setInterval(() => {
      if (typeof document !== 'undefined' && document.hidden) return;
      loadEndpoints(true);
    }, 15000);
    const handleVisibility = () => {
      if (typeof document !== 'undefined' && !document.hidden) {
        loadEndpoints(true);
      }
    };
    document.addEventListener('visibilitychange', handleVisibility);
    return () => {
      clearTimeout(initialTimer);
      clearInterval(interval);
      document.removeEventListener('visibilitychange', handleVisibility);
      if (abortRef.current) abortRef.current.abort();
      if (cmdAbortRef.current) cmdAbortRef.current.abort();
    };
  }, [loadEndpoints]);

  useModalFocusTrap({
    isOpen: Boolean(deleteConfirm),
    onClose: () => {
      if (!inFlightDeleteRef.current) setDeleteConfirm(null);
    },
    dialogRef: deleteDialogRef,
    initialFocusRef: deleteCancelBtnRef,
    fallbackFocusRef: refreshFleetBtnRef,
    disableEscape: isDeletingEndpoints,
  });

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

  // Handle Read-Only Diagnostic Command Dispatch
  const handleSendCommand = async (agentId, commandType) => {
    try {
      setActionStatus({ type: 'info', message: `Dispatching ${commandType} to ${agentId}...` });
      const res = await api.sendEndpointCommand(agentId, commandType);
      setActionStatus({
        type: 'success',
        message: `${commandType} queued (ID: ${res.command_id.slice(0, 8)}). Awaiting next agent heartbeat...`
      });
      if (activeModalAgent === agentId) {
        fetchCommandHistory(agentId);
      }
    } catch (err) {
      setActionStatus({ type: 'error', message: `Failed to dispatch ${commandType}: ${err.message}` });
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
        message: `Epoch gap resolution recorded for ${gapModalAgent.agent_id} (${gapForm.channel} -> epoch ${res?.current_epoch ?? gapForm.targetEpoch}).`
      });
      setGapModalAgent(null);
    } catch (err) {
      setActionStatus({
        type: 'error',
        message: `Epoch gap resolution failed: ${err.message}. Check Admin Token in Settings.`
      });
    } finally {
      setIsResolvingGap(false);
    }
  };

  const requestDeleteEndpoint = (endpoint) => {
    if (!endpoint?.agent_id || endpoint?.isRegistered === false) return;
    setDeleteConfirm({
      mode: 'single',
      targets: [endpoint],
    });
  };

  const requestPruneOffline = () => {
    const offline = endpoints.filter(ep => ep.isRegistered !== false && ep.status !== 'ONLINE');
    if (offline.length === 0) return;
    setDeleteConfirm({
      mode: 'prune',
      targets: offline,
    });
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
      if (result.succeeded.length > 0) {
        await loadEndpoints(true);
      }
      setActionStatus(formatBulkDeletionSummary(result, deleteConfirm.mode));
      setDeleteConfirm(null);
    } catch (err) {
      setActionStatus({
        type: 'error',
        message: `Endpoint deletion failed: ${err.message}`,
      });
    } finally {
      inFlightDeleteRef.current = false;
      setIsDeletingEndpoints(false);
    }
  };

  const offlineCount = endpoints.filter(ep => ep.isRegistered !== false && ep.status !== 'ONLINE').length;

  return (
    <div className="space-y-6">
      {/* Scope and Boundary Notice */}
      <EndpointBoundaryNotice />

      {/* Action Notification Banner */}
      {actionStatus && (
        <div
          role="status"
          aria-live="polite"
          className={`p-3 rounded-lg text-xs font-mono flex items-center justify-between border ${actionStatus.type === 'success'
            ? 'bg-emerald-950/60 border-emerald-800 text-emerald-300'
            : actionStatus.type === 'warning'
              ? 'bg-amber-950/60 border-amber-700 text-amber-200'
              : actionStatus.type === 'error'
                ? 'bg-rose-950/60 border-rose-800 text-rose-300'
                : 'bg-cyan-950/60 border-cyan-800 text-cyan-300'
            }`}>
          <div className="flex items-center gap-2">
            {actionStatus.type === 'success' ? <CheckCircle2 className="w-4 h-4 text-emerald-400" /> : <AlertCircle className="w-4 h-4" />}
            <span>{actionStatus.message}</span>
          </div>
          <button
            type="button"
            aria-label="Dismiss status notification"
            onClick={() => setActionStatus(null)}
            className="text-slate-400 hover:text-white text-xs p-1 rounded focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400"
          >
            <X className="w-3.5 h-3.5" />
          </button>
        </div>
      )}

      {/* Header Bar */}
      <div className="p-4 rounded-xl bg-soc-card border border-soc-border flex flex-col sm:flex-row items-start sm:items-center justify-between gap-3">
        <div>
          <h2 className="text-base font-bold text-white flex items-center gap-2">
            <Radio className="w-5 h-5 text-cyan-400" />
            Telemetry Devices Manager & Live Agents
          </h2>
          <p className="text-xs text-slate-400">
            Real-time heartbeat monitoring and remote command polling for Windows & Ubuntu nodes
          </p>
        </div>

        <div className="flex items-center gap-2">
          {offlineCount > 0 && (
            <button
              type="button"
              onClick={requestPruneOffline}
              disabled={isDeletingEndpoints}
              title="Remove inactive or old simulation test endpoints"
              className="px-3 py-1.5 rounded-lg bg-rose-950/60 hover:bg-rose-900/80 disabled:opacity-50 text-xs font-mono text-rose-300 border border-rose-800/80 flex items-center gap-1.5 transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400 active:scale-[0.98]"
            >
              <Trash2 className="w-3.5 h-3.5 text-rose-400" />
              <span>Prune Inactive ({offlineCount})</span>
            </button>
          )}

          <button
            ref={refreshFleetBtnRef}
            type="button"
            onClick={() => loadEndpoints(false)}
            disabled={isLoading}
            aria-label="Refresh endpoint fleet"
            className="px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-xs font-mono text-slate-200 border border-slate-600 flex items-center gap-1.5 transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400 active:scale-[0.98]"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${isLoading ? 'animate-spin motion-reduce:animate-none text-cyan-400' : ''}`} />
            <span>Refresh Fleet</span>
          </button>
        </div>
      </div>

      {/* Architecture Scope Overview */}
      <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
        <div className="p-4 rounded-xl bg-slate-900/60 border border-slate-800 flex items-start gap-3">
          <Monitor className="w-6 h-6 text-blue-400 shrink-0 mt-1" />
          <div className="text-xs space-y-1">
            <span className="font-semibold text-white">Windows Employee Endpoint (windows-telemetry)</span>
            <p className="text-slate-400 leading-relaxed">
              Active Security Event Log monitor with local detection, durable SQLite outbox, and 15s heartbeat beacon.
            </p>
          </div>
        </div>

        <div className="p-4 rounded-xl bg-slate-900/60 border border-slate-800 flex items-start gap-3">
          <Terminal className="w-6 h-6 text-orange-400 shrink-0 mt-1" />
          <div className="text-xs space-y-1">
            <span className="font-semibold text-white">Ubuntu Employee Endpoint (ubuntu-telemetry)</span>
            <p className="text-slate-400 leading-relaxed">
              Monitors /var/log/auth.log for SSH attacks with durable SQLite delivery and remote command execution support.
            </p>
          </div>
        </div>
      </div>

      {isLoading && endpoints.length === 0 ? (
        <LoadingSkeleton count={3} type="table" />
      ) : error ? (
        <ErrorState
          error={error}
          onRetry={() => loadEndpoints(false)}
          onOpenSettings={onOpenSettings}
          title="Endpoint Query Error"
        />
      ) : endpoints.length === 0 ? (
        <EmptyState
          title="No Endpoints Registered"
          description="Start windows-telemetry or ubuntu-telemetry agent to begin receiving heartbeats."
          icon={Radio}
        />
      ) : (
        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-5">
          {endpoints.map((ep) => {
            const isRegistered = ep.isRegistered !== false;
            const isOnline = isRegistered && ep.status === 'ONLINE';
            return (
              <div
                key={ep.agent_id}
                className={`p-5 rounded-xl bg-soc-card border ${isOnline ? 'border-emerald-900/60' : 'border-soc-border'} flex flex-col justify-between space-y-4 hover:border-slate-600 transition-colors`}
              >
                <div>
                  <div className="flex items-center justify-between pb-3 border-b border-slate-800">
                    <OsBadge os={ep.os} />
                    <span className={`flex items-center gap-1.5 text-[10px] font-mono px-2 py-0.5 rounded border ${isOnline
                      ? 'text-emerald-400 bg-emerald-950/60 border-emerald-800/40'
                      : !isRegistered
                        ? 'text-amber-300 bg-amber-950/50 border-amber-800/50'
                        : 'text-slate-300 bg-slate-900/60 border-slate-700/40'
                      }`}>
                      <span className={`w-1.5 h-1.5 rounded-full ${isOnline ? 'bg-emerald-400' : !isRegistered ? 'bg-amber-400' : 'bg-slate-400'}`}></span>
                      {isOnline ? 'ONLINE' : !isRegistered ? 'UNREGISTERED' : 'OFFLINE'}
                    </span>
                  </div>

                  <div className="mt-3 space-y-1">
                    <span className="text-[10px] font-mono text-slate-400 uppercase block">AGENT ID</span>
                    <p className="text-xs font-mono font-bold text-cyan-300 truncate" title={ep.agent_id}>
                      {ep.agent_id}
                    </p>
                    <div className="flex items-center justify-between text-xs text-slate-300">
                      <span>{ep.hostname}</span>
                      {ep.ip_address && (
                        <span className="font-mono text-[11px] text-slate-400">{ep.ip_address}</span>
                      )}
                    </div>
                  </div>

                  <div className="mt-4 pt-3 border-t border-slate-800/60 space-y-2 text-xs font-mono tabular-nums">
                    <div className="flex justify-between text-slate-400">
                      <span>Security Events:</span>
                      <span className="text-white font-bold">{ep.event_count}</span>
                    </div>
                    <div className="flex justify-between text-slate-400 text-[11px]">
                      <span>Last Heartbeat:</span>
                      <span className="text-slate-300">
                        {ep.last_heartbeat ? formatSafeTime(ep.last_heartbeat) : 'N/A'}
                      </span>
                    </div>
                    {ep.agent_version && (
                      <div className="flex justify-between text-slate-400 text-[11px]">
                        <span>Agent Version:</span>
                        <span className="text-slate-300">v{ep.agent_version}</span>
                      </div>
                    )}
                  </div>
                </div>

                {/* Capabilities */}
                {ep.capabilities && ep.capabilities.length > 0 && (
                  <div className="pt-2 border-t border-slate-800/40">
                    <span className="text-[10px] font-mono text-slate-400 uppercase block mb-1">Capabilities:</span>
                    <div className="flex flex-wrap gap-1">
                      {ep.capabilities.map((cap, i) => (
                        <span key={i} className="text-[10px] font-mono bg-slate-900 text-slate-300 px-1.5 py-0.5 rounded border border-slate-800">
                          {cap}
                        </span>
                      ))}
                    </div>
                  </div>
                )}

                {/* Remote Management Action Buttons */}
                <div className="pt-3 border-t border-slate-800 space-y-2">
                  {isRegistered ? (
                    <div className="flex flex-wrap items-center justify-between gap-1.5">
                      <div className="flex items-center gap-1">
                        <button
                          type="button"
                          onClick={() => handleSendCommand(ep.agent_id, 'PING')}
                          title="Send PING to verify latency"
                          className="px-2 py-1 bg-slate-800 hover:bg-cyan-900/60 hover:text-cyan-300 text-[11px] font-mono text-slate-300 rounded border border-slate-700 flex items-center gap-1 transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400"
                        >
                          <Zap className="w-3 h-3 text-cyan-400" />
                          Ping
                        </button>
                        <button
                          type="button"
                          onClick={() => handleSendCommand(ep.agent_id, 'GET_HEALTH')}
                          title="Query remote host resource health"
                          className="px-2 py-1 bg-slate-800 hover:bg-emerald-900/60 hover:text-emerald-300 text-[11px] font-mono text-slate-300 rounded border border-slate-700 flex items-center gap-1 transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400"
                        >
                          <Activity className="w-3 h-3 text-emerald-400" />
                          Health
                        </button>
                        <button
                          type="button"
                          onClick={() => handleSendCommand(ep.agent_id, 'GET_STATUS')}
                          title="Fetch agent runtime status"
                          className="px-2 py-1 bg-slate-800 hover:bg-purple-900/60 hover:text-purple-300 text-[11px] font-mono text-slate-300 rounded border border-slate-700 flex items-center gap-1 transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400"
                        >
                          <ShieldCheck className="w-3 h-3 text-purple-400" />
                          Status
                        </button>
                      </div>

                      <div className="flex items-center gap-1">
                        <button
                          type="button"
                          onClick={() => openCommandAuditModal(ep.agent_id)}
                          title="View command audit trail"
                          className="px-2 py-1 hover:bg-slate-800 text-slate-300 hover:text-white rounded transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400 text-xs font-mono"
                        >
                          History
                        </button>
                        {!isOnline && (
                          <button
                            type="button"
                            onClick={() => requestDeleteEndpoint(ep)}
                            disabled={isDeletingEndpoints}
                            aria-label={`Delete inactive endpoint ${ep.agent_id}`}
                            title="Delete inactive test endpoint"
                            className="p-1.5 hover:bg-rose-950/60 disabled:opacity-50 text-slate-400 hover:text-rose-400 rounded transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400"
                          >
                            <Trash2 className="w-3.5 h-3.5" />
                          </button>
                        )}
                      </div>
                    </div>
                  ) : (
                    <div className="p-2 rounded bg-slate-900/60 border border-slate-800 text-[11px] font-mono text-amber-300">
                      Inferred from incident evidence only (not heartbeat-registered). Diagnostics, epoch resolution, and deletion require an active registry entry.
                    </div>
                  )}

                  {/* Read-only diagnostics + Epoch / Governance Navigation */}
                  <div className="flex items-center gap-2">
                    {onNavigate && (
                      <button
                        type="button"
                        onClick={() => onNavigate('governance')}
                        className="flex-1 py-1.5 px-3 rounded-lg bg-amber-950/50 hover:bg-amber-900/60 border border-amber-800/60 text-amber-200 font-mono text-xs font-semibold flex items-center justify-center gap-1.5 transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400 active:scale-[0.98]"
                        title="Direct manual containment dispatch is disabled (HTTP 403); approve mitigations in Trust & Governance"
                      >
                        <Scale className="w-3.5 h-3.5 text-amber-400" />
                        <span>Governed Mitigation</span>
                      </button>
                    )}
                    {isRegistered && (
                      <button
                        type="button"
                        onClick={() => openGapModal(ep)}
                        className="py-1.5 px-2.5 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-slate-300 font-mono text-[11px] flex items-center gap-1 transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400"
                        title="Resolve frozen channel epoch gap (requires Admin Token)"
                      >
                        <Layers className="w-3.5 h-3.5 text-cyan-400" />
                        <span>Epoch</span>
                      </button>
                    )}
                  </div>
                </div>
              </div>
            );
          })}
        </div>
      )}

      {/* Remote Command Audit Modal / Drawer */}
      {activeModalAgent && (
        <div
          role="dialog"
          aria-modal="true"
          aria-labelledby="cmd-history-dialog-title"
          className="fixed inset-0 bg-black/70 backdrop-blur-sm z-50 flex items-center justify-center p-4"
        >
          <div
            ref={historyDialogRef}
            tabIndex={-1}
            className="bg-slate-900 border border-slate-700 rounded-xl w-full max-w-2xl max-h-[85vh] flex flex-col shadow-2xl focus:outline-none"
          >
            <div className="p-4 border-b border-slate-800 flex items-center justify-between">
              <div>
                <h3 id="cmd-history-dialog-title" className="text-sm font-bold text-white flex items-center gap-2">
                  <Terminal className="w-4 h-4 text-cyan-400" />
                  Remote Command History — <span className="font-mono text-cyan-300">{activeModalAgent}</span>
                </h3>
                <p className="text-xs text-slate-400">Dispatched instructions and executed agent responses</p>
              </div>
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  aria-label="Refresh remote command history"
                  onClick={() => fetchCommandHistory(activeModalAgent)}
                  className="p-1 text-slate-400 hover:text-white rounded focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400"
                  title="Refresh"
                >
                  <RefreshCw className={`w-4 h-4 ${isLoadingCommands ? 'animate-spin motion-reduce:animate-none' : ''}`} />
                </button>
                <button
                  ref={historyCloseBtnRef}
                  type="button"
                  aria-label="Close remote command history"
                  onClick={() => setActiveModalAgent(null)}
                  className="px-2.5 py-1 text-xs text-slate-300 hover:text-white bg-slate-800 rounded focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400"
                >
                  Close
                </button>
              </div>
            </div>

            <div className="p-4 overflow-y-auto space-y-3 flex-1 text-xs font-mono">
              {isLoadingCommands ? (
                <div className="text-center py-6 text-slate-400">Loading command execution audit...</div>
              ) : commandHistory.length === 0 ? (
                <div className="text-center py-6 text-slate-400">No commands dispatched yet. Use Ping, Health, or Status buttons to dispatch.</div>
              ) : (
                commandHistory.map((cmd) => (
                  <div key={cmd.command_id} className="p-3 rounded-lg bg-slate-950 border border-slate-800 space-y-2">
                    <div className="flex items-center justify-between">
                      <div className="flex items-center gap-2">
                        <span className="font-bold text-white uppercase px-1.5 py-0.5 rounded bg-slate-800">
                          {cmd.command_type}
                        </span>
                        <span className="text-[11px] text-slate-400">{cmd.command_id.slice(0, 8)}...</span>
                      </div>
                      <span className={`px-2 py-0.5 rounded text-[10px] ${cmd.status === 'EXECUTED'
                        ? 'bg-emerald-950 text-emerald-300 border border-emerald-800'
                        : cmd.status === 'SENT'
                          ? 'bg-blue-950 text-blue-300 border border-blue-800'
                          : cmd.status === 'FAILED'
                            ? 'bg-rose-950 text-rose-300 border border-rose-800'
                            : 'bg-amber-950 text-amber-300 border border-amber-800'
                        }`}>
                        {cmd.status}
                      </span>
                    </div>

                    <div className="text-[11px] text-slate-400 font-mono tabular-nums flex items-center justify-between">
                      <span>Created: {formatSafeTime(cmd.created_at)}</span>
                      <span>Updated: {formatSafeTime(cmd.updated_at)}</span>
                    </div>

                    {cmd.result && (
                      <div className="mt-2 p-2 rounded bg-slate-900 border border-slate-800/80 text-[11px] text-slate-200">
                        <span className="text-slate-400 block text-[10px] mb-1">EXECUTION RESULT:</span>
                        <pre className="overflow-x-auto text-[11px] text-emerald-300">
                          {JSON.stringify(cmd.result, null, 2)}
                        </pre>
                      </div>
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
        <div
          role="dialog"
          aria-modal="true"
          aria-labelledby="epoch-gap-dialog-title"
          className="fixed inset-0 bg-black/80 backdrop-blur-md z-50 flex items-center justify-center p-4"
        >
          <div
            ref={gapDialogRef}
            tabIndex={-1}
            className="bg-slate-900 border border-slate-700 rounded-xl w-full max-w-md shadow-2xl overflow-hidden focus:outline-none"
          >
            <div className="p-4 border-b border-slate-800 bg-slate-950/80 flex items-center justify-between">
              <div className="flex items-center gap-2.5">
                <Layers className="w-5 h-5 text-cyan-400" />
                <div>
                  <h3 id="epoch-gap-dialog-title" className="text-sm font-bold text-white">Resolve Channel Epoch Gap</h3>
                  <p className="text-[11px] text-slate-400 font-mono truncate max-w-[260px]">
                    {gapModalAgent.hostname} ({gapModalAgent.agent_id})
                  </p>
                </div>
              </div>
              <button
                ref={gapCloseBtnRef}
                type="button"
                aria-label="Close epoch resolution modal"
                onClick={() => setGapModalAgent(null)}
                className="text-slate-400 hover:text-white p-1 rounded"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            <form onSubmit={handleResolveGap} className="p-5 space-y-4 text-xs font-mono">
              <div>
                <label htmlFor="epoch-channel-input" className="block text-slate-300 mb-1 text-[11px]">Channel Name *</label>
                <input
                  id="epoch-channel-input"
                  name="channel"
                  type="text"
                  required
                  value={gapForm.channel}
                  onChange={(e) => setGapForm({ ...gapForm, channel: e.target.value })}
                  placeholder="Security or auth.log"
                  className="w-full px-3 py-2 bg-slate-950 border border-slate-700 rounded text-white focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400"
                />
              </div>
              <div>
                <label htmlFor="epoch-target-input" className="block text-slate-300 mb-1 text-[11px]">Target Epoch (positive int) *</label>
                <input
                  id="epoch-target-input"
                  name="targetEpoch"
                  type="number"
                  min="1"
                  required
                  value={gapForm.targetEpoch}
                  onChange={(e) => setGapForm({ ...gapForm, targetEpoch: e.target.value })}
                  className="w-full px-3 py-2 bg-slate-950 border border-slate-700 rounded text-white focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400"
                />
              </div>
              <div>
                <label htmlFor="epoch-reason-input" className="block text-slate-300 mb-1 text-[11px]">Resolution Reason *</label>
                <input
                  id="epoch-reason-input"
                  name="reason"
                  type="text"
                  required
                  value={gapForm.reason}
                  onChange={(e) => setGapForm({ ...gapForm, reason: e.target.value })}
                  className="w-full px-3 py-2 bg-slate-950 border border-slate-700 rounded text-white focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400"
                />
              </div>
              <p className="text-[11px] text-slate-400">
                Requires distinct <span className="text-cyan-300">Admin Token</span> configured in Settings. Preserves audit trail cleanly.
              </p>
              <div className="pt-2 flex items-center justify-end gap-2 border-t border-slate-800">
                <button
                  type="button"
                  onClick={() => setGapModalAgent(null)}
                  className="px-3 py-1.5 bg-slate-800 hover:bg-slate-700 text-slate-300 rounded transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  disabled={isResolvingGap}
                  className="px-4 py-1.5 bg-cyan-600 hover:bg-cyan-500 disabled:opacity-50 text-white font-bold rounded transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400"
                >
                  {isResolvingGap ? 'Resolving...' : 'Resolve Epoch Gap'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* Destructive Endpoint Deletion Confirmation Modal */}
      {deleteConfirm && (
        <div
          role="dialog"
          aria-modal="true"
          aria-labelledby="delete-endpoints-dialog-title"
          className="fixed inset-0 bg-black/80 backdrop-blur-md z-50 flex items-center justify-center p-4"
        >
          <div
            ref={deleteDialogRef}
            tabIndex={-1}
            className="bg-slate-900 border border-rose-800/70 rounded-xl w-full max-w-lg shadow-2xl overflow-hidden focus:outline-none"
          >
            <div className="p-4 border-b border-slate-800 bg-rose-950/20 flex items-center justify-between">
              <div className="flex items-center gap-2.5">
                <AlertTriangle className="w-5 h-5 text-rose-400 shrink-0" />
                <div>
                  <h3 id="delete-endpoints-dialog-title" className="text-sm font-bold text-white">
                    {deleteConfirm.mode === 'prune'
                      ? `Confirm Pruning ${deleteConfirm.targets.length} Inactive Endpoint(s)`
                      : 'Confirm Endpoint Deletion'}
                  </h3>
                  <p className="text-[11px] text-rose-200/80 font-mono">
                    Irreversible registry &amp; command audit removal
                  </p>
                </div>
              </div>
              <button
                type="button"
                aria-label="Cancel endpoint deletion"
                disabled={isDeletingEndpoints}
                onClick={() => setDeleteConfirm(null)}
                className="text-slate-400 hover:text-white p-1 rounded disabled:opacity-40"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            <div className="p-5 space-y-4 text-xs">
              <div className="p-3 rounded-lg bg-rose-950/30 border border-rose-800/50 text-rose-200 leading-relaxed">
                <span className="font-semibold text-rose-300 block mb-1">
                  Audit Impact Warning:
                </span>
                Deleting {deleteConfirm.targets.length} endpoint registration(s) will also permanently delete all associated endpoint command audit records (<span className="font-mono">endpoint_commands</span>) for those agent IDs.
              </div>

              <div className="space-y-1.5">
                <span className="text-[11px] font-mono uppercase text-slate-400 block">
                  Affected Target(s) ({deleteConfirm.targets.length}):
                </span>
                <div className="max-h-44 overflow-y-auto space-y-1.5 pr-1">
                  {deleteConfirm.targets.map((ep) => (
                    <div
                      key={ep.agent_id}
                      className="p-2.5 rounded-lg bg-slate-950 border border-slate-800 flex items-center justify-between gap-2 font-mono"
                    >
                      <div className="min-w-0">
                        <span className="text-white font-semibold block truncate">
                          {ep.hostname || 'unknown-host'}
                        </span>
                        <span className="text-[11px] text-cyan-300 block truncate" title={ep.agent_id}>
                          {ep.agent_id}
                        </span>
                      </div>
                      <span className="text-[10px] px-2 py-0.5 rounded bg-slate-900 border border-slate-700 text-slate-300 shrink-0">
                        {ep.status || 'OFFLINE'}
                      </span>
                    </div>
                  ))}
                </div>
              </div>

              <div className="pt-2 flex items-center justify-end gap-2 border-t border-slate-800">
                <button
                  ref={deleteCancelBtnRef}
                  type="button"
                  disabled={isDeletingEndpoints}
                  onClick={() => setDeleteConfirm(null)}
                  className="px-3 py-1.5 bg-slate-800 hover:bg-slate-700 disabled:opacity-50 text-slate-200 rounded-lg font-mono focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400 transition"
                >
                  Cancel
                </button>
                <button
                  type="button"
                  disabled={isDeletingEndpoints}
                  onClick={handleConfirmDeleteEndpoints}
                  className="px-4 py-1.5 bg-rose-600 hover:bg-rose-500 disabled:opacity-50 text-white font-mono font-bold rounded-lg flex items-center gap-1.5 transition"
                >
                  <Trash2 className="w-3.5 h-3.5" />
                  <span>
                    {isDeletingEndpoints
                      ? 'Deleting...'
                      : `Confirm Delete (${deleteConfirm.targets.length})`}
                  </span>
                </button>
              </div>
            </div>
          </div>
        </div>
      )}

      {/* Architecture Notice */}
      <div className="p-4 rounded-xl bg-slate-900/40 border border-slate-800/80 text-xs text-slate-400 flex items-start gap-3">
        <Info className="w-4 h-4 text-slate-400 shrink-0 mt-0.5" />
        <div>
          <span className="font-semibold text-slate-300">Telemetry Devices Manager Active:</span>{' '}
          Endpoints register via periodic 15-second heartbeats (<span className="font-mono text-slate-300">/api/v1/endpoints/heartbeat</span>)
          and poll pending remote diagnostics commands (PING, GET_HEALTH, GET_STATUS). High-impact response actions remain strictly governed by the Trust-Governed Multi-Agent layer.
        </div>
      </div>
    </div>
  );
}
