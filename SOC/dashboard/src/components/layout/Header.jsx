import React, { useState, useEffect } from 'react';
import { Shield, Settings, RefreshCw, Clock, BrainCircuit } from 'lucide-react';
import { getApiConfig } from '../../api/client';

function UtcClock() {
  const [currentTime, setCurrentTime] = useState(() => new Date().toUTCString());

  useEffect(() => {
    const timer = setInterval(() => {
      if (typeof document !== 'undefined' && document.hidden) return;
      setCurrentTime(new Date().toUTCString());
    }, 1000);
    return () => clearInterval(timer);
  }, []);

  return (
    <div className="hidden lg:flex items-center gap-1.5 text-xs text-slate-400 font-mono tabular-nums bg-slate-900/60 px-2.5 py-1 rounded-md border border-slate-800">
      <Clock className="w-3.5 h-3.5 text-slate-400" />
      <span>{currentTime}</span>
    </div>
  );
}

export function Header({
  backendConnected,
  syncStatus = 'checking',
  lastSuccessfulSyncAt = null,
  reasoningHealth,
  onRefresh,
  isRefreshing,
  onOpenSettings
}) {
  const config = getApiConfig();

  const ollamaReachable = reasoningHealth?.ollama_health?.reachable === true;
  const requestedModelPresent = reasoningHealth?.ollama_health?.requested_model_present === true;
  const preferredModel = reasoningHealth?.preferred_model || 'qwen3:4b';
  const configuredProvider = reasoningHealth?.configured_provider || 'unknown';
  const aiStatusReady = configuredProvider === 'ollama' && ollamaReachable && requestedModelPresent;
  const aiLabel = !reasoningHealth
    ? 'AI: UNKNOWN'
    : aiStatusReady
      ? `AI: ${preferredModel}`
      : configuredProvider === 'mock'
        ? 'AI: Mock'
        : 'AI: Degraded';
  const aiTitle = reasoningHealth
    ? `LangGraph ${reasoningHealth.graph_version || 'v1'} | Provider: ${configuredProvider} | Model: ${preferredModel} | Detail: ${reasoningHealth.ollama_health?.detail || 'n/a'}`
    : 'Reasoning engine health unavailable';

  const statusPresentation = {
    fresh: {
      label: 'ONLINE (FRESH)',
      pill: 'bg-emerald-950/40 text-emerald-300 border-emerald-800/60 hover:bg-emerald-900/30',
      dot: 'bg-emerald-400',
    },
    stale: {
      label: 'STALE CACHE',
      pill: 'bg-amber-950/40 text-amber-300 border-amber-700/60 hover:bg-amber-900/30',
      dot: 'bg-amber-400',
    },
    disconnected: {
      label: 'DISCONNECTED (STALE)',
      pill: 'bg-rose-950/40 text-rose-300 border-rose-800/60 hover:bg-rose-900/30',
      dot: 'bg-rose-500',
    },
    failed: {
      label: 'OFFLINE (FAILED)',
      pill: 'bg-rose-950/40 text-rose-300 border-rose-800/60 hover:bg-rose-900/30',
      dot: 'bg-rose-500',
    },
    checking: {
      label: 'CHECKING',
      pill: 'bg-slate-900 text-slate-400 border-slate-700',
      dot: 'bg-slate-500',
    },
  };
  const currentStatus =
    statusPresentation[syncStatus] ||
    (backendConnected === true
      ? statusPresentation.fresh
      : backendConnected === false
        ? statusPresentation.failed
        : statusPresentation.checking);
  const lastSyncLabel = lastSuccessfulSyncAt
    ? new Date(lastSuccessfulSyncAt).toUTCString()
    : 'Not yet synchronized';

  return (
    <header className="border-b border-soc-border bg-soc-surface/90 backdrop-blur sticky top-0 z-40">
      <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8">
        <div className="flex items-center justify-between h-16">
          {/* Logo and title */}
          <div className="flex items-center gap-3 min-w-0">
            <div className="w-9 h-9 sm:w-10 sm:h-10 rounded-lg bg-cyan-500/10 border border-cyan-500/30 flex items-center justify-center shrink-0">
              <Shield className="w-5 h-5 sm:w-6 sm:h-6 text-cyan-400" />
            </div>
            <div className="min-w-0">
              <div className="flex items-center gap-2">
                <span className="font-mono text-base font-bold tracking-wider text-white">TGAM-SOC</span>
                <span className="text-[10px] uppercase font-mono px-1.5 py-0.5 rounded bg-cyan-950/80 text-cyan-300 border border-cyan-800/60">
                  Console v1.0
                </span>
              </div>
              <p className="text-xs text-soc-textMuted hidden sm:block truncate">
                Trust-Governed Adaptive Multi-Agent SOC for IT Cyber Defense
              </p>
            </div>
          </div>

          {/* Right Status Actions */}
          <div className="flex items-center gap-2 sm:gap-2.5 shrink-0">
            {/* Live Clock */}
            <UtcClock />

            {/* LangGraph + Ollama Health Indicator */}
            {backendConnected && (
              <div
                className={`hidden md:flex items-center gap-1.5 px-2.5 py-1 rounded-full text-xs font-mono border ${
                  aiStatusReady
                    ? 'bg-purple-950/40 text-purple-300 border-purple-800/60'
                    : 'bg-amber-950/40 text-amber-300 border-amber-800/60'
                }`}
                title={aiTitle}
              >
                <BrainCircuit className={`w-3.5 h-3.5 ${aiStatusReady ? 'text-purple-400' : 'text-amber-400'}`} />
                <span>{aiLabel}</span>
              </div>
            )}

            {/* Backend Link Indicator */}
            <button
              type="button"
              onClick={onOpenSettings}
              aria-label={`SOC Backend connection settings (${currentStatus.label})`}
              className={`flex items-center gap-2 px-3 py-1 rounded-full text-xs font-mono border transition-colors duration-150 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400 active:scale-[0.98] ${currentStatus.pill}`}
              title={`SOC Backend: ${config.baseUrl} | Last sync: ${lastSyncLabel}`}
            >
              <span className={`w-2 h-2 rounded-full ${currentStatus.dot}`} />
              <span className="hidden md:inline">Backend:</span>
              <span>{currentStatus.label}</span>
            </button>

            {/* Manual Refresh */}
            <button
              type="button"
              onClick={onRefresh}
              disabled={isRefreshing}
              aria-label="Refresh SOC data"
              className="p-2 rounded-lg bg-soc-panel hover:bg-slate-700 text-slate-300 hover:text-white border border-slate-700 transition-[background-color,color,transform] duration-150 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400 active:scale-[0.98] disabled:opacity-50"
              title="Refresh SOC data"
            >
              <RefreshCw className={`w-4 h-4 ${isRefreshing ? 'animate-spin motion-reduce:animate-none text-cyan-400' : ''}`} />
            </button>

            {/* Config modal button */}
            <button
              type="button"
              onClick={onOpenSettings}
              aria-label="Open API and authentication settings"
              className="p-2 rounded-lg bg-soc-panel hover:bg-slate-700 text-slate-300 hover:text-white border border-slate-700 transition-[background-color,color,transform] duration-150 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400 active:scale-[0.98]"
              title="API & Auth Settings"
            >
              <Settings className="w-4 h-4" />
            </button>
          </div>
        </div>
      </div>
    </header>
  );
}
