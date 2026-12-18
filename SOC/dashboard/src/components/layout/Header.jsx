import React, { useState, useEffect } from 'react';
import { Shield, Settings, RefreshCw, Clock, BrainCircuit, Sun, Moon, KeyRound } from 'lucide-react';
import { getApiConfig } from '../../api/client';
import { formatUtcTimestamp } from '../../utils/timestamps';

function UtcClock() {
  const [currentTime, setCurrentTime] = useState(() => formatUtcTimestamp(new Date()));

  useEffect(() => {
    const timer = setInterval(() => {
      if (typeof document !== 'undefined' && document.hidden) return;
      setCurrentTime(formatUtcTimestamp(new Date()));
    }, 1000);
    return () => clearInterval(timer);
  }, []);

  return (
    <div className="hidden xl:flex items-center gap-1.5 text-xs text-soc-textMuted font-mono tabular-nums bg-soc-panel px-2.5 py-1 rounded-md border border-soc-border">
      <Clock className="w-3.5 h-3.5 text-soc-textMuted" aria-hidden="true" />
      <span>{currentTime}</span>
    </div>
  );
}

export function Header({
  backendConnected,
  syncStatus = 'checking',
  lastSuccessfulSyncAt = null,
  reasoningHealth,
  theme = 'dark',
  onToggleTheme,
  onRefresh,
  isRefreshing,
  onOpenSettings,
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
      label: 'ONLINE',
      pill: 'bg-emerald-500/15 text-emerald-700 dark:text-emerald-300 border-emerald-500/40 hover:bg-emerald-500/25',
      dot: 'bg-emerald-500 dark:bg-emerald-400',
    },
    stale: {
      label: 'STALE CACHE',
      pill: 'bg-amber-500/15 text-amber-800 dark:text-amber-300 border-amber-500/40 hover:bg-amber-500/25',
      dot: 'bg-amber-500 dark:bg-amber-400',
    },
    disconnected: {
      label: 'DISCONNECTED',
      pill: 'bg-rose-500/15 text-rose-700 dark:text-rose-300 border-rose-500/40 hover:bg-rose-500/25',
      dot: 'bg-rose-600 dark:bg-rose-500',
    },
    failed: {
      label: config.hasOperatorToken ? 'OFFLINE' : 'AUTH REQUIRED',
      pill: 'bg-rose-500/15 text-rose-700 dark:text-rose-300 border-rose-500/40 hover:bg-rose-500/25',
      dot: 'bg-rose-600 dark:bg-rose-500',
    },
    checking: {
      label: 'CHECKING',
      pill: 'bg-soc-panel text-soc-textMuted border-soc-border',
      dot: 'bg-slate-400',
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
    ? formatUtcTimestamp(lastSuccessfulSyncAt)
    : 'Not yet synchronized';

  const roleLabel = config.hasAdminToken && config.hasOperatorToken
    ? 'Op + Admin'
    : config.hasOperatorToken
      ? 'Operator'
      : 'No Token';

  return (
    <header className="border-b border-soc-border bg-soc-surface sticky top-0 z-40">
      <div className="px-4 sm:px-6">
        <div className="flex items-center justify-between h-14 sm:h-16 gap-3">
          {/* Logo and title */}
          <div className="flex items-center gap-3 min-w-0">
            <div className="w-9 h-9 rounded-lg bg-cyan-500/10 border border-cyan-500/30 flex items-center justify-center shrink-0">
              <Shield className="w-5 h-5 text-cyan-400" aria-hidden="true" />
            </div>
            <div className="min-w-0">
              <div className="flex items-center gap-2">
                <span className="font-mono text-sm sm:text-base font-bold tracking-wider text-soc-textMain">TGAM-SOC</span>
                <span className="text-[10px] uppercase font-mono px-1.5 py-0.5 rounded bg-cyan-950/80 text-cyan-300 border border-cyan-800/60">
                  Console v2.0
                </span>
              </div>
              <p className="text-xs text-soc-textMuted hidden md:block truncate">
                Trust-Governed Adaptive Multi-Agent SOC for IT Cyber Defense
              </p>
            </div>
          </div>

          {/* Right Status Actions */}
          <div className="flex items-center gap-2 shrink-0">
            <UtcClock />

            {backendConnected && (
              <div
                className={`hidden md:flex items-center gap-1.5 px-2.5 py-1 rounded-full text-xs font-mono border ${
                  aiStatusReady
                    ? 'bg-purple-950/40 text-purple-300 border-purple-800/60'
                    : 'bg-amber-950/40 text-amber-300 border-amber-800/60'
                }`}
                title={aiTitle}
              >
                <BrainCircuit className={`w-3.5 h-3.5 ${aiStatusReady ? 'text-purple-400' : 'text-amber-400'}`} aria-hidden="true" />
                <span>{aiLabel}</span>
              </div>
            )}

            <button
              type="button"
              onClick={onOpenSettings}
              aria-label={`Authentication status: ${roleLabel}. Open settings`}
              title="Credential role (SHARED_TOKEN_PRINCIPAL)"
              className="hidden sm:inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full text-xs font-mono border bg-soc-panel text-soc-textSecondary border-soc-border hover:border-cyan-500/40 transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400"
            >
              <KeyRound className="w-3 h-3 text-cyan-400" aria-hidden="true" />
              <span>{roleLabel}</span>
            </button>

            <button
              type="button"
              onClick={onOpenSettings}
              aria-label={`SOC Backend connection settings (${currentStatus.label})`}
              className={`flex items-center gap-2 px-2.5 sm:px-3 py-1 rounded-full text-xs font-mono border transition-colors duration-150 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400 ${currentStatus.pill}`}
              title={`SOC Backend: ${config.baseUrl} | Last sync: ${lastSyncLabel}`}
            >
              <span className={`w-2 h-2 rounded-full ${currentStatus.dot}`} aria-hidden="true" />
              <span>{currentStatus.label}</span>
            </button>

            {onToggleTheme && (
              <button
                type="button"
                onClick={onToggleTheme}
                aria-label={theme === 'dark' ? 'Switch to light theme' : 'Switch to dark theme'}
                title={theme === 'dark' ? 'Switch to light theme' : 'Switch to dark theme'}
                className="p-2 rounded-lg bg-soc-panel hover:bg-soc-border text-soc-textSecondary hover:text-soc-textMain border border-soc-border transition-colors duration-150 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400"
              >
                {theme === 'dark' ? <Sun className="w-4 h-4" /> : <Moon className="w-4 h-4" />}
              </button>
            )}

            <button
              type="button"
              onClick={onRefresh}
              disabled={isRefreshing}
              aria-label="Refresh SOC data"
              className="p-2 rounded-lg bg-soc-panel hover:bg-soc-border text-soc-textSecondary hover:text-soc-textMain border border-soc-border transition-colors duration-150 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400 disabled:opacity-50"
              title="Refresh SOC data"
            >
              <RefreshCw className={`w-4 h-4 ${isRefreshing ? 'animate-spin motion-reduce:animate-none text-cyan-400' : ''}`} />
            </button>

            <button
              type="button"
              onClick={onOpenSettings}
              aria-label="Open API and authentication settings"
              className="p-2 rounded-lg bg-soc-panel hover:bg-soc-border text-soc-textSecondary hover:text-soc-textMain border border-soc-border transition-colors duration-150 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400"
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
