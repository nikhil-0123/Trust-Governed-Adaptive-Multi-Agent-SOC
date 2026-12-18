import React from 'react';
import { AlertCircle, RefreshCw, KeyRound, WifiOff, ShieldOff } from 'lucide-react';

export function ErrorState({ error, onRetry, onOpenSettings, title = 'Data Acquisition Error' }) {
  const errStr = String(error || '');
  const lower = errStr.toLowerCase();
  const isUnauthorized = lower.includes('unauthorized') || errStr.includes('401') || lower.includes('authentication required');
  const isForbidden = lower.includes('forbidden') || errStr.includes('403');
  const isNetwork = lower.includes('cannot connect') || lower.includes('network') || lower.includes('timed out');

  const heading = isUnauthorized
    ? 'Authentication Required'
    : isForbidden
      ? 'Authorization Denied'
      : isNetwork
        ? 'Backend Disconnected'
        : title;

  return (
    <div role="alert" className="rounded-xl border border-rose-800/50 bg-rose-950/20 p-6 text-center my-4">
      <div className="w-12 h-12 mx-auto mb-3 rounded-full bg-rose-500/10 border border-rose-500/30 flex items-center justify-center text-rose-400">
        {isNetwork ? (
          <WifiOff className="w-6 h-6" aria-hidden="true" />
        ) : isUnauthorized ? (
          <KeyRound className="w-6 h-6" aria-hidden="true" />
        ) : isForbidden ? (
          <ShieldOff className="w-6 h-6" aria-hidden="true" />
        ) : (
          <AlertCircle className="w-6 h-6" aria-hidden="true" />
        )}
      </div>
      <h3 className="text-base font-semibold text-soc-textMain">{heading}</h3>
      <p className="mt-3 text-xs text-soc-textSecondary max-w-lg mx-auto font-mono bg-soc-panel p-3 rounded border border-rose-900/40 text-left break-words">
        {errStr || 'An unexpected error occurred while communicating with the central SOC backend.'}
      </p>

      <div className="mt-5 flex flex-wrap items-center justify-center gap-3">
        {onRetry && (
          <button
            type="button"
            onClick={onRetry}
            className="inline-flex items-center gap-2 px-4 py-2 rounded-lg bg-soc-panel hover:bg-soc-border text-sm font-medium text-soc-textMain border border-soc-border transition-colors duration-150 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400 active:scale-[0.98]"
          >
            <RefreshCw className="w-4 h-4" aria-hidden="true" />
            Retry Query
          </button>
        )}
        {(isUnauthorized || isNetwork) && onOpenSettings && (
          <button
            type="button"
            onClick={onOpenSettings}
            className="inline-flex items-center gap-2 px-4 py-2 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-sm font-medium text-white transition-colors duration-150 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400 active:scale-[0.98]"
          >
            <KeyRound className="w-4 h-4" aria-hidden="true" />
            {isUnauthorized ? 'Configure Bearer Token' : 'Backend Settings'}
          </button>
        )}
      </div>
    </div>
  );
}
