import React from 'react';
import { AlertTriangle, RefreshCw } from 'lucide-react';

export function DegradedState({
  title = 'Degraded Visibility',
  detail,
  onRetry = null,
}) {
  return (
    <div
      role="status"
      className="rounded-xl border border-amber-700/50 bg-amber-950/20 p-4 flex flex-col sm:flex-row sm:items-center justify-between gap-3"
    >
      <div className="flex items-start gap-2.5">
        <AlertTriangle className="w-4 h-4 text-amber-400 shrink-0 mt-0.5" aria-hidden="true" />
        <div className="text-xs">
          <p className="font-semibold text-soc-textMain">{title}</p>
          {detail && <p className="text-soc-textSecondary mt-0.5">{detail}</p>}
        </div>
      </div>
      {onRetry && (
        <button
          type="button"
          onClick={onRetry}
          className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-soc-panel hover:bg-soc-border text-xs font-mono text-soc-textMain border border-soc-border shrink-0 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400"
        >
          <RefreshCw className="w-3.5 h-3.5" aria-hidden="true" />
          <span>Retry</span>
        </button>
      )}
    </div>
  );
}
