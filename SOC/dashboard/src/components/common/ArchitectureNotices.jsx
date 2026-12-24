import React from 'react';
import { ShieldAlert, Lock, Radio } from 'lucide-react';

export function GovernancePolicyNotice() {
  return (
    <div className="flex items-center gap-2.5 px-3 py-2 rounded-lg bg-amber-500/10 border border-amber-500/40 text-amber-900 dark:text-amber-200 text-xs mb-3">
      <Lock className="w-3.5 h-3.5 text-amber-600 dark:text-amber-400 shrink-0" />
      <span>
        <span className="font-semibold text-amber-950 dark:text-amber-300">Append-Only Policy:</span>{' '}
        Decisions are immutable (<span className="font-mono">HTTP 501</span> on overrides).
      </span>
    </div>
  );
}

export function ResponseSafetyNotice() {
  return (
    <div className="flex items-center gap-2.5 px-3 py-2 rounded-lg bg-blue-500/10 border border-blue-500/40 text-blue-900 dark:text-blue-200 text-xs mb-3">
      <ShieldAlert className="w-3.5 h-3.5 text-blue-600 dark:text-blue-400 shrink-0" />
      <span>
        <span className="font-semibold text-blue-950 dark:text-blue-300">Response Lifecycle:</span>{' '}
        Policy → Queue → Heartbeat → Ack (<span className="font-mono">SIMULATED</span> in non-production).
      </span>
    </div>
  );
}

export function EndpointBoundaryNotice() {
  return (
    <div className="flex items-center gap-2.5 px-3 py-2 rounded-lg bg-soc-panel border border-soc-border text-soc-text-secondary text-xs mb-3">
      <Radio className="w-3.5 h-3.5 text-cyan-600 dark:text-cyan-400 shrink-0" />
      <span>
        <span className="font-semibold text-cyan-800 dark:text-cyan-300">Endpoint Scope:</span>{' '}
        Read-only diagnostics (<span className="font-mono text-soc-text-main">PING / GET_HEALTH / GET_STATUS</span>); manual containment disabled (<span className="font-mono text-amber-800 dark:text-amber-300">HTTP 403</span>).
      </span>
    </div>
  );
}
