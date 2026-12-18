import React from 'react';
import { ShieldAlert, Lock, Radio } from 'lucide-react';

export function GovernancePolicyNotice() {
  return (
    <div className="flex items-start gap-3 p-3.5 rounded-lg bg-amber-500/10 border border-amber-500/40 text-amber-900 dark:text-amber-200 text-xs mb-4">
      <Lock className="w-4 h-4 text-amber-600 dark:text-amber-400 shrink-0 mt-0.5" />
      <div>
        <span className="font-semibold text-amber-950 dark:text-amber-300">Append-Only Governance Policy:</span>{' '}
        Decisions are strictly immutable. Analyst overrides are not accepted by the current backend architecture
        (<span className="font-mono text-amber-950 dark:text-amber-300">HTTP 501 Not Implemented</span>). All historical decisions remain preserved in the audit log.
      </div>
    </div>
  );
}

export function ResponseSafetyNotice() {
  return (
    <div className="flex items-start gap-3 p-3.5 rounded-lg bg-blue-500/10 border border-blue-500/40 text-blue-900 dark:text-blue-200 text-xs mb-4">
      <ShieldAlert className="w-4 h-4 text-blue-600 dark:text-blue-400 shrink-0 mt-0.5" />
      <div>
        <span className="font-semibold text-blue-950 dark:text-blue-300">Governed Response Lifecycle:</span>{' '}
        Policy decisions (<span className="font-mono">AUTO_APPROVE</span>, <span className="font-mono">HUMAN_APPROVAL</span>, <span className="font-mono">HOLD</span>, <span className="font-mono">REJECT</span>) are separate from command queueing, 15s agent heartbeat delivery (<span className="font-mono">PENDING</span>/<span className="font-mono">SENT</span>), and endpoint acknowledgment (<span className="font-mono">EXECUTED</span>, <span className="font-mono">SIMULATED</span>, <span className="font-mono">FAILED</span>). Non-production agents enforce simulation without OS mutation.
      </div>
    </div>
  );
}

export function EndpointBoundaryNotice() {
  return (
    <div className="flex items-start gap-3 p-3.5 rounded-lg bg-soc-panel border border-soc-border text-soc-text-secondary text-xs mb-4">
      <Radio className="w-4 h-4 text-cyan-600 dark:text-cyan-400 shrink-0 mt-0.5" />
      <div>
        <span className="font-semibold text-cyan-800 dark:text-cyan-300">Endpoint Telemetry &amp; Safety Scope:</span>{' '}
        Endpoint liveness uses live heartbeat registration (<span className="font-mono text-cyan-800 dark:text-cyan-300">/api/v1/endpoints</span>) and supports read-only diagnostics
        (<span className="font-mono text-soc-text-main">PING</span>, <span className="font-mono text-soc-text-main">GET_HEALTH</span>, <span className="font-mono text-soc-text-main">GET_STATUS</span>).
        Direct manual containment dispatch is disabled (<span className="font-mono text-amber-800 dark:text-amber-300">HTTP 403</span>); mitigation actions run strictly through Trust &amp; Governance. Ubuntu Server Telemetry remains scheduled for a future phase.
      </div>
    </div>
  );
}
