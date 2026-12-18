import React from 'react';
import { Slash } from 'lucide-react';

export function UnavailableState({
  title = 'Capability Unavailable',
  reason = 'This telemetry or intelligence capability is currently unavailable or not configured.',
  statusCode = null,
  icon: Icon = Slash,
}) {
  return (
    <div
      role="status"
      className="rounded-xl border border-dashed border-soc-borderLight bg-soc-card/60 p-6 text-center my-4"
    >
      <div className="w-11 h-11 mx-auto mb-3 rounded-full bg-soc-panel border border-soc-border flex items-center justify-center text-soc-textMuted">
        <Icon className="w-5 h-5" aria-hidden="true" />
      </div>
      <div className="flex flex-wrap items-center justify-center gap-2">
        <h3 className="text-sm font-semibold text-soc-textMain">{title}</h3>
        {statusCode && (
          <span className="px-2 py-0.5 rounded text-[11px] font-mono bg-soc-panel text-soc-textSecondary border border-soc-border">
            {statusCode}
          </span>
        )}
      </div>
      <p className="mt-1.5 text-xs text-soc-textMuted max-w-lg mx-auto">{reason}</p>
    </div>
  );
}
