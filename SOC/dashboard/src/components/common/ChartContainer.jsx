import React from 'react';
import { UnavailableState } from './UnavailableState';

export function ChartContainer({
  title,
  subtitle = null,
  heightClass = 'h-56',
  isEmpty = false,
  emptyTitle = 'Chart Data Unavailable',
  emptyReason = 'No telemetry observations are available for this visualization.',
  actions = null,
  children,
}) {
  return (
    <div className="p-5 rounded-xl bg-soc-card border border-soc-border flex flex-col">
      <div className="flex items-start justify-between gap-3 pb-3 border-b border-soc-border">
        <div className="min-w-0">
          <h3 className="text-sm font-semibold text-soc-textMain">{title}</h3>
          {subtitle && <p className="text-xs text-soc-textMuted mt-0.5">{subtitle}</p>}
        </div>
        {actions && <div className="shrink-0">{actions}</div>}
      </div>

      <div className={`mt-3 w-full ${heightClass} flex items-center justify-center`}>
        {isEmpty ? (
          <UnavailableState title={emptyTitle} reason={emptyReason} />
        ) : (
          children
        )}
      </div>
    </div>
  );
}
