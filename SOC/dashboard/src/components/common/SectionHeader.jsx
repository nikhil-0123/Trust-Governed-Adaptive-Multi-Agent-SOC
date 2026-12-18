import React from 'react';

export function SectionHeader({ title, subtitle = null, count = null, icon: Icon = null, actions = null }) {
  return (
    <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 pb-3 border-b border-soc-border">
      <div className="min-w-0">
        <h2 className="text-sm font-semibold text-soc-textMain flex items-center gap-2">
          {Icon && <Icon className="w-4 h-4 text-cyan-400 shrink-0" aria-hidden="true" />}
          <span>{title}</span>
          {count !== null && count !== undefined && (
            <span className="px-1.5 py-0.5 rounded text-[11px] font-mono tabular-nums bg-soc-panel text-soc-textSecondary border border-soc-border">
              {count}
            </span>
          )}
        </h2>
        {subtitle && <p className="text-xs text-soc-textMuted mt-0.5">{subtitle}</p>}
      </div>
      {actions && <div className="flex items-center gap-2 shrink-0">{actions}</div>}
    </div>
  );
}
