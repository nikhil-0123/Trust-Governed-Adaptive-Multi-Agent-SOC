import React from 'react';

export function PageHeader({ title, subtitle = null, badges = null, actions = null }) {
  return (
    <div className="p-4 sm:p-5 rounded-xl bg-soc-card border border-soc-border flex flex-col sm:flex-row sm:items-center justify-between gap-3">
      <div className="min-w-0 space-y-1">
        <div className="flex flex-wrap items-center gap-2">
          <h1 className="text-base sm:text-lg font-bold text-soc-textMain tracking-tight">{title}</h1>
          {badges}
        </div>
        {subtitle && (
          <p className="text-xs text-soc-textMuted">{subtitle}</p>
        )}
      </div>
      {actions && (
        <div className="flex flex-wrap items-center gap-2 shrink-0">{actions}</div>
      )}
    </div>
  );
}
