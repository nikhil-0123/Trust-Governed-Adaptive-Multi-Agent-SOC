import React from 'react';
import { Search } from 'lucide-react';

export function FilterBar({
  searchValue = '',
  onSearchChange = null,
  searchPlaceholder = 'Search...',
  searchLabel = 'Search records',
  filters = [],
  summaryText = null,
}) {
  return (
    <div className="p-4 rounded-xl bg-soc-card border border-soc-border flex flex-col lg:flex-row gap-3 items-stretch lg:items-center justify-between">
      {onSearchChange && (
        <div className="relative flex-1 min-w-[200px]">
          <Search className="w-4 h-4 text-soc-textMuted absolute left-3 top-2.5 pointer-events-none" aria-hidden="true" />
          <input
            type="text"
            value={searchValue}
            onChange={(e) => onSearchChange(e.target.value)}
            placeholder={searchPlaceholder}
            aria-label={searchLabel}
            className="w-full pl-9 pr-4 py-2 text-xs bg-soc-panel border border-soc-border rounded-lg text-soc-textMain font-mono placeholder:text-soc-textMuted focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400"
          />
        </div>
      )}

      <div className="flex flex-wrap items-center gap-2">
        {filters.map((f) => (
          <select
            key={f.id}
            id={f.id}
            value={f.value}
            onChange={(e) => f.onChange(e.target.value)}
            aria-label={f.label}
            className="px-2.5 py-2 text-xs bg-soc-panel border border-soc-border rounded-lg text-soc-textMain font-mono focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400"
          >
            {(f.options || []).map((opt) => (
              <option key={opt.value} value={opt.value}>{opt.label}</option>
            ))}
          </select>
        ))}

        {summaryText && (
          <span className="text-xs font-mono tabular-nums text-soc-textMuted px-2">
            {summaryText}
          </span>
        )}
      </div>
    </div>
  );
}
