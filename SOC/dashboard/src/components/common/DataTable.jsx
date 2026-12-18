import React, { useRef } from 'react';
import { ArrowUpDown } from 'lucide-react';
import { EmptyState } from './EmptyState';
import { LoadingSkeleton } from './LoadingSkeleton';

export function DataTable({
  columns = [],
  rows = [],
  rowKey = (row, idx) => idx,
  sortField = null,
  sortAsc = false,
  onSort = null,
  onRowActivate = null,
  selectedKey = null,
  isLoading = false,
  emptyTitle = 'No Records Found',
  emptyDescription = 'No rows match the current filter criteria.',
  caption = null,
}) {
  const rowRefs = useRef([]);

  if (isLoading) {
    return <LoadingSkeleton count={5} type="table" />;
  }

  if (!Array.isArray(rows) || rows.length === 0) {
    return <EmptyState title={emptyTitle} description={emptyDescription} />;
  }

  const handleRowKeyDown = (e, idx, row) => {
    if (e.key === 'ArrowDown') {
      e.preventDefault();
      rowRefs.current[Math.min(idx + 1, rows.length - 1)]?.focus();
    } else if (e.key === 'ArrowUp') {
      e.preventDefault();
      rowRefs.current[Math.max(idx - 1, 0)]?.focus();
    } else if ((e.key === 'Enter' || e.key === ' ') && onRowActivate) {
      e.preventDefault();
      onRowActivate(row);
    }
  };

  return (
    <div className="rounded-xl bg-soc-card border border-soc-border overflow-hidden">
      <div className="overflow-x-auto">
        <table className="w-full text-left border-collapse">
          {caption && <caption className="sr-only">{caption}</caption>}
          <thead>
            <tr className="border-b border-soc-border bg-soc-panel/80 text-[11px] font-mono uppercase text-soc-textMuted">
              {columns.map((col) => {
                const isSorted = sortField === col.key;
                const ariaSort = col.sortable
                  ? (isSorted ? (sortAsc ? 'ascending' : 'descending') : 'none')
                  : undefined;

                return (
                  <th
                    key={col.key}
                    scope="col"
                    aria-sort={ariaSort}
                    className={`py-3 px-4 whitespace-nowrap ${col.headerClassName || ''}`}
                  >
                    {col.sortable && onSort ? (
                      <button
                        type="button"
                        onClick={() => onSort(col.key)}
                        className={`inline-flex items-center gap-1 hover:text-soc-textMain rounded px-1 py-0.5 transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400 ${
                          isSorted ? 'text-cyan-400' : ''
                        }`}
                      >
                        <span>{col.label}</span>
                        <ArrowUpDown className="w-3 h-3" aria-hidden="true" />
                      </button>
                    ) : (
                      col.label
                    )}
                  </th>
                );
              })}
            </tr>
          </thead>
          <tbody className="divide-y divide-soc-border text-xs">
            {rows.map((row, idx) => {
              const key = rowKey(row, idx);
              const isSelected = selectedKey !== null && key === selectedKey;
              const interactive = typeof onRowActivate === 'function';

              return (
                <tr
                  key={key}
                  ref={(el) => {
                    rowRefs.current[idx] = el;
                  }}
                  tabIndex={interactive ? 0 : undefined}
                  onClick={interactive ? () => onRowActivate(row) : undefined}
                  onKeyDown={interactive ? (e) => handleRowKeyDown(e, idx, row) : undefined}
                  className={`transition-colors ${
                    interactive ? 'cursor-pointer hover:bg-soc-panel/60 focus-visible:outline-none focus-visible:bg-soc-panel/80' : ''
                  } ${isSelected ? 'bg-cyan-500/10' : ''}`}
                >
                  {columns.map((col) => (
                    <td key={col.key} className={`py-3 px-4 ${col.cellClassName || ''}`}>
                      {col.render ? col.render(row, idx) : (row?.[col.key] ?? 'Unavailable')}
                    </td>
                  ))}
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
    </div>
  );
}
