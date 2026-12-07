import React from 'react';

export function LoadingSkeleton({ count = 3, type = 'card' }) {
  if (type === 'table') {
    return (
      <div className="space-y-3 animate-pulse motion-reduce:animate-none">
        <div className="h-10 bg-slate-800/60 rounded border border-slate-700/40"></div>
        {Array.from({ length: count }).map((_, i) => (
          <div key={i} className="h-14 bg-slate-800/30 rounded border border-slate-700/20"></div>
        ))}
      </div>
    );
  }

  if (type === 'row') {
    return (
      <div className="space-y-2 animate-pulse motion-reduce:animate-none">
        {Array.from({ length: count }).map((_, i) => (
          <div key={i} className="h-12 bg-slate-800/40 rounded border border-slate-700/30"></div>
        ))}
      </div>
    );
  }

  const cardGridCols = {
    1: 'lg:grid-cols-1',
    2: 'lg:grid-cols-2',
    3: 'lg:grid-cols-3',
    4: 'lg:grid-cols-4',
    5: 'lg:grid-cols-5',
  };
  const colsClass = cardGridCols[Math.min(Math.max(Number(count) || 4, 1), 5)] || 'lg:grid-cols-4';

  return (
    <div className={`grid grid-cols-1 md:grid-cols-2 ${colsClass} gap-4 animate-pulse motion-reduce:animate-none`}>
      {Array.from({ length: count }).map((_, i) => (
        <div key={i} className="h-28 rounded-xl bg-slate-800/40 border border-slate-700/40 p-4">
          <div className="h-4 w-24 bg-slate-700/60 rounded mb-3"></div>
          <div className="h-8 w-16 bg-slate-700/80 rounded mb-2"></div>
          <div className="h-3 w-32 bg-slate-700/40 rounded"></div>
        </div>
      ))}
    </div>
  );
}
