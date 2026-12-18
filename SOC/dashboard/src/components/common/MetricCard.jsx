import React from 'react';

export function MetricCard({ title, value, subtitle, icon: Icon, trend, color = 'cyan' }) {
  const colorMap = {
    cyan: {
      border: 'hover:border-cyan-500/50',
      iconBg: 'bg-cyan-500/10 text-cyan-400 border-cyan-500/20',
    },
    rose: {
      border: 'hover:border-rose-500/50',
      iconBg: 'bg-rose-500/10 text-rose-400 border-rose-500/20',
    },
    amber: {
      border: 'hover:border-amber-500/50',
      iconBg: 'bg-amber-500/10 text-amber-400 border-amber-500/20',
    },
    emerald: {
      border: 'hover:border-emerald-500/50',
      iconBg: 'bg-emerald-500/10 text-emerald-400 border-emerald-500/20',
    },
    purple: {
      border: 'hover:border-purple-500/50',
      iconBg: 'bg-purple-500/10 text-purple-400 border-purple-500/20',
    },
  };

  const scheme = colorMap[color] || colorMap.cyan;
  const isMissing = value === null || value === undefined || value === '' || (typeof value === 'number' && Number.isNaN(value));
  const displayValue = isMissing ? 'Unavailable' : value;
  const isLongCode = typeof displayValue === 'string' && displayValue.length > 16;

  return (
    <div className={`min-w-0 max-w-full p-4 rounded-xl bg-soc-card border border-soc-border ${scheme.border} transition-colors duration-150`}>
      <div className="flex items-start justify-between gap-3 min-w-0">
        <div className="min-w-0 flex-1">
          <p className="text-xs font-medium uppercase tracking-wider text-soc-textMuted break-words">{title}</p>
          <div className="mt-2 flex flex-wrap items-baseline gap-2 min-w-0">
            <span
              title={typeof displayValue === 'string' ? displayValue : undefined}
              className={`font-mono tabular-nums tracking-tight min-w-0 max-w-full whitespace-normal [overflow-wrap:anywhere] ${
                isMissing
                  ? 'text-base font-semibold text-soc-textMuted'
                  : isLongCode
                    ? 'text-sm sm:text-base font-bold text-soc-textMain leading-snug'
                    : 'text-2xl font-bold text-soc-textMain'
              }`}
            >
              {displayValue}
            </span>
            {trend && (
              <span className={`text-xs font-medium ${trend.type === 'positive' ? 'text-emerald-400' : 'text-amber-400'}`}>
                {trend.text}
              </span>
            )}
          </div>
          {subtitle && (
            <p className="mt-1 text-xs text-soc-textMuted">{subtitle}</p>
          )}
        </div>
        {Icon && (
          <div className={`p-2.5 rounded-lg border shrink-0 ${scheme.iconBg}`}>
            <Icon className="w-5 h-5" aria-hidden="true" />
          </div>
        )}
      </div>
    </div>
  );
}
