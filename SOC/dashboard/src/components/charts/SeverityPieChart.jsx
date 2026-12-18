import React, { useMemo } from 'react';
import { PieChart, Pie, Cell, ResponsiveContainer, Tooltip, Legend } from 'recharts';

const CustomTooltip = ({ active, payload }) => {
  if (active && payload && payload.length) {
    const d = payload[0];
    return (
      <div className="bg-soc-surface border border-soc-border px-3 py-1.5 rounded text-xs font-mono tabular-nums shadow-lg">
        <span style={{ color: d.payload.color }} className="font-semibold">{d.name}: </span>
        <span className="text-soc-textMain font-bold">{d.value}</span>
      </div>
    );
  }
  return null;
};

const renderLegend = ({ payload = [] }) => (
  <ul className="flex flex-wrap items-center justify-center gap-x-4 gap-y-1 pt-2">
    {payload.map((entry, idx) => (
      <li key={entry.value || idx} className="recharts-legend-item inline-flex items-center gap-1.5">
        <span
          className="inline-block w-2.5 h-2.5 rounded-sm shrink-0"
          style={{ backgroundColor: entry.color }}
          aria-hidden="true"
        />
        <span
          className="recharts-legend-item-text text-xs font-medium text-soc-textSecondary"
          style={{ color: 'var(--soc-text-secondary)' }}
        >
          {entry.value}
        </span>
      </li>
    ))}
  </ul>
);

export function SeverityPieChart({ incidents = [] }) {
  const data = useMemo(() => {
    const counts = {
      CRITICAL: 0,
      HIGH: 0,
      MEDIUM: 0,
      LOW: 0
    };

    (Array.isArray(incidents) ? incidents : []).forEach((inc) => {
      const sev = (inc?.max_severity || 'LOW').toUpperCase();
      if (counts[sev] !== undefined) counts[sev]++;
      else counts.LOW++;
    });

    return [
      { name: 'Critical', value: counts.CRITICAL, color: '#f43f5e' },
      { name: 'High', value: counts.HIGH, color: '#f59e0b' },
      { name: 'Medium', value: counts.MEDIUM, color: '#eab308' },
      { name: 'Low', value: counts.LOW, color: '#3b82f6' }
    ].filter(d => d.value > 0);
  }, [incidents]);

  if (data.length === 0) {
    return (
      <div className="h-48 flex items-center justify-center text-xs text-soc-textMuted font-mono">
        No active incident severity data
      </div>
    );
  }

  return (
    <div className="w-full h-52">
      <ResponsiveContainer width="100%" height="100%">
        <PieChart>
          <Pie
            data={data}
            cx="50%"
            cy="50%"
            innerRadius={50}
            outerRadius={75}
            paddingAngle={4}
            dataKey="value"
            isAnimationActive={false}
          >
            {data.map((entry, index) => (
              <Cell key={`cell-${index}`} fill={entry.color} stroke="var(--soc-chart-stroke)" strokeWidth={2} />
            ))}
          </Pie>
          <Tooltip content={<CustomTooltip />} />
          <Legend
            verticalAlign="bottom"
            height={36}
            content={renderLegend}
          />
        </PieChart>
      </ResponsiveContainer>
    </div>
  );
}
