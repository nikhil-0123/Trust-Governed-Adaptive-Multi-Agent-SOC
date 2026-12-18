import React from 'react';
import { BarChart, Bar, XAxis, YAxis, Tooltip, ResponsiveContainer, CartesianGrid } from 'recharts';

const CustomTooltip = ({ active, payload, label }) => {
  if (!active || !payload || payload.length === 0) return null;
  const total = payload.find((p) => p.dataKey === 'total')?.value ?? 0;
  const critHigh = payload.find((p) => p.dataKey === 'criticalHigh')?.value ?? 0;

  return (
    <div className="bg-soc-surface border border-soc-border px-3 py-2 rounded-lg text-xs font-mono tabular-nums shadow-lg">
      <p className="text-soc-textMain font-semibold mb-1">{label} UTC</p>
      <p className="text-cyan-400">Total: <span className="font-bold">{total}</span></p>
      <p className="text-rose-400">Critical/High: <span className="font-bold">{critHigh}</span></p>
    </div>
  );
};

export function IncidentTrendChart({ buckets = [] }) {
  if (!Array.isArray(buckets) || buckets.length === 0) {
    return (
      <div className="h-48 flex items-center justify-center text-xs text-soc-textMuted font-mono">
        No timestamped incidents in current window
      </div>
    );
  }

  return (
    <div className="w-full h-52">
      <ResponsiveContainer width="100%" height="100%">
        <BarChart data={buckets} margin={{ top: 8, right: 12, left: -16, bottom: 4 }}>
          <CartesianGrid strokeDasharray="3 3" stroke="var(--soc-border)" vertical={false} />
          <XAxis
            dataKey="label"
            tick={{ fontSize: 10, fill: 'var(--soc-text-muted)' }}
            axisLine={{ stroke: 'var(--soc-border)' }}
            tickLine={false}
          />
          <YAxis
            allowDecimals={false}
            tick={{ fontSize: 10, fill: 'var(--soc-text-muted)' }}
            axisLine={false}
            tickLine={false}
          />
          <Tooltip content={<CustomTooltip />} />
          <Bar dataKey="total" name="Total Incidents" fill="#06b6d4" radius={[3, 3, 0, 0]} isAnimationActive={false} />
          <Bar dataKey="criticalHigh" name="Critical/High" fill="#f43f5e" radius={[3, 3, 0, 0]} isAnimationActive={false} />
        </BarChart>
      </ResponsiveContainer>
    </div>
  );
}
