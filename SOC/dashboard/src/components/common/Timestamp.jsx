import React from 'react';
import {
  formatUtcTimestamp,
  formatLocalTimestamp,
  formatRelativeTime,
  getTimestampPreference,
} from '../../utils/timestamps';

export function Timestamp({ value, mode = null, showRelative = false, className = '' }) {
  const effectiveMode = mode || getTimestampPreference();
  const utc = formatUtcTimestamp(value);
  const local = formatLocalTimestamp(value);
  const relative = showRelative ? formatRelativeTime(value) : null;

  const primary = effectiveMode === 'local' ? local : utc;
  const secondary = effectiveMode === 'dual' && utc !== 'Unavailable' && utc !== 'Invalid timestamp' ? local : null;

  return (
    <span
      className={`font-mono tabular-nums ${className}`}
      title={`UTC: ${utc} | Local: ${local}`}
    >
      <span>{primary}</span>
      {secondary && <span className="text-soc-textMuted ml-1.5 text-[11px]">[{secondary}]</span>}
      {relative && relative !== 'Unavailable' && relative !== 'Invalid timestamp' && (
        <span className="text-soc-textMuted ml-1.5 text-[11px]">({relative})</span>
      )}
    </span>
  );
}
