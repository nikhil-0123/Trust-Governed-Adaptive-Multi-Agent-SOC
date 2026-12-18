// Centralized UTC and local timestamp parsing, formatting, and expiry helpers.
// Audit and governance expiry comparisons always use raw UTC epoch values, never formatted display strings.

export const TIMESTAMP_PREF_KEY = 'tgam_soc_timestamp_mode';
export const VALID_TIMESTAMP_MODES = new Set(['utc', 'local', 'dual']);

export function getTimestampPreference() {
  try {
    const raw = globalThis.localStorage?.getItem(TIMESTAMP_PREF_KEY);
    return VALID_TIMESTAMP_MODES.has(raw) ? raw : 'dual';
  } catch {
    return 'dual';
  }
}

export function setTimestampPreference(mode) {
  const normalized = VALID_TIMESTAMP_MODES.has(mode) ? mode : 'dual';
  try {
    globalThis.localStorage?.setItem(TIMESTAMP_PREF_KEY, normalized);
  } catch {
    // Ignore storage errors
  }
  return normalized;
}

export function parseUtcTimestamp(value) {
  if (value === null || value === undefined || value === '') return null;
  if (value instanceof Date) {
    return Number.isNaN(value.getTime()) ? null : value;
  }
  if (typeof value === 'number') {
    if (!Number.isFinite(value)) return null;
    const d = new Date(value);
    return Number.isNaN(d.getTime()) ? null : d;
  }
  const raw = String(value).trim();
  if (!raw) return null;
  const parsed = new Date(raw);
  return Number.isNaN(parsed.getTime()) ? null : parsed;
}

export function formatUtcTimestamp(value) {
  if (value === null || value === undefined || value === '') return 'Unavailable';
  const parsed = parseUtcTimestamp(value);
  if (!parsed) return 'Invalid timestamp';
  const pad = (n) => String(n).padStart(2, '0');
  return `${parsed.getUTCFullYear()}-${pad(parsed.getUTCMonth() + 1)}-${pad(parsed.getUTCDate())} ${pad(parsed.getUTCHours())}:${pad(parsed.getUTCMinutes())}:${pad(parsed.getUTCSeconds())} UTC`;
}

export function formatLocalTimestamp(value) {
  if (value === null || value === undefined || value === '') return 'Unavailable';
  const parsed = parseUtcTimestamp(value);
  if (!parsed) return 'Invalid timestamp';
  try {
    return `${parsed.toLocaleString()} (Local)`;
  } catch {
    return formatUtcTimestamp(parsed);
  }
}

export function formatRelativeTime(value, nowMs = Date.now()) {
  if (value === null || value === undefined || value === '') return 'Unavailable';
  const parsed = parseUtcTimestamp(value);
  if (!parsed) return 'Invalid timestamp';
  const diffSec = Math.round((nowMs - parsed.getTime()) / 1000);
  const abs = Math.abs(diffSec);
  const suffix = diffSec >= 0 ? 'ago' : 'from now';
  if (abs < 60) return `${abs}s ${suffix}`;
  const mins = Math.floor(abs / 60);
  if (mins < 60) return `${mins}m ${suffix}`;
  const hours = Math.floor(mins / 60);
  if (hours < 48) return `${hours}h ${suffix}`;
  const days = Math.floor(hours / 24);
  return `${days}d ${suffix}`;
}

export function isTimestampExpired(expiresAt, nowMs = Date.now()) {
  const parsed = parseUtcTimestamp(expiresAt);
  if (!parsed) return false;
  return parsed.getTime() <= nowMs;
}
