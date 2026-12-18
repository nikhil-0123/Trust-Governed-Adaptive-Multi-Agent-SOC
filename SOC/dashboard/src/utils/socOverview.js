// Pure aggregation helpers for SOC Overview using bounded backend incident & endpoint responses.
// Never fabricates historical buckets or claims global totals beyond the 100-record backend cap.

import { parseUtcTimestamp, formatUtcTimestamp } from './timestamps.js';
import { isAutoApprovedPolicy } from './governanceState.js';

export const INCIDENT_WINDOW_LIMIT = 100;

export function summarizeOverviewMetrics(incidents, endpoints) {
  const safeIncidents = Array.isArray(incidents) ? incidents : [];
  let criticalCount = 0;
  let highCount = 0;
  let mediumCount = 0;
  let lowCount = 0;
  let openCount = 0;
  let triagedCount = 0;
  let decidedCount = 0;
  let assessedCount = 0;
  let analyzedCount = 0;
  let autoApprovedCount = 0;
  let pendingHumanCount = 0;
  let holdCount = 0;
  let rejectedCount = 0;
  let dispatchedCommandCount = 0;

  for (const inc of safeIncidents) {
    if (!inc || typeof inc !== 'object') continue;
    const sev = String(inc.max_severity || '').toUpperCase();
    if (sev === 'CRITICAL') criticalCount += 1;
    else if (sev === 'HIGH') highCount += 1;
    else if (sev === 'MEDIUM') mediumCount += 1;
    else if (sev === 'LOW') lowCount += 1;

    const status = String(inc.status || '').toUpperCase();
    if (status === 'OPEN') openCount += 1;
    else if (status === 'TRIAGED') triagedCount += 1;
    else if (status === 'DECIDED') decidedCount += 1;

    if (inc.latest_assessment_id) assessedCount += 1;
    if (inc.latest_analysis_id) analyzedCount += 1;

    const decision = String(inc.governance_decision || '').toUpperCase();
    if (decision === 'HOLD') holdCount += 1;
    if (decision === 'REJECT') rejectedCount += 1;

    if (isAutoApprovedPolicy(inc)) autoApprovedCount += 1;
    if (String(inc.approval_status || '').toUpperCase() === 'PENDING') pendingHumanCount += 1;

    if (typeof inc.mitigation_dispatched_count === 'number' && Number.isFinite(inc.mitigation_dispatched_count)) {
      dispatchedCommandCount += inc.mitigation_dispatched_count;
    }
  }

  const endpointsAvailable = Array.isArray(endpoints);
  const safeEndpoints = endpointsAvailable ? endpoints : [];
  let onlineEndpoints = null;
  let offlineEndpoints = null;
  let registeredEndpoints = null;

  if (endpointsAvailable) {
    registeredEndpoints = safeEndpoints.length;
    onlineEndpoints = safeEndpoints.filter((ep) => String(ep?.status || '').toUpperCase() === 'ONLINE').length;
    offlineEndpoints = registeredEndpoints - onlineEndpoints;
  }

  return {
    returnedCount: safeIncidents.length,
    isBoundedAtLimit: safeIncidents.length >= INCIDENT_WINDOW_LIMIT,
    criticalCount,
    highCount,
    mediumCount,
    lowCount,
    openCount,
    triagedCount,
    decidedCount,
    assessedCount,
    analyzedCount,
    autoApprovedCount,
    pendingHumanCount,
    holdCount,
    rejectedCount,
    dispatchedCommandCount,
    endpointsAvailable,
    registeredEndpoints,
    onlineEndpoints,
    offlineEndpoints,
  };
}

export function buildIncidentTrendBuckets(incidents) {
  const safeIncidents = Array.isArray(incidents) ? incidents : [];
  const bucketMap = new Map();
  let minMs = null;
  let maxMs = null;

  for (const inc of safeIncidents) {
    if (!inc || typeof inc !== 'object') continue;
    const rawTs = inc.first_seen || inc.created_at || inc.last_seen;
    const parsed = parseUtcTimestamp(rawTs);
    if (!parsed) continue;

    const ms = parsed.getTime();
    if (minMs === null || ms < minMs) minMs = ms;
    if (maxMs === null || ms > maxMs) maxMs = ms;

    const pad = (n) => String(n).padStart(2, '0');
    const hourKey = `${parsed.getUTCFullYear()}-${pad(parsed.getUTCMonth() + 1)}-${pad(parsed.getUTCDate())} ${pad(parsed.getUTCHours())}:00`;
    const shortLabel = `${pad(parsed.getUTCMonth() + 1)}-${pad(parsed.getUTCDate())} ${pad(parsed.getUTCHours())}:00`;

    if (!bucketMap.has(hourKey)) {
      bucketMap.set(hourKey, {
        bucketKey: hourKey,
        label: shortLabel,
        total: 0,
        criticalHigh: 0,
      });
    }
    const entry = bucketMap.get(hourKey);
    entry.total += 1;
    const sev = String(inc.max_severity || '').toUpperCase();
    if (sev === 'CRITICAL' || sev === 'HIGH') {
      entry.criticalHigh += 1;
    }
  }

  const buckets = Array.from(bucketMap.values()).sort((a, b) => a.bucketKey.localeCompare(b.bucketKey));

  return {
    buckets,
    sampleSize: safeIncidents.length,
    isBoundedAtLimit: safeIncidents.length >= INCIDENT_WINDOW_LIMIT,
    timeRangeStartUtc: minMs !== null ? formatUtcTimestamp(minMs) : null,
    timeRangeEndUtc: maxMs !== null ? formatUtcTimestamp(maxMs) : null,
  };
}

export function deriveRecentPriorityIncidents(incidents, limit = 6) {
  const safeIncidents = Array.isArray(incidents) ? incidents : [];
  const priority = safeIncidents.filter((inc) => {
    const sev = String(inc?.max_severity || '').toUpperCase();
    return sev === 'CRITICAL' || sev === 'HIGH';
  });
  return {
    recentIncidents: safeIncidents.slice(0, limit),
    priorityIncidents: priority.slice(0, limit),
  };
}
