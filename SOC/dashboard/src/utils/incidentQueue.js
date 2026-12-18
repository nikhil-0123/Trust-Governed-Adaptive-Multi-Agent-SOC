// Pure helpers for client-side filtering, sorting, and bounded-window disclosure on GET /api/v1/incidents.

import { parseUtcTimestamp, formatUtcTimestamp } from './timestamps.js';
import { isAutoApprovedPolicy } from './governanceState.js';

export const INCIDENTS_API_CAP = 100;

const SEVERITY_ORDER = {
  CRITICAL: 4,
  HIGH: 3,
  MEDIUM: 2,
  LOW: 1,
  UNKNOWN: 0,
};

export function filterAndSortIncidents(
  incidents,
  {
    search = '',
    severity = 'ALL',
    status = 'ALL',
    decision = 'ALL',
    approval = 'ALL',
    timeRange = 'ALL', // 'ALL' | '1H' | '24H' | '7D'
    sortField = 'updated_at',
    sortAsc = false,
    nowMs = Date.now(),
  } = {}
) {
  const safeList = Array.isArray(incidents) ? incidents : [];
  const q = String(search || '').trim().toLowerCase();
  const sevTarget = String(severity || 'ALL').toUpperCase();
  const statusTarget = String(status || 'ALL').toUpperCase();
  const decisionTarget = String(decision || 'ALL').toUpperCase();
  const approvalTarget = String(approval || 'ALL').toUpperCase();
  const rangeTarget = String(timeRange || 'ALL').toUpperCase();

  const cutoffMs =
    rangeTarget === '1H'
      ? nowMs - 3600 * 1000
      : rangeTarget === '24H'
        ? nowMs - 24 * 3600 * 1000
        : rangeTarget === '7D'
          ? nowMs - 7 * 24 * 3600 * 1000
          : null;

  const filtered = safeList.filter((inc) => {
    if (!inc || typeof inc !== 'object') return false;

    const incId = String(inc.incident_id || '').toLowerCase();
    const sev = String(inc.max_severity || '').toLowerCase();
    const st = String(inc.status || '').toLowerCase();
    const dec = String(inc.governance_decision || '').toLowerCase();
    const app = String(inc.approval_status || '').toLowerCase();
    const cmds = Array.isArray(inc.dispatched_command_types)
      ? inc.dispatched_command_types.join(' ').toLowerCase()
      : '';

    const matchSearch =
      !q ||
      incId.includes(q) ||
      sev.includes(q) ||
      st.includes(q) ||
      dec.includes(q) ||
      app.includes(q) ||
      cmds.includes(q);

    const matchSeverity = sevTarget === 'ALL' || String(inc.max_severity || '').toUpperCase() === sevTarget;
    const matchStatus = statusTarget === 'ALL' || String(inc.status || '').toUpperCase() === statusTarget;
    const matchDecision = decisionTarget === 'ALL' || String(inc.governance_decision || '').toUpperCase() === decisionTarget;
    const matchApproval =
      approvalTarget === 'ALL' ||
      (approvalTarget === 'AUTO_APPROVED'
        ? isAutoApprovedPolicy(inc)
        : String(inc.approval_status || '').toUpperCase() === approvalTarget);

    let matchTime = true;
    if (cutoffMs !== null) {
      const ts = parseUtcTimestamp(inc.last_seen || inc.updated_at || inc.first_seen);
      matchTime = ts ? ts.getTime() >= cutoffMs : false;
    }

    return matchSearch && matchSeverity && matchStatus && matchDecision && matchApproval && matchTime;
  });

  return filtered.sort((a, b) => {
    if (sortField === 'max_severity') {
      const rA = SEVERITY_ORDER[String(a?.max_severity || 'UNKNOWN').toUpperCase()] ?? 0;
      const rB = SEVERITY_ORDER[String(b?.max_severity || 'UNKNOWN').toUpperCase()] ?? 0;
      return sortAsc ? rA - rB : rB - rA;
    }

    if (sortField === 'updated_at' || sortField === 'last_seen' || sortField === 'first_seen' || sortField === 'created_at') {
      const msA = parseUtcTimestamp(a?.[sortField])?.getTime() ?? 0;
      const msB = parseUtcTimestamp(b?.[sortField])?.getTime() ?? 0;
      return sortAsc ? msA - msB : msB - msA;
    }

    const valA = String(a?.[sortField] ?? '').toLowerCase();
    const valB = String(b?.[sortField] ?? '').toLowerCase();
    if (valA < valB) return sortAsc ? -1 : 1;
    if (valA > valB) return sortAsc ? 1 : -1;
    return 0;
  });
}

export function describeIncidentWindow(incidents) {
  const safeList = Array.isArray(incidents) ? incidents : [];
  let minMs = null;
  let maxMs = null;
  for (const inc of safeList) {
    const first = parseUtcTimestamp(inc?.first_seen || inc?.created_at);
    const last = parseUtcTimestamp(inc?.last_seen || inc?.updated_at);
    if (first && (minMs === null || first.getTime() < minMs)) minMs = first.getTime();
    if (last && (maxMs === null || last.getTime() > maxMs)) maxMs = last.getTime();
  }
  return {
    returnedCount: safeList.length,
    isBoundedAtLimit: safeList.length >= INCIDENTS_API_CAP,
    windowStartUtc: minMs !== null ? formatUtcTimestamp(minMs) : null,
    windowEndUtc: maxMs !== null ? formatUtcTimestamp(maxMs) : null,
  };
}

export function resolveVisibleIncidentSelection(filteredIncidents, selectedIncidentId) {
  const visible = Array.isArray(filteredIncidents) ? filteredIncidents : [];
  if (visible.length === 0) {
    return {
      selectedIncident: null,
      isSelectionFilteredOut: Boolean(selectedIncidentId),
    };
  }
  if (selectedIncidentId) {
    const match = visible.find((inc) => inc?.incident_id === selectedIncidentId);
    if (match) {
      return {
        selectedIncident: match,
        isSelectionFilteredOut: false,
      };
    }
  }
  return {
    selectedIncident: visible[0],
    isSelectionFilteredOut: Boolean(selectedIncidentId),
  };
}
