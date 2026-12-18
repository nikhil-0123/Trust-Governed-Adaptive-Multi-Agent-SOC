// Pure helpers for Endpoint Management filtering, sorting, and fleet summarization.
// Preserves backend schema boundaries: never infers channel health or per-endpoint evidence counts from heartbeat alone.

import { parseUtcTimestamp } from './timestamps.js';

export const CHANNEL_VISIBILITY_LIMITATION =
  'GET /api/v1/endpoints reports heartbeat liveness only. Per-channel (Security, System, Sysmon) epoch/coverage telemetry and per-endpoint evidence counts are unavailable from the current endpoint and incident list APIs.';

export function classifyEndpointOs(osValue) {
  const osLower = String(osValue || '').toLowerCase();
  if (osLower.includes('win')) return 'WINDOWS';
  if (osLower.includes('ubuntu') || osLower.includes('linux')) return 'UBUNTU';
  return 'OTHER';
}

export function filterAndSortEndpoints(
  endpoints,
  { search = '', osFilter = 'ALL', healthFilter = 'ALL', sortField = 'last_heartbeat', sortAsc = false } = {}
) {
  const safeList = Array.isArray(endpoints) ? endpoints : [];
  const q = String(search || '').trim().toLowerCase();
  const osTarget = String(osFilter || 'ALL').toUpperCase();
  const healthTarget = String(healthFilter || 'ALL').toUpperCase();

  const filtered = safeList.filter((ep) => {
    if (!ep || typeof ep !== 'object') return false;

    const agentId = String(ep.agent_id || '').toLowerCase();
    const hostname = String(ep.hostname || '').toLowerCase();
    const ip = String(ep.ip_address || '').toLowerCase();
    const matchesSearch = !q || agentId.includes(q) || hostname.includes(q) || ip.includes(q);

    const osCat = classifyEndpointOs(ep.os);
    const matchesOs = osTarget === 'ALL' || osCat === osTarget;

    const status = String(ep.status || 'UNKNOWN').toUpperCase();
    const matchesHealth = healthTarget === 'ALL' || status === healthTarget;

    return matchesSearch && matchesOs && matchesHealth;
  });

  return filtered.sort((a, b) => {
    let valA = a?.[sortField] ?? '';
    let valB = b?.[sortField] ?? '';

    if (sortField === 'last_heartbeat') {
      const msA = parseUtcTimestamp(valA)?.getTime() ?? 0;
      const msB = parseUtcTimestamp(valB)?.getTime() ?? 0;
      return sortAsc ? msA - msB : msB - msA;
    }

    valA = String(valA).toLowerCase();
    valB = String(valB).toLowerCase();
    if (valA < valB) return sortAsc ? -1 : 1;
    if (valA > valB) return sortAsc ? 1 : -1;
    return 0;
  });
}

export function summarizeEndpointFleet(endpoints) {
  if (!Array.isArray(endpoints)) return null;
  let online = 0;
  let offline = 0;
  let windowsCount = 0;
  let ubuntuCount = 0;

  for (const ep of endpoints) {
    if (!ep || typeof ep !== 'object') continue;
    const status = String(ep.status || '').toUpperCase();
    if (status === 'ONLINE') online += 1;
    else offline += 1;

    const osCat = classifyEndpointOs(ep.os);
    if (osCat === 'WINDOWS') windowsCount += 1;
    else if (osCat === 'UBUNTU') ubuntuCount += 1;
  }

  return {
    total: endpoints.length,
    online,
    offline,
    windowsCount,
    ubuntuCount,
  };
}
