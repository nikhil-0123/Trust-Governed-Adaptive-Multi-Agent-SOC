// Pure navigation structure, backward-compatible route normalization, and sidebar preference helpers.

export const SIDEBAR_COLLAPSED_KEY = 'tgam_soc_sidebar_collapsed';

export const NAVIGATION_GROUPS = [
  {
    id: 'monitoring',
    label: 'Monitoring',
    items: [
      { id: 'overview', label: 'Overview' },
      { id: 'endpoints', label: 'Endpoints' },
    ],
  },
  {
    id: 'threat-investigation',
    label: 'Threat Investigation',
    items: [
      { id: 'incidents', label: 'Incidents', hasIncidentCount: true },
      { id: 'investigation', label: 'Investigation', hasSelectedIncident: true },
      { id: 'mitre', label: 'MITRE ATT&CK' },
    ],
  },
  {
    id: 'intelligence-control',
    label: 'Intelligence and Control',
    items: [
      { id: 'ml-intelligence', label: 'AI & ML' },
      { id: 'governance', label: 'Trust & Governance' },
    ],
  },
  {
    id: 'administration',
    label: 'Administration',
    items: [
      { id: 'system-health', label: 'System Health' },
    ],
  },
];

export const VALID_TABS = new Set([
  'overview',
  'endpoints',
  'incidents',
  'investigation',
  'mitre',
  'ml-intelligence',
  'governance',
  'system-health',
]);

export const LEGACY_TAB_ALIASES = {
  analysis: 'ml-intelligence',
};

export const TAB_LABELS = {
  overview: 'SOC Overview',
  endpoints: 'Endpoints',
  incidents: 'Incidents',
  investigation: 'Investigation',
  mitre: 'MITRE ATT&CK',
  'ml-intelligence': 'AI & ML Intelligence',
  governance: 'Trust & Governance',
  'system-health': 'System Health',
};

export function normalizeTabId(rawTab) {
  if (!rawTab) return 'overview';
  const cleaned = String(rawTab).trim().toLowerCase();
  const mapped = LEGACY_TAB_ALIASES[cleaned] || cleaned;
  return VALID_TABS.has(mapped) ? mapped : 'overview';
}

export function getStoredSidebarCollapsed() {
  try {
    return globalThis.localStorage?.getItem(SIDEBAR_COLLAPSED_KEY) === 'true';
  } catch {
    return false;
  }
}

export function setStoredSidebarCollapsed(collapsed) {
  const value = Boolean(collapsed);
  try {
    globalThis.localStorage?.setItem(SIDEBAR_COLLAPSED_KEY, value ? 'true' : 'false');
  } catch {
    // Ignore storage access errors
  }
  return value;
}
