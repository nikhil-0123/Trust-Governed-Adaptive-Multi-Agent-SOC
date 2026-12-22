// Pinned MITRE ATT&CK v15.0 Catalog Summary aligned with SOC/backend/app/mitre_catalog.json (catalog_version 1.2).
// Distinguishes catalog-supported techniques from observed incident mappings and explicit UNMAPPED states.

export const PINNED_MITRE_METADATA = {
  catalogVersion: '1.2',
  mitreVersion: 'v15.0',
};

export const PINNED_TACTIC_CATALOG = [
  {
    id: 'initial-access',
    name: 'Initial Access',
    techniques: [
      { id: 'T1566', name: 'Phishing', source: 'rule_phishing', note: 'Phishing detection rule' },
    ],
  },
  {
    id: 'execution',
    name: 'Execution',
    techniques: [
      { id: 'T1059.001', name: 'Command and Scripting Interpreter: PowerShell', source: 'windows_suspicious_powershell', note: 'PowerShell script/encoded execution' },
      { id: 'T1059.004', name: 'Command and Scripting Interpreter: Unix Shell', source: 'suspicious_process_execution', note: 'Evidence-gated Unix shell execution (Ubuntu/Linux telemetry)' },
    ],
  },
  {
    id: 'persistence',
    name: 'Persistence',
    techniques: [
      { id: 'T1053.005', name: 'Scheduled Task/Job: Scheduled Task', source: 'windows_persistence_execution', note: 'Observed scheduled task execution attempt' },
      { id: 'T1543.003', name: 'Create or Modify System Process: Windows Service', source: 'catalog_technique', note: 'Evidence-gated service persistence' },
      { id: 'T1547.001', name: 'Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder', source: 'catalog_technique', note: 'Evidence-gated Registry Run/Winlogon persistence' },
      { id: 'T1098', name: 'Account Manipulation', source: 'windows_account_privilege_change', note: 'Security-sensitive group/privilege changes' },
      { id: 'T1136.001', name: 'Create Account: Local Account', source: 'catalog_technique', note: 'Requires local account creation evidence (4720)' },
    ],
  },
  {
    id: 'defense-evasion',
    name: 'Defense Evasion',
    techniques: [
      { id: 'T1070.001', name: 'Indicator Removal: Clear Windows Event Logs', source: 'windows_log_cleared', note: 'Security 1102 / System 104 affected-log gated' },
      { id: 'T1218', name: 'System Binary Proxy Execution', source: 'windows_lolbin_execution', note: 'Evidence-gated LOLBin execution' },
    ],
  },
  {
    id: 'credential-access',
    name: 'Credential Access',
    techniques: [
      { id: 'T1110', name: 'Brute Force', source: 'windows_bruteforce_rule', note: 'Repeated authentication failures' },
      { id: 'T1110.003', name: 'Brute Force: Password Spraying', source: 'windows_password_spray', note: 'Distinct-account spray indicator (not password proof)' },
    ],
  },
  {
    id: 'discovery',
    name: 'Discovery',
    techniques: [
      { id: 'T1082', name: 'System Information Discovery', source: 'windows_discovery_burst', note: 'Discovery burst / systeminfo' },
      { id: 'T1087', name: 'Account Discovery', source: 'catalog_technique', note: 'Account enumeration evidence' },
      { id: 'T1018', name: 'Remote System Discovery', source: 'catalog_technique', note: 'Remote system enumeration evidence' },
      { id: 'T1016', name: 'System Network Configuration Discovery', source: 'catalog_technique', note: 'Network config discovery evidence' },
      { id: 'T1049', name: 'System Network Connections Discovery', source: 'catalog_technique', note: 'Active connections discovery evidence' },
      { id: 'T1057', name: 'Process Discovery', source: 'catalog_technique', note: 'Process enumeration evidence' },
    ],
  },
  {
    id: 'impact',
    name: 'Impact',
    techniques: [
      { id: 'T1490', name: 'Inhibit System Recovery', source: 'catalog_technique', note: 'Narrowly gated on explicit recovery-inhibition evidence' },
    ],
  },
];

export function buildMitreMatrixView(matrixData, incidents = []) {
  const safeMatrix = Array.isArray(matrixData) ? matrixData : [];
  const safeIncidents = Array.isArray(incidents) ? incidents : [];

  const detectionMap = {};
  const mappedIncidentIds = new Set();

  for (const item of safeMatrix) {
    if (!item || !item.technique_id) continue;
    detectionMap[item.technique_id] = item;
    const ids = Array.isArray(item.incident_ids)
      ? item.incident_ids
      : Array.isArray(item.incidents)
        ? item.incidents
        : [];
    for (const id of ids) mappedIncidentIds.add(id);
  }

  const knownIds = new Set(PINNED_TACTIC_CATALOG.flatMap((t) => t.techniques.map((tech) => tech.id)));
  const extraTechniques = safeMatrix
    .filter((item) => item?.technique_id && !knownIds.has(item.technique_id))
    .map((item) => ({
      id: item.technique_id,
      name: item.technique_name || item.technique_id,
      source: 'backend_reported',
      note: `Tactic: ${item.tactic || 'Reported by backend'}`,
    }));

  const tacticColumns = extraTechniques.length > 0
    ? [...PINNED_TACTIC_CATALOG, { id: 'other-mapped', name: 'Other Mapped', techniques: extraTechniques }]
    : PINNED_TACTIC_CATALOG;

  const unmappedIncidents = safeIncidents.filter((inc) => inc?.incident_id && !mappedIncidentIds.has(inc.incident_id));

  return {
    tacticColumns,
    detectionMap,
    observedTechniqueCount: Object.keys(detectionMap).length,
    catalogTechniqueCount: knownIds.size,
    mappedIncidentCount: mappedIncidentIds.size,
    unmappedIncidents,
    unmappedCount: unmappedIncidents.length,
  };
}
