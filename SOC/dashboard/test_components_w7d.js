// Minimal React SSR component tests using Vite's built-in ssrLoadModule (zero new dependencies).
import assert from 'node:assert';
import React from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { createServer } from 'vite';

const vite = await createServer({
  server: { middlewareMode: true },
  appType: 'custom',
  logLevel: 'silent',
});

try {
  const { IncidentsPage } = await vite.ssrLoadModule('/src/pages/IncidentsPage.jsx');
  const { InvestigationPage } = await vite.ssrLoadModule('/src/pages/InvestigationPage.jsx');
  const { MitrePage } = await vite.ssrLoadModule('/src/pages/MitrePage.jsx');

  // 1. IncidentsPage renders bounded window disclosure and hostile telemetry IDs safely escaped
  const hostileIncId = 'inc-<script>alert("xss")</script>';
  const incHtml = renderToStaticMarkup(
    React.createElement(IncidentsPage, {
      incidents: [
        {
          incident_id: hostileIncId,
          max_severity: 'HIGH',
          status: 'OPEN',
          first_seen: '2026-12-18T10:00:00Z',
          last_seen: '2026-12-18T10:05:00Z',
          updated_at: '2026-12-18T10:05:00Z',
        },
      ],
      selectedIncidentId: hostileIncId,
      onSelectIncident: () => {},
      onNavigate: () => {},
    })
  );
  assert.ok(incHtml.includes('Bounded Window Disclosure'), 'IncidentsPage must render bounded disclosure');
  assert.ok(!incHtml.includes('<script>alert'), 'Hostile incident ID must be HTML-escaped');
  assert.ok(incHtml.includes('&lt;script&gt;alert'), 'Escaped text must be preserved');
  console.log('[PASS] Component Test 1: IncidentsPage bounded disclosure & XSS escaping verified.');

  // 2. InvestigationPage renders empty state safely when no incident selected
  const invEmptyHtml = renderToStaticMarkup(
    React.createElement(InvestigationPage, {
      incidents: [],
      selectedIncidentId: null,
      onSelectIncident: () => {},
    })
  );
  assert.ok(invEmptyHtml.includes('No Incident Selected'));
  console.log('[PASS] Component Test 2: InvestigationPage empty state verified.');

  // 3. InvestigationPage renders workspace tabs and hostile incident header safely
  const invHtml = renderToStaticMarkup(
    React.createElement(InvestigationPage, {
      incidents: [
        {
          incident_id: 'inc-w7d-01',
          max_severity: 'CRITICAL',
          status: 'TRIAGED',
          first_seen: '2026-12-18T10:00:00Z',
          last_seen: '2026-12-18T10:05:00Z',
        },
      ],
      selectedIncidentId: 'inc-w7d-01',
      onSelectIncident: () => {},
      onNavigate: () => {},
    })
  );
  assert.ok(invHtml.includes('Evidence &amp; Timeline'));
  assert.ok(invHtml.includes('Trust &amp; Risk'));
  assert.ok(invHtml.includes('MITRE &amp; AI Reasoning'));
  assert.ok(invHtml.includes('Analyst Feedback'));
  console.log('[PASS] Component Test 3: InvestigationPage 4-tab workspace structure verified.');

  // 4. MitrePage renders pinned v15.0 catalog header & UNMAPPED disclaimer
  const mitreHtml = renderToStaticMarkup(
    React.createElement(MitrePage, {
      incidents: [{ incident_id: 'inc-unmapped-1', max_severity: 'MEDIUM', status: 'OPEN' }],
      onSelectIncident: () => {},
      onNavigate: () => {},
    })
  );
  assert.ok(mitreHtml.includes('v15.0'));
  assert.ok(mitreHtml.includes('UNMAPPED'));
  console.log('[PASS] Component Test 4: MitrePage v15.0 catalog & UNMAPPED disclosure verified.');

  console.log('=== ALL 4 W7-D REACT COMPONENT TESTS PASSED ===');
} finally {
  await vite.close();
}
