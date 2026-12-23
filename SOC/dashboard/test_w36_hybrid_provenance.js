import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const clientSrc = fs.readFileSync(path.join(__dirname, 'src/api/client.js'), 'utf8');
const invSrc = fs.readFileSync(path.join(__dirname, 'src/pages/InvestigationPage.jsx'), 'utf8');

assert.ok(clientSrc.includes('getIncidentHybridStatus'), 'client.js must expose getIncidentHybridStatus');
assert.ok(clientSrc.includes('/hybrid-status'), 'client.js must call /hybrid-status');
assert.ok(invSrc.includes('getIncidentHybridStatus'), 'InvestigationPage must fetch hybrid status');
assert.ok(invSrc.includes('Endpoint Hybrid Rule'), 'InvestigationPage must render Hybrid Rule & ML Provenance section');
assert.ok(invSrc.includes('EXPERIMENTAL / NON-AUTHORITATIVE'), 'InvestigationPage must distinguish experimental ML');

console.log('test_w36_hybrid_provenance.js: PASS');
