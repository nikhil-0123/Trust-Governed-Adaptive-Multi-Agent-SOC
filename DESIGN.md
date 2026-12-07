---
name: TGAM-SOC Analyst Console
description: Operate-mode enterprise dark-slate and cyber-cyan visual system for Trust-Governed Adaptive Multi-Agent SOC monitoring, investigation, and human-in-the-loop governance.
colors:
  soc-bg: "#080c14"
  soc-surface: "#0f172a"
  soc-card: "#131e36"
  soc-panel: "#162342"
  soc-border: "#1e293b"
  soc-border-light: "#334155"
  soc-cyan: "#06b6d4"
  soc-blue: "#3b82f6"
  soc-indigo: "#6366f1"
  soc-purple: "#8b5cf6"
  soc-emerald: "#10b981"
  soc-amber: "#f59e0b"
  soc-medium-yellow: "#eab308"
  soc-rose: "#f43f5e"
  soc-text-main: "#f1f5f9"
  soc-text-muted: "#94a3b8"
typography:
  display:
    fontFamily: "ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, sans-serif"
    fontSize: "1.5rem"
    fontWeight: 700
    lineHeight: 1.2
    letterSpacing: "-0.025em"
  headline:
    fontFamily: "ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, sans-serif"
    fontSize: "1rem"
    fontWeight: 700
    lineHeight: 1.35
    letterSpacing: "0em"
  title:
    fontFamily: "ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, sans-serif"
    fontSize: "0.875rem"
    fontWeight: 600
    lineHeight: 1.4
    letterSpacing: "0em"
  body:
    fontFamily: "ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, sans-serif"
    fontSize: "0.875rem"
    fontWeight: 400
    lineHeight: 1.5
    letterSpacing: "0em"
  label:
    fontFamily: "ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace"
    fontSize: "0.75rem"
    fontWeight: 600
    lineHeight: 1.35
    letterSpacing: "0.05em"
rounded:
  sm: "4px"
  md: "8px"
  lg: "12px"
  full: "9999px"
spacing:
  xs: "4px"
  sm: "8px"
  md: "16px"
  lg: "24px"
  xl: "32px"
components:
  button-primary:
    backgroundColor: "#0891b2"
    textColor: "#ffffff"
    rounded: "{rounded.md}"
    padding: "8px 16px"
  button-approve:
    backgroundColor: "#059669"
    textColor: "#ffffff"
    rounded: "{rounded.md}"
    padding: "8px 16px"
  button-reject:
    backgroundColor: "#e11d48"
    textColor: "#ffffff"
    rounded: "{rounded.md}"
    padding: "8px 16px"
  button-secondary:
    backgroundColor: "{colors.soc-panel}"
    textColor: "#e2e8f0"
    rounded: "{rounded.md}"
    padding: "6px 12px"
  card-surface:
    backgroundColor: "{colors.soc-card}"
    textColor: "{colors.soc-text-main}"
    rounded: "{rounded.lg}"
    padding: "20px"
  input-field:
    backgroundColor: "{colors.soc-surface}"
    textColor: "#ffffff"
    rounded: "{rounded.md}"
    padding: "8px 12px"
---

# Design System: TGAM-SOC Analyst Console

> **Evidence Note:** This document captures the **incumbent visual system** observed in `SOC/dashboard/` (`tailwind.config.js`, `src/index.css`, `src/components/`, and `src/pages/`) alongside **target governance standards** required by `.agents/rules/frontend-skill-governance.md`, `gravitas-lite`, `impeccable` (Operate mode), and `emil-design-eng`. Incumbent implementations and target hardening requirements are explicitly distinguished throughout.

## Overview

**Creative North Star: "The Instrument-Grade Operations Desk"**

TGAM-SOC is an Operate-mode defensive security workbench (`SOC/dashboard/`) designed for sustained analyst vigilance under live polling. Its visual identity pairs deep obsidian-navy surfaces (`soc-bg`, `soc-surface`, `soc-card`) with crisp hairline borders and a disciplined semantic signal palette so that critical alerts, unverified reasoning claims, and pending human-approval gates cut cleanly through dense telemetry without decorative clutter.

Familiarity and precision outrank expressive novelty. Every surface—from KPI summary cards and filterable incident tables to claim-verification trees and human-in-the-loop containment panels—relies on consistent tabular typography, restrained elevation, and unambiguous separation between probabilistic AI findings, deterministic Trust/Risk scores, and endpoint command execution states.

**Key Characteristics:**
- **Dark-first high-contrast surfaces**: Deep navy canvas (`#080c14`) stepping cleanly through surface (`#0f172a`), card (`#131e36`), and interactive panel (`#162342`).
- **Functional color restraint**: Cyber cyan (`#06b6d4`) marks active navigation, focus rings, and system telemetry; rose, amber, yellow, blue, emerald, and purple are reserved strictly for severity, governance, trust/risk, OS, and reasoning provenance semantics.
- **Monospace forensic precision**: Identifiers (`incident_id`, `detection_event_id`, `agent_id`, `command_id`), UTC timestamps, percentages, and MITRE ATT&CK technique IDs (`T1110`, `T1059.001`) render in monospace (`font-mono`).
- **Zero decorative distraction**: No infinite decorative motion, no emojis in production UI chrome, and zero fabricated telemetry placeholders.

## Colors

The palette is built on deep navy-slate neutrals paired with high-legibility semantic signals defined in `SOC/dashboard/tailwind.config.js`.

### Primary
- **Cyber Telemetry Cyan** (`soc-cyan`, `#06b6d4`; action fills `#0891b2` / `cyan-600`): Primary brand accent, active navigation tab highlights, focus borders, primary save/apply buttons, and interactive identifiers (`incident_id`, `agent_id`).

### Secondary
- **AI Reasoning Violet** (`soc-purple`, `#8b5cf6`) & **Assessment Indigo** (`soc-indigo`, `#6366f1`): Reserved for multi-agent reasoning provenance (`AnalysisPage`, LangGraph/Ollama status pill in `Header`), synthesis recommendations, and assessment/provenance trail markers.
- **Telemetry Blue** (`soc-blue`, `#3b82f6`): Used for `LOW` severity badges, informational safety banners (`ResponseSafetyNotice`), and Windows OS badges (`OsBadge`).

### Neutral
- **Deep Command Canvas** (`soc-bg`, `#080c14`): Root viewport background (`body` in `index.html` and `App.jsx`).
- **Elevated Shell Surface** (`soc-surface`, `#0f172a`): Sticky header, navigation bar, modal shells, and footer strip.
- **Primary Card Container** (`soc-card`, `#131e36`): Standard container surface for KPI cards, charts, tables, and detail panels.
- **Interactive Control Panel** (`soc-panel`, `#162342`): Secondary button fills and hoverable control surfaces.
- **Hairline Divider** (`soc-border`, `#1e293b`) & **Raised Control Border** (`soc-border-light`, `#334155`): Primary 1px structural framing and form-control strokes.
- **Primary Ink** (`soc-text-main`, `#f1f5f9`) & **Muted Metadata Ink** (`soc-text-muted`, `#94a3b8`): High-contrast primary copy and secondary labels/timestamps.

### Functional Severity, Governance, and Domain Semantics
All semantic states must pair color with explicit uppercase text labels and icons (never color alone):

| Domain | State / Level | Semantic Color | Incumbent Usage (`Badges.jsx`, `SeverityPieChart.jsx`, Pages) |
|---|---|---|---|
| **Incident Severity** | `CRITICAL` | Rose (`#f43f5e`) | `bg-rose-950/70 text-rose-300 border-rose-700/60`, chart slice `#f43f5e` |
| | `HIGH` | Amber (`#f59e0b`) | `bg-amber-950/70 text-amber-300 border-amber-700/60`, chart slice `#f59e0b` |
| | `MEDIUM` | Yellow (`#eab308`) | `bg-yellow-950/60 text-yellow-300 border-yellow-700/50`, chart slice `#eab308` |
| | `LOW` | Blue (`#3b82f6`) | `bg-blue-950/60 text-blue-300 border-blue-700/50`, chart slice `#3b82f6` |
| | `UNKNOWN` | Slate (`#334155`) | `bg-slate-800 text-slate-300 border-slate-700` |
| **Governance Decision** | `AUTO_APPROVE` | Emerald (`#10b981`) | `bg-emerald-950/70 text-emerald-300 border-emerald-600/60` |
| | `HUMAN_APPROVAL` | Amber (`#f59e0b`) | `bg-amber-950/70 text-amber-300 border-amber-600/60` |
| | `HOLD` | Orange (`#fb923c`) | `bg-orange-950/70 text-orange-300 border-orange-600/60` |
| | `REJECT` | Rose (`#f43f5e`) | `bg-rose-950/70 text-rose-300 border-rose-600/60` |
| | `ESCALATE` | Purple (`#8b5cf6`) | `bg-purple-950/70 text-purple-300 border-purple-600/60` |
| **Approval / Command Lifecycle** | `PENDING` / `SENT` | Amber / Blue | `PENDING`: amber border/text; `SENT`: blue border/text |
| | `APPROVED` / `EXECUTED` / `VERIFIED` | Emerald (`#10b981`) | Positive verification, analyst approval, executed command |
| | `NOT_REQUIRED` (`AUTO_APPROVE`) / `SIMULATED` / `PARTIAL` | Cyan (`#06b6d4`) | Autonomous policy path (`approval_status = NOT_REQUIRED`), simulated endpoint receipt |
| | `REJECTED` / `FAILED` / `CONTRADICTED` | Rose (`#f43f5e`) | Rejected mitigation, failed command, contradicted claim |
| **Endpoint OS** | Windows | Blue (`#3b82f6`) | `Monitor` icon + `bg-blue-500/10 text-blue-300` |
| | Ubuntu Linux | Orange (`#fb923c`) | `Terminal` icon + `bg-orange-500/10 text-orange-300` |
| **Trust vs. Risk Axes** | Trust Score | Emerald/Teal | Gradient `from-teal-500 to-emerald-400` (`GovernancePage`), `from-emerald-600 to-emerald-400` (`AnalysisPage`) |
| | Risk Score | Amber-to-Rose | Gradient `from-amber-500 to-rose-500` |

### Named Rules
**The Semantic Purity Rule.** Reserve `#f43f5e` (Rose), `#f59e0b` (Amber), and `#10b981` (Emerald) exclusively for threat severity, governance verdicts, health status, and Trust/Risk scores—never for decorative branding or inactive chrome.

**The Dual-Cue Rule.** Every severity, decision, verification, and endpoint status indicator must combine color with an explicit uppercase label and/or Lucide icon so status remains legible under color-vision deficiency.

## Typography

**Body & UI Font:** System sans stack (`ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, sans-serif`) with OpenType stylistic features `"cv02", "cv03", "cv04", "cv11"` configured in `SOC/dashboard/src/index.css`.
**Label & Forensic Mono Font:** `ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace` configured in `tailwind.config.js`.

**Character:** Compact, fixed-rem Operate-mode hierarchy (no fluid `clamp()` display typography). System sans drives page headings, descriptions, and multi-agent narrative prose; monospace drives KPI figures, IDs, timestamps, filter selects, badges, and JSON/evidence payloads.

### Hierarchy
- **Display / KPI Numeral** (`700`, `1.5rem` / `text-2xl`, `line-height: 1.2`, `tracking-tight`, `font-mono`): Primary KPI values in `MetricCard`, Trust/Risk percentages in `GovernancePage`.
- **Headline / Page Header** (`700`, `1rem` / `text-base`, `line-height: 1.35`, `font-sans` or `font-mono`): Active case IDs (`InvestigationPage`, `AnalysisPage`, `GovernancePage`), section page titles (`MitrePage`, `EndpointsPage`), and header brand title (`TGAM-SOC`).
- **Title / Card Header** (`600`, `0.875rem` / `text-sm`, `line-height: 1.4`): Card and panel section titles (`Severity Distribution`, `Claim Verification Matrix`, `Authoritative Governance Decision`).
- **Body / Narrative** (`400`, `0.875rem` / `text-sm` or `0.75rem` / `text-xs`, `line-height: 1.5–1.625`): Executive incident summaries, verification reasons, architecture notices, and recommendation rationales.
- **Label / Micro-Metadata** (`600–700`, `0.625rem–0.75rem` / `text-[10px]`–`text-xs`, `tracking-wider`/`tracking-widest`, `uppercase`, `font-mono`): Table headers, field keys (`EVENT ID:`, `DECISION ID:`), badge tags, and section kickers.

### Named Rules
**The Tabular Lock Rule.** All live timestamps (`Header` UTC clock), KPI counts, Trust/Risk percentages, confidence scores, and paginated table numeric columns must apply `tabular-nums` so 12s–15s polling updates never jitter column widths.

**The Prose Measure Rule.** Long-form AI narratives (`incident_summary`, `verification_reason`, policy notices) should remain readable (`leading-relaxed`, constrained within 65–75ch where practical) while compact telemetry tables may span full container width.

## Layout

- **Shell Structure (`App.jsx`)**: Full-height flex column (`min-h-screen flex flex-col`) composed of:
  1. **Sticky Top Header (`Header.jsx`, height `64px` / `h-16`)**: Brand mark (`TGAM-SOC` + `Console v1.0`), live UTC clock (`hidden lg:flex`), LangGraph/Ollama health pill (`hidden md:flex`), Backend `ONLINE`/`OFFLINE`/`CHECKING` status pill, manual refresh button, and Settings button.
  2. **Horizontal Tab Navigation (`Navigation.jsx`)**: Seven primary tabs (`SOC Overview`, `Incidents` with live count badge, `Investigation` with truncated `selectedIncidentId` sub-label, `AI Analysis`, `Trust & Governance`, `MITRE ATT&CK`, `Endpoints`) with horizontal scroll overflow on narrow screens.
  3. **Centered Workspace Container (`main`)**: `max-w-7xl w-full mx-auto px-4 sm:px-6 lg:px-8 py-6` with vertical section spacing `space-y-6` (`24px`).
  4. **Persistent Audit Footer**: Single compact row displaying system identity and integrity commitments (`Append-Only Governance • Zero Fabricated Data • Live API Synchronized`).
- **Grid Systems**:
  - **KPI Strip (`OverviewPage`)**: `grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-4` (5 cards).
  - **Overview Split**: `grid-cols-1 lg:grid-cols-3 gap-6` (1/3 Severity chart, 2/3 Recent Incidents stream).
  - **Incidents Master-Detail**: `grid-cols-1 lg:grid-cols-3 gap-6` (table spans 2 cols when `selectedIncident` is active, 3 cols otherwise; triage drawer occupies 1 col).
  - **3-Stage Reasoning Pipeline (`AnalysisPage`)**: `grid-cols-1 md:grid-cols-3 gap-4`, followed by `2/3` Narrative + `1/3` Trust/Risk Context.
  - **MITRE Matrix (`MitrePage`)**: Horizontal scrollable flex strip of fixed-width `w-64` (`256px`) tactic columns (`inline-flex gap-3 min-w-full`).
  - **Endpoint Fleet (`EndpointsPage`)**: `grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-5`.
- **Spacing Rhythm**: 4px base grid (`4px`, `8px`, `12px`, `16px`, `20px`, `24px`, `32px`), with `16px–24px` (`p-4` to `p-6`) internal card padding and `16px–24px` (`gap-4` to `gap-6`) inter-card gutters.

## Elevation & Depth

TGAM-SOC uses **tonal surface stepping combined with 1px structural borders** rather than heavy drop-shadow hierarchies.

- **Resting Surfaces**: Flat tonal progression from `#080c14` (`soc-bg`) -> `#0f172a` (`soc-surface`) -> `#131e36` (`soc-card`) framed by `1px solid #1e293b` (`soc-border`).
- **Translucent Chrome (`Header.jsx`)**: Sticky header uses `bg-soc-surface/90 backdrop-blur`; decorative glassmorphism utilities (`.glass-panel`, `.cyber-glow-*`, unused Vite template styles/assets) were removed during Phase 2–3 stabilization.
- **Modal Backdrops**: Fixed full-viewport overlays at `z-50` with `bg-black/80` and `backdrop-blur-sm`, containing `shadow-2xl` elevated dialogs (`max-w-md` to `max-w-3xl`).

### Named Rules
**The Tonal Border Rule.** Structural hierarchy at rest is communicated via surface step (`#080c14` -> `#0f172a` -> `#131e36`) and `1px` borders (`#1e293b` / `#334155`); reserve strong shadows and backdrops strictly for sticky headers, tooltips, and modal dialogs.

## Shapes

- **Outer Containers & Cards**: Softly rounded `12px` (`rounded-xl`) across KPI cards, tables, investigation panels, endpoint cards, and modal dialogs.
- **Interactive Controls & Inputs**: `8px` (`rounded-lg`) on buttons, `<select>` dropdowns, search inputs, navigation tabs, and callout banners.
- **Badges, Technique Tags & Micro-Chips**: `4px–6px` (`rounded` / `rounded-md`) for severity, OS, MITRE IDs, and action tags; `9999px` (`rounded-full`) for live status pills (`Backend: ONLINE`, `AI: ...`, claim verification verdict pills, and progress bar tracks).
- **Custom Scrollbar (`index.css`)**: `6px` width/height, `#0f172a` track, `#334155` thumb (`3px` radius), `#475569` hover thumb.

## Components

### Buttons
- **Primary Action (Save, Poll, Resolve Gap)**: Solid cyan (`bg-cyan-600 hover:bg-cyan-500 text-white`), `8px` radius, `px-3` to `px-4`, `py-1.5` to `py-2`.
- **Governance Approve**: Emerald-to-teal fill (`bg-gradient-to-r from-emerald-600 to-teal-600`), disabled at `opacity-50` during dispatch.
- **Destructive / Reject**: Rose fill (`bg-rose-600 hover:bg-rose-500`) for confirmed rejection; outlined rose (`bg-rose-950/60 text-rose-300 border-rose-800/80`) for prune/reject triggers.
- **Secondary / Ghost Utility**: `bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700` (Refresh, History, JSON, Cancel).
- **Target Standard**: Every button must have an explicit `type="button"` (unless `type="submit"` inside a form), visible `:focus-visible` ring (`focus-visible:ring-2 focus-visible:ring-cyan-400 focus-visible:ring-offset-2 focus-visible:ring-offset-soc-bg`), and clear `disabled:` styling.

### Chips & Badges (`Badges.jsx`)
- **Components**: `SeverityBadge`, `StatusBadge`, `DecisionBadge`, `OsBadge`, `MitreBadge`, `ApprovalStatusBadge`, `ActionBadge`.
- **Implementation State**: Compact `font-mono` bordered pills (`px-2 py-0.5` to `px-2.5 py-1`). `DecisionBadge` distinguishes `HOLD` (orange) from `REJECT` (rose); `SeverityBadge` and `OverviewPage.jsx` use static semantic colors paired with Lucide icons and uppercase text (distracting continuous `animate-pulse` / `animate-ping` animations and emojis removed in Phase 2).

### Cards & Containers
- **Standard Card**: `bg-soc-card border border-soc-border rounded-xl p-5` (or `p-6` for primary governance/analysis panels), separated internally by `border-b border-slate-800` headers.
- **`MetricCard` (`MetricCard.jsx`)**: Displays uppercase muted label, `text-2xl font-mono font-bold` figure, optional trend text, subtitle, and bordered `40px` icon badge (`cyan`, `rose`, `amber`, `emerald`, `purple`).

### Inputs & Controls
- **Text / Password / Number / Textarea / Select**: `bg-slate-900` (or `bg-slate-950` inside modals), `border border-slate-700`, `rounded-lg`, `text-xs`/`text-sm font-mono text-white`, `focus:outline-none focus:border-cyan-500`.
- **Target Standard**: All inputs require associated `<label htmlFor>` or `aria-label` attributes and visible `:focus-visible` outlines (not border-color change alone).

### Navigation (`Navigation.jsx`)
- **Pattern**: Horizontal scrollable tab bar with 7 tabs. Active state uses `bg-cyan-500/10 text-cyan-300 border border-cyan-500/30`; inactive uses `text-slate-400 hover:text-slate-200 hover:bg-slate-800/60`.
- **Target Standard**: Use proper `role="tablist"` / `role="tab"` / `aria-selected` semantics and keyboard arrow/tab focus rings.

### Tables, Charts & Data Visualization
- **Incident & Command Tables (`IncidentsPage.jsx`, `GovernancePage.jsx`)**:
  - Header row: `bg-slate-900/70 text-[11px] font-mono uppercase text-slate-400 border-b border-slate-800`.
  - Body rows: `divide-y divide-slate-800/60`, hover `hover:bg-slate-800/40`, selected row `bg-cyan-950/40 border-l-2 border-cyan-400`.
  - Pagination (`IncidentsPage`): `PAGE_SIZE = 15`, Prev/Next controls with page count.
- **Severity Donut Chart (`SeverityPieChart.jsx`)**:
  - Uses Recharts `ResponsiveContainer` inside a fixed `h-52` (`208px`) container (`innerRadius={50}`, `outerRadius={75}`, `paddingAngle={4}`, `#0f172a` 2px cell stroke, custom dark tooltip, bottom legend).
  - Never fabricates zero-value slices (`filter(d => d.value > 0)`), rendering an explicit empty-state message when `data.length === 0`.
- **MITRE ATT&CK Heatmap (`MitrePage.jsx`)**:
  - Renders 9 Enterprise tactic columns (`Initial Access` through `Impact`, plus dynamic `Other Mapped` column when backend returns additional techniques).
  - Active technique cards highlight in rose (`bg-rose-950/30 border-rose-800/80`) with incident count and event count; unhit techniques display `Monitored` in muted slate.

### Agent Trust & Risk Visualization (`AnalysisPage.jsx`, `GovernancePage.jsx`)
- **Dual-Axis Gauges**: Trust Score (`0.0–1.0` formatted as `0.0%–100.0%`, emerald/teal bar) and Risk Score (`0.0–1.0` formatted as `0.0%–100.0%`, amber-to-rose bar) are rendered side-by-side inside `rounded-full` tracks (`h-2` in `AnalysisPage`, `h-3` in `GovernancePage`).
- **Transparency & Formula Provenance**: Displays `formula_version` (e.g., `linear_weighted_v1`), `trust_explanation`, `risk_explanation`, correlated event count, and max severity. Missing scores render an explicit `EmptyState` (`Trust Score Not Calculated` / `Risk Score Not Calculated`) rather than `0%`.
- **Reasoning Pipeline & Provenance (`AnalysisPage.jsx`)**:
  - Three-stage card strip (`Stage 1: Analysis Agent`, `Stage 2: Verification Agent`, `Stage 3: Synthesis Agent`) showing claim counts, prompt version, verified/refuted counts, and proposed actions.
  - Execution Mode badge explicitly distinguishes `Real Local LLM` (emerald), `Mock Fallback` (amber, with `fallback_reason` box), and `Deterministic Mock` (slate), alongside `model_provenance` and `execution_time_ms`.
  - Interactive **Claim Verification Matrix** supports tab filtering (`All Claims`, `Verified`, `Refuted`), search across ID/type/statement/MITRE ID, expandable analytic reasoning + verification rationale + copyable `supporting_evidence` IDs + `contradictory_evidence`.

### Incident & Alert Presentation (`OverviewPage.jsx`, `IncidentsPage.jsx`, `InvestigationPage.jsx`)
- **Chronological & Triage Hierarchy**: Presents `incident_id`, `SeverityBadge`, `StatusBadge`, governance/approval state, `first_seen` / `last_seen`, and pipeline progress (`Correlated` -> `Risk Assessed` -> `AI Analyzed`).
- **Forensic Drill-Down (`InvestigationPage.jsx`)**: Pairs **Correlated Incident Entities** (type badge + value + route to Governance) and **MITRE ATT&CK Threat Mapping** above the **Durable Evidence Timeline** (`#N`, `detector_name`, `SeverityBadge`, `OsBadge`, confidence `%`, timestamp, `JSON` modal trigger, `detection_event_id`, `agent_id (hostname)`, `source_event_id`, and `evidence` JSON preview).

### Governance Approval Interfaces (`GovernancePage.jsx`)
- **Safety & Policy Notices (`ArchitectureNotices.jsx`)**: `GovernancePolicyNotice` (immutable decisions, `HTTP 501` override policy) and `ResponseSafetyNotice` (execution safety boundary).
- **Authoritative Decision Card**: `DecisionBadge`, `decision.reason`, `decision_id`, `policy_version`, `created_at`.
- **HITL Mitigation Control Panel**:
  - When `approvalStatus === 'PENDING'`: Prominent amber review panel with `Approve & Execute All` and `Reject` (opens rationale modal requiring non-empty reason), plus per-recommendation `Customize` (opens parameter modal for IP, PID/process name, username, analyst note, and `Safe Simulation Mode` checkbox defaulting to `true`) and single-action `Approve`.
  - When `APPROVED` / `AUTO_APPROVED` / `REJECTED`: Distinct banner state + live **Dispatched Endpoint Commands** audit table (`command_id`, `ActionBadge`, `agent_id`, `parameters`, `status`, `View` JSON trigger).
  - **Provenance Audit Trail**: Step chain (`Incident` -> `Assessment` -> `Analysis` -> `Governance Decision`) + `Verify 501 Override Blocker` self-test button + **Event Payload Collision Audit** (`/api/v1/conflicts`).

### Modals & Overlays (`SettingsModal.jsx`, `JsonModal.jsx`, `GovernancePage.jsx`, `MitrePage.jsx`, `EndpointsPage.jsx`)
- **Incumbent Pattern**: Fixed `z-50` overlay (`role="dialog"`, `aria-modal="true"`) with `Escape` key listener and internal scroll (`max-h-[85vh]` / `max-h-[90vh]`).
- **Target Standard**: All dialogs must include `aria-labelledby`, initial focus placement, focus trapping while open, and focus restoration to the triggering control on close.

## Do's and Don'ts

### Do:
- **Do** preserve the React 19, Vite, JavaScript/JSX, Tailwind CSS v3, Lucide React, and Recharts stack in `SOC/dashboard/`.
- **Do** apply `tabular-nums` and reserved container heights (`h-52` charts, fixed table column widths/truncation) so background polling (`12s`/`15s`) causes zero layout shift.
- **Do** surface explicit provenance (`Real Local LLM`, `Mock Fallback`, `Deterministic Mock`), `formula_version`, and simulation status (`simulate=true`) honestly.
- **Do** pair every status/severity color with text and a Lucide icon, and keep `JSON` inspection modals available for raw audit payloads.
- **Do** use explicit `<button type="button">` elements (never clickable `<div>` elements without keyboard handlers and roles) for interactive rows and cards.

### Don't:
- **Don't** introduce Next.js, RSC, `"use client"` directives, Tailwind v4 syntax, or unapproved dependencies.
- **Don't** fabricate incidents, zero-data chart slices, fake trust/risk scores (`0%` for `null`), or simulated backend responses disguised as live data.
- **Don't** add infinite decorative animations (`animate-ping`, `animate-pulse` on static cards/badges) or emojis (`⚡`, `⏳`, `✓`, `✕`) in production UI copy.
- **Don't** imply manual containment works directly from `EndpointsPage` (`HTTP 403`) or that governance decisions can be overwritten (`HTTP 501`).
- **Don't** contradict backend configuration in UI copy (e.g., verify `governance_config.json` thresholds and `governance_worker.py` `approval_status` values before displaying policy rules).

---

## Loading, Empty, Error and Disconnected States

- **Loading (`LoadingSkeleton.jsx`)**: Skeleton placeholders render column-aligned `card` (`1–5` columns mapped cleanly to caller counts), `table` (header + N rows), and `row` (N rows) placeholders with `animate-pulse motion-reduce:animate-none`.
- **Empty (`EmptyState.jsx`)**: Dashed slate container (`border-dashed border-slate-700/60 bg-soc-card/40`) with `Inbox` (or custom) icon, title, and actionable description. Used across zero-incident, zero-evidence, zero-entity, zero-MITRE, uncalculated Trust/Risk, and zero-endpoint states.
- **Error (`ErrorState.jsx`)**: Rose-tinted alert box classifying `401 Unauthorized` (`KeyRound` + `Configure API Bearer Token` button), network disconnection (`WifiOff`), and generic API failures (`AlertCircle`), paired with `Retry Query`.
- **Backend Disconnected & Stale Sync (`App.jsx`, `Header.jsx`)**: Initial-load failures render `ErrorState` (`syncStatus = 'failed'`). Once valid incidents have loaded, background polling failures preserve cached `incidents`, update `Header` to `STALE CACHE` or `DISCONNECTED (STALE)`, and display a non-destructive stale-telemetry banner with last-sync timestamp (`tabular-nums`) and manual `Retry Sync` / `Settings` actions.
- **Page-Level Error Isolation (`ErrorBoundary.jsx`)**: Each routed page is wrapped in a React `ErrorBoundary` keyed by `${activeTab}:${selectedIncidentId}` so malformed payloads or runtime render exceptions degrade only the active view while keeping `Header`, `Navigation`, and `SettingsModal` operational.

## Accessibility Requirements

- **Keyboard Operability (Implemented)**: Interactive list rows (`OverviewPage`), table rows (`IncidentsPage` with `tabIndex={0}` and `Enter`/`Space`), claim accordions/buttons (`AnalysisPage`), and technique cards (`MitrePage`) use semantic `<button type="button">` or keyboard-activated controls.
- **Focus Indicators (Implemented)**: Consistent `focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400` applied across buttons, tabs, links, inputs, selects, rows, and `ErrorBoundary` recovery actions.
- **ARIA & Landmarks (Implemented)**: Explicit `aria-label`/`aria-labelledby` attributes cover icon buttons, dialogs, unique `customize-simulate-checkbox` toggle labeling, `Navigation` (`role="tablist"`/`role="tab"`), and `role="status"` live status banners (`GovernancePage`, `EndpointsPage`, `App.jsx`).
- **Modal Focus Management (Implemented)**: `useModalFocusTrap` traps Tab focus, handles `Escape` dismissal, and restores focus across `SettingsModal`, `JsonModal`, `GovernancePage` Rejection/Customize modals, `MitrePage` Technique modal, and `EndpointsPage` History/Delete/Epoch modals.

## Responsive Behaviour

- **Viewports**: Must operate cleanly across desktop (`>=1280px`), laptop/tablet (`768px–1024px`), and narrow mobile (`360px–640px`).
- **Navigation**: `Navigation.jsx` uses horizontal overflow scrolling (`overflow-x-auto`) with `whitespace-nowrap` tabs.
- **Tables & Matrix**: `IncidentsPage` hides `Last Seen` below `sm` (`hidden sm:table-cell`) and stacks the triage drawer below the table below `lg`; `GovernancePage` commands table wraps in `overflow-x-auto`; `MitrePage` scrolls horizontally across `w-64` tactic columns.
- **Header**: Hides subtitle below `sm`, AI health pill below `md`, and UTC clock below `lg` to prevent top-bar overflow.

## Animation and Interaction Guidelines

- **Operate-Mode Restraint (`emil-design-eng` + `impeccable` Operate mode)**: Transitions must communicate state changes rapidly (`150ms–250ms` ease-out) without blocking analyst flow.
- **Composite-Only Properties**: Animate only `transform` and `opacity` (plus subtle color/border transitions on hover). Never animate layout geometry (`width`, `height`, `top`, `left`) except explicit determinate progress bars (`Trust`/`Risk` fill bars, which should use `scaleX` or respect reduced motion).
- **Removed Distracting & Undefined Animations (Implemented)**:
  - Removed continuous `animate-ping`, static `animate-pulse` status dots, undefined utility animations (`animate-fade-in`, `animate-fadeIn`), and unused `--ease-*` tokens. Reserved `animate-spin` strictly for active network refresh operations paired with `motion-reduce:animate-none`.
  - `.scrollbar-none` utility is explicitly defined in `SOC/dashboard/src/index.css`.
- **Reduced Motion**: Wrap transitions and any loading pulse in `@media (prefers-reduced-motion: reduce)` / Tailwind `motion-reduce:` utilities so motion-sensitive analysts experience instant state swaps.

## Performance Requirements

- **Polling Discipline**: `App.jsx` polls incidents + reasoning health every `12000ms`; `MitrePage` polls matrix every `15000ms`; `EndpointsPage` polls endpoints + evidence cache every `15000ms` (stabilized via `incidentsRef` so parent 12s ticks do not re-trigger fleet refreshes). All pollers pause when `document.hidden` is true, resume on `visibilitychange`, and abort in-flight `AbortController` requests on unmount or case switch.
- **Request Deduplication & Caching**: `EndpointsPage` caches incident evidence keyed by `${incident_id}:${updated_at}` (`evidenceCacheRef`), evicting entries outside the active 15-incident window to prevent unbounded memory growth.
- **Render & Bundle Hygiene**: Route-based `React.lazy` + `Suspense` splitting (`App.jsx`) paired with `vite.config.js` `rolldownOptions.output.manualChunks` (`react-vendor`, `charts-vendor`, `icons-vendor`) reduces the initial JS entry chunk from `761.98 kB` (`210.89 kB` gzip) to `30.50 kB` (`9.38 kB` gzip). `OverviewPage`, `SeverityPieChart`, `IncidentsPage`, `AnalysisPage`, and `MitrePage` memoize derived aggregations (`useMemo`), `Header` isolates its 1s UTC clock inside `<UtcClock />`, and Recharts containers remain explicitly sized (`h-52`).

## UI Acceptance Criteria

Any UI change in `SOC/dashboard/` is acceptable only when:
1. **Stack & Dependency Compliance**: Uses only approved packages in `SOC/dashboard/package.json` with zero Next.js/RSC constructs.
2. **Contract & Data Truthfulness**: All rendered fields map to real `/api/v1/*` responses; mock vs. local-LLM provenance and `simulate=true` safety boundaries are accurately represented with zero fabricated data.
3. **Layout Stability**: Background 12s/15s polling produces zero visible column/card jitter (`tabular-nums`, reserved chart/skeleton heights).
4. **Accessibility & Keyboard Parity**: Every interactive control, table row, claim accordion, and modal is keyboard-reachable with visible `:focus-visible` rings, proper `aria-label`s, and `Escape` dismissal.
5. **Verification Passes**: `npm test` (`node test_client_contract.js`), `npm run lint` (`oxlint`), and `npm run build` (`vite build`) pass cleanly from `SOC/dashboard/`, and live/browser behavior is verified when UI components change.
