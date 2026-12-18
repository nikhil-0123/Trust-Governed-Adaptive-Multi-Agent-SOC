import React, { useState, useMemo } from 'react';
import {
  ChevronRight,
  ChevronLeft,
  ShieldAlert,
  Cpu,
  Scale,
  RefreshCw,
  RotateCcw,
  Info,
} from 'lucide-react';
import { PageHeader } from '../components/common/PageHeader';
import { FilterBar } from '../components/common/FilterBar';
import { DataTable } from '../components/common/DataTable';
import { SeverityBadge, StatusBadge, DecisionBadge, ApprovalStatusBadge } from '../components/common/Badges';
import { LoadingSkeleton } from '../components/common/LoadingSkeleton';
import { ErrorState } from '../components/common/ErrorState';
import { Timestamp } from '../components/common/Timestamp';
import {
  INCIDENTS_API_CAP,
  filterAndSortIncidents,
  describeIncidentWindow,
  resolveVisibleIncidentSelection,
} from '../utils/incidentQueue';

const PAGE_SIZE = 15;

export function IncidentsPage({
  incidents = [],
  isLoading,
  isRefreshing = false,
  error,
  onRetry,
  onRefresh = null,
  onOpenSettings,
  selectedIncidentId,
  onSelectIncident,
  onNavigate,
}) {
  const [searchTerm, setSearchTerm] = useState('');
  const [severityFilter, setSeverityFilter] = useState('ALL');
  const [statusFilter, setStatusFilter] = useState('ALL');
  const [decisionFilter, setDecisionFilter] = useState('ALL');
  const [approvalFilter, setApprovalFilter] = useState('ALL');
  const [timeRange, setTimeRange] = useState('ALL');
  const [sortField, setSortField] = useState('updated_at');
  const [sortAsc, setSortAsc] = useState(false);
  const [page, setPage] = useState(1);

  const safeIncidents = useMemo(() => (Array.isArray(incidents) ? incidents : []), [incidents]);
  const windowMeta = useMemo(() => describeIncidentWindow(safeIncidents), [safeIncidents]);

  const filteredIncidents = useMemo(
    () =>
      filterAndSortIncidents(safeIncidents, {
        search: searchTerm,
        severity: severityFilter,
        status: statusFilter,
        decision: decisionFilter,
        approval: approvalFilter,
        timeRange,
        sortField,
        sortAsc,
      }),
    [safeIncidents, searchTerm, severityFilter, statusFilter, decisionFilter, approvalFilter, timeRange, sortField, sortAsc]
  );

  const totalPages = Math.max(1, Math.ceil(filteredIncidents.length / PAGE_SIZE));
  const safePage = Math.min(page, totalPages);
  const pagedIncidents = useMemo(() => {
    const start = (safePage - 1) * PAGE_SIZE;
    return filteredIncidents.slice(start, start + PAGE_SIZE);
  }, [filteredIncidents, safePage]);

  const { selectedIncident } = useMemo(
    () => resolveVisibleIncidentSelection(filteredIncidents, selectedIncidentId),
    [filteredIncidents, selectedIncidentId]
  );

  const navigateWithSelectedIncident = (tab) => {
    if (!selectedIncident?.incident_id) return;
    onSelectIncident(selectedIncident.incident_id);
    onNavigate(tab);
  };

  const toggleSort = (field) => {
    if (sortField === field) {
      setSortAsc((prev) => !prev);
    } else {
      setSortField(field);
      setSortAsc(false);
    }
  };

  const resetFilters = () => {
    setSearchTerm('');
    setSeverityFilter('ALL');
    setStatusFilter('ALL');
    setDecisionFilter('ALL');
    setApprovalFilter('ALL');
    setTimeRange('ALL');
    setSortField('updated_at');
    setSortAsc(false);
    setPage(1);
  };

  if (isLoading) {
    return (
      <div className="space-y-4">
        <LoadingSkeleton count={5} type="table" />
      </div>
    );
  }

  if (error) {
    return (
      <ErrorState
        error={error}
        onRetry={onRetry}
        onOpenSettings={onOpenSettings}
        title="Unable to Load Incidents"
      />
    );
  }

  const columns = [
    {
      key: 'incident_id',
      label: 'Incident ID',
      sortable: true,
      render: (inc) => (
        <span className="font-mono font-semibold text-cyan-400 whitespace-nowrap">{inc.incident_id}</span>
      ),
    },
    {
      key: 'max_severity',
      label: 'Severity',
      sortable: true,
      render: (inc) => <SeverityBadge severity={inc.max_severity} />,
    },
    {
      key: 'status',
      label: 'Status',
      sortable: true,
      render: (inc) => <StatusBadge status={inc.status} />,
    },
    {
      key: 'governance_decision',
      label: 'Governance',
      sortable: false,
      render: (inc) =>
        inc.governance_decision ? (
          <DecisionBadge decision={inc.governance_decision} />
        ) : (
          <span className="text-soc-textMuted font-mono">Pending</span>
        ),
    },
    {
      key: 'last_seen',
      label: 'Last Seen',
      sortable: true,
      render: (inc) => <Timestamp value={inc.last_seen} mode="utc" showRelative />,
    },
    {
      key: 'actions',
      label: 'Inspect',
      sortable: false,
      headerClassName: 'text-right',
      cellClassName: 'text-right',
      render: (inc) => (
        <button
          type="button"
          aria-label={`Open investigation for ${inc.incident_id}`}
          onClick={(e) => {
            e.stopPropagation();
            onSelectIncident(inc.incident_id);
            onNavigate('investigation');
          }}
          className="inline-flex items-center gap-1 px-2 py-1 rounded bg-soc-panel hover:bg-soc-border border border-soc-border text-xs font-mono text-soc-textMain focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400"
        >
          <span>Investigate</span>
          <ChevronRight className="w-3.5 h-3.5" />
        </button>
      ),
    },
  ];

  return (
    <div className="space-y-5">
      <PageHeader
        title="Incident Queue"
        subtitle="Client-side filtering and pagination over the bounded backend incident window (zero per-incident list fan-out)."
        badges={
          <span className="px-2 py-0.5 rounded text-[11px] font-mono bg-soc-panel text-soc-textSecondary border border-soc-border tabular-nums">
            {filteredIncidents.length} matching / {windowMeta.returnedCount} returned
            {windowMeta.isBoundedAtLimit ? ` (API cap ${INCIDENTS_API_CAP})` : ''}
          </span>
        }
        actions={
          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={resetFilters}
              className="px-3 py-1.5 rounded-lg bg-soc-panel hover:bg-soc-border text-xs font-mono text-soc-textMain border border-soc-border flex items-center gap-1.5 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400"
            >
              <RotateCcw className="w-3.5 h-3.5" />
              <span>Reset</span>
            </button>
            {onRefresh && (
              <button
                type="button"
                onClick={onRefresh}
                disabled={isRefreshing}
                className="px-3 py-1.5 rounded-lg bg-soc-panel hover:bg-soc-border text-xs font-mono text-soc-textMain border border-soc-border flex items-center gap-1.5 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400"
              >
                <RefreshCw className={`w-3.5 h-3.5 ${isRefreshing ? 'animate-spin motion-reduce:animate-none text-cyan-400' : ''}`} />
                <span>Refresh</span>
              </button>
            )}
          </div>
        }
      />

      {/* Bounded Window Disclosure */}
      <div className="p-3.5 rounded-xl bg-soc-card border border-soc-border text-xs text-soc-textSecondary flex items-start gap-2.5">
        <Info className="w-4 h-4 text-cyan-400 shrink-0 mt-0.5" aria-hidden="true" />
        <div className="space-y-0.5">
          <p>
            <span className="font-semibold text-soc-textMain">Bounded Window Disclosure:</span>{' '}
            <span className="font-mono">GET /api/v1/incidents</span> returns up to {INCIDENTS_API_CAP} latest incidents.
            {windowMeta.windowStartUtc && windowMeta.windowEndUtc
              ? ` Available window: ${windowMeta.windowStartUtc} to ${windowMeta.windowEndUtc}.`
              : ''}
          </p>
          <p className="text-[11px] text-soc-textMuted">
            Per-incident Trust/Risk scores, host/agent entities, evidence counts, provenance, and MITRE mappings are not returned in the list payload and are loaded on-demand in Investigation.
          </p>
        </div>
      </div>

      {/* Filters */}
      <FilterBar
        searchValue={searchTerm}
        onSearchChange={(v) => {
          setSearchTerm(v);
          setPage(1);
        }}
        searchPlaceholder="Search incident ID, severity, status, decision..."
        searchLabel="Search incidents"
        summaryText={`${filteredIncidents.length} / ${safeIncidents.length}`}
        filters={[
          {
            id: 'incidents-severity-filter',
            label: 'Filter by severity',
            value: severityFilter,
            onChange: (v) => { setSeverityFilter(v); setPage(1); },
            options: [
              { value: 'ALL', label: 'All Severities' },
              { value: 'CRITICAL', label: 'Critical' },
              { value: 'HIGH', label: 'High' },
              { value: 'MEDIUM', label: 'Medium' },
              { value: 'LOW', label: 'Low' },
            ],
          },
          {
            id: 'incidents-status-filter',
            label: 'Filter by status',
            value: statusFilter,
            onChange: (v) => { setStatusFilter(v); setPage(1); },
            options: [
              { value: 'ALL', label: 'All Statuses' },
              { value: 'OPEN', label: 'Open' },
              { value: 'TRIAGED', label: 'Triaged' },
              { value: 'DECIDED', label: 'Decided' },
            ],
          },
          {
            id: 'incidents-decision-filter',
            label: 'Filter by governance decision',
            value: decisionFilter,
            onChange: (v) => { setDecisionFilter(v); setPage(1); },
            options: [
              { value: 'ALL', label: 'All Decisions' },
              { value: 'HUMAN_APPROVAL', label: 'Human Approval' },
              { value: 'HOLD', label: 'Hold' },
              { value: 'REJECT', label: 'Reject' },
              { value: 'AUTO_APPROVE', label: 'Auto Approve' },
            ],
          },
          {
            id: 'incidents-approval-filter',
            label: 'Filter by approval status',
            value: approvalFilter,
            onChange: (v) => { setApprovalFilter(v); setPage(1); },
            options: [
              { value: 'ALL', label: 'All Approvals' },
              { value: 'PENDING', label: 'Pending Review' },
              { value: 'APPROVED', label: 'Approved' },
              { value: 'REJECTED', label: 'Rejected' },
              { value: 'AUTO_APPROVED', label: 'Auto Approved' },
              { value: 'EXPIRED', label: 'Expired' },
              { value: 'NOT_REQUIRED', label: 'Not Required' },
            ],
          },
          {
            id: 'incidents-time-filter',
            label: 'Filter by time range',
            value: timeRange,
            onChange: (v) => { setTimeRange(v); setPage(1); },
            options: [
              { value: 'ALL', label: 'Full Window' },
              { value: '1H', label: 'Last 1h' },
              { value: '24H', label: 'Last 24h' },
              { value: '7D', label: 'Last 7d' },
            ],
          },
        ]}
      />

      {/* Main Grid */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        <div className="lg:col-span-2 space-y-3">
          <DataTable
            columns={columns}
            rows={pagedIncidents}
            rowKey={(inc) => inc.incident_id}
            sortField={sortField}
            sortAsc={sortAsc}
            onSort={toggleSort}
            selectedKey={selectedIncident?.incident_id ?? null}
            onRowActivate={(inc) => onSelectIncident(inc.incident_id)}
            emptyTitle="No Matching Incidents"
            emptyDescription="No incidents in the current 100-record window match the active filters."
            caption="Incident queue"
          />

          {totalPages > 1 && (
            <div className="px-4 py-3 rounded-xl border border-soc-border bg-soc-card flex items-center justify-between text-xs font-mono tabular-nums text-soc-textMuted">
              <span>Page {safePage} of {totalPages} (within {windowMeta.returnedCount}-record window)</span>
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={() => setPage((p) => Math.max(1, p - 1))}
                  disabled={safePage <= 1}
                  className="px-2.5 py-1 rounded bg-soc-panel hover:bg-soc-border disabled:opacity-40 text-soc-textMain border border-soc-border flex items-center gap-1"
                >
                  <ChevronLeft className="w-3.5 h-3.5" />
                  <span>Prev</span>
                </button>
                <button
                  type="button"
                  onClick={() => setPage((p) => Math.min(totalPages, p + 1))}
                  disabled={safePage >= totalPages}
                  className="px-2.5 py-1 rounded bg-soc-panel hover:bg-soc-border disabled:opacity-40 text-soc-textMain border border-soc-border flex items-center gap-1"
                >
                  <span>Next</span>
                  <ChevronRight className="w-3.5 h-3.5" />
                </button>
              </div>
            </div>
          )}
        </div>

        {selectedIncident ? (
          <div className="p-5 rounded-xl bg-soc-card border border-soc-border flex flex-col space-y-4">
            <div className="flex items-start justify-between gap-2 pb-3 border-b border-soc-border">
              <h2 className="text-sm font-bold font-mono text-soc-textMain truncate">
                {selectedIncident.incident_id}
              </h2>
              <SeverityBadge severity={selectedIncident.max_severity} />
            </div>

            <div className="space-y-2 text-xs">
              <div className="flex items-center justify-between py-1 border-b border-soc-border">
                <span className="text-soc-textMuted">Status:</span>
                <StatusBadge status={selectedIncident.status} />
              </div>
              {selectedIncident.governance_decision && (
                <div className="flex items-center justify-between py-1 border-b border-soc-border">
                  <span className="text-soc-textMuted">Governance:</span>
                  <DecisionBadge decision={selectedIncident.governance_decision} />
                </div>
              )}
              {selectedIncident.approval_status && (
                <div className="flex items-center justify-between py-1 border-b border-soc-border">
                  <span className="text-soc-textMuted">Approval:</span>
                  <ApprovalStatusBadge
                    status={selectedIncident.approval_status}
                    decision={selectedIncident.governance_decision}
                  />
                </div>
              )}
              <div className="flex items-center justify-between py-1 border-b border-soc-border">
                <span className="text-soc-textMuted">First Seen:</span>
                <Timestamp value={selectedIncident.first_seen} mode="utc" />
              </div>
              <div className="flex items-center justify-between py-1 border-b border-soc-border">
                <span className="text-soc-textMuted">Last Seen:</span>
                <Timestamp value={selectedIncident.last_seen} mode="utc" />
              </div>
              <div className="flex items-center justify-between py-1 border-b border-soc-border font-mono">
                <span className="text-soc-textMuted">Trust / Risk:</span>
                <span className="text-soc-textMuted">Load in Investigation</span>
              </div>
            </div>

            <div className="pt-2 space-y-2">
              <button
                type="button"
                onClick={() => navigateWithSelectedIncident('investigation')}
                className="w-full flex items-center justify-between px-3 py-2 rounded-lg bg-cyan-50 hover:bg-cyan-100 text-cyan-900 border border-cyan-300 dark:bg-cyan-950/40 dark:hover:bg-cyan-900/50 dark:text-cyan-300 dark:border-cyan-800/60 text-xs font-medium focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400"
              >
                <span className="flex items-center gap-2">
                  <ShieldAlert className="w-3.5 h-3.5 text-cyan-600 dark:text-cyan-400" />
                  Investigate Evidence, Assessment &amp; MITRE
                </span>
                <ChevronRight className="w-3.5 h-3.5" />
              </button>

              <button
                type="button"
                onClick={() => navigateWithSelectedIncident('ml-intelligence')}
                className="w-full flex items-center justify-between px-3 py-2 rounded-lg bg-purple-50 hover:bg-purple-100 text-purple-900 border border-purple-300 dark:bg-purple-950/40 dark:hover:bg-purple-900/50 dark:text-purple-300 dark:border-purple-800/60 text-xs font-medium focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400"
              >
                <span className="flex items-center gap-2">
                  <Cpu className="w-3.5 h-3.5 text-purple-600 dark:text-purple-400" />
                  Inspect AI Reasoning Output
                </span>
                <ChevronRight className="w-3.5 h-3.5" />
              </button>

              <button
                type="button"
                onClick={() => navigateWithSelectedIncident('governance')}
                className="w-full flex items-center justify-between px-3 py-2 rounded-lg bg-amber-50 hover:bg-amber-100 text-amber-900 border border-amber-300 dark:bg-amber-950/40 dark:hover:bg-amber-900/50 dark:text-amber-300 dark:border-amber-800/60 text-xs font-medium focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400"
              >
                <span className="flex items-center gap-2">
                  <Scale className="w-3.5 h-3.5 text-amber-600 dark:text-amber-400" />
                  Trust Score &amp; Governance Decision
                </span>
                <ChevronRight className="w-3.5 h-3.5" />
              </button>
            </div>
          </div>
        ) : (
          <div className="p-5 rounded-xl bg-soc-card border border-soc-border flex flex-col justify-center items-center text-center space-y-2 text-xs text-soc-textMuted">
            <Info className="w-5 h-5 text-soc-textMuted" aria-hidden="true" />
            <p className="font-semibold text-soc-textMain">No Visible Incident Selected</p>
            <p>Adjust or reset queue filters to inspect an incident.</p>
          </div>
        )}
      </div>
    </div>
  );
}
