import React, { useState, useMemo } from 'react';
import { Search, ArrowUpDown, ChevronRight, ChevronLeft, ShieldAlert, Cpu, Scale } from 'lucide-react';
import { SeverityBadge, StatusBadge, DecisionBadge, ApprovalStatusBadge } from '../components/common/Badges';
import { LoadingSkeleton } from '../components/common/LoadingSkeleton';
import { ErrorState } from '../components/common/ErrorState';
import { EmptyState } from '../components/common/EmptyState';

const PAGE_SIZE = 15;

export function IncidentsPage({
  incidents,
  isLoading,
  error,
  onRetry,
  onOpenSettings,
  selectedIncidentId,
  onSelectIncident,
  onNavigate
}) {
  const [searchTerm, setSearchTerm] = useState('');
  const [severityFilter, setSeverityFilter] = useState('ALL');
  const [statusFilter, setStatusFilter] = useState('ALL');
  const [decisionFilter, setDecisionFilter] = useState('ALL');
  const [approvalFilter, setApprovalFilter] = useState('ALL');
  const [sortField, setSortField] = useState('updated_at');
  const [sortAsc, setSortAsc] = useState(false);
  const [page, setPage] = useState(1);

  // Filter and sort incidents
  const filteredIncidents = useMemo(() => {
    const q = searchTerm.trim().toLowerCase();
    return incidents.filter((inc) => {
      const matchSearch = !q ||
        inc.incident_id.toLowerCase().includes(q) ||
        (inc.max_severity || '').toLowerCase().includes(q) ||
        (inc.status || '').toLowerCase().includes(q) ||
        (inc.governance_decision || '').toLowerCase().includes(q) ||
        (inc.approval_status || '').toLowerCase().includes(q);

      const matchSeverity =
        severityFilter === 'ALL' || (inc.max_severity || '').toUpperCase() === severityFilter;

      const matchStatus =
        statusFilter === 'ALL' || (inc.status || '').toUpperCase() === statusFilter;

      const matchDecision =
        decisionFilter === 'ALL' || (inc.governance_decision || '').toUpperCase() === decisionFilter;

      const matchApproval =
        approvalFilter === 'ALL' || (inc.approval_status || '').toUpperCase() === approvalFilter;

      return matchSearch && matchSeverity && matchStatus && matchDecision && matchApproval;
    }).sort((a, b) => {
      let valA = a[sortField] ?? '';
      let valB = b[sortField] ?? '';
      if (valA < valB) return sortAsc ? -1 : 1;
      if (valA > valB) return sortAsc ? 1 : -1;
      return 0;
    });
  }, [incidents, searchTerm, severityFilter, statusFilter, decisionFilter, approvalFilter, sortField, sortAsc]);

  const totalPages = Math.max(1, Math.ceil(filteredIncidents.length / PAGE_SIZE));
  const safePage = Math.min(page, totalPages);
  const pagedIncidents = useMemo(() => {
    const start = (safePage - 1) * PAGE_SIZE;
    return filteredIncidents.slice(start, start + PAGE_SIZE);
  }, [filteredIncidents, safePage]);

  const selectedIncident = useMemo(() => {
    return incidents.find(i => i.incident_id === selectedIncidentId) || null;
  }, [incidents, selectedIncidentId]);

  const toggleSort = (field) => {
    if (sortField === field) {
      setSortAsc(!sortAsc);
    } else {
      setSortField(field);
      setSortAsc(false);
    }
  };

  if (isLoading) {
    return (
      <div className="space-y-4">
        <div className="h-12 bg-slate-800/40 rounded-xl animate-pulse"></div>
        <LoadingSkeleton count={6} type="table" />
      </div>
    );
  }

  if (error) {
    return <ErrorState error={error} onRetry={onRetry} onOpenSettings={onOpenSettings} title="Unable to Load Incidents" />;
  }

  return (
    <div className="space-y-6">
      {/* Search and Filters Bar */}
      <div className="p-4 rounded-xl bg-soc-card border border-soc-border flex flex-col lg:flex-row gap-3 items-stretch lg:items-center justify-between">
        {/* Search Input */}
        <div className="relative flex-1 min-w-[200px]">
          <Search className="w-4 h-4 text-slate-400 absolute left-3 top-3" />
          <input
            type="text"
            value={searchTerm}
            onChange={(e) => { setSearchTerm(e.target.value); setPage(1); }}
            placeholder="Search incident ID, severity, status, decision..."
            aria-label="Search incidents"
            className="w-full pl-9 pr-4 py-2 text-xs bg-slate-900 border border-slate-700 rounded-lg text-white font-mono focus:outline-none focus:border-cyan-500"
          />
        </div>

        {/* Filter Dropdowns */}
        <div className="flex flex-wrap items-center gap-2">
          <select
            value={severityFilter}
            onChange={(e) => { setSeverityFilter(e.target.value); setPage(1); }}
            aria-label="Filter by severity"
            className="px-2.5 py-2 text-xs bg-slate-900 border border-slate-700 rounded-lg text-slate-200 font-mono focus:outline-none focus:border-cyan-500"
          >
            <option value="ALL">All Severities</option>
            <option value="CRITICAL">Critical</option>
            <option value="HIGH">High</option>
            <option value="MEDIUM">Medium</option>
            <option value="LOW">Low</option>
          </select>

          <select
            value={statusFilter}
            onChange={(e) => { setStatusFilter(e.target.value); setPage(1); }}
            aria-label="Filter by status"
            className="px-2.5 py-2 text-xs bg-slate-900 border border-slate-700 rounded-lg text-slate-200 font-mono focus:outline-none focus:border-cyan-500"
          >
            <option value="ALL">All Statuses</option>
            <option value="OPEN">Open</option>
            <option value="TRIAGED">Triaged</option>
            <option value="DECIDED">Decided</option>
          </select>

          <select
            value={decisionFilter}
            onChange={(e) => { setDecisionFilter(e.target.value); setPage(1); }}
            aria-label="Filter by governance decision"
            className="px-2.5 py-2 text-xs bg-slate-900 border border-slate-700 rounded-lg text-slate-200 font-mono focus:outline-none focus:border-cyan-500"
          >
            <option value="ALL">All Decisions</option>
            <option value="HUMAN_APPROVAL">Human Approval</option>
            <option value="HOLD">Hold</option>
            <option value="REJECT">Reject</option>
            <option value="AUTO_APPROVE">Auto Approve</option>
          </select>

          <select
            value={approvalFilter}
            onChange={(e) => { setApprovalFilter(e.target.value); setPage(1); }}
            aria-label="Filter by approval status"
            className="px-2.5 py-2 text-xs bg-slate-900 border border-slate-700 rounded-lg text-slate-200 font-mono focus:outline-none focus:border-cyan-500"
          >
            <option value="ALL">All Approvals</option>
            <option value="PENDING">Pending Review</option>
            <option value="APPROVED">Approved</option>
            <option value="REJECTED">Rejected</option>
            <option value="AUTO_APPROVED">Auto Approved</option>
            <option value="NOT_REQUIRED">Not Required</option>
          </select>

          <span className="text-xs font-mono text-slate-400 px-2">
            {filteredIncidents.length} / {incidents.length}
          </span>
        </div>
      </div>

      {/* Main Grid: Table and Detail Drawer */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* Table column */}
        <div className={`rounded-xl bg-soc-card border border-soc-border overflow-hidden ${selectedIncident ? 'lg:col-span-2' : 'lg:col-span-3'}`}>
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-slate-800 bg-slate-900/70 text-[11px] font-mono uppercase text-slate-400">
                  <th className="py-3 px-4 cursor-pointer hover:text-white" onClick={() => toggleSort('incident_id')}>
                    <div className="flex items-center gap-1">
                      Incident ID
                      <ArrowUpDown className="w-3 h-3" />
                    </div>
                  </th>
                  <th className="py-3 px-4 cursor-pointer hover:text-white" onClick={() => toggleSort('max_severity')}>
                    <div className="flex items-center gap-1">
                      Severity
                      <ArrowUpDown className="w-3 h-3" />
                    </div>
                  </th>
                  <th className="py-3 px-4 cursor-pointer hover:text-white" onClick={() => toggleSort('status')}>
                    <div className="flex items-center gap-1">
                      Status
                      <ArrowUpDown className="w-3 h-3" />
                    </div>
                  </th>
                  <th className="py-3 px-4 cursor-pointer hover:text-white hidden sm:table-cell" onClick={() => toggleSort('last_seen')}>
                    <div className="flex items-center gap-1">
                      Last Seen
                      <ArrowUpDown className="w-3 h-3" />
                    </div>
                  </th>
                  <th className="py-3 px-4 text-right">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/60 text-xs">
                {filteredIncidents.length === 0 ? (
                  <tr>
                    <td colSpan={5} className="py-8 text-center text-slate-400">
                      <EmptyState
                        title="No Matching Incidents"
                        description="Try modifying search criteria or severity filters."
                      />
                    </td>
                  </tr>
                ) : (
                  pagedIncidents.map((inc) => {
                    const isSelected = selectedIncidentId === inc.incident_id;
                    return (
                      <tr
                        key={inc.incident_id}
                        onClick={() => onSelectIncident(inc.incident_id)}
                        className={`cursor-pointer transition ${
                          isSelected
                            ? 'bg-cyan-950/40 border-l-2 border-cyan-400'
                            : 'hover:bg-slate-800/40'
                        }`}
                      >
                        <td className="py-3 px-4 font-mono font-medium text-cyan-300">
                          {inc.incident_id}
                        </td>
                        <td className="py-3 px-4">
                          <SeverityBadge severity={inc.max_severity} />
                        </td>
                        <td className="py-3 px-4">
                          <StatusBadge status={inc.status} />
                        </td>
                        <td className="py-3 px-4 font-mono text-slate-400 text-[11px] hidden sm:table-cell">
                          {new Date(inc.last_seen).toLocaleString()}
                        </td>
                        <td className="py-3 px-4 text-right">
                          <button
                            type="button"
                            aria-label={`Select incident ${inc.incident_id}`}
                            onClick={(e) => {
                              e.stopPropagation();
                              onSelectIncident(inc.incident_id);
                            }}
                            className="p-1 rounded text-slate-400 hover:text-cyan-300 transition"
                          >
                            <ChevronRight className="w-4 h-4" />
                          </button>
                        </td>
                      </tr>
                    );
                  })
                )}
              </tbody>
            </table>
          </div>
          {totalPages > 1 && (
            <div className="px-4 py-3 border-t border-slate-800 bg-slate-900/40 flex items-center justify-between text-xs font-mono text-slate-400">
              <span>Page {safePage} of {totalPages}</span>
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={() => setPage((p) => Math.max(1, p - 1))}
                  disabled={safePage <= 1}
                  aria-label="Previous page"
                  className="px-2.5 py-1 rounded bg-slate-800 hover:bg-slate-700 disabled:opacity-40 text-slate-200 border border-slate-700 flex items-center gap-1 transition"
                >
                  <ChevronLeft className="w-3.5 h-3.5" />
                  <span>Prev</span>
                </button>
                <button
                  type="button"
                  onClick={() => setPage((p) => Math.min(totalPages, p + 1))}
                  disabled={safePage >= totalPages}
                  aria-label="Next page"
                  className="px-2.5 py-1 rounded bg-slate-800 hover:bg-slate-700 disabled:opacity-40 text-slate-200 border border-slate-700 flex items-center gap-1 transition"
                >
                  <span>Next</span>
                  <ChevronRight className="w-3.5 h-3.5" />
                </button>
              </div>
            </div>
          )}
        </div>

        {/* Selected Incident Drawer */}
        {selectedIncident && (
          <div className="p-5 rounded-xl bg-soc-card border border-soc-border shadow-xl flex flex-col space-y-4 animate-fade-in">
            <div className="flex items-start justify-between pb-3 border-b border-slate-800">
              <div>
                <span className="text-[10px] font-mono text-cyan-400 uppercase tracking-widest block">
                  Incident Triage Card
                </span>
                <h3 className="text-sm font-bold font-mono text-white mt-1">
                  {selectedIncident.incident_id}
                </h3>
              </div>
              <SeverityBadge severity={selectedIncident.max_severity} />
            </div>

            <div className="space-y-2.5 text-xs">
              <div className="flex items-center justify-between py-1 border-b border-slate-800/60">
                <span className="text-slate-400">Current Status:</span>
                <StatusBadge status={selectedIncident.status} />
              </div>
              {selectedIncident.governance_decision && (
                <div className="flex items-center justify-between py-1 border-b border-slate-800/60">
                  <span className="text-slate-400">Governance Policy:</span>
                  <DecisionBadge decision={selectedIncident.governance_decision} />
                </div>
              )}
              {selectedIncident.approval_status && (
                <div className="flex items-center justify-between py-1 border-b border-slate-800/60">
                  <span className="text-slate-400">Approval State:</span>
                  <ApprovalStatusBadge status={selectedIncident.approval_status} />
                </div>
              )}
              <div className="flex items-center justify-between py-1 border-b border-slate-800/60 font-mono text-[11px]">
                <span className="text-slate-400">First Seen:</span>
                <span className="text-slate-200">{new Date(selectedIncident.first_seen).toLocaleString()}</span>
              </div>
              <div className="flex items-center justify-between py-1 border-b border-slate-800/60 font-mono text-[11px]">
                <span className="text-slate-400">Last Seen:</span>
                <span className="text-slate-200">{new Date(selectedIncident.last_seen).toLocaleString()}</span>
              </div>
              <div className="flex items-center justify-between py-1 border-b border-slate-800/60 font-mono text-[11px]">
                <span className="text-slate-400">Assessment ID:</span>
                <span className="text-indigo-300 truncate max-w-[140px]" title={selectedIncident.latest_assessment_id || 'Pending'}>
                  {selectedIncident.latest_assessment_id || 'None'}
                </span>
              </div>
              <div className="flex items-center justify-between py-1 border-b border-slate-800/60 font-mono text-[11px]">
                <span className="text-slate-400">Analysis ID:</span>
                <span className="text-purple-300 truncate max-w-[140px]" title={selectedIncident.latest_analysis_id || 'Pending'}>
                  {selectedIncident.latest_analysis_id || 'None'}
                </span>
              </div>
            </div>

            {/* Quick Actions to jump to deep tabs */}
            <div className="pt-2 space-y-2">
              <span className="text-[10px] font-mono text-slate-400 uppercase tracking-wider block mb-1">
                Deep Inspection Routing
              </span>

              <button
                onClick={() => onNavigate('investigation')}
                className="w-full flex items-center justify-between px-3 py-2 rounded-lg bg-cyan-950/40 hover:bg-cyan-900/50 text-cyan-200 border border-cyan-800/60 text-xs font-medium transition"
              >
                <div className="flex items-center gap-2">
                  <ShieldAlert className="w-3.5 h-3.5 text-cyan-400" />
                  <span>Investigate Evidence & MITRE</span>
                </div>
                <ChevronRight className="w-3.5 h-3.5" />
              </button>

              <button
                onClick={() => onNavigate('analysis')}
                className="w-full flex items-center justify-between px-3 py-2 rounded-lg bg-purple-950/40 hover:bg-purple-900/50 text-purple-200 border border-purple-800/60 text-xs font-medium transition"
              >
                <div className="flex items-center gap-2">
                  <Cpu className="w-3.5 h-3.5 text-purple-400" />
                  <span>Inspect AI Reasoning Output</span>
                </div>
                <ChevronRight className="w-3.5 h-3.5" />
              </button>

              <button
                onClick={() => onNavigate('governance')}
                className="w-full flex items-center justify-between px-3 py-2 rounded-lg bg-amber-950/40 hover:bg-amber-900/50 text-amber-200 border border-amber-800/60 text-xs font-medium transition"
              >
                <div className="flex items-center gap-2">
                  <Scale className="w-3.5 h-3.5 text-amber-400" />
                  <span>Trust Score & Governance Decision</span>
                </div>
                <ChevronRight className="w-3.5 h-3.5" />
              </button>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
