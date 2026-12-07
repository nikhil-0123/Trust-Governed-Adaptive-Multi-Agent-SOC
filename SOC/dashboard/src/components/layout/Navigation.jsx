import React, { useRef } from 'react';
import { LayoutDashboard, AlertOctagon, Search, BrainCircuit, Scale, Radio, ShieldAlert } from 'lucide-react';

export function Navigation({ activeTab, setActiveTab, incidentCount, selectedIncidentId }) {
  const tabRefs = useRef([]);

  const tabs = [
    { id: 'overview', label: 'SOC Overview', icon: LayoutDashboard },
    { id: 'incidents', label: 'Incidents', icon: AlertOctagon, badge: incidentCount },
    { id: 'investigation', label: 'Investigation', icon: Search, subLabel: selectedIncidentId ? selectedIncidentId.slice(0, 12) + '...' : null },
    { id: 'analysis', label: 'AI Analysis', icon: BrainCircuit },
    { id: 'governance', label: 'Trust & Governance', icon: Scale },
    { id: 'mitre', label: 'MITRE ATT&CK', icon: ShieldAlert },
    { id: 'endpoints', label: 'Endpoints', icon: Radio },
  ];

  const handleKeyDown = (event, index) => {
    let targetIndex = null;
    if (event.key === 'ArrowRight') {
      targetIndex = (index + 1) % tabs.length;
    } else if (event.key === 'ArrowLeft') {
      targetIndex = (index - 1 + tabs.length) % tabs.length;
    } else if (event.key === 'Home') {
      targetIndex = 0;
    } else if (event.key === 'End') {
      targetIndex = tabs.length - 1;
    }

    if (targetIndex !== null) {
      event.preventDefault();
      const targetTab = tabs[targetIndex];
      setActiveTab(targetTab.id);
      tabRefs.current[targetIndex]?.focus();
    }
  };

  return (
    <nav aria-label="SOC Primary Navigation" className="border-b border-soc-border bg-soc-surface/60">
      <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8">
        <div
          role="tablist"
          aria-label="SOC Console Views"
          className="flex items-center gap-1 sm:gap-2 overflow-x-auto py-2.5 scrollbar-none"
        >
          {tabs.map((tab, idx) => {
            const Icon = tab.icon;
            const isActive = activeTab === tab.id;
            return (
              <button
                key={tab.id}
                ref={(el) => {
                  tabRefs.current[idx] = el;
                }}
                id={`soc-tab-${tab.id}`}
                type="button"
                role="tab"
                aria-selected={isActive}
                aria-controls={`soc-tabpanel-${tab.id}`}
                tabIndex={isActive ? 0 : -1}
                onClick={() => setActiveTab(tab.id)}
                onKeyDown={(e) => handleKeyDown(e, idx)}
                className={`flex items-center gap-2 px-3.5 py-2 text-xs sm:text-sm font-medium rounded-lg border whitespace-nowrap transition-colors duration-150 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400 active:scale-[0.98] ${
                  isActive
                    ? 'bg-cyan-500/10 text-cyan-300 border-cyan-500/40'
                    : 'text-slate-400 hover:text-slate-100 hover:bg-slate-800/60 border-transparent'
                }`}
              >
                <Icon className={`w-4 h-4 shrink-0 ${isActive ? 'text-cyan-400' : 'text-slate-400'}`} />
                <span>{tab.label}</span>
                {tab.badge !== undefined && (
                  <span className={`px-1.5 py-0.5 rounded-full text-[10px] font-mono tabular-nums leading-none ${
                    isActive ? 'bg-cyan-500/20 text-cyan-200' : 'bg-slate-800 text-slate-300'
                  }`}>
                    {tab.badge}
                  </span>
                )}
                {tab.subLabel && (
                  <span className="hidden md:inline px-1.5 py-0.5 rounded bg-indigo-950/80 text-indigo-300 border border-indigo-800/50 text-[10px] font-mono leading-none">
                    {tab.subLabel}
                  </span>
                )}
              </button>
            );
          })}
        </div>
      </div>
    </nav>
  );
}
