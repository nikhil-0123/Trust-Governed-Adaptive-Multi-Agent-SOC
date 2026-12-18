import React, { useRef } from 'react';
import {
  LayoutDashboard,
  AlertOctagon,
  Search,
  BrainCircuit,
  Scale,
  Radio,
  ShieldAlert,
  Activity,
  PanelLeftClose,
  PanelLeftOpen,
} from 'lucide-react';
import { NAVIGATION_GROUPS } from '../../utils/navigationState';

const TAB_ICONS = {
  overview: LayoutDashboard,
  endpoints: Radio,
  incidents: AlertOctagon,
  investigation: Search,
  mitre: ShieldAlert,
  'ml-intelligence': BrainCircuit,
  governance: Scale,
  'system-health': Activity,
};

export function Navigation({
  activeTab,
  setActiveTab,
  incidentCount,
  selectedIncidentId,
  isCollapsed = false,
  onToggleCollapse = null,
}) {
  const sidebarRefs = useRef([]);
  const mobileRefs = useRef([]);
  const flatItems = NAVIGATION_GROUPS.flatMap((g) => g.items);
  const flatIndexById = new Map(flatItems.map((item, idx) => [item.id, idx]));

  const handleKeyDown = (event, index, refs, isVertical) => {
    let targetIndex = null;
    if ((isVertical && event.key === 'ArrowDown') || (!isVertical && event.key === 'ArrowRight')) {
      targetIndex = (index + 1) % flatItems.length;
    } else if ((isVertical && event.key === 'ArrowUp') || (!isVertical && event.key === 'ArrowLeft')) {
      targetIndex = (index - 1 + flatItems.length) % flatItems.length;
    } else if (event.key === 'Home') {
      targetIndex = 0;
    } else if (event.key === 'End') {
      targetIndex = flatItems.length - 1;
    }

    if (targetIndex !== null) {
      event.preventDefault();
      const targetTab = flatItems[targetIndex];
      setActiveTab(targetTab.id);
      refs.current[targetIndex]?.focus();
    }
  };

  return (
    <>
      {/* Narrow-screen horizontal navigation (< lg) */}
      <nav aria-label="SOC Mobile Navigation" className="lg:hidden border-b border-soc-border bg-soc-surface">
        <div className="px-4 sm:px-6">
          <div
            role="tablist"
            aria-label="SOC Console Views"
            className="flex items-center gap-1.5 overflow-x-auto py-2.5 scrollbar-none"
          >
            {flatItems.map((tab, idx) => {
              const Icon = TAB_ICONS[tab.id] || LayoutDashboard;
              const isActive = activeTab === tab.id;
              return (
                <button
                  key={tab.id}
                  ref={(el) => {
                    mobileRefs.current[idx] = el;
                  }}
                  id={`soc-mobile-tab-${tab.id}`}
                  type="button"
                  role="tab"
                  aria-selected={isActive}
                  aria-controls={`soc-tabpanel-${tab.id}`}
                  tabIndex={isActive ? 0 : -1}
                  onClick={() => setActiveTab(tab.id)}
                  onKeyDown={(e) => handleKeyDown(e, idx, mobileRefs, false)}
                  className={`flex items-center gap-2 px-3 py-1.5 text-xs font-medium rounded-lg border whitespace-nowrap transition-colors duration-150 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400 ${
                    isActive
                      ? 'bg-cyan-500/15 text-cyan-400 border-cyan-500/40'
                      : 'text-soc-textMuted hover:text-soc-textMain hover:bg-soc-panel border-transparent'
                  }`}
                >
                  <Icon className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
                  <span>{tab.label}</span>
                  {tab.hasIncidentCount && incidentCount !== undefined && (
                    <span className="px-1.5 py-0.5 rounded-full text-[10px] font-mono tabular-nums bg-soc-panel text-soc-textSecondary">
                      {incidentCount}
                    </span>
                  )}
                </button>
              );
            })}
          </div>
        </div>
      </nav>

      {/* Desktop & Laptop Collapsible Sidebar (>= lg) */}
      <aside
        aria-label="SOC Primary Navigation"
        className={`hidden lg:flex flex-col shrink-0 border-r border-soc-border bg-soc-surface transition-[width] duration-150 ${
          isCollapsed ? 'w-16' : 'w-60'
        }`}
      >
        <div className="flex items-center justify-between px-3 py-2.5 border-b border-soc-border">
          {!isCollapsed && (
            <span className="text-[11px] font-mono uppercase tracking-wider text-soc-textMuted">
              Console Sections
            </span>
          )}
          {onToggleCollapse && (
            <button
              type="button"
              onClick={onToggleCollapse}
              aria-label={isCollapsed ? 'Expand navigation sidebar' : 'Collapse navigation sidebar'}
              aria-expanded={!isCollapsed}
              title={isCollapsed ? 'Expand sidebar' : 'Collapse sidebar'}
              className={`p-1.5 rounded-lg text-soc-textMuted hover:text-soc-textMain hover:bg-soc-panel transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400 ${
                isCollapsed ? 'mx-auto' : ''
              }`}
            >
              {isCollapsed ? <PanelLeftOpen className="w-4 h-4" /> : <PanelLeftClose className="w-4 h-4" />}
            </button>
          )}
        </div>

        <div
          role="tablist"
          aria-orientation="vertical"
          aria-label="SOC Console Views"
          className="flex-1 overflow-y-auto py-3 px-2 space-y-4"
        >
          {NAVIGATION_GROUPS.map((group) => (
            <div key={group.id} className="space-y-1">
              {!isCollapsed && (
                <div className="px-2.5 pb-1 text-[10px] font-mono uppercase tracking-wider text-soc-textMuted">
                  {group.label}
                </div>
              )}
              {group.items.map((tab) => {
                const currentIdx = flatIndexById.get(tab.id) ?? 0;
                const Icon = TAB_ICONS[tab.id] || LayoutDashboard;
                const isActive = activeTab === tab.id;
                const subLabel = tab.hasSelectedIncident && selectedIncidentId
                  ? `${selectedIncidentId.slice(0, 10)}...`
                  : null;

                return (
                  <button
                    key={tab.id}
                    ref={(el) => {
                      sidebarRefs.current[currentIdx] = el;
                    }}
                    id={`soc-tab-${tab.id}`}
                    type="button"
                    role="tab"
                    aria-selected={isActive}
                    aria-controls={`soc-tabpanel-${tab.id}`}
                    tabIndex={isActive ? 0 : -1}
                    title={isCollapsed ? tab.label : undefined}
                    onClick={() => setActiveTab(tab.id)}
                    onKeyDown={(e) => handleKeyDown(e, currentIdx, sidebarRefs, true)}
                    className={`w-full flex items-center ${isCollapsed ? 'justify-center px-2' : 'justify-between px-2.5'} py-2 text-xs font-medium rounded-lg border transition-colors duration-150 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400 ${
                      isActive
                        ? 'bg-cyan-500/15 text-cyan-400 border-cyan-500/40'
                        : 'text-soc-textMuted hover:text-soc-textMain hover:bg-soc-panel border-transparent'
                    }`}
                  >
                    <span className="flex items-center gap-2.5 min-w-0">
                      <Icon className={`w-4 h-4 shrink-0 ${isActive ? 'text-cyan-400' : 'text-soc-textMuted'}`} aria-hidden="true" />
                      {!isCollapsed && <span className="truncate">{tab.label}</span>}
                    </span>

                    {!isCollapsed && tab.hasIncidentCount && incidentCount !== undefined && (
                      <span className={`px-1.5 py-0.5 rounded-full text-[10px] font-mono tabular-nums leading-none ${
                        isActive ? 'bg-cyan-500/20 text-cyan-300' : 'bg-soc-panel text-soc-textSecondary'
                      }`}>
                        {incidentCount}
                      </span>
                    )}

                    {!isCollapsed && subLabel && (
                      <span className="px-1.5 py-0.5 rounded bg-indigo-950/70 text-indigo-300 border border-indigo-800/50 text-[10px] font-mono leading-none">
                        {subLabel}
                      </span>
                    )}
                  </button>
                );
              })}
            </div>
          ))}
        </div>
      </aside>
    </>
  );
}
