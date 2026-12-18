import React from 'react';
import {
  AlertTriangle,
  CheckCircle,
  Clock,
  Ban,
  Terminal,
  Monitor,
  HelpCircle,
  FlaskConical,
  ShieldCheck,
  Sparkles,
  Archive,
} from 'lucide-react';
import {
  INCIDENT_SEVERITY,
  EVIDENCE_PROVENANCE,
  MODEL_LIFECYCLE,
  getStatusMeta,
} from '../../utils/statusSemantics';

export function SeverityBadge({ severity, size = 'sm' }) {
  const meta = getStatusMeta(INCIDENT_SEVERITY, severity);
  const padding = size === 'sm' ? 'px-2 py-0.5 text-xs' : 'px-3 py-1 text-sm font-semibold';
  const dotClass =
    meta.key === 'CRITICAL'
      ? 'bg-rose-400'
      : meta.key === 'HIGH'
        ? 'bg-amber-400'
        : meta.key === 'MEDIUM'
          ? 'bg-yellow-400'
          : meta.key === 'LOW'
            ? 'bg-blue-400'
            : 'bg-slate-400';

  return (
    <span className={`inline-flex items-center gap-1.5 font-mono uppercase tracking-wider rounded border ${meta.toneClass} ${padding}`}>
      <span className={`w-1.5 h-1.5 rounded-full ${dotClass}`} aria-hidden="true" />
      <span>{meta.label}</span>
    </span>
  );
}

export function StatusBadge({ status, domainMap = null }) {
  if (domainMap) {
    const meta = getStatusMeta(domainMap, status);
    return (
      <span className={`inline-flex max-w-full flex-wrap items-center gap-1 text-xs font-mono font-medium px-2 py-0.5 rounded border whitespace-normal [overflow-wrap:anywhere] ${meta.toneClass}`}>
        <span className="text-[10px] opacity-80" aria-hidden="true">[{meta.symbol}]</span>
        <span>{meta.label}</span>
      </span>
    );
  }

  const st = (status || 'UNKNOWN').toUpperCase();
  const styles = {
    OPEN: 'bg-amber-500/15 text-amber-800 dark:text-amber-300 border-amber-500/40',
    TRIAGED: 'bg-indigo-500/15 text-indigo-800 dark:text-indigo-300 border-indigo-500/40',
    DECIDED: 'bg-emerald-500/15 text-emerald-800 dark:text-emerald-300 border-emerald-500/40',
    PENDING: 'bg-cyan-500/15 text-cyan-800 dark:text-cyan-300 border-cyan-500/40',
    COMPLETED: 'bg-emerald-500/15 text-emerald-800 dark:text-emerald-300 border-emerald-500/40',
    FAILED: 'bg-rose-500/15 text-rose-800 dark:text-rose-300 border-rose-500/40',
    ONLINE: 'bg-emerald-500/15 text-emerald-800 dark:text-emerald-300 border-emerald-500/40',
    OFFLINE: 'bg-rose-500/15 text-rose-800 dark:text-rose-300 border-rose-500/40',
  };

  const style = styles[st] || 'bg-slate-200 text-slate-800 border-slate-400 dark:bg-slate-800 dark:text-slate-300 dark:border-slate-700 border-dashed';

  return (
    <span className={`inline-flex max-w-full items-center gap-1 text-xs font-medium px-2 py-0.5 rounded border whitespace-normal [overflow-wrap:anywhere] ${style}`}>
      {st}
    </span>
  );
}

export function LifecycleBadge({ state }) {
  const meta = getStatusMeta(MODEL_LIFECYCLE, state);
  const Icon =
    meta.key === 'EXPERIMENTAL'
      ? FlaskConical
      : meta.key === 'SHADOW'
        ? Sparkles
        : meta.key === 'REVIEW_REQUIRED'
          ? AlertTriangle
          : meta.key === 'QUALIFIED' || meta.key === 'APPROVED'
            ? ShieldCheck
            : meta.key === 'RETIRED'
              ? Archive
              : HelpCircle;

  return (
    <span className={`inline-flex items-center gap-1.5 px-2 py-0.5 text-xs font-mono font-semibold rounded border ${meta.toneClass}`}>
      <Icon className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
      <span>{meta.label}</span>
    </span>
  );
}

export function ProvenanceBadge({ origin }) {
  const meta = getStatusMeta(EVIDENCE_PROVENANCE, origin);
  const Icon =
    meta.key === 'OPERATIONAL_VERIFIED'
      ? ShieldCheck
      : meta.key === 'CONTROLLED_LAB' || meta.key === 'SYNTHETIC'
        ? FlaskConical
        : meta.key === 'UNVERIFIED'
          ? AlertTriangle
          : HelpCircle;

  return (
    <span className={`inline-flex items-center gap-1.5 px-2 py-0.5 text-[11px] font-mono font-semibold rounded border ${meta.toneClass}`}>
      <Icon className="w-3 h-3 shrink-0" aria-hidden="true" />
      <span>{meta.label}</span>
    </span>
  );
}

export function DecisionBadge({ decision }) {
  const dec = (decision || 'PENDING').toUpperCase();
  const config = {
    AUTO_APPROVE: {
      bg: 'bg-emerald-100 text-emerald-900 border-emerald-400 dark:bg-emerald-950/70 dark:text-emerald-300 dark:border-emerald-600/60',
      icon: CheckCircle,
      label: 'AUTO APPROVE'
    },
    HUMAN_APPROVAL: {
      bg: 'bg-amber-100 text-amber-900 border-amber-400 dark:bg-amber-950/70 dark:text-amber-300 dark:border-amber-600/60',
      icon: Clock,
      label: 'HUMAN APPROVAL REQUIRED'
    },
    HOLD: {
      bg: 'bg-orange-100 text-orange-900 border-orange-400 dark:bg-orange-950/70 dark:text-orange-300 dark:border-orange-600/60',
      icon: AlertTriangle,
      label: 'HOLD'
    },
    REJECT: {
      bg: 'bg-rose-100 text-rose-900 border-rose-400 dark:bg-rose-950/70 dark:text-rose-300 dark:border-rose-600/60',
      icon: Ban,
      label: 'REJECTED'
    },
    ESCALATE: {
      bg: 'bg-purple-100 text-purple-900 border-purple-400 dark:bg-purple-950/70 dark:text-purple-300 dark:border-purple-600/60',
      icon: AlertTriangle,
      label: 'ESCALATE TO SOC LEAD'
    },
    PENDING: {
      bg: 'bg-slate-200 text-slate-800 border-slate-400 dark:bg-slate-800 dark:text-slate-300 dark:border-slate-700',
      icon: Clock,
      label: 'PENDING GOVERNANCE'
    }
  };

  const current = config[dec] || config.PENDING;
  const Icon = current.icon;

  return (
    <span className={`inline-flex items-center gap-1.5 px-2.5 py-1 text-xs font-semibold rounded-md border ${current.bg}`}>
      <Icon className="w-3.5 h-3.5" aria-hidden="true" />
      {current.label}
    </span>
  );
}

export function OsBadge({ os }) {
  const osLower = (os || '').toLowerCase();
  const isWindows = osLower.includes('win');
  const isUbuntu = osLower.includes('ubuntu') || osLower.includes('linux');

  if (isWindows) {
    return (
      <span className="inline-flex items-center gap-1 text-xs px-2 py-0.5 rounded bg-blue-500/15 text-blue-800 dark:text-blue-300 border border-blue-500/30 font-mono">
        <Monitor className="w-3 h-3 text-blue-600 dark:text-blue-400" aria-hidden="true" />
        Windows
      </span>
    );
  }

  if (isUbuntu) {
    return (
      <span className="inline-flex items-center gap-1 text-xs px-2 py-0.5 rounded bg-orange-500/15 text-orange-800 dark:text-orange-300 border border-orange-500/30 font-mono">
        <Terminal className="w-3 h-3 text-orange-600 dark:text-orange-400" aria-hidden="true" />
        Ubuntu Linux
      </span>
    );
  }

  return (
    <span className="inline-flex items-center gap-1 text-xs px-2 py-0.5 rounded bg-slate-200 text-slate-800 border border-slate-400 dark:bg-slate-800 dark:text-slate-300 dark:border-slate-700 font-mono">
      {os || 'Unknown OS'}
    </span>
  );
}

export function MitreBadge({ techniqueId, tactic, techniqueName }) {
  return (
    <div className="inline-flex flex-col gap-0.5 p-2 rounded bg-soc-panel border border-cyan-600/40 dark:border-cyan-800/40 text-left">
      <div className="flex items-center gap-2">
        <span className="font-mono text-xs font-semibold text-cyan-800 bg-cyan-50 border-cyan-300 dark:text-cyan-300 dark:bg-cyan-950/60 dark:border-cyan-800/40 px-1.5 py-0.5 rounded border">
          {techniqueId}
        </span>
        <span className="text-xs text-soc-textMuted font-medium">
          {tactic}
        </span>
      </div>
      {techniqueName && (
        <span className="text-xs text-soc-textMain truncate max-w-xs font-medium mt-0.5">
          {techniqueName}
        </span>
      )}
    </div>
  );
}

export function ApprovalStatusBadge({ status, decision = null }) {
  const st = (status || 'NOT_REQUIRED').toUpperCase();
  const dec = (decision || '').toUpperCase();
  const config = {
    PENDING: {
      bg: 'bg-amber-100 text-amber-900 border-amber-400 dark:bg-amber-950/70 dark:text-amber-300 dark:border-amber-500/60',
      icon: Clock,
      label: 'APPROVAL PENDING'
    },
    APPROVED: {
      bg: 'bg-emerald-100 text-emerald-900 border-emerald-400 dark:bg-emerald-950/70 dark:text-emerald-300 dark:border-emerald-500/60',
      icon: CheckCircle,
      label: 'ANALYST APPROVED'
    },
    AUTO_APPROVED: {
      bg: 'bg-cyan-100 text-cyan-900 border-cyan-400 dark:bg-cyan-950/70 dark:text-cyan-300 dark:border-cyan-500/60',
      icon: CheckCircle,
      label: 'POLICY: AUTO-APPROVE'
    },
    REJECTED: {
      bg: 'bg-rose-100 text-rose-900 border-rose-400 dark:bg-rose-950/70 dark:text-rose-300 dark:border-rose-500/60',
      icon: Ban,
      label: 'MITIGATION REJECTED'
    },
    EXPIRED: {
      bg: 'bg-slate-200 text-slate-800 border-slate-400 dark:bg-slate-800 dark:text-slate-300 dark:border-slate-600',
      icon: Clock,
      label: 'APPROVAL EXPIRED'
    },
    SUPERSEDED: {
      bg: 'bg-slate-200 text-slate-800 border-slate-400 dark:bg-slate-800 dark:text-slate-300 dark:border-slate-600',
      icon: Clock,
      label: 'SUPERSEDED'
    },
    NOT_REQUIRED: dec === 'AUTO_APPROVE'
      ? {
          bg: 'bg-cyan-100 text-cyan-900 border-cyan-400 dark:bg-cyan-950/70 dark:text-cyan-300 dark:border-cyan-500/60',
          icon: CheckCircle,
          label: 'NO HUMAN GATE (AUTO_APPROVE)'
        }
      : {
          bg: 'bg-slate-200 text-slate-800 border-slate-400 dark:bg-slate-800/80 dark:text-slate-300 dark:border-slate-700',
          icon: CheckCircle,
          label: 'APPROVAL NOT REQUIRED'
        }
  };
  const current = config[st] || config.NOT_REQUIRED;
  const Icon = current.icon;
  return (
    <span className={`inline-flex items-center gap-1.5 px-2.5 py-1 text-xs font-mono font-semibold rounded-md border ${current.bg}`}>
      <Icon className="w-3.5 h-3.5" aria-hidden="true" />
      {current.label}
    </span>
  );
}

export function ActionBadge({ action }) {
  const act = (action || '').toUpperCase();
  const styles = {
    BLOCK_SOURCE: 'bg-rose-100 text-rose-900 border-rose-400 dark:bg-rose-950/70 dark:text-rose-300 dark:border-rose-600/60',
    BLOCK_SOURCE_IP: 'bg-rose-100 text-rose-900 border-rose-400 dark:bg-rose-950/70 dark:text-rose-300 dark:border-rose-600/60',
    KILL_PROCESS: 'bg-red-100 text-red-900 border-red-400 dark:bg-red-950/70 dark:text-red-300 dark:border-red-600/60',
    ISOLATE_HOST: 'bg-purple-100 text-purple-900 border-purple-400 dark:bg-purple-950/70 dark:text-purple-300 dark:border-purple-600/60',
    DISABLE_ACCOUNT: 'bg-amber-100 text-amber-900 border-amber-400 dark:bg-amber-950/70 dark:text-amber-300 dark:border-amber-600/60',
    UNBLOCK_SOURCE: 'bg-slate-200 text-slate-800 border-slate-400 dark:bg-slate-800 dark:text-slate-300 dark:border-slate-600',
    RESTORE_HOST: 'bg-slate-200 text-slate-800 border-slate-400 dark:bg-slate-800 dark:text-slate-300 dark:border-slate-600',
    ENABLE_ACCOUNT: 'bg-slate-200 text-slate-800 border-slate-400 dark:bg-slate-800 dark:text-slate-300 dark:border-slate-600',
  };
  const current = styles[act] || 'bg-slate-200 text-slate-800 border-slate-400 dark:bg-slate-800 dark:text-slate-300 dark:border-slate-700';
  return (
    <span className={`inline-flex items-center px-2 py-0.5 text-[11px] font-mono font-bold rounded border ${current}`}>
      {act}
    </span>
  );
}
