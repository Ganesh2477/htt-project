import { ShieldAlert, Radio, Cpu, Database } from 'lucide-react';

const SEVERITY_MAP = {
  Critical:
    'bg-rose-500/15 text-rose-400 border-rose-500/40 shadow-[0_0_12px_rgba(244,63,94,0.18)]',
  High: 'bg-orange-500/15 text-orange-400 border-orange-500/40',
  Medium: 'bg-amber-500/15 text-amber-400 border-amber-500/40',
  Low: 'bg-emerald-500/15 text-emerald-400 border-emerald-500/40',
  Informational: 'bg-sky-500/15 text-sky-400 border-sky-500/40',
};

const CLASSIFICATION_MAP = {
  Malicious: 'bg-rose-500/15 text-rose-400 border-rose-500/40',
  Suspicious: 'bg-amber-500/15 text-amber-400 border-amber-500/40',
  'Safe (no known threat found)': 'bg-emerald-500/15 text-emerald-400 border-emerald-500/40',
  'Clean / No Known Threat': 'bg-emerald-500/15 text-emerald-400 border-emerald-500/40',
  'Private / Non-Routable': 'bg-sky-500/15 text-sky-400 border-sky-500/40',
  Unknown: 'bg-slate-500/15 text-slate-400 border-slate-500/40',
};

const STATUS_MAP = {
  New: 'bg-rose-500/15 text-rose-400 border-rose-500/40',
  Open: 'bg-rose-500/15 text-rose-400 border-rose-500/40',
  Investigating: 'bg-cyan-500/15 text-cyan-400 border-cyan-500/40',
  Acknowledged: 'bg-amber-500/15 text-amber-400 border-amber-500/40',
  Resolved: 'bg-emerald-500/15 text-emerald-400 border-emerald-500/40',
  Closed: 'bg-slate-500/15 text-slate-400 border-slate-500/40',
  Active: 'bg-rose-500/15 text-rose-400 border-rose-500/40',
  Blocked: 'bg-cyan-500/15 text-cyan-400 border-cyan-500/40',
  Mitigated: 'bg-emerald-500/15 text-emerald-400 border-emerald-500/40',
};

export function SeverityBadge({ severity }) {
  const cls =
    SEVERITY_MAP[severity] || 'bg-slate-500/15 text-slate-300 border-slate-500/30';
  return (
    <span
      className={`inline-flex items-center gap-1 rounded-full border px-2.5 py-0.5 text-[11px] font-semibold uppercase tracking-wider ${cls}`}
    >
      <span className="h-1.5 w-1.5 rounded-full bg-current" />
      {severity || 'Unknown'}
    </span>
  );
}

export function ClassificationBadge({ label }) {
  const cls =
    CLASSIFICATION_MAP[label] || 'bg-slate-500/15 text-slate-300 border-slate-500/30';
  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded-md border px-2.5 py-0.5 text-xs font-semibold ${cls}`}
    >
      <ShieldAlert className="h-3.5 w-3.5" />
      {label || 'Unknown'}
    </span>
  );
}

export function StatusBadge({ status }) {
  const cls = STATUS_MAP[status] || 'bg-slate-500/15 text-slate-300 border-slate-500/30';
  return (
    <span
      className={`inline-flex items-center rounded-md border px-2 py-0.5 text-[11px] font-medium ${cls}`}
    >
      {status || 'Unknown'}
    </span>
  );
}

export function DataSourceBadge({ isSimulated, sourceName }) {
  if (isSimulated) {
    return (
      <span
        title="Simulated demonstration data — external API key not configured or unreachable"
        className="inline-flex items-center gap-1 rounded border border-amber-500/35 bg-amber-500/10 px-2 py-0.5 font-mono text-[10px] font-semibold uppercase tracking-wide text-amber-400"
      >
        <Database className="h-3 w-3" />
        SIMULATED{sourceName ? ` · ${sourceName}` : ''}
      </span>
    );
  }
  if (sourceName?.toLowerCase().includes('ml')) {
    return (
      <span className="inline-flex items-center gap-1 rounded border border-purple-500/35 bg-purple-500/10 px-2 py-0.5 font-mono text-[10px] font-semibold uppercase tracking-wide text-purple-300">
        <Cpu className="h-3 w-3" />
        ML MODEL
      </span>
    );
  }
  return (
    <span
      title="Live external threat intelligence API response"
      className="inline-flex items-center gap-1 rounded border border-emerald-500/35 bg-emerald-500/10 px-2 py-0.5 font-mono text-[10px] font-semibold uppercase tracking-wide text-emerald-400"
    >
      <Radio className="h-3 w-3 animate-pulse" />
      LIVE API{sourceName ? ` · ${sourceName}` : ''}
    </span>
  );
}
