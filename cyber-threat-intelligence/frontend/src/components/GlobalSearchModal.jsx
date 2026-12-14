import { useEffect, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  Search,
  X,
  ShieldAlert,
  Globe,
  Link2,
  BellRing,
  FolderKanban,
  ArrowRight,
} from 'lucide-react';
import api from '../services/api';
import { SeverityBadge } from './SeverityBadge';

export function GlobalSearchModal({ open, onClose }) {
  const [query, setQuery] = useState('');
  const [results, setResults] = useState(null);
  const [loading, setLoading] = useState(false);
  const navigate = useNavigate();

  useEffect(() => {
    const onKeyDown = (e) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        if (open) onClose();
      }
      if (e.key === 'Escape' && open) {
        onClose();
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [open, onClose]);

  useEffect(() => {
    if (!open) return;
    const trimmed = query.trim();
    if (trimmed.length < 2) {
      setResults(null);
      return;
    }
    const timer = setTimeout(async () => {
      setLoading(true);
      try {
        const { data } = await api.get('/search', { params: { q: trimmed } });
        setResults(data.results || {});
      } catch {
        setResults({});
      } finally {
        setLoading(false);
      }
    }, 250);
    return () => clearTimeout(timer);
  }, [query, open]);

  if (!open) return null;

  const go = (path) => {
    onClose();
    setQuery('');
    navigate(path);
  };

  const groups = [
    { key: 'threats', label: 'Threat Intelligence', icon: ShieldAlert, path: '/threats' },
    { key: 'ip_analyses', label: 'IP Reputation Records', icon: Globe, path: '/ip-analyzer' },
    { key: 'url_analyses', label: 'URL Analysis Records', icon: Link2, path: '/url-analyzer' },
    { key: 'alerts', label: 'Security Alerts', icon: BellRing, path: '/alerts' },
    { key: 'incidents', label: 'Incidents', icon: FolderKanban, path: '/incidents' },
  ];

  const totalHits = results
    ? groups.reduce((acc, g) => acc + (results[g.key]?.length || 0), 0)
    : 0;

  return (
    <div
      className="fixed inset-0 z-50 flex items-start justify-center bg-black/70 p-4 pt-20 backdrop-blur-sm"
      onClick={onClose}
    >
      <div
        className="soc-panel w-full max-w-2xl overflow-hidden shadow-2xl"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-center gap-3 border-b border-slate-200/20 px-4 py-3">
          <Search className="h-5 w-5 text-cyan-400" />
          <input
            autoFocus
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Global SOC Search: IP addresses, URLs, threat categories, alerts, incidents..."
            className="w-full bg-transparent text-sm text-slate-900 outline-none placeholder:text-slate-400 dark:text-white"
          />
          <button
            type="button"
            onClick={onClose}
            className="rounded-md p-1 text-slate-400 hover:bg-slate-800 hover:text-white"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <div className="max-h-[60vh] overflow-y-auto p-4">
          {query.trim().length < 2 && (
            <p className="py-6 text-center text-xs text-slate-400">
              Type at least 2 characters to search across Threats, IPs, URLs, Alerts, and Incidents.
            </p>
          )}
          {loading && (
            <p className="py-6 text-center font-mono text-xs text-cyan-400">
              Querying SOC intelligence database...
            </p>
          )}
          {!loading && results && totalHits === 0 && (
            <p className="py-6 text-center text-xs text-slate-400">
              No matching records found for "{query}".
            </p>
          )}
          {!loading && results && totalHits > 0 && (
            <div className="space-y-4">
              {groups.map((grp) => {
                const items = results[grp.key] || [];
                if (!items.length) return null;
                const Icon = grp.icon;
                return (
                  <div key={grp.key}>
                    <div className="mb-1.5 flex items-center gap-2 text-[11px] font-semibold uppercase tracking-wider text-cyan-400">
                      <Icon className="h-3.5 w-3.5" />
                      {grp.label} ({items.length})
                    </div>
                    <div className="space-y-1.5">
                      {items.map((item) => (
                        <button
                          key={`${grp.key}-${item.id}`}
                          type="button"
                          onClick={() => go(grp.path)}
                          className="flex w-full items-center justify-between rounded-lg border border-slate-200/30 bg-slate-100/50 px-3 py-2 text-left transition hover:border-cyan-400/40 dark:border-cyan-500/15 dark:bg-[#081228]"
                        >
                          <div className="min-w-0 pr-3">
                            <p className="truncate font-mono text-xs font-semibold text-slate-900 dark:text-white">
                              {item.indicator || item.ip_address || item.url || item.title}
                            </p>
                            <p className="truncate text-[11px] text-slate-500 dark:text-slate-400">
                              {item.category || item.classification || item.description}
                            </p>
                          </div>
                          <div className="flex shrink-0 items-center gap-2">
                            {item.severity && <SeverityBadge severity={item.severity} />}
                            <ArrowRight className="h-3.5 w-3.5 text-slate-400" />
                          </div>
                        </button>
                      ))}
                    </div>
                  </div>
                );
              })}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
