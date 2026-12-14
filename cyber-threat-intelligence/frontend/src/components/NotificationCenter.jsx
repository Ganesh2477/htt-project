import { useState, useRef, useEffect } from 'react';
import { Bell, CheckCircle2, ArrowRight } from 'lucide-react';
import { useNavigate } from 'react-router-dom';
import api from '../services/api';
import { useSocSettings } from '../hooks/useSocSettings';
import { SeverityBadge } from './SeverityBadge';
import { formatTimestamp } from '../services/exportUtils';

export function NotificationCenter() {
  const [open, setOpen] = useState(false);
  const ref = useRef(null);
  const navigate = useNavigate();
  const { unreadAlertsCount, recentAlerts, refreshSystemStatus } = useSocSettings();

  useEffect(() => {
    const onClick = (e) => {
      if (ref.current && !ref.current.contains(e.target)) {
        setOpen(false);
      }
    };
    document.addEventListener('mousedown', onClick);
    return () => document.removeEventListener('mousedown', onClick);
  }, []);

  const acknowledgeAlert = async (alertId) => {
    try {
      await api.patch(`/alerts/${alertId}`, { status: 'Acknowledged' });
      await refreshSystemStatus();
    } catch {
      // handled cleanly
    }
  };

  return (
    <div className="relative" ref={ref}>
      <button
        type="button"
        onClick={() => setOpen((o) => !o)}
        aria-label="Open Notification Center"
        className="relative flex h-9 w-9 items-center justify-center rounded-lg border border-slate-300/60 bg-white/80 text-slate-700 transition hover:border-cyan-400/50 dark:border-cyan-500/20 dark:bg-[#091328] dark:text-slate-200"
      >
        <Bell className="h-4 w-4" />
        {unreadAlertsCount > 0 && (
          <span className="absolute -right-1 -top-1 flex h-4 min-w-[16px] items-center justify-center rounded-full bg-rose-500 px-1 font-mono text-[10px] font-bold text-white shadow-[0_0_8px_rgba(244,63,94,0.65)]">
            {unreadAlertsCount > 99 ? '99+' : unreadAlertsCount}
          </span>
        )}
      </button>

      {open && (
        <div className="soc-panel absolute right-0 z-50 mt-2 w-80 overflow-hidden shadow-2xl sm:w-96">
          <div className="flex items-center justify-between border-b border-slate-200/20 px-4 py-3">
            <div>
              <h4 className="text-xs font-semibold uppercase tracking-wider text-slate-900 dark:text-white">
                Alert Notification Center
              </h4>
              <p className="text-[11px] text-slate-400">
                {unreadAlertsCount} active unacknowledged alert(s)
              </p>
            </div>
            <button
              type="button"
              onClick={() => {
                setOpen(false);
                navigate('/alerts');
              }}
              className="inline-flex items-center gap-1 text-xs font-medium text-cyan-400 hover:text-cyan-300"
            >
              View all <ArrowRight className="h-3 w-3" />
            </button>
          </div>

          <div className="max-h-80 divide-y divide-slate-200/10 overflow-y-auto">
            {recentAlerts.length === 0 ? (
              <div className="px-4 py-8 text-center text-xs text-slate-400">
                All security alerts have been acknowledged or resolved.
              </div>
            ) : (
              recentAlerts.map((alert) => (
                <div key={alert.id} className="px-4 py-3 transition hover:bg-cyan-500/5">
                  <div className="flex items-start justify-between gap-2">
                    <SeverityBadge severity={alert.severity} />
                    <button
                      type="button"
                      onClick={() => acknowledgeAlert(alert.id)}
                      title="Acknowledge alert"
                      className="inline-flex items-center gap-1 rounded border border-cyan-500/30 px-2 py-0.5 text-[10px] font-medium text-cyan-400 hover:bg-cyan-500/10"
                    >
                      <CheckCircle2 className="h-3 w-3" /> Ack
                    </button>
                  </div>
                  <p className="mt-1.5 text-xs font-semibold text-slate-900 dark:text-slate-100">
                    {alert.title}
                  </p>
                  <p className="mt-0.5 line-clamp-2 text-[11px] text-slate-500 dark:text-slate-400">
                    {alert.description}
                  </p>
                  <p className="mt-1 font-mono text-[10px] text-slate-400">
                    {alert.category} · {formatTimestamp(alert.created_at)}
                  </p>
                </div>
              ))
            )}
          </div>
        </div>
      )}
    </div>
  );
}
