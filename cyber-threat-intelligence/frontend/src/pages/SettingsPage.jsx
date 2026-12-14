import { useCallback, useEffect, useState } from 'react';
import { Settings, Radio, Database, Moon, Sun, ShieldCheck, RefreshCw } from 'lucide-react';
import api from '../services/api';
import { useTheme } from '../hooks/useTheme';
import { useSocSettings } from '../hooks/useSocSettings';
import { formatTimestamp } from '../services/exportUtils';

export function SettingsPage() {
  const { theme, toggleTheme } = useTheme();
  const { refreshInterval, setRefreshInterval, apiStatus, refreshSystemStatus } = useSocSettings();
  const [auditLogs, setAuditLogs] = useState([]);
  const [savedNotice, setSavedNotice] = useState('');

  const loadSettingsData = useCallback(async () => {
    try {
      await refreshSystemStatus();
      const { data } = await api.get('/settings/audit-logs');
      setAuditLogs(data.logs || []);
    } catch {
      // handled cleanly
    }
  }, [refreshSystemStatus]);

  useEffect(() => {
    loadSettingsData();
  }, [loadSettingsData]);

  const handleIntervalChange = (secs) => {
    setRefreshInterval(secs);
    setSavedNotice(`Dashboard auto-refresh preference updated (${secs > 0 ? `${secs}s` : 'Manual'}).`);
    setTimeout(() => setSavedNotice(''), 3000);
  };

  const providers = [
    {
      name: 'VirusTotal API v3',
      envVar: 'VIRUSTOTAL_API_KEY',
      configured: Boolean(apiStatus?.providers?.virustotal),
      usage: 'IP & URL multi-engine reputation checks',
    },
    {
      name: 'AbuseIPDB API v2',
      envVar: 'ABUSEIPDB_API_KEY',
      configured: Boolean(apiStatus?.providers?.abuseipdb),
      usage: 'IP abuse confidence scoring & ISP telemetry',
    },
    {
      name: 'AlienVault OTX API',
      envVar: 'ALIENVAULT_OTX_API_KEY',
      configured: Boolean(apiStatus?.providers?.alienvault_otx),
      usage: 'Threat pulse & indicator correlation',
    },
  ];

  return (
    <div className="space-y-6">
      <div>
        <h2 className="text-xl font-bold text-slate-900 dark:text-white sm:text-2xl">
          SOC Configuration &amp; API Integrations
        </h2>
        <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
          Configure UI telemetry refresh, theme mode, and verify server-side threat intelligence API status.
        </p>
      </div>

      {savedNotice && (
        <div className="rounded-xl border border-emerald-500/35 bg-emerald-500/10 p-3.5 text-xs text-emerald-300">
          {savedNotice}
        </div>
      )}

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        {/* UI & Telemetry Preferences */}
        <div className="soc-panel space-y-5 p-5">
          <h3 className="flex items-center gap-2 text-sm font-semibold text-slate-900 dark:text-white">
            <Settings className="h-4 w-4 text-cyan-400" /> Console Preferences
          </h3>

          <div className="flex items-center justify-between rounded-lg border border-slate-200/20 bg-slate-50/40 p-3.5 dark:bg-[#071024]">
            <div>
              <p className="text-xs font-semibold text-slate-900 dark:text-white">
                SOC Visual Theme
              </p>
              <p className="text-[11px] text-slate-400">
                Dark Navy Cyber SOC (default) or High-Contrast Light Mode
              </p>
            </div>
            <button type="button" onClick={toggleTheme} className="soc-btn-secondary text-xs">
              {theme === 'dark' ? (
                <>
                  <Sun className="h-3.5 w-3.5 text-amber-400" /> Light Mode
                </>
              ) : (
                <>
                  <Moon className="h-3.5 w-3.5 text-cyan-500" /> Dark SOC Mode
                </>
              )}
            </button>
          </div>

          <div className="rounded-lg border border-slate-200/20 bg-slate-50/40 p-3.5 dark:bg-[#071024]">
            <p className="text-xs font-semibold text-slate-900 dark:text-white">
              Dashboard Auto-Refresh Interval
            </p>
            <p className="mt-0.5 text-[11px] text-slate-400">
              Persisted locally in your browser (`localStorage`).
            </p>
            <div className="mt-3 flex flex-wrap gap-2">
              {[
                { label: '15 sec', value: 15 },
                { label: '30 sec', value: 30 },
                { label: '60 sec', value: 60 },
                { label: 'Manual Only', value: 0 },
              ].map((opt) => (
                <button
                  key={opt.value}
                  type="button"
                  onClick={() => handleIntervalChange(opt.value)}
                  className={`rounded-lg border px-3 py-1.5 font-mono text-xs font-semibold transition ${
                    refreshInterval === opt.value
                      ? 'border-cyan-400 bg-cyan-500/20 text-cyan-300'
                      : 'border-slate-300/30 text-slate-500 dark:border-slate-700 dark:text-slate-300'
                  }`}
                >
                  {opt.label}
                </button>
              ))}
            </div>
          </div>
        </div>

        {/* External API Provider Status */}
        <div className="soc-panel space-y-4 p-5">
          <div className="flex items-center justify-between">
            <h3 className="flex items-center gap-2 text-sm font-semibold text-slate-900 dark:text-white">
              <ShieldCheck className="h-4 w-4 text-cyan-400" /> External Threat Intelligence APIs
            </h3>
            <button
              type="button"
              onClick={loadSettingsData}
              className="soc-btn-secondary py-1 text-xs"
            >
              <RefreshCw className="h-3 w-3" /> Recheck
            </button>
          </div>

          <p className="text-xs text-slate-400">
            API keys are stored strictly on the Flask server via environment variables (`.env`) and
            are never exposed to frontend code.
          </p>

          <div className="space-y-2.5">
            {providers.map((p) => (
              <div
                key={p.name}
                className="flex items-center justify-between rounded-lg border border-slate-200/20 bg-slate-50/40 p-3 dark:bg-[#071024]"
              >
                <div>
                  <p className="text-xs font-semibold text-slate-900 dark:text-white">{p.name}</p>
                  <p className="text-[11px] text-slate-400">{p.usage}</p>
                  <p className="mt-0.5 font-mono text-[10px] text-slate-500">Env: {p.envVar}</p>
                </div>
                {p.configured ? (
                  <span className="inline-flex items-center gap-1 rounded border border-emerald-500/35 bg-emerald-500/15 px-2.5 py-1 font-mono text-[10px] font-semibold text-emerald-400">
                    <Radio className="h-3 w-3 animate-pulse" /> CONFIGURED
                  </span>
                ) : (
                  <span className="inline-flex items-center gap-1 rounded border border-amber-500/35 bg-amber-500/10 px-2.5 py-1 font-mono text-[10px] font-semibold text-amber-400">
                    <Database className="h-3 w-3" /> DEMO FALLBACK
                  </span>
                )}
              </div>
            ))}
          </div>
        </div>
      </div>

      {/* System Audit Logs */}
      <div className="soc-panel overflow-hidden">
        <div className="border-b border-slate-200/20 px-5 py-3.5">
          <h3 className="text-sm font-semibold text-slate-900 dark:text-white">
            System Security Audit Trail (`audit_logs`)
          </h3>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead>
              <tr className="border-b border-slate-200/20 text-[11px] uppercase tracking-wider text-slate-400">
                <th className="px-4 py-2.5">Actor</th>
                <th className="px-4 py-2.5">Action</th>
                <th className="px-4 py-2.5">Resource</th>
                <th className="px-4 py-2.5">Details</th>
                <th className="px-4 py-2.5">Timestamp</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200/10">
              {auditLogs.map((log) => (
                <tr key={log.id}>
                  <td className="px-4 py-2.5 font-semibold">{log.username || 'System'}</td>
                  <td className="px-4 py-2.5 font-mono text-cyan-400">{log.action}</td>
                  <td className="px-4 py-2.5 font-mono">{log.resource_type}</td>
                  <td className="px-4 py-2.5 text-slate-400">{log.details}</td>
                  <td className="px-4 py-2.5 font-mono text-[11px] text-slate-400">
                    {formatTimestamp(log.created_at)}
                  </td>
                </tr>
              ))}
              {auditLogs.length === 0 && (
                <tr>
                  <td colSpan={5} className="px-4 py-8 text-center text-slate-400">
                    No audit events recorded yet.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
