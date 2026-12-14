import { useCallback, useEffect, useState } from 'react';
import {
  Link2,
  Search,
  AlertCircle,
  ShieldAlert,
  Lock,
  Download,
  BellPlus,
  Clock,
  CheckCircle2,
} from 'lucide-react';
import api from '../services/api';
import { ClassificationBadge, DataSourceBadge } from '../components/SeverityBadge';
import { RiskGauge } from '../components/RiskGauge';
import { exportToCSV, formatTimestamp } from '../services/exportUtils';
import { useSocSettings } from '../hooks/useSocSettings';

export function UrlAnalyzerPage() {
  const { refreshSystemStatus } = useSocSettings();
  const [urlInput, setUrlInput] = useState('');
  const [analyzing, setAnalyzing] = useState(false);
  const [error, setError] = useState('');
  const [feedback, setFeedback] = useState('');
  const [report, setReport] = useState(null);
  const [history, setHistory] = useState([]);

  const loadHistory = useCallback(async () => {
    try {
      const { data } = await api.get('/url/history');
      setHistory(data.analyses || []);
    } catch {
      // handled cleanly
    }
  }, []);

  useEffect(() => {
    loadHistory();
  }, [loadHistory]);

  const validateClientUrl = (raw) => {
    try {
      const u = new URL(raw.trim());
      return u.protocol === 'http:' || u.protocol === 'https:';
    } catch {
      return false;
    }
  };

  const handleAnalyze = async (e, overrideUrl = null) => {
    if (e) e.preventDefault();
    const target = (overrideUrl ?? urlInput).trim();
    setError('');
    setFeedback('');

    if (!validateClientUrl(target)) {
      setError('Enter a valid http:// or https:// URL (e.g., https://example.com/login).');
      return;
    }

    setAnalyzing(true);
    try {
      const { data } = await api.post('/url/analyze', { url: target });
      setReport(data.analysis);
      await loadHistory();
      await refreshSystemStatus();
    } catch (err) {
      setError(err.friendlyMessage || 'URL analysis failed.');
    } finally {
      setAnalyzing(false);
    }
  };

  const handleCreateAlert = async () => {
    if (!report) return;
    try {
      await api.post('/alerts', {
        title: `URL Threat Alert: ${report.domain}`,
        category: report.phishing_detected ? 'Phishing Activity' : 'Malicious URL',
        severity:
          report.classification === 'Malicious'
            ? 'Critical'
            : report.classification === 'Suspicious'
              ? 'High'
              : 'Low',
        description: `URL ${report.url} classified as ${report.classification} (risk score ${report.risk_score}/100).`,
      });
      setFeedback(`Security alert logged for domain ${report.domain}.`);
      await refreshSystemStatus();
    } catch (err) {
      setError(err.friendlyMessage || 'Unable to create alert.');
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col justify-between gap-4 sm:flex-row sm:items-center">
        <div>
          <h2 className="text-xl font-bold text-slate-900 dark:text-white sm:text-2xl">
            Malicious URL &amp; Phishing Analyzer
          </h2>
          <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
            Passive URL structural inspection, domain extraction, phishing heuristics, and threat reputation lookup.
          </p>
        </div>
        <button
          type="button"
          onClick={() => exportToCSV(history, `url-analysis-history-${Date.now()}.csv`)}
          className="soc-btn-secondary text-xs"
        >
          <Download className="h-3.5 w-3.5" />
          Export History CSV
        </button>
      </div>

      {/* Input Card */}
      <div className="soc-panel p-5">
        <form onSubmit={(e) => handleAnalyze(e)} className="flex flex-col gap-3 sm:flex-row">
          <div className="relative flex-1">
            <Link2 className="absolute left-3.5 top-1/2 h-4 w-4 -translate-y-1/2 text-cyan-400" />
            <input
              type="text"
              value={urlInput}
              onChange={(e) => setUrlInput(e.target.value)}
              placeholder="https://example.com/verify-account"
              className="soc-input pl-10 font-mono"
            />
          </div>
          <button type="submit" disabled={analyzing} className="soc-btn-primary sm:px-6">
            <Search className="h-4 w-4" />
            {analyzing ? 'Inspecting URL...' : 'Analyze URL Safely'}
          </button>
        </form>

        <div className="mt-3 flex flex-wrap items-center gap-2 text-xs">
          <span className="text-slate-400">Sample checks:</span>
          {[
            { url: 'https://www.wikipedia.org/wiki/Cybersecurity', label: 'Benign (Wikipedia)' },
            {
              url: 'http://login-verify-paypal.security-check.xyz/auth?token=992',
              label: 'Suspicious Phishing Pattern',
            },
            {
              url: 'http://198.51.100.77/payload/dropper.exe',
              label: 'Demo Malware Payload URL',
            },
          ].map((sample) => (
            <button
              key={sample.url}
              type="button"
              onClick={() => {
                setUrlInput(sample.url);
                handleAnalyze(null, sample.url);
              }}
              className="rounded-md border border-cyan-500/25 bg-cyan-500/10 px-2.5 py-1 text-[11px] text-cyan-300 transition hover:bg-cyan-500/20"
            >
              {sample.label}
            </button>
          ))}
        </div>

        <div className="mt-3 flex items-start gap-2 rounded-lg border border-emerald-500/25 bg-emerald-500/10 p-3 text-xs text-emerald-300">
          <Lock className="mt-0.5 h-4 w-4 shrink-0" />
          <span>
            Zero-Execution Safety Guarantee: This analyzer NEVER connects to, visits, or fetches
            submitted URLs from the backend or browser. Inspection is strictly passive.
          </span>
        </div>
      </div>

      {error && (
        <div className="flex items-center gap-2 rounded-xl border border-rose-500/40 bg-rose-500/10 p-4 text-xs text-rose-300">
          <AlertCircle className="h-4 w-4 shrink-0" />
          <span>{error}</span>
        </div>
      )}
      {feedback && (
        <div className="rounded-xl border border-emerald-500/35 bg-emerald-500/10 p-4 text-xs text-emerald-300">
          {feedback}
        </div>
      )}

      {report && (
        <div className="soc-panel p-6">
          <div className="flex flex-col justify-between gap-4 border-b border-slate-200/20 pb-4 sm:flex-row sm:items-center">
            <div className="min-w-0">
              <div className="flex flex-wrap items-center gap-2.5">
                <ClassificationBadge label={report.classification} />
                <DataSourceBadge
                  isSimulated={Boolean(report.is_simulated)}
                  sourceName={report.api_source}
                />
              </div>
              <p className="mt-2 break-all font-mono text-sm font-semibold text-slate-900 dark:text-cyan-300">
                {report.url}
              </p>
              <p className="mt-1 flex items-center gap-1.5 font-mono text-xs text-slate-400">
                <Clock className="h-3.5 w-3.5" /> Analyzed {formatTimestamp(report.analyzed_at)}
              </p>
            </div>
            <button type="button" onClick={handleCreateAlert} className="soc-btn-secondary text-xs">
              <BellPlus className="h-4 w-4 text-amber-400" />
              Flag Security Alert
            </button>
          </div>

          <div className="mt-6 grid grid-cols-1 gap-6 lg:grid-cols-12">
            <div className="flex flex-col items-center justify-center rounded-xl border border-slate-200/20 bg-slate-50/40 p-4 dark:bg-[#071024] lg:col-span-4">
              <RiskGauge score={report.risk_score} label="URL Risk Score" />
            </div>

            <div className="space-y-4 lg:col-span-8">
              <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
                {[
                  { label: 'Scheme', value: report.scheme?.toUpperCase() || '—' },
                  { label: 'Domain', value: report.domain || '—' },
                  { label: 'TLD', value: report.tld || '—' },
                  {
                    label: 'Phishing Intel',
                    value: report.phishing_detected ? 'Indicators Found' : 'None Detected',
                  },
                ].map((cell) => (
                  <div
                    key={cell.label}
                    className="rounded-lg border border-slate-200/20 bg-slate-50/40 p-3 dark:bg-[#071024]"
                  >
                    <p className="text-[10px] font-semibold uppercase tracking-wider text-slate-400">
                      {cell.label}
                    </p>
                    <p className="mt-1 truncate font-mono text-xs font-bold text-slate-900 dark:text-white">
                      {cell.value}
                    </p>
                  </div>
                ))}
              </div>

              <div className="rounded-xl border border-slate-200/20 bg-slate-50/40 p-4 dark:bg-[#071024]">
                <h4 className="flex items-center gap-1.5 text-xs font-semibold uppercase tracking-wider text-slate-400">
                  <ShieldAlert className="h-3.5 w-3.5 text-cyan-400" /> Detailed Structural &amp;
                  Reputation Checks
                </h4>
                <ul className="mt-3 space-y-2 text-xs">
                  {(report.findings || []).map((finding, i) => (
                    <li key={i} className="flex items-start gap-2 text-slate-600 dark:text-slate-300">
                      <CheckCircle2
                        className={`mt-0.5 h-3.5 w-3.5 shrink-0 ${
                          finding.flag ? 'text-amber-400' : 'text-emerald-400'
                        }`}
                      />
                      <span>{finding.detail}</span>
                    </li>
                  ))}
                </ul>
              </div>
            </div>
          </div>
        </div>
      )}

      {/* History Table */}
      <div className="soc-panel overflow-hidden">
        <div className="border-b border-slate-200/20 px-5 py-3.5">
          <h3 className="text-sm font-semibold text-slate-900 dark:text-white">
            URL Analysis History
          </h3>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead>
              <tr className="border-b border-slate-200/20 text-[11px] uppercase tracking-wider text-slate-400">
                <th className="px-4 py-2.5">Domain</th>
                <th className="px-4 py-2.5">URL</th>
                <th className="px-4 py-2.5">Classification</th>
                <th className="px-4 py-2.5">Risk Score</th>
                <th className="px-4 py-2.5">Source</th>
                <th className="px-4 py-2.5">Analyzed</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200/10">
              {history.map((row) => (
                <tr
                  key={row.id}
                  onClick={() => setReport(row)}
                  className="cursor-pointer hover:bg-cyan-500/5"
                >
                  <td className="px-4 py-2.5 font-mono font-semibold text-cyan-400">
                    {row.domain}
                  </td>
                  <td className="max-w-[260px] truncate px-4 py-2.5 font-mono text-slate-400">
                    {row.url}
                  </td>
                  <td className="px-4 py-2.5">
                    <ClassificationBadge label={row.classification} />
                  </td>
                  <td className="px-4 py-2.5 font-mono font-bold">{row.risk_score}/100</td>
                  <td className="px-4 py-2.5">
                    <DataSourceBadge
                      isSimulated={Boolean(row.is_simulated)}
                      sourceName={row.api_source}
                    />
                  </td>
                  <td className="px-4 py-2.5 font-mono text-[11px] text-slate-400">
                    {formatTimestamp(row.analyzed_at)}
                  </td>
                </tr>
              ))}
              {history.length === 0 && (
                <tr>
                  <td colSpan={6} className="px-4 py-8 text-center text-slate-400">
                    No URLs analyzed yet. Submit a URL above for safe passive inspection.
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
