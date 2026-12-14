import { useCallback, useEffect, useState } from 'react';
import {
  Globe,
  Search,
  AlertCircle,
  ShieldCheck,
  Server,
  MapPin,
  Clock,
  BellPlus,
  Download,
  Info,
} from 'lucide-react';
import api from '../services/api';
import { ClassificationBadge, DataSourceBadge } from '../components/SeverityBadge';
import { RiskGauge } from '../components/RiskGauge';
import { exportToCSV, formatTimestamp } from '../services/exportUtils';
import { useSocSettings } from '../hooks/useSocSettings';

export function IpAnalyzerPage() {
  const { refreshSystemStatus } = useSocSettings();
  const [ipInput, setIpInput] = useState('');
  const [analyzing, setAnalyzing] = useState(false);
  const [error, setError] = useState('');
  const [feedback, setFeedback] = useState('');
  const [report, setReport] = useState(null);
  const [history, setHistory] = useState([]);

  const loadHistory = useCallback(async () => {
    try {
      const { data } = await api.get('/ip/history');
      setHistory(data.analyses || []);
    } catch {
      // handled cleanly
    }
  }, []);

  useEffect(() => {
    loadHistory();
  }, [loadHistory]);

  const validateClientIp = (val) => {
    const trimmed = val.trim();
    const ipv4 =
      /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/;
    const ipv6 = /^([0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}$/;
    return ipv4.test(trimmed) || ipv6.test(trimmed);
  };

  const handleAnalyze = async (e, overrideIp = null) => {
    if (e) e.preventDefault();
    const target = (overrideIp ?? ipInput).trim();
    setError('');
    setFeedback('');

    if (!validateClientIp(target)) {
      setError('Please enter a valid IPv4 or IPv6 address (e.g., 8.8.8.8 or 2001:4860:4860::8888).');
      return;
    }

    setAnalyzing(true);
    try {
      const { data } = await api.post('/ip/analyze', { ip_address: target });
      setReport(data.analysis);
      await loadHistory();
      await refreshSystemStatus();
    } catch (err) {
      setError(err.friendlyMessage || 'IP reputation lookup failed.');
    } finally {
      setAnalyzing(false);
    }
  };

  const handleEscalateAlert = async () => {
    if (!report) return;
    try {
      await api.post('/alerts', {
        title: `IP Reputation Alert: ${report.ip_address}`,
        category: 'Suspicious IP',
        severity:
          report.classification === 'Malicious'
            ? 'Critical'
            : report.classification === 'Suspicious'
              ? 'High'
              : 'Low',
        description: `Analyzed IP ${report.ip_address} (${report.country || 'Unknown'}) classified as ${report.classification}.`,
      });
      setFeedback(`Security alert created for IP ${report.ip_address}.`);
      await refreshSystemStatus();
    } catch (err) {
      setError(err.friendlyMessage || 'Failed to create alert.');
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col justify-between gap-4 sm:flex-row sm:items-center">
        <div>
          <h2 className="text-xl font-bold text-slate-900 dark:text-white sm:text-2xl">
            IP Reputation Analyzer
          </h2>
          <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
            Validate IPv4/IPv6 addresses and inspect reputation intelligence with evidence-based classification.
          </p>
        </div>

        <button
          type="button"
          onClick={() => exportToCSV(history, `ip-analysis-history-${Date.now()}.csv`)}
          className="soc-btn-secondary text-xs"
        >
          <Download className="h-3.5 w-3.5" />
          Export History CSV
        </button>
      </div>

      {/* Analyzer Input Card */}
      <div className="soc-panel p-5">
        <form onSubmit={(e) => handleAnalyze(e)} className="flex flex-col gap-3 sm:flex-row">
          <div className="relative flex-1">
            <Globe className="absolute left-3.5 top-1/2 h-4 w-4 -translate-y-1/2 text-cyan-400" />
            <input
              type="text"
              value={ipInput}
              onChange={(e) => setIpInput(e.target.value)}
              placeholder="Enter IPv4 or IPv6 address (e.g., 8.8.8.8, 192.168.1.10, 185.220.101.1)"
              className="soc-input pl-10 font-mono"
            />
          </div>
          <button type="submit" disabled={analyzing} className="soc-btn-primary sm:px-6">
            <Search className="h-4 w-4" />
            {analyzing ? 'Analyzing IP...' : 'Analyze IP Reputation'}
          </button>
        </form>

        <div className="mt-3 flex flex-wrap items-center gap-2 text-xs">
          <span className="text-slate-400">Quick test inputs:</span>
          {[
            { ip: '8.8.8.8', label: '8.8.8.8 (Public DNS)' },
            { ip: '192.168.1.1', label: '192.168.1.1 (Private)' },
            { ip: '185.220.101.1', label: '185.220.101.1 (Demo Flagged)' },
            { ip: '203.0.113.45', label: '203.0.113.45 (TEST-NET)' },
          ].map((preset) => (
            <button
              key={preset.ip}
              type="button"
              onClick={() => {
                setIpInput(preset.ip);
                handleAnalyze(null, preset.ip);
              }}
              className="rounded-md border border-cyan-500/25 bg-cyan-500/10 px-2.5 py-1 font-mono text-[11px] text-cyan-300 transition hover:bg-cyan-500/20"
            >
              {preset.label}
            </button>
          ))}
        </div>

        <div className="mt-3 flex items-start gap-2 rounded-lg border border-sky-500/25 bg-sky-500/10 p-3 text-xs text-sky-300">
          <Info className="mt-0.5 h-4 w-4 shrink-0" />
          <span>
            Evidence Policy: IP addresses are never labeled malicious without supporting abuse
            reports, blocklist hits, or API detections. Clean or unindexed IPs return{' '}
            <strong>Clean / No Known Threat</strong> or <strong>Unknown</strong>.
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

      {/* Report Card */}
      {report && (
        <div className="soc-panel p-6">
          <div className="flex flex-col justify-between gap-4 border-b border-slate-200/20 pb-4 sm:flex-row sm:items-center">
            <div>
              <div className="flex flex-wrap items-center gap-2.5">
                <h3 className="font-mono text-xl font-bold text-slate-900 dark:text-white">
                  {report.ip_address}
                </h3>
                <ClassificationBadge label={report.classification} />
                <DataSourceBadge
                  isSimulated={Boolean(report.is_simulated)}
                  sourceName={report.api_source}
                />
              </div>
              <p className="mt-1 flex items-center gap-1.5 font-mono text-xs text-slate-400">
                <Clock className="h-3.5 w-3.5" /> Analyzed at {formatTimestamp(report.analyzed_at)}
              </p>
            </div>

            <button
              type="button"
              onClick={handleEscalateAlert}
              className="soc-btn-secondary text-xs"
            >
              <BellPlus className="h-4 w-4 text-amber-400" />
              Create Security Alert
            </button>
          </div>

          <div className="mt-6 grid grid-cols-1 gap-6 lg:grid-cols-12">
            <div className="flex flex-col items-center justify-center rounded-xl border border-slate-200/20 bg-slate-50/40 p-4 dark:bg-[#071024] lg:col-span-4">
              <RiskGauge
                score={report.confidence_score ?? 0}
                label={
                  report.confidence_available
                    ? 'Abuse Confidence Score'
                    : 'Confidence (No Threats Found)'
                }
              />
              {!report.confidence_available && (
                <p className="mt-2 text-center text-[11px] text-slate-400">
                  No external abuse confidence score reported for this IP.
                </p>
              )}
            </div>

            <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:col-span-8">
              <div className="rounded-xl border border-slate-200/20 bg-slate-50/40 p-4 dark:bg-[#071024]">
                <p className="flex items-center gap-1.5 text-xs font-semibold uppercase tracking-wider text-slate-400">
                  <MapPin className="h-3.5 w-3.5 text-cyan-400" /> Geographic Location
                </p>
                <p className="mt-2 text-sm font-semibold text-slate-900 dark:text-white">
                  {report.country || 'Unavailable'} {report.country_code ? `(${report.country_code})` : ''}
                </p>
                <p className="mt-1 text-xs text-slate-400">
                  IP Type: {report.ip_version} · {report.is_private ? 'Private / Reserved' : 'Public Routable'}
                </p>
              </div>

              <div className="rounded-xl border border-slate-200/20 bg-slate-50/40 p-4 dark:bg-[#071024]">
                <p className="flex items-center gap-1.5 text-xs font-semibold uppercase tracking-wider text-slate-400">
                  <Server className="h-3.5 w-3.5 text-cyan-400" /> Network &amp; ASN
                </p>
                <p className="mt-2 text-sm font-semibold text-slate-900 dark:text-white">
                  {report.isp || 'Unknown Network'}
                </p>
                <p className="mt-1 font-mono text-xs text-slate-400">
                  ASN: {report.asn || 'Not Reported'}
                </p>
              </div>

              <div className="rounded-xl border border-slate-200/20 bg-slate-50/40 p-4 dark:bg-[#071024] sm:col-span-2">
                <p className="flex items-center gap-1.5 text-xs font-semibold uppercase tracking-wider text-slate-400">
                  <ShieldCheck className="h-3.5 w-3.5 text-cyan-400" /> Evidence &amp; Reputation Findings
                </p>
                <p className="mt-2 text-xs leading-relaxed text-slate-600 dark:text-slate-300">
                  {report.summary}
                </p>
                <div className="mt-3 flex flex-wrap gap-3 font-mono text-[11px] text-slate-400">
                  <span>Abuse Reports: {report.reports_count ?? 0}</span>
                  <span>Malicious Engines: {report.malicious_votes ?? 0}</span>
                  <span>Data Source: {report.api_source}</span>
                </div>
              </div>
            </div>
          </div>
        </div>
      )}

      {/* Analysis History Table */}
      <div className="soc-panel overflow-hidden">
        <div className="border-b border-slate-200/20 px-5 py-3.5">
          <h3 className="text-sm font-semibold text-slate-900 dark:text-white">
            Recent IP Reputation Analyses
          </h3>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead>
              <tr className="border-b border-slate-200/20 text-[11px] uppercase tracking-wider text-slate-400">
                <th className="px-4 py-2.5">IP Address</th>
                <th className="px-4 py-2.5">Country / ISP</th>
                <th className="px-4 py-2.5">Classification</th>
                <th className="px-4 py-2.5">Confidence</th>
                <th className="px-4 py-2.5">Source</th>
                <th className="px-4 py-2.5">Timestamp</th>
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
                    {row.ip_address}
                  </td>
                  <td className="px-4 py-2.5 text-slate-500 dark:text-slate-300">
                    {row.country || 'N/A'} · {row.isp || 'N/A'}
                  </td>
                  <td className="px-4 py-2.5">
                    <ClassificationBadge label={row.classification} />
                  </td>
                  <td className="px-4 py-2.5 font-mono">
                    {row.confidence_available ? `${row.confidence_score}%` : 'N/A'}
                  </td>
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
                    No IP analyses performed yet. Enter an IP address above to begin.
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
