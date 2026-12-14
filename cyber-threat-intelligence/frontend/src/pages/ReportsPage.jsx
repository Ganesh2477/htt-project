import { useCallback, useEffect, useState } from 'react';
import { FileText, Download, CheckCircle2, AlertCircle, Clock } from 'lucide-react';
import api from '../services/api';
import { downloadBlob, formatTimestamp } from '../services/exportUtils';
import { LoadingSpinner } from '../components/LoadingSpinner';

export function ReportsPage() {
  const [title, setTitle] = useState('SOC Executive Cyber Threat Intelligence Report');
  const [days, setDays] = useState(30);
  const [generating, setGenerating] = useState(false);
  const [reports, setReports] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [feedback, setFeedback] = useState('');

  const loadReports = useCallback(async () => {
    setLoading(true);
    try {
      const { data } = await api.get('/reports');
      setReports(data.reports || []);
    } catch (err) {
      setError(err.friendlyMessage || 'Failed to load generated reports.');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadReports();
  }, [loadReports]);

  const handleGenerate = async (e) => {
    e.preventDefault();
    setError('');
    setFeedback('');
    setGenerating(true);
    try {
      const { data } = await api.post('/reports/generate', {
        title: title.trim() || 'SOC Cyber Threat Intelligence Report',
        days: Number(days),
      });
      setFeedback(`Report generated: ${data.filename}`);
      await loadReports();
      await handleDownload(data.filename);
    } catch (err) {
      setError(err.friendlyMessage || 'Failed to generate PDF report.');
    } finally {
      setGenerating(false);
    }
  };

  const handleDownload = async (filename) => {
    try {
      const response = await api.get(`/reports/download/${encodeURIComponent(filename)}`, {
        responseType: 'blob',
      });
      downloadBlob(response.data, filename);
    } catch (err) {
      setError(err.friendlyMessage || 'Failed to download PDF report.');
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <h2 className="text-xl font-bold text-slate-900 dark:text-white sm:text-2xl">
          PDF Intelligence Report Generator
        </h2>
        <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
          Generate formatted multi-section PDF reports with threat statistics, IOCs, IP/URL
          analyses, alerts, and incident summaries.
        </p>
      </div>

      {feedback && (
        <div className="flex items-center gap-2 rounded-xl border border-emerald-500/35 bg-emerald-500/10 p-4 text-xs text-emerald-300">
          <CheckCircle2 className="h-4 w-4 shrink-0" />
          <span>{feedback}</span>
        </div>
      )}
      {error && (
        <div className="flex items-center gap-2 rounded-xl border border-rose-500/35 bg-rose-500/10 p-4 text-xs text-rose-300">
          <AlertCircle className="h-4 w-4 shrink-0" />
          <span>{error}</span>
        </div>
      )}

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
        <div className="soc-panel p-5 lg:col-span-5">
          <h3 className="text-sm font-semibold text-slate-900 dark:text-white">
            Configure New PDF Report
          </h3>
          <form onSubmit={handleGenerate} className="mt-4 space-y-4">
            <div>
              <label className="mb-1.5 block text-xs text-slate-400">Report Title</label>
              <input
                value={title}
                onChange={(e) => setTitle(e.target.value)}
                className="soc-input"
              />
            </div>

            <div>
              <label className="mb-1.5 block text-xs text-slate-400">Coverage Window</label>
              <select
                value={days}
                onChange={(e) => setDays(e.target.value)}
                className="soc-input"
              >
                <option value={7}>Last 7 Days</option>
                <option value={30}>Last 30 Days</option>
                <option value={90}>Last 90 Days</option>
                <option value={365}>Last 365 Days</option>
              </select>
            </div>

            <div className="rounded-lg border border-cyan-500/20 bg-[#071024] p-3.5 text-xs text-slate-300">
              <p className="font-semibold text-cyan-300">Included PDF Sections:</p>
              <ul className="mt-2 list-disc space-y-1 pl-4 text-[11px] text-slate-400">
                <li>Project Metadata &amp; Executive Telemetry Summary</li>
                <li>Threat Severity Breakdown &amp; Top Suspicious Indicators</li>
                <li>Recent IP Reputation &amp; URL Analyzer Results</li>
                <li>Security Alerts &amp; Incident Response Summaries</li>
                <li>Generation Timestamps &amp; Data Source Disclaimers</li>
              </ul>
            </div>

            <button
              type="submit"
              disabled={generating}
              className="soc-btn-primary w-full py-2.5"
            >
              <FileText className="h-4 w-4" />
              {generating ? 'Rendering PDF Report...' : 'Generate & Download PDF'}
            </button>
          </form>
        </div>

        <div className="soc-panel p-5 lg:col-span-7">
          <h3 className="mb-4 text-sm font-semibold text-slate-900 dark:text-white">
            Generated PDF Archive (`reports/`)
          </h3>

          {loading ? (
            <LoadingSpinner label="Listing generated reports..." />
          ) : reports.length === 0 ? (
            <p className="py-12 text-center text-xs text-slate-400">
              No PDF reports generated yet. Use the form on the left to build one.
            </p>
          ) : (
            <div className="space-y-2.5">
              {reports.map((rep) => (
                <div
                  key={rep.filename}
                  className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-slate-200/25 bg-slate-50/50 p-3.5 dark:border-cyan-500/15 dark:bg-[#071024]"
                >
                  <div className="min-w-0">
                    <p className="truncate font-mono text-xs font-semibold text-cyan-400">
                      {rep.filename}
                    </p>
                    <p className="mt-1 flex items-center gap-2 text-[11px] text-slate-400">
                      <Clock className="h-3 w-3" /> {formatTimestamp(rep.created_at)} ·{' '}
                      {(rep.size_bytes / 1024).toFixed(1)} KB
                    </p>
                  </div>
                  <button
                    type="button"
                    onClick={() => handleDownload(rep.filename)}
                    className="soc-btn-secondary py-1.5 text-xs"
                  >
                    <Download className="h-3.5 w-3.5" /> Download
                  </button>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
