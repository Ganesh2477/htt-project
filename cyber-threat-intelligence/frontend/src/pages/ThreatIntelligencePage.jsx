import { useCallback, useEffect, useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import {
  ShieldAlert,
  Plus,
  Search,
  Download,
  History,
  BellPlus,
  ShieldCheck,
  Radio,
  ArrowUpDown,
  X,
} from 'lucide-react';
import api from '../services/api';
import { SeverityBadge, StatusBadge, DataSourceBadge } from '../components/SeverityBadge';
import { LoadingSpinner, EmptyState } from '../components/LoadingSpinner';
import { exportToCSV, formatTimestamp } from '../services/exportUtils';
import { useSocSettings } from '../hooks/useSocSettings';

export function ThreatIntelligencePage() {
  const [searchParams] = useSearchParams();
  const { refreshSystemStatus } = useSocSettings();

  const [threats, setThreats] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [feedback, setFeedback] = useState('');

  const [severity, setSeverity] = useState(searchParams.get('severity') || 'All');
  const [typeFilter, setTypeFilter] = useState('All');
  const [search, setSearch] = useState('');
  const [sortBy, setSortBy] = useState('detected_at');
  const [sortOrder, setSortOrder] = useState('desc');

  const [showAddModal, setShowAddModal] = useState(false);
  const [newThreat, setNewThreat] = useState({
    indicator: '',
    indicator_type: 'IP',
    category: 'Suspicious IP',
    severity: 'High',
    confidence: 80,
    country_code: 'US',
    country: 'United States',
    description: '',
  });
  const [submitting, setSubmitting] = useState(false);

  const [historyThreat, setHistoryThreat] = useState(null);
  const [historyLogs, setHistoryLogs] = useState([]);
  const [historyLoading, setHistoryLoading] = useState(false);

  const loadThreats = useCallback(async () => {
    setLoading(true);
    setError('');
    try {
      const { data } = await api.get('/threats', {
        params: {
          severity: severity !== 'All' ? severity : undefined,
          indicator_type: typeFilter !== 'All' ? typeFilter : undefined,
          q: search.trim() || undefined,
          sort_by: sortBy,
          order: sortOrder,
        },
      });
      setThreats(data.threats || []);
    } catch (err) {
      setError(err.friendlyMessage || 'Failed to load threat intelligence records.');
    } finally {
      setLoading(false);
    }
  }, [severity, typeFilter, search, sortBy, sortOrder]);

  useEffect(() => {
    loadThreats();
  }, [loadThreats]);

  const handleSort = (col) => {
    if (sortBy === col) {
      setSortOrder((prev) => (prev === 'desc' ? 'asc' : 'desc'));
    } else {
      setSortBy(col);
      setSortOrder('desc');
    }
  };

  const handleCreateThreat = async (e) => {
    e.preventDefault();
    setError('');
    if (!newThreat.indicator.trim() || !newThreat.description.trim()) {
      setError('Indicator and description are required.');
      return;
    }
    setSubmitting(true);
    try {
      await api.post('/threats', {
        ...newThreat,
        indicator: newThreat.indicator.trim(),
        confidence: Number(newThreat.confidence),
      });
      setShowAddModal(false);
      setNewThreat({
        indicator: '',
        indicator_type: 'IP',
        category: 'Suspicious IP',
        severity: 'High',
        confidence: 80,
        country_code: 'US',
        country: 'United States',
        description: '',
      });
      setFeedback('Threat indicator added and logged to threat_history.');
      await loadThreats();
      await refreshSystemStatus();
    } catch (err) {
      setError(err.friendlyMessage || 'Failed to create threat record.');
    } finally {
      setSubmitting(false);
    }
  };

  const handleSyncFeed = async () => {
    setError('');
    setFeedback('');
    try {
      const { data } = await api.post('/threats/sync');
      setFeedback(data.message || 'Threat intelligence feed synchronized.');
      await loadThreats();
      await refreshSystemStatus();
    } catch (err) {
      setError(err.friendlyMessage || 'Failed to sync threat feed.');
    }
  };

  const handleBlockThreat = async (threatId, nextStatus) => {
    try {
      await api.patch(`/threats/${threatId}`, { status: nextStatus });
      setFeedback(`Threat status updated to ${nextStatus}.`);
      await loadThreats();
    } catch (err) {
      setError(err.friendlyMessage || 'Unable to update threat status.');
    }
  };

  const handleCreateAlert = async (threat) => {
    try {
      await api.post('/alerts', {
        threat_id: threat.id,
        title: `Alert for ${threat.indicator_type}: ${threat.indicator}`,
        category:
          threat.indicator_type === 'URL'
            ? 'Malicious URL'
            : threat.category === 'Phishing'
              ? 'Phishing Activity'
              : 'Suspicious IP',
        severity: threat.severity,
        description: threat.description,
      });
      setFeedback(`Security alert generated for ${threat.indicator}.`);
      await refreshSystemStatus();
    } catch (err) {
      setError(err.friendlyMessage || 'Failed to generate alert.');
    }
  };

  const openHistory = async (threat) => {
    setHistoryThreat(threat);
    setHistoryLoading(true);
    try {
      const { data } = await api.get(`/threats/${threat.id}/history`);
      setHistoryLogs(data.history || []);
    } catch {
      setHistoryLogs([]);
    } finally {
      setHistoryLoading(false);
    }
  };

  const handleExport = () => {
    exportToCSV(threats, `threat-intelligence-${Date.now()}.csv`);
  };

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-col justify-between gap-4 sm:flex-row sm:items-center">
        <div>
          <h2 className="text-xl font-bold text-slate-900 dark:text-white sm:text-2xl">
            Threat Intelligence Repository
          </h2>
          <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
            Collect, inspect, filter, and track historical IOC intelligence records.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button type="button" onClick={handleSyncFeed} className="soc-btn-secondary text-xs">
            <Radio className="h-3.5 w-3.5 text-cyan-400" />
            Sync Intel Feed
          </button>
          <button
            type="button"
            onClick={() => setShowAddModal(true)}
            className="soc-btn-primary text-xs"
          >
            <Plus className="h-3.5 w-3.5" />
            Add Threat IOC
          </button>
          <button type="button" onClick={handleExport} className="soc-btn-secondary text-xs">
            <Download className="h-3.5 w-3.5" />
            Export CSV
          </button>
        </div>
      </div>

      {feedback && (
        <div className="rounded-xl border border-emerald-500/35 bg-emerald-500/10 px-4 py-3 text-xs text-emerald-300">
          {feedback}
        </div>
      )}
      {error && (
        <div className="rounded-xl border border-rose-500/35 bg-rose-500/10 px-4 py-3 text-xs text-rose-300">
          {error}
        </div>
      )}

      {/* Search & Severity Pills */}
      <div className="soc-panel flex flex-col justify-between gap-4 p-4 lg:flex-row lg:items-center">
        <div className="flex flex-wrap items-center gap-2">
          {['All', 'Critical', 'High', 'Medium', 'Low'].map((lvl) => (
            <button
              key={lvl}
              type="button"
              onClick={() => setSeverity(lvl)}
              className={`rounded-lg border px-3 py-1.5 text-xs font-semibold transition ${
                severity === lvl
                  ? 'border-cyan-400 bg-cyan-500/20 text-cyan-300'
                  : 'border-slate-300/40 text-slate-500 hover:border-cyan-400/30 dark:border-slate-700 dark:text-slate-300'
              }`}
            >
              {lvl}
            </button>
          ))}
        </div>

        <div className="flex flex-wrap items-center gap-2.5">
          <select
            value={typeFilter}
            onChange={(e) => setTypeFilter(e.target.value)}
            className="soc-input w-auto py-1.5 text-xs"
          >
            <option value="All">All IOC Types</option>
            <option value="IP">IP Address</option>
            <option value="URL">Malicious URL</option>
            <option value="Domain">Domain</option>
            <option value="Hash">File Hash</option>
          </select>

          <div className="relative">
            <Search className="absolute left-3 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-slate-400" />
            <input
              type="text"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Search indicator, category..."
              className="soc-input pl-8 py-1.5 text-xs sm:w-64"
            />
          </div>
        </div>
      </div>

      {/* Table */}
      <div className="soc-panel overflow-hidden">
        {loading ? (
          <LoadingSpinner label="Loading Threat Intelligence Records..." />
        ) : threats.length === 0 ? (
          <EmptyState
            icon={ShieldAlert}
            title="No Threat Indicators Match Filters"
            description="Adjust severity or search terms, or sync the intelligence feed."
          />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-slate-200/20 bg-slate-50/50 text-[11px] uppercase tracking-wider text-slate-400 dark:bg-[#071024]">
                  <th className="px-4 py-3">
                    <button
                      type="button"
                      onClick={() => handleSort('indicator')}
                      className="inline-flex items-center gap-1 hover:text-cyan-400"
                    >
                      Indicator <ArrowUpDown className="h-3 w-3" />
                    </button>
                  </th>
                  <th className="px-4 py-3">Type &amp; Category</th>
                  <th className="px-4 py-3">
                    <button
                      type="button"
                      onClick={() => handleSort('severity')}
                      className="inline-flex items-center gap-1 hover:text-cyan-400"
                    >
                      Severity <ArrowUpDown className="h-3 w-3" />
                    </button>
                  </th>
                  <th className="px-4 py-3">
                    <button
                      type="button"
                      onClick={() => handleSort('confidence')}
                      className="inline-flex items-center gap-1 hover:text-cyan-400"
                    >
                      Confidence <ArrowUpDown className="h-3 w-3" />
                    </button>
                  </th>
                  <th className="px-4 py-3">Description</th>
                  <th className="px-4 py-3">Status</th>
                  <th className="px-4 py-3">
                    <button
                      type="button"
                      onClick={() => handleSort('detected_at')}
                      className="inline-flex items-center gap-1 hover:text-cyan-400"
                    >
                      Detected <ArrowUpDown className="h-3 w-3" />
                    </button>
                  </th>
                  <th className="px-4 py-3 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200/10">
                {threats.map((item) => (
                  <tr key={item.id} className="hover:bg-cyan-500/5">
                    <td className="px-4 py-3">
                      <p className="max-w-[210px] truncate font-mono font-semibold text-slate-900 dark:text-cyan-300">
                        {item.indicator}
                      </p>
                      <div className="mt-1">
                        <DataSourceBadge
                          isSimulated={Boolean(item.is_simulated)}
                          sourceName={item.source}
                        />
                      </div>
                    </td>
                    <td className="px-4 py-3">
                      <span className="font-mono text-[11px] font-semibold text-slate-400">
                        {item.indicator_type}
                      </span>
                      <p className="text-slate-700 dark:text-slate-200">{item.category}</p>
                    </td>
                    <td className="px-4 py-3">
                      <SeverityBadge severity={item.severity} />
                    </td>
                    <td className="px-4 py-3 font-mono font-semibold">{item.confidence}%</td>
                    <td className="max-w-xs px-4 py-3 text-slate-500 dark:text-slate-400">
                      <p className="line-clamp-2">{item.description}</p>
                    </td>
                    <td className="px-4 py-3">
                      <StatusBadge status={item.status} />
                    </td>
                    <td className="px-4 py-3 font-mono text-[11px] text-slate-400">
                      {formatTimestamp(item.detected_at)}
                    </td>
                    <td className="px-4 py-3">
                      <div className="flex items-center justify-end gap-1.5">
                        <button
                          type="button"
                          onClick={() => openHistory(item)}
                          title="View Threat History"
                          className="rounded border border-slate-300/40 p-1.5 text-slate-400 hover:border-cyan-400/40 hover:text-cyan-400 dark:border-slate-700"
                        >
                          <History className="h-3.5 w-3.5" />
                        </button>
                        <button
                          type="button"
                          onClick={() => handleCreateAlert(item)}
                          title="Generate Security Alert"
                          className="rounded border border-slate-300/40 p-1.5 text-slate-400 hover:border-amber-400/40 hover:text-amber-400 dark:border-slate-700"
                        >
                          <BellPlus className="h-3.5 w-3.5" />
                        </button>
                        {item.status !== 'Blocked' && (
                          <button
                            type="button"
                            onClick={() => handleBlockThreat(item.id, 'Blocked')}
                            title="Mark Indicator Blocked"
                            className="rounded border border-emerald-500/30 p-1.5 text-emerald-400 hover:bg-emerald-500/15"
                          >
                            <ShieldCheck className="h-3.5 w-3.5" />
                          </button>
                        )}
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* Add Threat Modal */}
      {showAddModal && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 p-4 backdrop-blur-sm">
          <div className="soc-panel w-full max-w-lg p-6">
            <div className="mb-4 flex items-center justify-between">
              <h3 className="text-base font-bold text-white">Collect New Threat Indicator</h3>
              <button
                type="button"
                onClick={() => setShowAddModal(false)}
                className="text-slate-400 hover:text-white"
              >
                <X className="h-4 w-4" />
              </button>
            </div>
            <form onSubmit={handleCreateThreat} className="space-y-3.5">
              <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                <div>
                  <label className="mb-1 block text-xs text-slate-300">Indicator (IOC)</label>
                  <input
                    value={newThreat.indicator}
                    onChange={(e) => setNewThreat((s) => ({ ...s, indicator: e.target.value }))}
                    placeholder="203.0.113.45 or https://..."
                    className="soc-input"
                  />
                </div>
                <div>
                  <label className="mb-1 block text-xs text-slate-300">IOC Type</label>
                  <select
                    value={newThreat.indicator_type}
                    onChange={(e) =>
                      setNewThreat((s) => ({ ...s, indicator_type: e.target.value }))
                    }
                    className="soc-input"
                  >
                    <option value="IP">IP Address</option>
                    <option value="URL">URL</option>
                    <option value="Domain">Domain</option>
                    <option value="Hash">File Hash</option>
                  </select>
                </div>
              </div>

              <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
                <div>
                  <label className="mb-1 block text-xs text-slate-300">Category</label>
                  <select
                    value={newThreat.category}
                    onChange={(e) => setNewThreat((s) => ({ ...s, category: e.target.value }))}
                    className="soc-input"
                  >
                    <option value="Suspicious IP">Suspicious IP</option>
                    <option value="Phishing">Phishing</option>
                    <option value="Malware C2">Malware C2</option>
                    <option value="Brute Force">Brute Force</option>
                    <option value="DDoS Botnet">DDoS Botnet</option>
                    <option value="Scanning / Probe">Scanning / Probe</option>
                  </select>
                </div>
                <div>
                  <label className="mb-1 block text-xs text-slate-300">Severity</label>
                  <select
                    value={newThreat.severity}
                    onChange={(e) => setNewThreat((s) => ({ ...s, severity: e.target.value }))}
                    className="soc-input"
                  >
                    <option value="Critical">Critical</option>
                    <option value="High">High</option>
                    <option value="Medium">Medium</option>
                    <option value="Low">Low</option>
                  </select>
                </div>
                <div>
                  <label className="mb-1 block text-xs text-slate-300">Confidence (%)</label>
                  <input
                    type="number"
                    min="0"
                    max="100"
                    value={newThreat.confidence}
                    onChange={(e) => setNewThreat((s) => ({ ...s, confidence: e.target.value }))}
                    className="soc-input"
                  />
                </div>
              </div>

              <div>
                <label className="mb-1 block text-xs text-slate-300">Threat Description</label>
                <textarea
                  rows={3}
                  value={newThreat.description}
                  onChange={(e) => setNewThreat((s) => ({ ...s, description: e.target.value }))}
                  placeholder="Observed repeated SSH credential stuffing attempts..."
                  className="soc-input"
                />
              </div>

              <div className="flex justify-end gap-2 pt-2">
                <button
                  type="button"
                  onClick={() => setShowAddModal(false)}
                  className="soc-btn-secondary text-xs"
                >
                  Cancel
                </button>
                <button type="submit" disabled={submitting} className="soc-btn-primary text-xs">
                  {submitting ? 'Saving...' : 'Save Threat IOC'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* Threat History Modal */}
      {historyThreat && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 p-4 backdrop-blur-sm">
          <div className="soc-panel w-full max-w-xl p-6">
            <div className="mb-4 flex items-center justify-between">
              <div>
                <h3 className="text-base font-bold text-white">Threat History Timeline</h3>
                <p className="font-mono text-xs text-cyan-400">{historyThreat.indicator}</p>
              </div>
              <button
                type="button"
                onClick={() => setHistoryThreat(null)}
                className="text-slate-400 hover:text-white"
              >
                <X className="h-4 w-4" />
              </button>
            </div>
            {historyLoading ? (
              <LoadingSpinner label="Loading historical records..." />
            ) : historyLogs.length === 0 ? (
              <p className="py-6 text-center text-xs text-slate-400">
                No historical events logged for this indicator yet.
              </p>
            ) : (
              <div className="max-h-72 space-y-3 overflow-y-auto pr-1">
                {historyLogs.map((h) => (
                  <div
                    key={h.id}
                    className="rounded-lg border border-cyan-500/15 bg-[#071024] p-3 text-xs"
                  >
                    <div className="flex items-center justify-between">
                      <span className="font-semibold text-cyan-300">{h.event_type}</span>
                      <span className="font-mono text-[10px] text-slate-400">
                        {formatTimestamp(h.recorded_at)}
                      </span>
                    </div>
                    <p className="mt-1 text-slate-300">{h.details}</p>
                    <div className="mt-1.5 flex items-center gap-2">
                      {h.previous_severity && (
                        <span className="text-[11px] text-slate-400">
                          Prev: {h.previous_severity} →
                        </span>
                      )}
                      {h.new_severity && <SeverityBadge severity={h.new_severity} />}
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
