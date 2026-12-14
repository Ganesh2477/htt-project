import { useCallback, useEffect, useState } from 'react';
import {
  BellRing,
  Plus,
  Search,
  CheckCircle2,
  ShieldCheck,
  ArrowUpRight,
  Download,
  X,
} from 'lucide-react';
import { useNavigate } from 'react-router-dom';
import api from '../services/api';
import { SeverityBadge, StatusBadge } from '../components/SeverityBadge';
import { LoadingSpinner, EmptyState } from '../components/LoadingSpinner';
import { exportToCSV, formatTimestamp } from '../services/exportUtils';
import { useSocSettings } from '../hooks/useSocSettings';

const ALERT_CATEGORIES = [
  'Suspicious IP',
  'Malicious URL',
  'Phishing Activity',
  'Unusual Network Activity',
  'Potential Security Incident',
];

export function SecurityAlertsPage() {
  const navigate = useNavigate();
  const { refreshSystemStatus } = useSocSettings();
  const [alerts, setAlerts] = useState([]);
  const [counts, setCounts] = useState({});
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [feedback, setFeedback] = useState('');

  const [statusFilter, setStatusFilter] = useState('All');
  const [categoryFilter, setCategoryFilter] = useState('All');
  const [severityFilter, setSeverityFilter] = useState('All');
  const [search, setSearch] = useState('');

  const [showCreate, setShowCreate] = useState(false);
  const [form, setForm] = useState({
    title: '',
    category: 'Suspicious IP',
    severity: 'High',
    description: '',
  });

  const loadAlerts = useCallback(async () => {
    setLoading(true);
    setError('');
    try {
      const { data } = await api.get('/alerts', {
        params: {
          status: statusFilter !== 'All' ? statusFilter : undefined,
          category: categoryFilter !== 'All' ? categoryFilter : undefined,
          severity: severityFilter !== 'All' ? severityFilter : undefined,
          q: search.trim() || undefined,
        },
      });
      setAlerts(data.alerts || []);
      setCounts(data.counts || {});
    } catch (err) {
      setError(err.friendlyMessage || 'Failed to fetch security alerts.');
    } finally {
      setLoading(false);
    }
  }, [statusFilter, categoryFilter, severityFilter, search]);

  useEffect(() => {
    loadAlerts();
  }, [loadAlerts]);

  const handleUpdateStatus = async (alertId, nextStatus) => {
    setFeedback('');
    try {
      await api.patch(`/alerts/${alertId}`, { status: nextStatus });
      setFeedback(`Alert #${alertId} marked as ${nextStatus}.`);
      await loadAlerts();
      await refreshSystemStatus();
    } catch (err) {
      setError(err.friendlyMessage || 'Failed to update alert status.');
    }
  };

  const handleEscalateToIncident = async (alert) => {
    try {
      await api.post('/incidents', {
        title: `Incident: ${alert.title}`,
        severity: alert.severity,
        status: 'New',
        alert_id: alert.id,
        description: alert.description,
        initial_note: `Escalated directly from Security Alert #${alert.id} (${alert.category}).`,
      });
      setFeedback(`Alert #${alert.id} escalated to Incident Management.`);
      await handleUpdateStatus(alert.id, 'Acknowledged');
      navigate('/incidents');
    } catch (err) {
      setError(err.friendlyMessage || 'Could not escalate alert to incident.');
    }
  };

  const handleCreateAlert = async (e) => {
    e.preventDefault();
    setError('');
    if (!form.title.trim() || !form.description.trim()) {
      setError('Alert title and description are required.');
      return;
    }
    try {
      await api.post('/alerts', form);
      setShowCreate(false);
      setForm({ title: '', category: 'Suspicious IP', severity: 'High', description: '' });
      setFeedback('Security alert created.');
      await loadAlerts();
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
            Security Alert Monitoring
          </h2>
          <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
            Triage, acknowledge, resolve, and escalate real-time security alerts across categories.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={() => setShowCreate(true)}
            className="soc-btn-primary text-xs"
          >
            <Plus className="h-3.5 w-3.5" />
            New Alert
          </button>
          <button
            type="button"
            onClick={() => exportToCSV(alerts, `security-alerts-${Date.now()}.csv`)}
            className="soc-btn-secondary text-xs"
          >
            <Download className="h-3.5 w-3.5" />
            Export CSV
          </button>
        </div>
      </div>

      {/* Summary Strip */}
      <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
        {[
          { label: 'Total Alerts', val: counts.total ?? alerts.length, cls: 'text-cyan-400' },
          { label: 'New / Open', val: counts.new_count ?? 0, cls: 'text-rose-400' },
          { label: 'Acknowledged', val: counts.acknowledged_count ?? 0, cls: 'text-amber-400' },
          { label: 'Resolved', val: counts.resolved_count ?? 0, cls: 'text-emerald-400' },
        ].map((item) => (
          <div key={item.label} className="soc-panel px-4 py-3">
            <p className="text-[11px] uppercase tracking-wider text-slate-400">{item.label}</p>
            <p className={`mt-1 font-mono text-2xl font-bold ${item.cls}`}>{item.val}</p>
          </div>
        ))}
      </div>

      {feedback && (
        <div className="rounded-xl border border-emerald-500/35 bg-emerald-500/10 p-3.5 text-xs text-emerald-300">
          {feedback}
        </div>
      )}
      {error && (
        <div className="rounded-xl border border-rose-500/35 bg-rose-500/10 p-3.5 text-xs text-rose-300">
          {error}
        </div>
      )}

      {/* Filter Toolbar */}
      <div className="soc-panel flex flex-wrap items-center justify-between gap-3 p-4">
        <div className="flex flex-wrap items-center gap-2">
          <select
            value={categoryFilter}
            onChange={(e) => setCategoryFilter(e.target.value)}
            className="soc-input w-auto py-1.5 text-xs"
          >
            <option value="All">All Alert Categories</option>
            {ALERT_CATEGORIES.map((c) => (
              <option key={c} value={c}>
                {c}
              </option>
            ))}
          </select>

          <select
            value={severityFilter}
            onChange={(e) => setSeverityFilter(e.target.value)}
            className="soc-input w-auto py-1.5 text-xs"
          >
            <option value="All">All Severities</option>
            <option value="Critical">Critical</option>
            <option value="High">High</option>
            <option value="Medium">Medium</option>
            <option value="Low">Low</option>
          </select>

          <select
            value={statusFilter}
            onChange={(e) => setStatusFilter(e.target.value)}
            className="soc-input w-auto py-1.5 text-xs"
          >
            <option value="All">All Statuses</option>
            <option value="New">New</option>
            <option value="Acknowledged">Acknowledged</option>
            <option value="Resolved">Resolved</option>
          </select>
        </div>

        <div className="relative">
          <Search className="absolute left-3 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-slate-400" />
          <input
            type="text"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search alerts..."
            className="soc-input pl-8 py-1.5 text-xs sm:w-64"
          />
        </div>
      </div>

      {/* Alert List */}
      <div className="space-y-3">
        {loading ? (
          <LoadingSpinner label="Loading Security Alerts..." />
        ) : alerts.length === 0 ? (
          <EmptyState
            icon={BellRing}
            title="No Security Alerts Found"
            description="No alerts match your current filters."
          />
        ) : (
          alerts.map((alert) => (
            <div
              key={alert.id}
              className="soc-panel flex flex-col justify-between gap-4 p-4 sm:flex-row sm:items-center"
            >
              <div className="min-w-0 space-y-1.5">
                <div className="flex flex-wrap items-center gap-2">
                  <SeverityBadge severity={alert.severity} />
                  <StatusBadge status={alert.status} />
                  <span className="rounded border border-cyan-500/25 bg-cyan-500/10 px-2 py-0.5 text-[11px] font-medium text-cyan-300">
                    {alert.category}
                  </span>
                  <span className="font-mono text-[11px] text-slate-400">
                    #{alert.id} · {formatTimestamp(alert.created_at)}
                  </span>
                </div>
                <h4 className="text-sm font-semibold text-slate-900 dark:text-white">
                  {alert.title}
                </h4>
                <p className="text-xs text-slate-500 dark:text-slate-400">{alert.description}</p>
              </div>

              <div className="flex shrink-0 flex-wrap items-center gap-2">
                {alert.status === 'New' && (
                  <button
                    type="button"
                    onClick={() => handleUpdateStatus(alert.id, 'Acknowledged')}
                    className="soc-btn-secondary py-1.5 text-xs text-amber-400"
                  >
                    <CheckCircle2 className="h-3.5 w-3.5" />
                    Acknowledge
                  </button>
                )}
                {alert.status !== 'Resolved' && (
                  <button
                    type="button"
                    onClick={() => handleUpdateStatus(alert.id, 'Resolved')}
                    className="soc-btn-secondary py-1.5 text-xs text-emerald-400"
                  >
                    <ShieldCheck className="h-3.5 w-3.5" />
                    Resolve
                  </button>
                )}
                <button
                  type="button"
                  onClick={() => handleEscalateToIncident(alert)}
                  className="soc-btn-primary py-1.5 text-xs"
                >
                  Escalate <ArrowUpRight className="h-3.5 w-3.5" />
                </button>
              </div>
            </div>
          ))
        )}
      </div>

      {/* Create Alert Modal */}
      {showCreate && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 p-4 backdrop-blur-sm">
          <div className="soc-panel w-full max-w-lg p-6">
            <div className="mb-4 flex items-center justify-between">
              <h3 className="text-base font-bold text-white">Create Security Alert</h3>
              <button
                type="button"
                onClick={() => setShowCreate(false)}
                className="text-slate-400 hover:text-white"
              >
                <X className="h-4 w-4" />
              </button>
            </div>
            <form onSubmit={handleCreateAlert} className="space-y-3.5">
              <div>
                <label className="mb-1 block text-xs text-slate-300">Alert Title</label>
                <input
                  value={form.title}
                  onChange={(e) => setForm((f) => ({ ...f, title: e.target.value }))}
                  placeholder="Repeated brute force attempts on SSH gateway"
                  className="soc-input"
                />
              </div>
              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="mb-1 block text-xs text-slate-300">Category</label>
                  <select
                    value={form.category}
                    onChange={(e) => setForm((f) => ({ ...f, category: e.target.value }))}
                    className="soc-input"
                  >
                    {ALERT_CATEGORIES.map((c) => (
                      <option key={c} value={c}>
                        {c}
                      </option>
                    ))}
                  </select>
                </div>
                <div>
                  <label className="mb-1 block text-xs text-slate-300">Severity</label>
                  <select
                    value={form.severity}
                    onChange={(e) => setForm((f) => ({ ...f, severity: e.target.value }))}
                    className="soc-input"
                  >
                    <option value="Critical">Critical</option>
                    <option value="High">High</option>
                    <option value="Medium">Medium</option>
                    <option value="Low">Low</option>
                  </select>
                </div>
              </div>
              <div>
                <label className="mb-1 block text-xs text-slate-300">Description</label>
                <textarea
                  rows={3}
                  value={form.description}
                  onChange={(e) => setForm((f) => ({ ...f, description: e.target.value }))}
                  placeholder="Detailed indicator context and observed behavior..."
                  className="soc-input"
                />
              </div>
              <div className="flex justify-end gap-2 pt-2">
                <button
                  type="button"
                  onClick={() => setShowCreate(false)}
                  className="soc-btn-secondary text-xs"
                >
                  Cancel
                </button>
                <button type="submit" className="soc-btn-primary text-xs">
                  Create Alert
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
}
