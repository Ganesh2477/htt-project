import { useCallback, useEffect, useState } from 'react';
import {
  FolderKanban,
  Plus,
  Download,
  MessageSquarePlus,
  X,
  Clock,
} from 'lucide-react';
import api from '../services/api';
import { SeverityBadge, StatusBadge } from '../components/SeverityBadge';
import { LoadingSpinner, EmptyState } from '../components/LoadingSpinner';
import { exportToCSV, formatTimestamp } from '../services/exportUtils';

const INCIDENT_STATUSES = ['New', 'Investigating', 'Resolved', 'Closed'];

export function IncidentManagementPage() {
  const [incidents, setIncidents] = useState([]);
  const [loading, setLoading] = useState(true);
  const [statusFilter, setStatusFilter] = useState('All');
  const [error, setError] = useState('');
  const [feedback, setFeedback] = useState('');

  const [showCreate, setShowCreate] = useState(false);
  const [form, setForm] = useState({
    title: '',
    severity: 'High',
    status: 'New',
    description: '',
    initial_note: '',
  });

  const [selected, setSelected] = useState(null);
  const [noteText, setNoteText] = useState('');
  const [savingDetail, setSavingDetail] = useState(false);

  const loadIncidents = useCallback(async () => {
    setLoading(true);
    setError('');
    try {
      const { data } = await api.get('/incidents', {
        params: { status: statusFilter !== 'All' ? statusFilter : undefined },
      });
      setIncidents(data.incidents || []);
    } catch (err) {
      setError(err.friendlyMessage || 'Failed to load incidents.');
    } finally {
      setLoading(false);
    }
  }, [statusFilter]);

  useEffect(() => {
    loadIncidents();
  }, [loadIncidents]);

  const handleCreate = async (e) => {
    e.preventDefault();
    setError('');
    if (!form.title.trim() || !form.description.trim()) {
      setError('Incident title and description are required.');
      return;
    }
    try {
      await api.post('/incidents', form);
      setShowCreate(false);
      setForm({ title: '', severity: 'High', status: 'New', description: '', initial_note: '' });
      setFeedback('Incident report created.');
      await loadIncidents();
    } catch (err) {
      setError(err.friendlyMessage || 'Could not create incident.');
    }
  };

  const handleUpdateIncident = async (incidentId, updates) => {
    setSavingDetail(true);
    setError('');
    try {
      const { data } = await api.patch(`/incidents/${incidentId}`, updates);
      setSelected(data.incident);
      setNoteText('');
      setFeedback(`Incident #${incidentId} updated.`);
      await loadIncidents();
    } catch (err) {
      setError(err.friendlyMessage || 'Failed to update incident.');
    } finally {
      setSavingDetail(false);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col justify-between gap-4 sm:flex-row sm:items-center">
        <div>
          <h2 className="text-xl font-bold text-slate-900 dark:text-white sm:text-2xl">
            Incident Management &amp; Response
          </h2>
          <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
            Track security incident lifecycles, investigation notes, and resolution history.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={() => setShowCreate(true)}
            className="soc-btn-primary text-xs"
          >
            <Plus className="h-3.5 w-3.5" />
            Create Incident
          </button>
          <button
            type="button"
            onClick={() => exportToCSV(incidents, `incidents-${Date.now()}.csv`)}
            className="soc-btn-secondary text-xs"
          >
            <Download className="h-3.5 w-3.5" />
            Export CSV
          </button>
        </div>
      </div>

      {/* Status Filter Pills */}
      <div className="soc-panel flex flex-wrap items-center gap-2 p-4">
        {['All', ...INCIDENT_STATUSES].map((st) => (
          <button
            key={st}
            type="button"
            onClick={() => setStatusFilter(st)}
            className={`rounded-lg border px-3 py-1.5 text-xs font-semibold transition ${
              statusFilter === st
                ? 'border-cyan-400 bg-cyan-500/20 text-cyan-300'
                : 'border-slate-300/40 text-slate-500 dark:border-slate-700 dark:text-slate-300'
            }`}
          >
            {st}
          </button>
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

      {loading ? (
        <LoadingSpinner label="Loading Incident Queue..." />
      ) : incidents.length === 0 ? (
        <EmptyState
          icon={FolderKanban}
          title="No Incidents Found"
          description="Create a new incident report or escalate an active security alert."
        />
      ) : (
        <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
          {incidents.map((inc) => (
            <div
              key={inc.id}
              onClick={() => setSelected(inc)}
              className="soc-panel cursor-pointer p-5 transition hover:border-cyan-400/45"
            >
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <SeverityBadge severity={inc.severity} />
                  <StatusBadge status={inc.status} />
                </div>
                <span className="font-mono text-[11px] text-slate-400">INC-{inc.id}</span>
              </div>
              <h3 className="mt-3 text-sm font-bold text-slate-900 dark:text-white">
                {inc.title}
              </h3>
              <p className="mt-1 line-clamp-2 text-xs text-slate-500 dark:text-slate-400">
                {inc.description}
              </p>
              <div className="mt-4 flex items-center justify-between border-t border-slate-200/15 pt-3 font-mono text-[11px] text-slate-400">
                <span>{(inc.investigation_notes || []).length} note(s)</span>
                <span>Updated {formatTimestamp(inc.updated_at || inc.created_at)}</span>
              </div>
            </div>
          ))}
        </div>
      )}

      {/* Create Incident Modal */}
      {showCreate && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 p-4 backdrop-blur-sm">
          <div className="soc-panel w-full max-w-lg p-6">
            <div className="mb-4 flex items-center justify-between">
              <h3 className="text-base font-bold text-white">Create Incident Report</h3>
              <button
                type="button"
                onClick={() => setShowCreate(false)}
                className="text-slate-400 hover:text-white"
              >
                <X className="h-4 w-4" />
              </button>
            </div>
            <form onSubmit={handleCreate} className="space-y-3.5">
              <div>
                <label className="mb-1 block text-xs text-slate-300">Incident Title</label>
                <input
                  value={form.title}
                  onChange={(e) => setForm((f) => ({ ...f, title: e.target.value }))}
                  placeholder="Suspected C2 Beacon from Workstations"
                  className="soc-input"
                />
              </div>
              <div className="grid grid-cols-2 gap-3">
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
                <div>
                  <label className="mb-1 block text-xs text-slate-300">Initial Status</label>
                  <select
                    value={form.status}
                    onChange={(e) => setForm((f) => ({ ...f, status: e.target.value }))}
                    className="soc-input"
                  >
                    {INCIDENT_STATUSES.map((s) => (
                      <option key={s} value={s}>
                        {s}
                      </option>
                    ))}
                  </select>
                </div>
              </div>
              <div>
                <label className="mb-1 block text-xs text-slate-300">Incident Description</label>
                <textarea
                  rows={3}
                  value={form.description}
                  onChange={(e) => setForm((f) => ({ ...f, description: e.target.value }))}
                  placeholder="Scope, affected assets, and observed indicators..."
                  className="soc-input"
                />
              </div>
              <div>
                <label className="mb-1 block text-xs text-slate-300">
                  Initial Investigation Note (Optional)
                </label>
                <input
                  value={form.initial_note}
                  onChange={(e) => setForm((f) => ({ ...f, initial_note: e.target.value }))}
                  placeholder="Isolated endpoint and captured DNS logs..."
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
                  Create Incident
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* Incident Detail & Investigation Notes Modal */}
      {selected && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 p-4 backdrop-blur-sm">
          <div className="soc-panel max-h-[90vh] w-full max-w-2xl overflow-y-auto p-6">
            <div className="flex items-start justify-between gap-4 border-b border-slate-200/20 pb-4">
              <div>
                <div className="flex flex-wrap items-center gap-2">
                  <span className="font-mono text-xs text-cyan-400">INC-{selected.id}</span>
                  <SeverityBadge severity={selected.severity} />
                  <StatusBadge status={selected.status} />
                </div>
                <h3 className="mt-2 text-lg font-bold text-white">{selected.title}</h3>
              </div>
              <button
                type="button"
                onClick={() => setSelected(null)}
                className="text-slate-400 hover:text-white"
              >
                <X className="h-5 w-5" />
              </button>
            </div>

            <div className="mt-4 space-y-5">
              <p className="text-xs leading-relaxed text-slate-300">{selected.description}</p>

              {/* Status Transition */}
              <div className="flex flex-wrap items-center gap-3 rounded-lg border border-cyan-500/20 bg-[#071024] p-3">
                <span className="text-xs font-semibold text-slate-300">Update Status:</span>
                {INCIDENT_STATUSES.map((st) => (
                  <button
                    key={st}
                    type="button"
                    disabled={savingDetail || selected.status === st}
                    onClick={() => handleUpdateIncident(selected.id, { status: st })}
                    className={`rounded-md border px-2.5 py-1 text-xs font-semibold transition ${
                      selected.status === st
                        ? 'border-cyan-400 bg-cyan-500/20 text-cyan-300'
                        : 'border-slate-700 text-slate-400 hover:border-cyan-400/40 hover:text-white'
                    }`}
                  >
                    {st}
                  </button>
                ))}
              </div>

              {/* Add Investigation Note */}
              <div>
                <label className="mb-1.5 block text-xs font-semibold text-slate-300">
                  Add Investigation Note
                </label>
                <div className="flex gap-2">
                  <input
                    value={noteText}
                    onChange={(e) => setNoteText(e.target.value)}
                    placeholder="Record triage findings, containment steps, or IOC verification..."
                    className="soc-input flex-1 text-xs"
                  />
                  <button
                    type="button"
                    disabled={savingDetail || !noteText.trim()}
                    onClick={() =>
                      handleUpdateIncident(selected.id, { investigation_note: noteText.trim() })
                    }
                    className="soc-btn-primary text-xs"
                  >
                    <MessageSquarePlus className="h-3.5 w-3.5" />
                    Add Note
                  </button>
                </div>
              </div>

              {/* Investigation Notes & History */}
              <div>
                <h4 className="mb-2 text-xs font-semibold uppercase tracking-wider text-slate-400">
                  Investigation Notes &amp; History
                </h4>
                <div className="space-y-2">
                  {(selected.investigation_notes || []).length === 0 ? (
                    <p className="text-xs text-slate-500">No notes recorded yet.</p>
                  ) : (
                    (selected.investigation_notes || []).map((n, idx) => (
                      <div
                        key={idx}
                        className="rounded-lg border border-slate-200/15 bg-[#071024] p-3 text-xs"
                      >
                        <div className="flex items-center justify-between text-[11px] text-slate-400">
                          <span className="font-semibold text-cyan-300">
                            {n.author || 'Analyst'}
                          </span>
                          <span className="flex items-center gap-1 font-mono">
                            <Clock className="h-3 w-3" /> {formatTimestamp(n.timestamp)}
                          </span>
                        </div>
                        <p className="mt-1 text-slate-200">{n.note}</p>
                      </div>
                    ))
                  )}
                </div>
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
