import { useCallback, useEffect, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  ShieldAlert,
  Flame,
  Globe,
  Link2,
  BellRing,
  ShieldCheck,
  RefreshCw,
  Download,
  FileText,
  Clock,
  Filter,
  ArrowUpRight,
  Radio,
} from 'lucide-react';
import {
  ResponsiveContainer,
  AreaChart,
  Area,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  PieChart,
  Pie,
  Cell,
  BarChart,
  Bar,
  Legend,
} from 'recharts';
import api from '../services/api';
import { useSocSettings } from '../hooks/useSocSettings';
import { StatCard } from '../components/StatCard';
import { SeverityBadge, StatusBadge, DataSourceBadge } from '../components/SeverityBadge';
import { WorldThreatMap } from '../components/WorldThreatMap';
import { LoadingSpinner } from '../components/LoadingSpinner';
import { exportToCSV, formatTimestamp } from '../services/exportUtils';

const SEVERITY_COLORS = {
  Critical: '#ff3b5c',
  High: '#ff8a00',
  Medium: '#facc15',
  Low: '#22c55e',
};

export function DashboardPage() {
  const navigate = useNavigate();
  const { refreshInterval, setLastUpdated } = useSocSettings();

  const [data, setData] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [filters, setFilters] = useState({
    severity: 'All',
    range: '7d',
    source_mode: 'All',
  });
  const [syncingFeed, setSyncingFeed] = useState(false);

  const fetchDashboard = useCallback(async () => {
    try {
      setError('');
      const res = await api.get('/dashboard', { params: filters });
      setData(res.data);
      setLastUpdated(new Date().toISOString());
    } catch (err) {
      setError(err.friendlyMessage || 'Failed to load SOC dashboard metrics.');
    } finally {
      setLoading(false);
    }
  }, [filters, setLastUpdated]);

  useEffect(() => {
    fetchDashboard();
  }, [fetchDashboard]);

  useEffect(() => {
    const onManual = () => fetchDashboard();
    window.addEventListener('soc:manual-refresh', onManual);
    return () => window.removeEventListener('soc:manual-refresh', onManual);
  }, [fetchDashboard]);

  useEffect(() => {
    if (!refreshInterval || refreshInterval <= 0) return undefined;
    const timer = setInterval(fetchDashboard, refreshInterval * 1000);
    return () => clearInterval(timer);
  }, [refreshInterval, fetchDashboard]);

  const handleSyncIntel = async () => {
    setSyncingFeed(true);
    try {
      await api.post('/threats/sync');
      await fetchDashboard();
    } catch (err) {
      setError(err.friendlyMessage || 'Unable to sync threat intelligence feed.');
    } finally {
      setSyncingFeed(false);
    }
  };

  const handleExportCsv = () => {
    const events = data?.recent_events || [];
    exportToCSV(events, `soc-dashboard-events-${Date.now()}.csv`, [
      { key: 'id', label: 'ID' },
      { key: 'indicator', label: 'Indicator' },
      { key: 'indicator_type', label: 'Type' },
      { key: 'category', label: 'Category' },
      { key: 'severity', label: 'Severity' },
      { key: 'status', label: 'Status' },
      { key: 'source', label: 'Source' },
      { key: 'is_simulated', label: 'Simulated' },
      { key: 'detected_at', label: 'Detected At' },
    ]);
  };

  if (loading && !data) {
    return <LoadingSpinner label="Initializing Security Operations Center Telemetry..." />;
  }

  const stats = data?.stats || {};
  const timeline = data?.timeline || [];
  const severityDist = data?.severity_distribution || [];
  const categoryDist = data?.category_distribution || [];
  const geoDist = data?.geo_distribution || [];
  const recentEvents = data?.recent_events || [];
  const liveFeed = data?.live_feed || [];

  return (
    <div className="space-y-6">
      {/* Header & Controls */}
      <div className="flex flex-col justify-between gap-4 lg:flex-row lg:items-center">
        <div>
          <div className="flex flex-wrap items-center gap-2.5">
            <h2 className="text-xl font-bold tracking-tight text-slate-900 dark:text-white sm:text-2xl">
              Security Operations Center (SOC) Overview
            </h2>
            <DataSourceBadge
              isSimulated={data?.data_mode !== 'live'}
              sourceName={data?.data_mode === 'live' ? 'Live Threat Feeds' : 'Demo + Local DB'}
            />
          </div>
          <p className="mt-1 flex items-center gap-2 text-xs text-slate-500 dark:text-slate-400">
            <Clock className="h-3.5 w-3.5 text-cyan-400" />
            Last telemetry snapshot: {formatTimestamp(data?.generated_at)} · Auto-refresh:{' '}
            {refreshInterval > 0 ? `Every ${refreshInterval}s` : 'Manual'}
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={handleSyncIntel}
            disabled={syncingFeed}
            className="soc-btn-primary text-xs"
          >
            <Radio className={`h-3.5 w-3.5 ${syncingFeed ? 'animate-spin' : ''}`} />
            {syncingFeed ? 'Syncing Feed...' : 'Sync Threat Feed'}
          </button>
          <button type="button" onClick={handleExportCsv} className="soc-btn-secondary text-xs">
            <Download className="h-3.5 w-3.5" />
            Export CSV
          </button>
          <button
            type="button"
            onClick={() => navigate('/reports')}
            className="soc-btn-secondary text-xs"
          >
            <FileText className="h-3.5 w-3.5" />
            PDF Report
          </button>
        </div>
      </div>

      {/* Filter Bar */}
      <div className="soc-panel flex flex-wrap items-center justify-between gap-3 px-4 py-3">
        <div className="flex items-center gap-2 text-xs font-semibold text-slate-500 dark:text-slate-300">
          <Filter className="h-4 w-4 text-cyan-400" />
          <span>Dashboard Filters</span>
        </div>

        <div className="flex flex-wrap items-center gap-2.5">
          <select
            value={filters.severity}
            onChange={(e) => setFilters((f) => ({ ...f, severity: e.target.value }))}
            className="soc-input w-auto py-1.5 text-xs"
            aria-label="Filter by Severity"
          >
            <option value="All">All Severities</option>
            <option value="Critical">Critical Only</option>
            <option value="High">High Only</option>
            <option value="Medium">Medium Only</option>
            <option value="Low">Low Only</option>
          </select>

          <select
            value={filters.range}
            onChange={(e) => setFilters((f) => ({ ...f, range: e.target.value }))}
            className="soc-input w-auto py-1.5 text-xs"
            aria-label="Filter by Date Range"
          >
            <option value="24h">Last 24 Hours</option>
            <option value="7d">Last 7 Days</option>
            <option value="30d">Last 30 Days</option>
            <option value="all">All Time</option>
          </select>

          <select
            value={filters.source_mode}
            onChange={(e) => setFilters((f) => ({ ...f, source_mode: e.target.value }))}
            className="soc-input w-auto py-1.5 text-xs"
            aria-label="Filter by Data Source"
          >
            <option value="All">All Sources (Live + Simulated)</option>
            <option value="live">Live API Only</option>
            <option value="simulated">Simulated Demo Only</option>
          </select>

          <button
            type="button"
            onClick={fetchDashboard}
            className="soc-btn-secondary py-1.5 text-xs"
          >
            <RefreshCw className="h-3.5 w-3.5" />
            Refresh
          </button>
        </div>
      </div>

      {error && (
        <div className="rounded-xl border border-rose-500/40 bg-rose-500/10 p-4 text-xs text-rose-300">
          {error}
        </div>
      )}

      {/* 6 Top KPI Stat Cards */}
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-6">
        <StatCard
          title="Total Threats Detected"
          value={stats.total_threats}
          sublabel="Monitored IOC records"
          icon={ShieldAlert}
          accent="cyan"
          onClick={() => navigate('/threats')}
          delay={0}
        />
        <StatCard
          title="Critical Threats"
          value={stats.critical_threats}
          sublabel="Immediate triage required"
          icon={Flame}
          accent="red"
          onClick={() => navigate('/threats?severity=Critical')}
          delay={0.04}
        />
        <StatCard
          title="Suspicious IP Addresses"
          value={stats.suspicious_ips}
          sublabel="Flagged IP indicators"
          icon={Globe}
          accent="amber"
          onClick={() => navigate('/ip-analyzer')}
          delay={0.08}
        />
        <StatCard
          title="Malicious URLs"
          value={stats.malicious_urls}
          sublabel="Phishing & malware links"
          icon={Link2}
          accent="purple"
          onClick={() => navigate('/url-analyzer')}
          delay={0.12}
        />
        <StatCard
          title="Security Alerts"
          value={stats.security_alerts}
          sublabel={`${stats.open_alerts ?? 0} unacknowledged`}
          icon={BellRing}
          accent="blue"
          onClick={() => navigate('/alerts')}
          delay={0.16}
        />
        <StatCard
          title="Threats Blocked"
          value={stats.threats_blocked}
          sublabel="Blocked or mitigated"
          icon={ShieldCheck}
          accent="neon"
          onClick={() => navigate('/threats')}
          delay={0.2}
        />
      </div>

      {/* Charts Row 1: Activity Timeline & Severity Distribution */}
      <div className="grid grid-cols-1 gap-6 xl:grid-cols-12">
        <div className="soc-panel p-5 xl:col-span-8">
          <div className="mb-4 flex items-center justify-between">
            <div>
              <h3 className="text-sm font-semibold text-slate-900 dark:text-white">
                Threat Activity Timeline
              </h3>
              <p className="text-xs text-slate-400">
                Detected threats and critical escalations over time
              </p>
            </div>
            <DataSourceBadge isSimulated={data?.data_mode !== 'live'} />
          </div>
          <div className="h-72 w-full">
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={timeline} margin={{ top: 8, right: 12, left: -16, bottom: 0 }}>
                <defs>
                  <linearGradient id="totalGrad" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="#00e5ff" stopOpacity={0.4} />
                    <stop offset="95%" stopColor="#00e5ff" stopOpacity={0.0} />
                  </linearGradient>
                  <linearGradient id="critGrad" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="#ff3b5c" stopOpacity={0.45} />
                    <stop offset="95%" stopColor="#ff3b5c" stopOpacity={0.0} />
                  </linearGradient>
                </defs>
                <CartesianGrid strokeDasharray="3 3" stroke="rgba(148,163,184,0.12)" />
                <XAxis dataKey="label" tick={{ fontSize: 11, fill: '#94a3b8' }} />
                <YAxis tick={{ fontSize: 11, fill: '#94a3b8' }} allowDecimals={false} />
                <Tooltip
                  contentStyle={{
                    backgroundColor: '#070f23',
                    borderColor: 'rgba(0, 229, 255, 0.3)',
                    borderRadius: '10px',
                    fontSize: '12px',
                  }}
                />
                <Legend wrapperStyle={{ fontSize: '12px' }} />
                <Area
                  type="monotone"
                  dataKey="total"
                  name="Total Detections"
                  stroke="#00e5ff"
                  strokeWidth={2}
                  fillOpacity={1}
                  fill="url(#totalGrad)"
                />
                <Area
                  type="monotone"
                  dataKey="critical"
                  name="Critical / High"
                  stroke="#ff3b5c"
                  strokeWidth={2}
                  fillOpacity={1}
                  fill="url(#critGrad)"
                />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="soc-panel p-5 xl:col-span-4">
          <h3 className="text-sm font-semibold text-slate-900 dark:text-white">
            Threat Severity Distribution
          </h3>
          <p className="mb-3 text-xs text-slate-400">Breakdown across severity tiers</p>
          <div className="h-60 w-full">
            <ResponsiveContainer width="100%" height="100%">
              <PieChart>
                <Pie
                  data={severityDist}
                  dataKey="count"
                  nameKey="severity"
                  innerRadius={52}
                  outerRadius={82}
                  paddingAngle={4}
                >
                  {severityDist.map((entry) => (
                    <Cell
                      key={entry.severity}
                      fill={SEVERITY_COLORS[entry.severity] || '#38bdf8'}
                    />
                  ))}
                </Pie>
                <Tooltip
                  contentStyle={{
                    backgroundColor: '#070f23',
                    borderColor: 'rgba(0, 229, 255, 0.3)',
                    borderRadius: '10px',
                    fontSize: '12px',
                  }}
                />
              </PieChart>
            </ResponsiveContainer>
          </div>
          <div className="grid grid-cols-2 gap-2">
            {severityDist.map((item) => (
              <div
                key={item.severity}
                className="flex items-center justify-between rounded-lg border border-slate-200/20 px-2.5 py-1.5 text-xs"
              >
                <span className="flex items-center gap-1.5">
                  <span
                    className="h-2.5 w-2.5 rounded-full"
                    style={{ backgroundColor: SEVERITY_COLORS[item.severity] || '#38bdf8' }}
                  />
                  {item.severity}
                </span>
                <span className="font-mono font-bold">{item.count}</span>
              </div>
            ))}
          </div>
        </div>
      </div>

      {/* Charts Row 2: Category Distribution & Geographic Threat Distribution */}
      <div className="grid grid-cols-1 gap-6 xl:grid-cols-12">
        <div className="soc-panel p-5 xl:col-span-6">
          <h3 className="text-sm font-semibold text-slate-900 dark:text-white">
            Threat Category Distribution
          </h3>
          <p className="mb-4 text-xs text-slate-400">
            Observed attack vectors &amp; indicator classifications
          </p>
          <div className="h-72 w-full">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart
                data={categoryDist}
                layout="vertical"
                margin={{ top: 4, right: 16, left: 20, bottom: 4 }}
              >
                <CartesianGrid strokeDasharray="3 3" stroke="rgba(148,163,184,0.12)" />
                <XAxis type="number" tick={{ fontSize: 11, fill: '#94a3b8' }} allowDecimals={false} />
                <YAxis
                  dataKey="category"
                  type="category"
                  width={125}
                  tick={{ fontSize: 11, fill: '#cbd5e1' }}
                />
                <Tooltip
                  contentStyle={{
                    backgroundColor: '#070f23',
                    borderColor: 'rgba(0, 229, 255, 0.3)',
                    borderRadius: '10px',
                    fontSize: '12px',
                  }}
                />
                <Bar dataKey="count" name="Detections" fill="#00e5ff" radius={[0, 6, 6, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="soc-panel p-5 xl:col-span-6">
          <h3 className="text-sm font-semibold text-slate-900 dark:text-white">
            Geographic Threat Distribution
          </h3>
          <p className="mb-3 text-xs text-slate-400">
            Source country telemetry for analyzed and monitored indicators
          </p>
          <WorldThreatMap data={geoDist} />
        </div>
      </div>

      {/* Row 3: Recent Security Events & Live Threat Intelligence Feed */}
      <div className="grid grid-cols-1 gap-6 xl:grid-cols-12">
        <div className="soc-panel p-5 xl:col-span-7">
          <div className="mb-4 flex items-center justify-between">
            <div>
              <h3 className="text-sm font-semibold text-slate-900 dark:text-white">
                Recent Security Events
              </h3>
              <p className="text-xs text-slate-400">Latest IOCs and alert triggers logged in database</p>
            </div>
            <button
              type="button"
              onClick={() => navigate('/threats')}
              className="inline-flex items-center gap-1 text-xs font-semibold text-cyan-400 hover:text-cyan-300"
            >
              Full Threat Table <ArrowUpRight className="h-3.5 w-3.5" />
            </button>
          </div>

          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-slate-200/20 text-[11px] uppercase tracking-wider text-slate-400">
                  <th className="pb-2.5 pr-3">Indicator</th>
                  <th className="pb-2.5 pr-3">Category</th>
                  <th className="pb-2.5 pr-3">Severity</th>
                  <th className="pb-2.5 pr-3">Status</th>
                  <th className="pb-2.5">Detected</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200/10">
                {recentEvents.map((ev) => (
                  <tr key={ev.id} className="hover:bg-cyan-500/5">
                    <td className="py-2.5 pr-3">
                      <p className="max-w-[200px] truncate font-mono font-semibold text-slate-900 dark:text-white">
                        {ev.indicator}
                      </p>
                      <DataSourceBadge
                        isSimulated={Boolean(ev.is_simulated)}
                        sourceName={ev.source}
                      />
                    </td>
                    <td className="py-2.5 pr-3 text-slate-600 dark:text-slate-300">
                      {ev.category}
                    </td>
                    <td className="py-2.5 pr-3">
                      <SeverityBadge severity={ev.severity} />
                    </td>
                    <td className="py-2.5 pr-3">
                      <StatusBadge status={ev.status} />
                    </td>
                    <td className="py-2.5 font-mono text-[11px] text-slate-400">
                      {formatTimestamp(ev.detected_at)}
                    </td>
                  </tr>
                ))}
                {recentEvents.length === 0 && (
                  <tr>
                    <td colSpan={5} className="py-8 text-center text-slate-400">
                      No matching security events found for the selected filter.
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </div>

        <div className="soc-panel p-5 xl:col-span-5">
          <div className="mb-4 flex items-center justify-between">
            <div>
              <h3 className="text-sm font-semibold text-slate-900 dark:text-white">
                Live Threat Intelligence Feed
              </h3>
              <p className="text-xs text-slate-400">
                Real-time API feed when configured, clearly labeled demo fallback otherwise
              </p>
            </div>
            <span className="h-2.5 w-2.5 animate-pulse rounded-full bg-emerald-400 shadow-[0_0_8px_#00ff9d]" />
          </div>

          <div className="max-h-[380px] space-y-2.5 overflow-y-auto pr-1">
            {liveFeed.map((item, idx) => (
              <div
                key={item.id || idx}
                className="rounded-lg border border-slate-200/30 bg-slate-50/70 p-3 transition hover:border-cyan-400/40 dark:border-cyan-500/15 dark:bg-[#071024]"
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <SeverityBadge severity={item.severity} />
                  <DataSourceBadge
                    isSimulated={Boolean(item.is_simulated)}
                    sourceName={item.source}
                  />
                </div>
                <p className="mt-2 truncate font-mono text-xs font-semibold text-slate-900 dark:text-cyan-300">
                  {item.indicator}
                </p>
                <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
                  {item.description}
                </p>
                <div className="mt-2 flex items-center justify-between font-mono text-[10px] text-slate-400">
                  <span>{item.category}</span>
                  <span>{formatTimestamp(item.detected_at)}</span>
                </div>
              </div>
            ))}
          </div>
        </div>
      </div>
    </div>
  );
}
