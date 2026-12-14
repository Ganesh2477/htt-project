import { useCallback, useEffect, useState } from 'react';
import { Calendar, Download, FileText, TrendingUp } from 'lucide-react';
import { useNavigate } from 'react-router-dom';
import {
  ResponsiveContainer,
  AreaChart,
  Area,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  BarChart,
  Bar,
  PieChart,
  Pie,
  Cell,
  Legend,
} from 'recharts';
import api from '../services/api';
import { SeverityBadge } from '../components/SeverityBadge';
import { LoadingSpinner } from '../components/LoadingSpinner';
import { exportToCSV } from '../services/exportUtils';

const SEV_COLORS = {
  Critical: '#ff3b5c',
  High: '#ff8a00',
  Medium: '#facc15',
  Low: '#22c55e',
};

export function ThreatAnalyticsPage() {
  const navigate = useNavigate();
  const [granularity, setGranularity] = useState('daily');
  const [startDate, setStartDate] = useState('');
  const [endDate, setEndDate] = useState('');
  const [analytics, setAnalytics] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  const loadAnalytics = useCallback(async () => {
    setLoading(true);
    setError('');
    try {
      const { data } = await api.get('/analytics', {
        params: {
          granularity,
          start_date: startDate || undefined,
          end_date: endDate || undefined,
        },
      });
      setAnalytics(data);
    } catch (err) {
      setError(err.friendlyMessage || 'Failed to load threat analytics.');
    } finally {
      setLoading(false);
    }
  }, [granularity, startDate, endDate]);

  useEffect(() => {
    loadAnalytics();
  }, [loadAnalytics]);

  const applyPresetDays = (days) => {
    const end = new Date();
    const start = new Date();
    start.setDate(end.getDate() - days);
    setStartDate(start.toISOString().slice(0, 10));
    setEndDate(end.toISOString().slice(0, 10));
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col justify-between gap-4 sm:flex-row sm:items-center">
        <div>
          <h2 className="text-xl font-bold text-slate-900 dark:text-white sm:text-2xl">
            Threat Analytics &amp; Detection Trends
          </h2>
          <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
            Daily, weekly, and monthly statistical distributions and top reported indicators.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={() =>
              exportToCSV(analytics?.trends || [], `threat-analytics-${granularity}.csv`)
            }
            className="soc-btn-secondary text-xs"
          >
            <Download className="h-3.5 w-3.5" />
            Export CSV
          </button>
          <button
            type="button"
            onClick={() => navigate('/reports')}
            className="soc-btn-primary text-xs"
          >
            <FileText className="h-3.5 w-3.5" />
            Generate PDF Report
          </button>
        </div>
      </div>

      {/* Controls */}
      <div className="soc-panel flex flex-col justify-between gap-4 p-4 lg:flex-row lg:items-center">
        <div className="flex flex-wrap items-center gap-2">
          {['daily', 'weekly', 'monthly'].map((g) => (
            <button
              key={g}
              type="button"
              onClick={() => setGranularity(g)}
              className={`rounded-lg border px-3.5 py-1.5 text-xs font-semibold capitalize transition ${
                granularity === g
                  ? 'border-cyan-400 bg-cyan-500/20 text-cyan-300'
                  : 'border-slate-300/40 text-slate-500 dark:border-slate-700 dark:text-slate-300'
              }`}
            >
              {g} Stats
            </button>
          ))}
        </div>

        <div className="flex flex-wrap items-center gap-2 text-xs">
          <Calendar className="h-4 w-4 text-cyan-400" />
          <input
            type="date"
            value={startDate}
            onChange={(e) => setStartDate(e.target.value)}
            className="soc-input w-auto py-1 text-xs"
          />
          <span className="text-slate-400">to</span>
          <input
            type="date"
            value={endDate}
            onChange={(e) => setEndDate(e.target.value)}
            className="soc-input w-auto py-1 text-xs"
          />
          {[7, 30, 90].map((d) => (
            <button
              key={d}
              type="button"
              onClick={() => applyPresetDays(d)}
              className="rounded border border-cyan-500/25 px-2 py-1 text-[11px] text-cyan-300 hover:bg-cyan-500/15"
            >
              {d}D
            </button>
          ))}
          <button
            type="button"
            onClick={() => {
              setStartDate('');
              setEndDate('');
            }}
            className="rounded border border-slate-600 px-2 py-1 text-[11px] text-slate-400 hover:text-white"
          >
            All
          </button>
        </div>
      </div>

      {error && (
        <div className="rounded-xl border border-rose-500/40 bg-rose-500/10 p-4 text-xs text-rose-300">
          {error}
        </div>
      )}

      {loading && !analytics ? (
        <LoadingSpinner label="Aggregating Analytics Data..." />
      ) : (
        <>
          {/* Trend Chart */}
          <div className="soc-panel p-5">
            <h3 className="mb-1 flex items-center gap-2 text-sm font-semibold text-slate-900 dark:text-white">
              <TrendingUp className="h-4 w-4 text-cyan-400" />
              Threat Detection Trend ({granularity.toUpperCase()})
            </h3>
            <p className="mb-4 text-xs text-slate-400">
              Volume of detected indicators and security alerts across selected period
            </p>
            <div className="h-72 w-full">
              <ResponsiveContainer width="100%" height="100%">
                <AreaChart data={analytics?.trends || []}>
                  <defs>
                    <linearGradient id="trendCyan" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="5%" stopColor="#00e5ff" stopOpacity={0.4} />
                      <stop offset="95%" stopColor="#00e5ff" stopOpacity={0} />
                    </linearGradient>
                    <linearGradient id="trendGreen" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="5%" stopColor="#00ff9d" stopOpacity={0.35} />
                      <stop offset="95%" stopColor="#00ff9d" stopOpacity={0} />
                    </linearGradient>
                  </defs>
                  <CartesianGrid strokeDasharray="3 3" stroke="rgba(148,163,184,0.12)" />
                  <XAxis dataKey="period" tick={{ fontSize: 11, fill: '#94a3b8' }} />
                  <YAxis allowDecimals={false} tick={{ fontSize: 11, fill: '#94a3b8' }} />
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
                    dataKey="threats"
                    name="Threats Detected"
                    stroke="#00e5ff"
                    fill="url(#trendCyan)"
                    strokeWidth={2}
                  />
                  <Area
                    type="monotone"
                    dataKey="blocked"
                    name="Threats Blocked"
                    stroke="#00ff9d"
                    fill="url(#trendGreen)"
                    strokeWidth={2}
                  />
                </AreaChart>
              </ResponsiveContainer>
            </div>
          </div>

          <div className="grid grid-cols-1 gap-6 xl:grid-cols-12">
            <div className="soc-panel p-5 xl:col-span-5">
              <h3 className="mb-3 text-sm font-semibold text-slate-900 dark:text-white">
                Severity Distribution
              </h3>
              <div className="h-64 w-full">
                <ResponsiveContainer width="100%" height="100%">
                  <PieChart>
                    <Pie
                      data={analytics?.severity_distribution || []}
                      dataKey="count"
                      nameKey="severity"
                      innerRadius={50}
                      outerRadius={82}
                      paddingAngle={4}
                    >
                      {(analytics?.severity_distribution || []).map((entry) => (
                        <Cell
                          key={entry.severity}
                          fill={SEV_COLORS[entry.severity] || '#38bdf8'}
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
                    <Legend wrapperStyle={{ fontSize: '12px' }} />
                  </PieChart>
                </ResponsiveContainer>
              </div>
            </div>

            <div className="soc-panel p-5 xl:col-span-7">
              <h3 className="mb-3 text-sm font-semibold text-slate-900 dark:text-white">
                Category Breakdown
              </h3>
              <div className="h-64 w-full">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={analytics?.category_distribution || []}>
                    <CartesianGrid strokeDasharray="3 3" stroke="rgba(148,163,184,0.12)" />
                    <XAxis dataKey="category" tick={{ fontSize: 11, fill: '#94a3b8' }} />
                    <YAxis allowDecimals={false} tick={{ fontSize: 11, fill: '#94a3b8' }} />
                    <Tooltip
                      contentStyle={{
                        backgroundColor: '#070f23',
                        borderColor: 'rgba(0, 229, 255, 0.3)',
                        borderRadius: '10px',
                        fontSize: '12px',
                      }}
                    />
                    <Bar dataKey="count" name="Records" fill="#3b82f6" radius={[6, 6, 0, 0]} />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </div>
          </div>

          {/* Most Frequently Reported Indicators */}
          <div className="soc-panel overflow-hidden">
            <div className="border-b border-slate-200/20 px-5 py-3.5">
              <h3 className="text-sm font-semibold text-slate-900 dark:text-white">
                Most Frequently Reported Indicators
              </h3>
            </div>
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead>
                  <tr className="border-b border-slate-200/20 text-[11px] uppercase tracking-wider text-slate-400">
                    <th className="px-4 py-2.5">Indicator</th>
                    <th className="px-4 py-2.5">Type</th>
                    <th className="px-4 py-2.5">Category</th>
                    <th className="px-4 py-2.5">Severity</th>
                    <th className="px-4 py-2.5">Reports / Confidence</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200/10">
                  {(analytics?.top_indicators || []).map((ind, idx) => (
                    <tr key={idx} className="hover:bg-cyan-500/5">
                      <td className="px-4 py-2.5 font-mono font-semibold text-cyan-400">
                        {ind.indicator}
                      </td>
                      <td className="px-4 py-2.5 font-mono">{ind.indicator_type}</td>
                      <td className="px-4 py-2.5">{ind.category}</td>
                      <td className="px-4 py-2.5">
                        <SeverityBadge severity={ind.severity} />
                      </td>
                      <td className="px-4 py-2.5 font-mono">
                        {ind.occurrences}x · {ind.confidence}% confidence
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </>
      )}
    </div>
  );
}
