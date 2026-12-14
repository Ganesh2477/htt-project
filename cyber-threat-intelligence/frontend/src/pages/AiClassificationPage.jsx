import { useCallback, useEffect, useState } from 'react';
import {
  BrainCircuit,
  Play,
  RotateCcw,
  AlertCircle,
  Award,
  BarChart2,
  Info,
  CheckCircle2,
} from 'lucide-react';
import {
  ResponsiveContainer,
  BarChart,
  Bar,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  Cell,
} from 'recharts';
import api from '../services/api';
import { DataSourceBadge } from '../components/SeverityBadge';
import { RiskGauge } from '../components/RiskGauge';
import { LoadingSpinner } from '../components/LoadingSpinner';

const INITIAL_FEATURES = {
  duration: 0,
  protocol_type: 'tcp',
  service: 'http',
  flag: 'SF',
  src_bytes: 240,
  dst_bytes: 1850,
  wrong_fragment: 0,
  hot: 0,
  num_failed_logins: 0,
  logged_in: 1,
  count: 8,
  srv_count: 8,
  serror_rate: 0.0,
  rerror_rate: 0.0,
  same_srv_rate: 1.0,
  diff_srv_rate: 0.0,
  dst_host_count: 35,
  dst_host_srv_count: 35,
  dst_host_serror_rate: 0.0,
};

const PRESETS = [
  {
    name: 'Normal HTTP Session',
    values: { ...INITIAL_FEATURES },
  },
  {
    name: 'DoS SYN Flood Pattern',
    values: {
      ...INITIAL_FEATURES,
      protocol_type: 'tcp',
      service: 'private',
      flag: 'S0',
      src_bytes: 0,
      dst_bytes: 0,
      logged_in: 0,
      count: 480,
      srv_count: 14,
      serror_rate: 1.0,
      same_srv_rate: 0.03,
      diff_srv_rate: 0.08,
      dst_host_count: 255,
      dst_host_srv_count: 12,
      dst_host_serror_rate: 1.0,
    },
  },
  {
    name: 'Port Scan / Probe Pattern',
    values: {
      ...INITIAL_FEATURES,
      protocol_type: 'tcp',
      service: 'other',
      flag: 'REJ',
      src_bytes: 0,
      dst_bytes: 0,
      logged_in: 0,
      count: 240,
      srv_count: 2,
      serror_rate: 0.15,
      rerror_rate: 0.85,
      same_srv_rate: 0.02,
      diff_srv_rate: 0.92,
      dst_host_count: 255,
      dst_host_srv_count: 3,
      dst_host_serror_rate: 0.1,
    },
  },
  {
    name: 'Brute-Force / R2L Attempt',
    values: {
      ...INITIAL_FEATURES,
      duration: 18,
      protocol_type: 'tcp',
      service: 'ftp',
      flag: 'SF',
      src_bytes: 1250,
      dst_bytes: 980,
      hot: 3,
      num_failed_logins: 5,
      logged_in: 0,
      count: 3,
      srv_count: 3,
      same_srv_rate: 1.0,
      dst_host_count: 12,
      dst_host_srv_count: 4,
    },
  },
];

export function AiClassificationPage() {
  const [features, setFeatures] = useState(INITIAL_FEATURES);
  const [result, setResult] = useState(null);
  const [metrics, setMetrics] = useState(null);
  const [loadingMetrics, setLoadingMetrics] = useState(true);
  const [classifying, setClassifying] = useState(false);
  const [error, setError] = useState('');

  const loadMetrics = useCallback(async () => {
    setLoadingMetrics(true);
    try {
      const { data } = await api.get('/ml/metrics');
      setMetrics(data.metrics);
    } catch (err) {
      setError(err.friendlyMessage || 'Failed to load Scikit-learn model metrics.');
    } finally {
      setLoadingMetrics(false);
    }
  }, []);

  useEffect(() => {
    loadMetrics();
  }, [loadMetrics]);

  const handleClassify = async (e) => {
    if (e) e.preventDefault();
    setError('');
    setClassifying(true);
    try {
      const { data } = await api.post('/ml/classify', features);
      setResult(data.prediction);
    } catch (err) {
      setError(err.friendlyMessage || 'ML classification failed.');
    } finally {
      setClassifying(false);
    }
  };

  const updateNum = (key) => (e) =>
    setFeatures((prev) => ({ ...prev, [key]: Number(e.target.value) }));

  const updateStr = (key) => (e) =>
    setFeatures((prev) => ({ ...prev, [key]: e.target.value }));

  const classProbs = result?.probabilities
    ? Object.entries(result.probabilities).map(([name, prob]) => ({
        name,
        probability: Math.round(prob * 1000) / 10,
      }))
    : [];

  return (
    <div className="space-y-6">
      <div className="flex flex-col justify-between gap-4 sm:flex-row sm:items-center">
        <div>
          <div className="flex flex-wrap items-center gap-2.5">
            <h2 className="text-xl font-bold text-slate-900 dark:text-white sm:text-2xl">
              AI-Based Threat Classification (Scikit-learn)
            </h2>
            <DataSourceBadge sourceName="Scikit-learn ML" />
          </div>
          <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
            Analyze structured network/threat indicators using Random Forest &amp; Isolation Forest
            trained on public intrusion benchmark data.
          </p>
        </div>
      </div>

      {/* Scientific Honesty Banner */}
      <div className="flex items-start gap-2.5 rounded-xl border border-cyan-500/25 bg-cyan-500/10 p-3.5 text-xs text-cyan-200">
        <Info className="mt-0.5 h-4 w-4 shrink-0 text-cyan-400" />
        <span>
          <strong>Model Scope &amp; Validation Note:</strong> Predictions reflect statistical
          pattern matching against held-out test metrics from the NSL-KDD / KDD-99 benchmark
          dataset. They assist analyst triage and should be corroborated with packet/log evidence
          before declaring live attacks.
        </span>
      </div>

      {error && (
        <div className="flex items-center gap-2 rounded-xl border border-rose-500/40 bg-rose-500/10 p-4 text-xs text-rose-300">
          <AlertCircle className="h-4 w-4 shrink-0" />
          <span>{error}</span>
        </div>
      )}

      <div className="grid grid-cols-1 gap-6 xl:grid-cols-12">
        {/* Structured Indicator Input Form */}
        <div className="soc-panel p-5 xl:col-span-7">
          <div className="mb-4 flex flex-wrap items-center justify-between gap-2">
            <h3 className="text-sm font-semibold text-slate-900 dark:text-white">
              Structured Threat Indicator Vector
            </h3>
            <button
              type="button"
              onClick={() => {
                setFeatures(INITIAL_FEATURES);
                setResult(null);
              }}
              className="soc-btn-secondary py-1 text-xs"
            >
              <RotateCcw className="h-3 w-3" /> Reset
            </button>
          </div>

          <div className="mb-4 flex flex-wrap gap-2">
            {PRESETS.map((p) => (
              <button
                key={p.name}
                type="button"
                onClick={() => setFeatures(p.values)}
                className="rounded-md border border-cyan-500/25 bg-cyan-500/10 px-2.5 py-1 text-[11px] font-medium text-cyan-300 hover:bg-cyan-500/20"
              >
                {p.name}
              </button>
            ))}
          </div>

          <form onSubmit={handleClassify} className="space-y-4">
            <div className="grid grid-cols-2 gap-3 sm:grid-cols-3">
              <div>
                <label className="mb-1 block text-[11px] text-slate-400">Protocol Type</label>
                <select
                  value={features.protocol_type}
                  onChange={updateStr('protocol_type')}
                  className="soc-input py-1.5 text-xs"
                >
                  <option value="tcp">tcp</option>
                  <option value="udp">udp</option>
                  <option value="icmp">icmp</option>
                </select>
              </div>
              <div>
                <label className="mb-1 block text-[11px] text-slate-400">Service</label>
                <select
                  value={features.service}
                  onChange={updateStr('service')}
                  className="soc-input py-1.5 text-xs"
                >
                  <option value="http">http</option>
                  <option value="private">private</option>
                  <option value="domain_u">domain_u</option>
                  <option value="smtp">smtp</option>
                  <option value="ftp">ftp</option>
                  <option value="other">other</option>
                  <option value="ecr_i">ecr_i</option>
                </select>
              </div>
              <div>
                <label className="mb-1 block text-[11px] text-slate-400">TCP Flag</label>
                <select
                  value={features.flag}
                  onChange={updateStr('flag')}
                  className="soc-input py-1.5 text-xs"
                >
                  <option value="SF">SF (Normal Establish)</option>
                  <option value="S0">S0 (SYN No Reply)</option>
                  <option value="REJ">REJ (Rejected)</option>
                  <option value="RSTO">RSTO (Reset Orig)</option>
                  <option value="SH">SH (SYN Half-Open)</option>
                </select>
              </div>

              {[
                { key: 'duration', label: 'Duration (s)', step: 1 },
                { key: 'src_bytes', label: 'Src Bytes', step: 1 },
                { key: 'dst_bytes', label: 'Dst Bytes', step: 1 },
                { key: 'count', label: 'Conn Count (2s)', step: 1 },
                { key: 'srv_count', label: 'Same Srv Count', step: 1 },
                { key: 'num_failed_logins', label: 'Failed Logins', step: 1 },
                { key: 'serror_rate', label: 'SYN Error Rate (0-1)', step: 0.05 },
                { key: 'rerror_rate', label: 'REJ Error Rate (0-1)', step: 0.05 },
                { key: 'same_srv_rate', label: 'Same Srv Rate (0-1)', step: 0.05 },
                { key: 'diff_srv_rate', label: 'Diff Srv Rate (0-1)', step: 0.05 },
                { key: 'dst_host_count', label: 'Dst Host Count', step: 1 },
                { key: 'dst_host_serror_rate', label: 'Host SYN Err Rate', step: 0.05 },
              ].map((field) => (
                <div key={field.key}>
                  <label className="mb-1 block text-[11px] text-slate-400">{field.label}</label>
                  <input
                    type="number"
                    step={field.step}
                    min="0"
                    value={features[field.key]}
                    onChange={updateNum(field.key)}
                    className="soc-input py-1.5 font-mono text-xs"
                  />
                </div>
              ))}
            </div>

            <button
              type="submit"
              disabled={classifying}
              className="soc-btn-primary w-full py-2.5"
            >
              <Play className="h-4 w-4" />
              {classifying ? 'Running ML Inference...' : 'Classify Threat Activity'}
            </button>
          </form>
        </div>

        {/* Prediction Output Panel */}
        <div className="soc-panel p-5 xl:col-span-5">
          <h3 className="text-sm font-semibold text-slate-900 dark:text-white">
            ML Classification &amp; Anomaly Output
          </h3>

          {!result ? (
            <div className="flex h-80 flex-col items-center justify-center text-center">
              <BrainCircuit className="mb-3 h-10 w-10 text-cyan-400/70" />
              <p className="text-xs text-slate-400">
                Select a traffic preset or customize indicator features, then click{' '}
                <strong>Classify Threat Activity</strong>.
              </p>
            </div>
          ) : (
            <div className="mt-4 space-y-5">
              <div className="flex flex-col items-center rounded-xl border border-slate-200/20 bg-slate-50/40 p-4 dark:bg-[#071024]">
                <RiskGauge score={result.risk_score} label="Predicted Risk Score" size={146} />
                <div className="mt-3 flex flex-wrap items-center justify-center gap-2">
                  <span className="rounded-md border border-cyan-400/40 bg-cyan-500/15 px-3 py-1 font-mono text-xs font-bold uppercase text-cyan-300">
                    Class: {result.predicted_label}
                  </span>
                  <span
                    className={`rounded-md border px-3 py-1 font-mono text-xs font-semibold ${
                      result.is_anomaly
                        ? 'border-rose-500/40 bg-rose-500/15 text-rose-300'
                        : 'border-emerald-500/40 bg-emerald-500/15 text-emerald-300'
                    }`}
                  >
                    {result.is_anomaly ? 'Anomalous Pattern' : 'In-Distribution'}
                  </span>
                </div>
                <p className="mt-2 text-center text-xs text-slate-400">{result.explanation}</p>
              </div>

              <div>
                <p className="mb-2 text-xs font-semibold uppercase tracking-wider text-slate-400">
                  Class Probability Distribution (%)
                </p>
                <div className="h-44 w-full">
                  <ResponsiveContainer width="100%" height="100%">
                    <BarChart data={classProbs} margin={{ top: 4, right: 12, left: -16, bottom: 0 }}>
                      <CartesianGrid strokeDasharray="3 3" stroke="rgba(148,163,184,0.12)" />
                      <XAxis dataKey="name" tick={{ fontSize: 11, fill: '#cbd5e1' }} />
                      <YAxis domain={[0, 100]} tick={{ fontSize: 11, fill: '#94a3b8' }} />
                      <Tooltip
                        contentStyle={{
                          backgroundColor: '#070f23',
                          borderColor: 'rgba(0, 229, 255, 0.3)',
                          borderRadius: '10px',
                          fontSize: '12px',
                        }}
                      />
                      <Bar dataKey="probability" name="Probability %" radius={[6, 6, 0, 0]}>
                        {classProbs.map((entry) => (
                          <Cell
                            key={entry.name}
                            fill={entry.name === 'normal' ? '#00ff9d' : '#00e5ff'}
                          />
                        ))}
                      </Bar>
                    </BarChart>
                  </ResponsiveContainer>
                </div>
              </div>
            </div>
          )}
        </div>
      </div>

      {/* Model Evaluation Metrics Section */}
      <div className="soc-panel p-5">
        <div className="mb-4 flex flex-wrap items-center justify-between gap-2">
          <div>
            <h3 className="flex items-center gap-2 text-sm font-semibold text-slate-900 dark:text-white">
              <Award className="h-4 w-4 text-cyan-400" /> Model Evaluation Metrics &amp; Training
              Pipeline
            </h3>
            <p className="text-xs text-slate-400">
              Evaluated strictly on held-out test split (no training data leakage)
            </p>
          </div>
          {metrics && (
            <span className="font-mono text-xs text-cyan-400">
              Dataset: {metrics.dataset_name} ({metrics.test_samples} test rows)
            </span>
          )}
        </div>

        {loadingMetrics ? (
          <LoadingSpinner label="Loading evaluation report..." />
        ) : metrics ? (
          <div className="space-y-6">
            <div className="grid grid-cols-2 gap-3 sm:grid-cols-5">
              {[
                { label: 'Test Accuracy', value: `${(metrics.accuracy * 100).toFixed(2)}%` },
                {
                  label: 'Weighted Precision',
                  value: `${(metrics.precision_weighted * 100).toFixed(2)}%`,
                },
                {
                  label: 'Weighted Recall',
                  value: `${(metrics.recall_weighted * 100).toFixed(2)}%`,
                },
                { label: 'Weighted F1', value: `${(metrics.f1_weighted * 100).toFixed(2)}%` },
                {
                  label: 'ROC-AUC (OvR)',
                  value: metrics.roc_auc_ovr
                    ? `${(metrics.roc_auc_ovr * 100).toFixed(2)}%`
                    : 'N/A',
                },
              ].map((m) => (
                <div
                  key={m.label}
                  className="rounded-lg border border-cyan-500/20 bg-slate-50/50 p-3 dark:bg-[#071024]"
                >
                  <p className="text-[11px] text-slate-400">{m.label}</p>
                  <p className="mt-1 font-mono text-lg font-bold text-emerald-400">{m.value}</p>
                </div>
              ))}
            </div>

            <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
              {/* Top Features */}
              <div>
                <h4 className="mb-2 flex items-center gap-1.5 text-xs font-semibold uppercase tracking-wider text-slate-400">
                  <BarChart2 className="h-3.5 w-3.5 text-cyan-400" /> Top Feature Importances
                </h4>
                <div className="space-y-2">
                  {(metrics.top_features || []).slice(0, 8).map((f) => (
                    <div key={f.feature} className="text-xs">
                      <div className="flex justify-between font-mono">
                        <span className="text-slate-300">{f.feature}</span>
                        <span className="text-cyan-400">{(f.importance * 100).toFixed(1)}%</span>
                      </div>
                      <div className="mt-1 h-1.5 w-full rounded-full bg-slate-800">
                        <div
                          className="h-full rounded-full bg-gradient-to-r from-cyan-400 to-blue-500"
                          style={{ width: `${Math.min(100, f.importance * 350)}%` }}
                        />
                      </div>
                    </div>
                  ))}
                </div>
              </div>

              {/* Per-class Precision/Recall/F1 */}
              <div>
                <h4 className="mb-2 text-xs font-semibold uppercase tracking-wider text-slate-400">
                  Per-Class Test Classification Report
                </h4>
                <div className="overflow-x-auto">
                  <table className="w-full text-left font-mono text-xs">
                    <thead>
                      <tr className="border-b border-slate-200/20 text-[11px] text-slate-400">
                        <th className="py-2 pr-3">Class</th>
                        <th className="py-2 pr-3">Precision</th>
                        <th className="py-2 pr-3">Recall</th>
                        <th className="py-2 pr-3">F1-Score</th>
                        <th className="py-2">Support</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-200/10">
                      {Object.entries(metrics.per_class || {}).map(([cls, vals]) => (
                        <tr key={cls}>
                          <td className="py-2 pr-3 font-semibold text-cyan-300">{cls}</td>
                          <td className="py-2 pr-3">{(vals.precision * 100).toFixed(1)}%</td>
                          <td className="py-2 pr-3">{(vals.recall * 100).toFixed(1)}%</td>
                          <td className="py-2 pr-3">{(vals['f1-score'] * 100).toFixed(1)}%</td>
                          <td className="py-2 text-slate-400">{vals.support}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>

                <div className="mt-4 rounded-lg border border-slate-200/15 bg-[#071024] p-3 text-[11px] text-slate-400">
                  <p className="flex items-center gap-1.5 font-semibold text-slate-200">
                    <CheckCircle2 className="h-3.5 w-3.5 text-emerald-400" /> Pipeline Summary
                  </p>
                  <p className="mt-1">{metrics.pipeline_summary}</p>
                </div>
              </div>
            </div>
          </div>
        ) : null}
      </div>
    </div>
  );
}
