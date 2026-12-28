import React, { useState, useEffect } from 'react';
import { Tabs, TabItem } from '../components/common/Tabs';
import { apiClient } from '../api/client';
import { MlModuleMetricsResponse } from '../api/endpoints';
import {
  ResponsiveContainer,
  LineChart,
  Line,
  XAxis,
  YAxis,
  Tooltip,
  CartesianGrid,
  BarChart,
  Bar,
  ReferenceLine,
} from 'recharts';
import {
  Cpu,
  Trophy,
  Info,
  Layers,
  Database,
  CheckCircle2,
  RefreshCw,
  GitBranch,
} from 'lucide-react';

export const MlLab: React.FC = () => {
  const [activeModule, setActiveModule] = useState<'url' | 'email' | 'password' | 'login-anomaly'>('url');
  const [metrics, setMetrics] = useState<MlModuleMetricsResponse | null>(null);
  const [isLoading, setIsLoading] = useState(true);

  const fetchMetrics = async (mod: string) => {
    setIsLoading(true);
    try {
      const data = await apiClient.ml.getMetrics(mod);
      setMetrics(data);
    } catch (err) {
      console.error('Failed to load ML metrics', err);
    } finally {
      setIsLoading(false);
    }
  };

  useEffect(() => {
    fetchMetrics(activeModule);
  }, [activeModule]);

  const moduleTabs: TabItem[] = [
    { id: 'url', label: 'URL Phishing Classifier' },
    { id: 'email', label: 'Email Threat NLP Model' },
    { id: 'password', label: 'Password Mask Predictor' },
    { id: 'login-anomaly', label: 'Login Anomaly Detector' },
  ];

  return (
    <div className="space-y-6">
      {/* Header */}
      <div>
        <div className="flex items-center gap-2.5 mb-1">
          <div className="p-2 rounded-lg bg-cyan-500/10 text-cyan-500 border border-cyan-500/20">
            <Cpu className="w-5 h-5" />
          </div>
          <h1 className="text-xl font-bold tracking-tight text-slate-900 dark:text-slate-100">
            Machine Learning Evaluation Laboratory
          </h1>
        </div>
        <p className="text-xs text-slate-500 dark:text-slate-400">
          Cross-validation benchmarks, model comparison matrices, ROC curves, and feature importance analysis for CyberGuard inference models.
        </p>
      </div>

      {/* Tabs */}
      <Tabs
        tabs={moduleTabs}
        activeTab={activeModule}
        onChange={id => setActiveModule(id as any)}
      />

      {/* Training Artifacts Notice */}
      <div className="p-3.5 rounded-xl bg-cyan-500/5 border border-cyan-500/20 text-xs flex items-start gap-2.5 text-slate-600 dark:text-slate-400">
        <Info className="w-4 h-4 text-cyan-500 shrink-0 mt-0.5" />
        <div>
          <span className="font-semibold text-slate-800 dark:text-slate-200">
            Validated Offline Benchmark Telemetry:
          </span>{' '}
          Displaying empirical metrics validated on held-out test splits. Live browser inference employs lightweight distilled client weights and heuristic rules.
        </div>
      </div>

      {isLoading ? (
        <div className="p-12 text-center flex flex-col items-center justify-center gap-3 animate-pulse">
          <RefreshCw className="w-6 h-6 animate-spin text-cyan-500" />
          <p className="text-xs text-slate-400">Loading model evaluation artifacts...</p>
        </div>
      ) : metrics ? (
        <div className="space-y-6">
          {/* Methodology Banner */}
          <div className="bg-white dark:bg-dark-surface border border-slate-200 dark:border-dark-border rounded-xl p-5 shadow-sm">
            <div className="flex items-center justify-between mb-3 flex-wrap gap-2">
              <div className="flex items-center gap-2">
                <Database className="w-4 h-4 text-cyan-500" />
                <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                  Dataset & Training Methodology
                </h3>
              </div>
              <span className="text-xs font-mono font-medium text-slate-500 dark:text-slate-400">
                Corpus Size: {metrics.datasetSize.toLocaleString()} records
              </span>
            </div>

            <p className="text-xs text-slate-600 dark:text-slate-400 leading-relaxed mb-4">
              <strong>Corpus:</strong> {metrics.datasetName}. {metrics.methodology.notes}
            </p>

            <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 text-xs">
              <div className="p-3 rounded-lg bg-slate-50 dark:bg-dark-card border border-slate-200 dark:border-dark-border">
                <span className="text-[10px] uppercase font-bold text-slate-400 block">Dataset Partitioning</span>
                <span className="font-semibold text-slate-800 dark:text-slate-200">{metrics.methodology.split}</span>
              </div>
              <div className="p-3 rounded-lg bg-slate-50 dark:bg-dark-card border border-slate-200 dark:border-dark-border">
                <span className="text-[10px] uppercase font-bold text-slate-400 block">Cross-Validation</span>
                <span className="font-semibold text-slate-800 dark:text-slate-200">{metrics.methodology.validation}</span>
              </div>
              <div className="p-3 rounded-lg bg-slate-50 dark:bg-dark-card border border-slate-200 dark:border-dark-border">
                <span className="text-[10px] uppercase font-bold text-slate-400 block">Feature Dimension</span>
                <span className="font-semibold text-slate-800 dark:text-slate-200">{metrics.methodology.featureCount} Engineered Features</span>
              </div>
            </div>
          </div>

          {/* Model Comparison Table */}
          <div className="bg-white dark:bg-dark-surface border border-slate-200 dark:border-dark-border rounded-xl p-5 shadow-sm">
            <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100 mb-3 flex items-center gap-2">
              <Trophy className="w-4 h-4 text-amber-500" />
              <span>Multi-Model Performance Comparison</span>
            </h3>

            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs text-slate-600 dark:text-slate-300">
                <thead className="bg-slate-50 dark:bg-dark-bg/80 text-[10px] uppercase tracking-wider text-slate-400 border-b border-slate-200 dark:border-dark-border">
                  <tr>
                    <th className="px-4 py-3 font-semibold">Algorithm</th>
                    <th className="px-4 py-3 font-semibold text-right">Accuracy</th>
                    <th className="px-4 py-3 font-semibold text-right">Precision</th>
                    <th className="px-4 py-3 font-semibold text-right">Recall</th>
                    <th className="px-4 py-3 font-semibold text-right">F1 Score</th>
                    <th className="px-4 py-3 font-semibold text-right">ROC-AUC</th>
                    <th className="px-4 py-3 font-semibold text-right">Latency</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100 dark:divide-dark-border/60">
                  {metrics.models.map((m, idx) => (
                    <tr
                      key={idx}
                      className={`hover:bg-slate-50/50 dark:hover:bg-dark-card/50 transition-colors ${
                        m.isChampion ? 'bg-cyan-500/5 font-medium' : ''
                      }`}
                    >
                      <td className="px-4 py-3 font-semibold text-slate-900 dark:text-slate-100 flex items-center gap-2">
                        {m.algorithm}
                        {m.isChampion && (
                          <span className="text-[10px] font-bold uppercase tracking-wider px-2 py-0.5 rounded-full bg-cyan-500/10 text-cyan-600 dark:text-cyan-400 border border-cyan-500/30">
                            Champion
                          </span>
                        )}
                      </td>
                      <td className="px-4 py-3 text-right font-mono">{(m.accuracy * 100).toFixed(1)}%</td>
                      <td className="px-4 py-3 text-right font-mono">{(m.precision * 100).toFixed(1)}%</td>
                      <td className="px-4 py-3 text-right font-mono">{(m.recall * 100).toFixed(1)}%</td>
                      <td className="px-4 py-3 text-right font-mono">{(m.f1Score * 100).toFixed(1)}%</td>
                      <td className="px-4 py-3 text-right font-mono font-bold text-cyan-600 dark:text-cyan-400">
                        {m.rocAuc.toFixed(3)}
                      </td>
                      <td className="px-4 py-3 text-right font-mono text-slate-400">{m.latencyMs} ms</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>

          {/* Two-Column Section: Confusion Matrix & ROC Curve */}
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
            {/* Confusion Matrix */}
            <div className="bg-white dark:bg-dark-surface border border-slate-200 dark:border-dark-border rounded-xl p-5 shadow-sm flex flex-col justify-between">
              <div>
                <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100 mb-1">
                  Holdout Confusion Matrix (Champion Model)
                </h3>
                <p className="text-xs text-slate-500 dark:text-slate-400 mb-4">
                  Classification distribution on unseen validation samples.
                </p>

                <div className="grid grid-cols-2 gap-3 text-center text-xs">
                  {/* True Positive */}
                  <div className="p-4 rounded-xl bg-emerald-500/10 border border-emerald-500/20">
                    <span className="text-[10px] uppercase font-bold text-emerald-500 block mb-1">
                      True Positive (TP)
                    </span>
                    <span className="text-xl font-bold font-mono text-emerald-600 dark:text-emerald-400">
                      {metrics.confusionMatrix.truePositive.toLocaleString()}
                    </span>
                    <span className="text-[10px] text-slate-400 block mt-1">Malicious correctly flagged</span>
                  </div>

                  {/* False Positive */}
                  <div className="p-4 rounded-xl bg-amber-500/10 border border-amber-500/20">
                    <span className="text-[10px] uppercase font-bold text-amber-500 block mb-1">
                      False Positive (FP)
                    </span>
                    <span className="text-xl font-bold font-mono text-amber-600 dark:text-amber-400">
                      {metrics.confusionMatrix.falsePositive.toLocaleString()}
                    </span>
                    <span className="text-[10px] text-slate-400 block mt-1">Benign flagged as threat</span>
                  </div>

                  {/* False Negative */}
                  <div className="p-4 rounded-xl bg-rose-500/10 border border-rose-500/20">
                    <span className="text-[10px] uppercase font-bold text-rose-500 block mb-1">
                      False Negative (FN)
                    </span>
                    <span className="text-xl font-bold font-mono text-rose-600 dark:text-rose-400">
                      {metrics.confusionMatrix.falseNegative.toLocaleString()}
                    </span>
                    <span className="text-[10px] text-slate-400 block mt-1">Threat slipped past filter</span>
                  </div>

                  {/* True Negative */}
                  <div className="p-4 rounded-xl bg-slate-500/10 border border-slate-500/20">
                    <span className="text-[10px] uppercase font-bold text-slate-400 block mb-1">
                      True Negative (TN)
                    </span>
                    <span className="text-xl font-bold font-mono text-slate-700 dark:text-slate-300">
                      {metrics.confusionMatrix.trueNegative.toLocaleString()}
                    </span>
                    <span className="text-[10px] text-slate-400 block mt-1">Benign correctly cleared</span>
                  </div>
                </div>
              </div>
            </div>

            {/* ROC Curve Chart */}
            <div className="bg-white dark:bg-dark-surface border border-slate-200 dark:border-dark-border rounded-xl p-5 shadow-sm flex flex-col justify-between">
              <div>
                <div className="flex items-center justify-between mb-1">
                  <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                    Receiver Operating Characteristic (ROC)
                  </h3>
                  <span className="text-xs font-mono font-bold text-cyan-600 dark:text-cyan-400">
                    AUC = {metrics.models.find(m => m.isChampion)?.rocAuc.toFixed(3)}
                  </span>
                </div>
                <p className="text-xs text-slate-500 dark:text-slate-400 mb-3">
                  Sensitivity (True Positive Rate) vs False Alarm Rate across threshold values.
                </p>

                <div className="h-56 w-full">
                  <ResponsiveContainer width="100%" height="100%">
                    <LineChart data={metrics.rocCurve} margin={{ top: 10, right: 10, left: -20, bottom: 0 }}>
                      <CartesianGrid strokeDasharray="3 3" stroke="#334155" opacity={0.3} />
                      <XAxis
                        dataKey="fpr"
                        type="number"
                        domain={[0, 1]}
                        tick={{ fontSize: 10, fill: '#94a3b8' }}
                      />
                      <YAxis
                        dataKey="tpr"
                        type="number"
                        domain={[0, 1]}
                        tick={{ fontSize: 10, fill: '#94a3b8' }}
                      />
                      <Tooltip
                        contentStyle={{
                          backgroundColor: '#0f172a',
                          borderColor: '#1e293b',
                          borderRadius: '8px',
                          fontSize: '11px',
                          color: '#f8fafc',
                        }}
                      />
                      <ReferenceLine
                        stroke="#64748b"
                        strokeDasharray="3 3"
                        segment={[{ x: 0, y: 0 }, { x: 1, y: 1 }]}
                      />
                      <Line
                        type="monotone"
                        dataKey="tpr"
                        name="ROC Curve"
                        stroke="#06b6d4"
                        strokeWidth={2.5}
                        dot={{ r: 3, fill: '#06b6d4' }}
                      />
                    </LineChart>
                  </ResponsiveContainer>
                </div>
              </div>
            </div>
          </div>

          {/* Feature Importance Bar Chart */}
          <div className="bg-white dark:bg-dark-surface border border-slate-200 dark:border-dark-border rounded-xl p-5 shadow-sm">
            <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100 mb-1">
              Feature Importance & Signal Weight Ranking
            </h3>
            <p className="text-xs text-slate-500 dark:text-slate-400 mb-4">
              Relative Gini impurity reduction or SHAP contribution attributed to each input signal.
            </p>

            <div className="h-64 w-full">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart
                  data={metrics.featureImportances}
                  layout="vertical"
                  margin={{ top: 5, right: 20, left: 160, bottom: 5 }}
                >
                  <CartesianGrid strokeDasharray="3 3" stroke="#334155" opacity={0.3} />
                  <XAxis
                    type="number"
                    domain={[0, 0.4]}
                    tick={{ fontSize: 10, fill: '#94a3b8' }}
                  />
                  <YAxis
                    dataKey="feature"
                    type="category"
                    tick={{ fontSize: 10, fill: '#94a3b8' }}
                    width={150}
                  />
                  <Tooltip
                    contentStyle={{
                      backgroundColor: '#0f172a',
                      borderColor: '#1e293b',
                      borderRadius: '8px',
                      fontSize: '11px',
                      color: '#f8fafc',
                    }}
                  />
                  <Bar dataKey="importance" name="Importance" fill="#06b6d4" radius={[0, 4, 4, 0]} />
                </BarChart>
              </ResponsiveContainer>
            </div>
          </div>
        </div>
      ) : null}
    </div>
  );
};
