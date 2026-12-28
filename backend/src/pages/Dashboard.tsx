import React, { useState, useEffect } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { ScoreGauge } from '../components/common/ScoreGauge';
import { RiskBadge } from '../components/common/RiskBadge';
import { ModuleCard } from '../components/common/ModuleCard';
import { EmptyState } from '../components/common/EmptyState';
import { apiClient } from '../api/client';
import {
  AssessmentRecord,
  DEFAULT_WEIGHTS,
  getStoredWeights,
  getLatestModuleScores,
} from '../lib/riskEngine';
import { useToast } from '../context/ToastContext';
import {
  ResponsiveContainer,
  LineChart,
  Line,
  XAxis,
  YAxis,
  Tooltip,
  CartesianGrid,
  ReferenceLine,
} from 'recharts';
import {
  ShieldAlert,
  KeyRound,
  GlobeLock,
  MailWarning,
  ClipboardCheck,
  TrendingUp,
  Cpu,
  ArrowRight,
  Sliders,
  CheckCircle2,
  RefreshCw,
  AlertTriangle,
} from 'lucide-react';

export const Dashboard: React.FC = () => {
  const navigate = useNavigate();
  const { showToast } = useToast();

  const [history, setHistory] = useState<AssessmentRecord[]>([]);
  const [latestAssessment, setLatestAssessment] = useState<AssessmentRecord | null>(null);
  const [isLoading, setIsLoading] = useState(true);

  const loadDashboardData = async () => {
    setIsLoading(true);
    try {
      const records = await apiClient.risk.getHistory();
      setHistory(records);
      if (records.length > 0) {
        setLatestAssessment(records[0]);
      }
    } catch (err) {
      console.error('Failed to load risk history', err);
    } finally {
      setIsLoading(false);
    }
  };

  useEffect(() => {
    loadDashboardData();
  }, []);

  const handleRunInitialAssessment = async () => {
    setIsLoading(true);
    try {
      const latestScores = getLatestModuleScores();
      const record = await apiClient.risk.assess(latestScores, getStoredWeights());
      setLatestAssessment(record);
      setHistory(prev => [record, ...prev]);
      showToast('Cybersecurity assessment computed successfully!', 'success');
    } catch (err: any) {
      console.error('Failed to run initial assessment', err);
      showToast(err?.message || 'Failed to run assessment against backend.', 'error');
    } finally {
      setIsLoading(false);
    }
  };

  // Prepare chart data chronologically
  const chartData = [...history]
    .reverse()
    .map((rec, idx) => ({
      name: `Asmt #${idx + 1}`,
      date: new Date(rec.timestamp).toLocaleDateString(undefined, { month: 'short', day: 'numeric' }),
      ruleScore: rec.compositeScore,
      mlScore: rec.mlRiskScore,
    }));

  const weights = latestAssessment?.weights || DEFAULT_WEIGHTS;

  return (
    <div className="space-y-8">
      {/* Top Banner / Welcome */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-extrabold tracking-tight text-slate-900 dark:text-slate-100">
            Security Assessment Center
          </h1>
          <p className="text-xs text-slate-500 dark:text-slate-400 mt-1">
            Real-time composite cybersecurity evaluation fusing client-side heuristics and machine learning models.
          </p>
        </div>

        <div className="flex items-center gap-2">
          <button
            onClick={loadDashboardData}
            disabled={isLoading}
            className="flex items-center gap-1.5 px-3 py-2 text-xs font-semibold rounded-lg border border-slate-200 dark:border-dark-border bg-white dark:bg-dark-surface hover:bg-slate-50 dark:hover:bg-dark-card transition-colors disabled:opacity-50"
            title="Refresh history"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${isLoading ? 'animate-spin text-cyan-500' : ''}`} />
            <span>Refresh</span>
          </button>
        </div>
      </div>

      {isLoading ? (
        <div className="space-y-6 animate-pulse">
          <div className="h-64 rounded-2xl bg-slate-200 dark:bg-dark-card/60" />
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
            <div className="h-40 rounded-xl bg-slate-200 dark:bg-dark-card/60" />
            <div className="h-40 rounded-xl bg-slate-200 dark:bg-dark-card/60" />
            <div className="h-40 rounded-xl bg-slate-200 dark:bg-dark-card/60" />
            <div className="h-40 rounded-xl bg-slate-200 dark:bg-dark-card/60" />
          </div>
        </div>
      ) : !latestAssessment ? (
        <EmptyState
          title="No Cybersecurity Assessment Recorded"
          description="Your security posture has not been evaluated yet. Run a baseline diagnostic across your passwords, URLs, emails, and practices to generate your composite score."
          actionText="Run Full Assessment Now"
          onAction={handleRunInitialAssessment}
        />
      ) : (
        <>
          {/* Primary Score Hero Card */}
          <div className="bg-white dark:bg-dark-surface border border-slate-200 dark:border-dark-border rounded-2xl p-6 sm:p-8 shadow-sm">
            <div className="grid grid-cols-1 lg:grid-cols-12 gap-8 items-center">
              {/* Score Gauge */}
              <div className="lg:col-span-5 flex flex-col items-center justify-center p-4">
                <ScoreGauge
                  score={latestAssessment.compositeScore}
                  size="xl"
                  label="Composite Security Score"
                  showRiskBadge={true}
                  sublabel={`Last evaluated: ${new Date(latestAssessment.timestamp).toLocaleString()}`}
                />
              </div>

              {/* Side-by-side Rule vs ML Risk Details */}
              <div className="lg:col-span-7 space-y-5 border-t lg:border-t-0 lg:border-l border-slate-200 dark:border-dark-border pt-6 lg:pt-0 lg:pl-8">
                <div>
                  <div className="flex items-center gap-2 mb-1">
                    <span className="text-xs uppercase font-bold tracking-wider text-slate-400">
                      Posture Classification
                    </span>
                    <RiskBadge level={latestAssessment.riskLevel} size="md" />
                  </div>
                  <h3 className="text-lg font-bold text-slate-900 dark:text-slate-100">
                    {latestAssessment.riskLevel === 'Low'
                      ? 'Optimal Cybersecurity Posture'
                      : latestAssessment.riskLevel === 'Moderate'
                      ? 'Adequate Defenses with Actionable Gaps'
                      : latestAssessment.riskLevel === 'High'
                      ? 'Elevated Threat Vulnerability'
                      : 'Critical Breach & Phishing Exposure'}
                  </h3>
                  <p className="text-xs text-slate-600 dark:text-slate-400 mt-1 leading-relaxed">
                    Composite score is calculated from weighted criteria across your passwords, links, emails, and security habits.
                  </p>
                </div>

                {/* Rule vs ML Comparison Cards */}
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 pt-2">
                  <div className="p-4 rounded-xl bg-slate-50 dark:bg-dark-card border border-slate-200 dark:border-dark-border">
                    <div className="flex items-center justify-between text-xs mb-1">
                      <span className="font-semibold text-slate-700 dark:text-slate-300">Rule-Based Score</span>
                      <span className="text-[10px] uppercase font-bold text-slate-400">Heuristic Engine</span>
                    </div>
                    <div className="text-2xl font-bold font-mono text-slate-900 dark:text-slate-100">
                      {latestAssessment.compositeScore}{' '}
                      <span className="text-xs text-slate-400 font-normal">/ 100</span>
                    </div>
                    <p className="text-[11px] text-slate-500 dark:text-slate-400 mt-1">
                      Direct weighted sum of verified security indicators.
                    </p>
                  </div>

                  <div className="p-4 rounded-xl bg-cyan-500/5 border border-cyan-500/20">
                    <div className="flex items-center justify-between text-xs mb-1">
                      <span className="font-semibold text-cyan-600 dark:text-cyan-400 flex items-center gap-1.5">
                        <Cpu className="w-3.5 h-3.5" />
                        ML Predicted Score
                      </span>
                      <span className="text-[10px] uppercase font-bold text-cyan-500">Ensemble v2.4</span>
                    </div>
                    <div className="text-2xl font-bold font-mono text-cyan-600 dark:text-cyan-400">
                      {latestAssessment.mlRiskScore}{' '}
                      <span className="text-xs text-slate-400 font-normal">/ 100</span>
                    </div>
                    <p className="text-[11px] text-slate-500 dark:text-slate-400 mt-1">
                      Accounts for non-linear compounding risk correlation across vectors.
                    </p>
                  </div>
                </div>
              </div>
            </div>
          </div>

          {/* Module Result Cards */}
          <div>
            <h2 className="text-sm font-bold uppercase tracking-wider text-slate-500 dark:text-slate-400 mb-4">
              Vector Breakdown & Individual Modules
            </h2>
            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
              <ModuleCard
                id="password"
                title="Password Analyzer"
                description="Entropy, dictionary matching, character pool, and offline cracking resistance."
                icon={<KeyRound className="w-5 h-5" />}
                score={latestAssessment.moduleScores.password}
                weightPercent={Math.round(weights.password * 100)}
                route="/analyzer/password"
              />

              <ModuleCard
                id="url"
                title="URL / Phishing"
                description="Levenshtein typosquatting, host IP check, subdomain nesting, and DGA entropy."
                icon={<GlobeLock className="w-5 h-5" />}
                score={latestAssessment.moduleScores.url}
                weightPercent={Math.round(weights.url * 100)}
                route="/analyzer/url"
              />

              <ModuleCard
                id="email"
                title="Email Threat Scanner"
                description="Multi-pattern detection for social engineering urgency, extortion, and credentials."
                icon={<MailWarning className="w-5 h-5" />}
                score={latestAssessment.moduleScores.email}
                weightPercent={Math.round(weights.email * 100)}
                route="/analyzer/email"
              />

              <ModuleCard
                id="practices"
                title="Security Practices"
                description="MFA coverage, password manager usage, backups, device encryption, and patch hygiene."
                icon={<ClipboardCheck className="w-5 h-5" />}
                score={latestAssessment.moduleScores.practices}
                weightPercent={Math.round(weights.practices * 100)}
                route="/practices"
              />
            </div>
          </div>

          {/* Two-Column Section: Prioritized Recommendations & Score Over Time Chart */}
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
            {/* Recommendations List */}
            <div className="lg:col-span-7 bg-white dark:bg-dark-surface border border-slate-200 dark:border-dark-border rounded-xl p-5 shadow-sm flex flex-col justify-between">
              <div>
                <div className="flex items-center justify-between mb-4">
                  <div className="flex items-center gap-2">
                    <ShieldAlert className="w-4 h-4 text-cyan-500" />
                    <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                      Prioritized Security Recommendations
                    </h3>
                  </div>
                  <span className="text-xs font-semibold text-slate-500 dark:text-slate-400">
                    Highest Impact First
                  </span>
                </div>

                {latestAssessment.recommendations.length > 0 ? (
                  <div className="space-y-3">
                    {latestAssessment.recommendations.map(rec => (
                      <div
                        key={rec.id}
                        className="p-4 rounded-xl border border-slate-200 dark:border-dark-border bg-slate-50/50 dark:bg-dark-card/50 flex flex-col sm:flex-row sm:items-center justify-between gap-3 hover:border-slate-300 dark:hover:border-slate-700 transition-colors"
                      >
                        <div className="space-y-1">
                          <div className="flex items-center gap-2 flex-wrap">
                            <span className="text-xs font-bold text-slate-900 dark:text-slate-100">
                              {rec.title}
                            </span>
                            <span
                              className={`text-[10px] uppercase font-bold tracking-wider px-2 py-0.5 rounded-full border ${
                                rec.severity === 'Critical'
                                  ? 'bg-rose-500/10 text-rose-500 border-rose-500/30'
                                  : rec.severity === 'High'
                                  ? 'bg-orange-500/10 text-orange-500 border-orange-500/30'
                                  : 'bg-amber-500/10 text-amber-500 border-amber-500/30'
                              }`}
                            >
                              {rec.severity}
                            </span>
                            <span className="text-[11px] text-emerald-600 dark:text-emerald-400 font-mono font-medium">
                              +{rec.impactPoints} pts potential gain
                            </span>
                          </div>
                          <p className="text-xs text-slate-600 dark:text-slate-400 leading-relaxed">
                            {rec.description}
                          </p>
                        </div>

                        <Link
                          to={rec.actionRoute}
                          className="shrink-0 inline-flex items-center justify-center gap-1.5 px-3 py-1.5 text-xs font-semibold rounded-lg bg-cyan-500 hover:bg-cyan-600 text-white shadow-xs transition-colors"
                        >
                          <span>{rec.actionLabel}</span>
                          <ArrowRight className="w-3.5 h-3.5" />
                        </Link>
                      </div>
                    ))}
                  </div>
                ) : (
                  <div className="flex items-center gap-3 p-4 rounded-xl bg-emerald-500/10 border border-emerald-500/20 text-emerald-400">
                    <CheckCircle2 className="w-5 h-5 shrink-0" />
                    <p className="text-xs font-medium">
                      Outstanding! All vectors meet or exceed recommended cybersecurity thresholds.
                    </p>
                  </div>
                )}
              </div>
            </div>

            {/* Score Over Time Chart */}
            <div className="lg:col-span-5 bg-white dark:bg-dark-surface border border-slate-200 dark:border-dark-border rounded-xl p-5 shadow-sm flex flex-col justify-between">
              <div>
                <div className="flex items-center justify-between mb-4">
                  <div className="flex items-center gap-2">
                    <TrendingUp className="w-4 h-4 text-cyan-500" />
                    <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                      Score Over Time Trend
                    </h3>
                  </div>
                  <Link
                    to="/history"
                    className="text-xs font-medium text-cyan-600 dark:text-cyan-400 hover:underline"
                  >
                    View History
                  </Link>
                </div>

                <div className="h-56 w-full pt-2">
                  <ResponsiveContainer width="100%" height="100%">
                    <LineChart data={chartData} margin={{ top: 10, right: 10, left: -20, bottom: 0 }}>
                      <CartesianGrid strokeDasharray="3 3" stroke="#334155" opacity={0.3} />
                      <XAxis
                        dataKey="name"
                        tick={{ fontSize: 10, fill: '#94a3b8' }}
                        axisLine={false}
                        tickLine={false}
                      />
                      <YAxis
                        domain={[0, 100]}
                        tick={{ fontSize: 10, fill: '#94a3b8' }}
                        axisLine={false}
                        tickLine={false}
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
                      <ReferenceLine y={80} stroke="#10b981" strokeDasharray="3 3" opacity={0.6} />
                      <ReferenceLine y={60} stroke="#f59e0b" strokeDasharray="3 3" opacity={0.6} />
                      <ReferenceLine y={40} stroke="#f43f5e" strokeDasharray="3 3" opacity={0.6} />
                      <Line
                        type="monotone"
                        dataKey="ruleScore"
                        name="Rule-Based"
                        stroke="#06b6d4"
                        strokeWidth={2.5}
                        dot={{ r: 3, fill: '#06b6d4' }}
                      />
                      <Line
                        type="monotone"
                        dataKey="mlScore"
                        name="ML-Predicted"
                        stroke="#10b981"
                        strokeWidth={2}
                        strokeDasharray="4 4"
                        dot={{ r: 3, fill: '#10b981' }}
                      />
                    </LineChart>
                  </ResponsiveContainer>
                </div>

                <div className="flex items-center justify-center gap-4 text-[11px] text-slate-500 dark:text-slate-400 mt-2">
                  <span className="flex items-center gap-1.5">
                    <span className="w-2.5 h-0.5 bg-cyan-500 rounded" /> Rule Score
                  </span>
                  <span className="flex items-center gap-1.5">
                    <span className="w-2.5 h-0.5 border-b border-dashed border-emerald-500" /> ML Score
                  </span>
                </div>
              </div>
            </div>
          </div>
        </>
      )}
    </div>
  );
};
