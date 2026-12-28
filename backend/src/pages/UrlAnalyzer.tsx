import React, { useState, useEffect } from 'react';
import { analyzeUrlString, UrlAnalysisResult } from '../lib/urlHeuristics';
import { saveLatestModuleScore } from '../lib/riskEngine';
import { ScoreGauge } from '../components/common/ScoreGauge';
import { IndicatorList } from '../components/common/IndicatorList';
import { apiClient } from '../api/client';
import { useToast } from '../context/ToastContext';
import {
  GlobeLock,
  Search,
  ShieldCheck,
  ShieldAlert,
  AlertTriangle,
  Info,
  CheckCircle2,
  ExternalLink,
  Cpu,
  RefreshCw,
} from 'lucide-react';

export const UrlAnalyzer: React.FC = () => {
  const { showToast } = useToast();
  const [urlInput, setUrlInput] = useState('https://paypa1-security-verification.com/login.php?session=9821');
  const [analysis, setAnalysis] = useState<UrlAnalysisResult | null>(null);
  const [mlData, setMlData] = useState<any>(null);
  const [isLoading, setIsLoading] = useState(false);

  const sampleUrls = [
    { label: 'Typosquatting Attack', url: 'https://paypa1-security-verification.com/login.php?session=9821' },
    { label: 'Raw IP Host Phish', url: 'http://192.168.1.105/auth/verify-account?token=x89b' },
    { label: 'Excessive Subdomains', url: 'http://login.chase.com.account-update.secure-portal.cc/signin' },
    { label: 'High Entropy DGA', url: 'https://xj99k2lmm0184zq.xyz/payload.bin' },
    { label: 'Legitimate Domain', url: 'https://github.com/torvalds/linux' },
  ];

  const runAnalysis = async (candidate: string) => {
    if (!candidate.trim()) {
      setAnalysis(null);
      setMlData(null);
      return;
    }

    setIsLoading(true);
    // Immediate local preview while backend responds
    const localResult = analyzeUrlString(candidate);
    setAnalysis(localResult);
    saveLatestModuleScore('url', localResult.securityScore);

    try {
      const res: any = await apiClient.analyze.url(candidate);
      if (res && typeof res.securityScore === 'number') {
        setAnalysis(res as UrlAnalysisResult);
        saveLatestModuleScore('url', res.securityScore);
      }
      setMlData(res?.mlPrediction || null);
    } catch (err: any) {
      console.error('Failed to analyze URL with backend', err);
      if (!apiClient.isMock) {
        showToast(err?.message || 'Backend URL analysis unavailable; showing local heuristics.', 'warning');
      }
    } finally {
      setIsLoading(false);
    }
  };

  useEffect(() => {
    runAnalysis(urlInput);
  }, []);

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    runAnalysis(urlInput);
  };

  const loadSample = (sample: string) => {
    setUrlInput(sample);
    runAnalysis(sample);
    showToast('Loaded sample scenario for analysis.', 'info');
  };

  return (
    <div className="space-y-6">
      {/* Page Header */}
      <div>
        <div className="flex items-center gap-2.5 mb-1">
          <div className="p-2 rounded-lg bg-cyan-500/10 text-cyan-500 border border-cyan-500/20">
            <GlobeLock className="w-5 h-5" />
          </div>
          <h1 className="text-xl font-bold tracking-tight text-slate-900 dark:text-slate-100">
            URL & Phishing Inspector
          </h1>
        </div>
        <p className="text-xs text-slate-500 dark:text-slate-400">
          Analyzes links purely as strings in memory without resolving DNS or fetching external web content.
        </p>
      </div>

      {/* URL Input Form */}
      <div className="bg-white dark:bg-dark-surface border border-slate-200 dark:border-dark-border rounded-xl p-5 shadow-sm">
        <form onSubmit={handleSubmit} className="space-y-3">
          <label className="block text-xs font-semibold text-slate-700 dark:text-slate-300">
            Enter URL or Domain String
          </label>
          <div className="flex flex-col sm:flex-row gap-2">
            <div className="relative flex-1">
              <Search className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
              <input
                type="text"
                value={urlInput}
                onChange={e => setUrlInput(e.target.value)}
                placeholder="https://example.com/login"
                className="w-full pl-9 pr-3 py-2.5 text-xs font-mono rounded-lg border border-slate-200 dark:border-dark-border bg-slate-50 dark:bg-dark-bg focus:outline-none focus:ring-2 focus:ring-cyan-500 text-slate-900 dark:text-slate-100"
              />
            </div>
            <button
              type="submit"
              disabled={isLoading}
              className="flex items-center justify-center gap-1.5 px-5 py-2.5 rounded-lg bg-cyan-500 hover:bg-cyan-600 text-white font-semibold text-xs shadow-sm transition-colors disabled:opacity-50"
            >
              {isLoading ? (
                <RefreshCw className="w-3.5 h-3.5 animate-spin" />
              ) : (
                <Search className="w-3.5 h-3.5" />
              )}
              <span>Analyze URL</span>
            </button>
          </div>

          {/* Quick preset chips */}
          <div className="flex items-center gap-2 pt-2 flex-wrap text-xs">
            <span className="text-[11px] font-semibold text-slate-400">Test Scenarios:</span>
            {sampleUrls.map((s, idx) => (
              <button
                key={idx}
                type="button"
                onClick={() => loadSample(s.url)}
                className="px-2.5 py-1 rounded-md text-[11px] font-medium bg-slate-100 dark:bg-dark-card border border-slate-200 dark:border-dark-border hover:border-cyan-500/40 text-slate-700 dark:text-slate-300 transition-colors"
              >
                {s.label}
              </button>
            ))}
          </div>
        </form>
      </div>

      {analysis && (
        <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
          {/* Probability & Verdict Card */}
          <div className="bg-white dark:bg-dark-surface border border-slate-200 dark:border-dark-border rounded-xl p-6 shadow-sm flex flex-col justify-between">
            <div>
              <div className="flex items-center justify-between mb-4">
                <span className="text-xs font-semibold text-slate-700 dark:text-slate-300">
                  Phishing Threat Gauge
                </span>
                <span
                  className={`text-[11px] uppercase font-bold tracking-wider px-2.5 py-0.5 rounded-full border ${
                    analysis.verdict === 'Safe'
                      ? 'bg-emerald-500/10 text-emerald-400 border-emerald-500/30'
                      : analysis.verdict === 'Suspicious'
                      ? 'bg-amber-500/10 text-amber-400 border-amber-500/30'
                      : 'bg-rose-500/10 text-rose-400 border-rose-500/30'
                  }`}
                >
                  {analysis.verdict}
                </span>
              </div>

              <div className="py-2">
                <ScoreGauge
                  score={Math.round((1 - analysis.phishingProbability) * 100)}
                  size="lg"
                  label={`Safety Score: ${Math.round((1 - analysis.phishingProbability) * 100)}/100`}
                  sublabel={`Estimated Phishing Probability: ${(analysis.phishingProbability * 100).toFixed(0)}%`}
                />
              </div>

              {/* Typosquatting alert banner */}
              {analysis.typosquatMatch.isTyposquat && (
                <div className="mt-4 p-3 rounded-lg bg-rose-500/10 border border-rose-500/30 text-rose-500 text-xs">
                  <div className="flex items-center gap-1.5 font-bold mb-1">
                    <AlertTriangle className="w-4 h-4 shrink-0" />
                    <span>Typosquatting Detected!</span>
                  </div>
                  <p className="text-[11px] text-slate-600 dark:text-slate-300">
                    Domain closely mimics <strong>{analysis.typosquatMatch.matchedTarget}</strong> with edit distance {analysis.typosquatMatch.minDistance}.
                  </p>
                </div>
              )}
            </div>

            {/* ML Confidence Details */}
            {mlData && (
              <div className="mt-6 pt-4 border-t border-slate-200 dark:border-dark-border text-xs">
                <div className="flex items-center justify-between text-slate-500 dark:text-slate-400 mb-2">
                  <span className="flex items-center gap-1.5">
                    <Cpu className="w-3.5 h-3.5 text-cyan-500" />
                    ML Classifier:
                  </span>
                  <span className="font-semibold text-slate-800 dark:text-slate-200">
                    {mlData.modelName}
                  </span>
                </div>
                <div className="flex items-center justify-between text-slate-500 dark:text-slate-400">
                  <span>Model Confidence:</span>
                  <span className="font-mono font-bold text-cyan-600 dark:text-cyan-400">
                    {(mlData.confidence * 100).toFixed(0)}%
                  </span>
                </div>
              </div>
            )}
          </div>

          {/* Lexical & Heuristics Breakdown */}
          <div className="lg:col-span-2 space-y-6">
            <div className="bg-white dark:bg-dark-surface border border-slate-200 dark:border-dark-border rounded-xl p-5 shadow-sm">
              <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100 mb-4">
                Structural Lexical Properties
              </h3>

              <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 text-center mb-6">
                <div className="p-3 rounded-lg bg-slate-50 dark:bg-dark-card border border-slate-200 dark:border-dark-border">
                  <span className="text-[10px] uppercase font-bold text-slate-400 block">Protocol</span>
                  <span className={`text-xs font-bold font-mono ${analysis.isHttps ? 'text-emerald-500' : 'text-amber-500'}`}>
                    {analysis.protocol.toUpperCase()}
                  </span>
                </div>

                <div className="p-3 rounded-lg bg-slate-50 dark:bg-dark-card border border-slate-200 dark:border-dark-border">
                  <span className="text-[10px] uppercase font-bold text-slate-400 block">IP Literal</span>
                  <span className={`text-xs font-bold font-mono ${analysis.isIpAddress ? 'text-rose-500' : 'text-emerald-500'}`}>
                    {analysis.isIpAddress ? 'YES (Suspicious)' : 'NO (Domain)'}
                  </span>
                </div>

                <div className="p-3 rounded-lg bg-slate-50 dark:bg-dark-card border border-slate-200 dark:border-dark-border">
                  <span className="text-[10px] uppercase font-bold text-slate-400 block">Subdomain Depth</span>
                  <span className={`text-xs font-bold font-mono ${analysis.subdomainDepth > 2 ? 'text-orange-500' : 'text-slate-700 dark:text-slate-300'}`}>
                    {analysis.subdomainDepth} levels
                  </span>
                </div>

                <div className="p-3 rounded-lg bg-slate-50 dark:bg-dark-card border border-slate-200 dark:border-dark-border">
                  <span className="text-[10px] uppercase font-bold text-slate-400 block">Domain Entropy</span>
                  <span className={`text-xs font-bold font-mono ${analysis.domainEntropy > 3.7 ? 'text-orange-500' : 'text-emerald-500'}`}>
                    {analysis.domainEntropy} bits/c
                  </span>
                </div>
              </div>

              {/* Triggered Indicators List */}
              <h4 className="text-xs font-semibold text-slate-800 dark:text-slate-200 mb-2.5">
                Triggered Heuristic Indicators ({analysis.indicators.length})
              </h4>
              <IndicatorList
                indicators={analysis.indicators}
                emptyMessage="No malicious or deceptive indicators detected. URL matches standard legitimate patterns."
              />
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
