import React, { useState, useEffect } from 'react';
import { scanEmailContent, EmailScanResult, ThreatCategory } from '../lib/keywordScan';
import { saveLatestModuleScore } from '../lib/riskEngine';
import { ScoreGauge } from '../components/common/ScoreGauge';
import { apiClient } from '../api/client';
import { useToast } from '../context/ToastContext';
import {
  MailWarning,
  ShieldCheck,
  AlertOctagon,
  Clock,
  KeyRound,
  DollarSign,
  AlertTriangle,
  FileText,
  Cpu,
  RefreshCw,
} from 'lucide-react';

const SAMPLE_EMAILS = [
  {
    name: 'Executive Wire Transfer Fraud',
    text: `Subject: URGENT: Complete offshore wire transfer immediately

Alex,
I am currently boarding a flight with limited reception. I need you to process an overdue payment of $42,500 via wire transfer immediately. 

This must be finalized within 24 hours to prevent immediate contract termination and legal action against our entity. Treat this with strict confidentiality. Direct deposit details are in the invoice attached. Act now.

Best regards,
CEO Office`,
  },
  {
    name: 'Credential Harvesting Alert',
    text: `From: Security Operations <security-notice@verify-auth-portal.com>
Subject: Critical security alert: Unauthorized access detected

We detected unauthorized access to your account from a new IP address in St. Petersburg. Your account will be terminated unless you confirm your identity.

Please click here to log in and verify your password right now. If you fail to reset credentials, penalties apply and your access will be suspended today. Fill out this form immediately.`,
  },
  {
    name: 'Legitimate Company Newsletter',
    text: `Subject: Engineering Weekly Update #142

Hello Team,
We deployed sprint 24 yesterday morning with minimal downtime. All microservices are operating with optimal latency. The team retrospective is scheduled for Thursday at 2:00 PM in Conference Room B.

Please submit your code reviews by end of day Wednesday. Have a productive week!`,
  },
];

export const EmailAnalyzer: React.FC = () => {
  const { showToast } = useToast();
  const [emailText, setEmailText] = useState(SAMPLE_EMAILS[0].text);
  const [scanResult, setScanResult] = useState<EmailScanResult | null>(null);
  const [mlData, setMlData] = useState<any>(null);
  const [isLoading, setIsLoading] = useState(false);
  const charLimit = 8000;

  const runScan = async (text: string) => {
    // Immediate local scan preview
    const localResult = scanEmailContent(text);
    setScanResult(localResult);
    saveLatestModuleScore('email', localResult.riskScore);

    if (!text.trim()) {
      setMlData(null);
      return;
    }

    setIsLoading(true);
    try {
      const res: any = await apiClient.analyze.email(text);
      if (res && typeof res.riskScore === 'number') {
        setScanResult({
          totalMatches: res.totalMatches ?? localResult.totalMatches,
          riskScore: res.riskScore,
          phishingProbability: res.phishingProbability ?? localResult.phishingProbability,
          categoryCounts: res.categoryCounts ?? localResult.categoryCounts,
          matches: res.matches ?? localResult.matches,
          segments: res.segments ?? localResult.segments,
          findings: res.findings ?? localResult.findings,
        });
        saveLatestModuleScore('email', res.riskScore);
      }
      setMlData(res?.mlClassification || null);
    } catch (err: any) {
      console.error('Failed to get ML email classification', err);
      if (!apiClient.isMock) {
        showToast(err?.message || 'Backend email analysis unavailable; showing local scan.', 'warning');
      }
    } finally {
      setIsLoading(false);
    }
  };

  useEffect(() => {
    const timer = setTimeout(() => {
      runScan(emailText);
    }, 300);
    return () => clearTimeout(timer);
  }, [emailText]);

  const handleTextChange = (val: string) => {
    if (val.length <= charLimit) {
      setEmailText(val);
    }
  };

  const getCategoryBadgeClass = (category: ThreatCategory) => {
    switch (category) {
      case 'credential':
        return 'bg-rose-500/20 text-rose-300 border-rose-500/40';
      case 'threat':
        return 'bg-red-500/20 text-red-300 border-red-500/40';
      case 'urgency':
        return 'bg-amber-500/20 text-amber-300 border-amber-500/40';
      case 'financial':
        return 'bg-cyan-500/20 text-cyan-300 border-cyan-500/40';
    }
  };

  return (
    <div className="space-y-6">
      {/* Header */}
      <div>
        <div className="flex items-center gap-2.5 mb-1">
          <div className="p-2 rounded-lg bg-cyan-500/10 text-cyan-500 border border-cyan-500/20">
            <MailWarning className="w-5 h-5" />
          </div>
          <h1 className="text-xl font-bold tracking-tight text-slate-900 dark:text-slate-100">
            Email Phishing & Social Engineering Analyzer
          </h1>
        </div>
        <p className="text-xs text-slate-500 dark:text-slate-400">
          Client-side multi-pattern text scanner for psychological triggers: Urgency, Coercion, Credential Harvesting, and Financial Wire Pressure.
        </p>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* Left Column: Textarea & Safe Highlighting View */}
        <div className="lg:col-span-2 space-y-6">
          <div className="bg-white dark:bg-dark-surface border border-slate-200 dark:border-dark-border rounded-xl p-5 shadow-sm">
            <div className="flex items-center justify-between mb-2">
              <label className="text-xs font-semibold text-slate-700 dark:text-slate-300">
                Pasted Email Content
              </label>
              <span className="text-[11px] font-mono text-slate-400">
                {emailText.length} / {charLimit} characters
              </span>
            </div>

            <textarea
              rows={7}
              value={emailText}
              onChange={e => handleTextChange(e.target.value)}
              placeholder="Paste suspicious email text, headers, or communication here..."
              className="w-full p-3.5 text-xs font-mono rounded-lg border border-slate-200 dark:border-dark-border bg-slate-50 dark:bg-dark-bg focus:outline-none focus:ring-2 focus:ring-cyan-500 text-slate-900 dark:text-slate-100 leading-relaxed resize-y"
            />

            {/* Preloaded Scenarios */}
            <div className="flex items-center gap-2 pt-3 flex-wrap text-xs">
              <span className="text-[11px] font-semibold text-slate-400">Sample Templates:</span>
              {SAMPLE_EMAILS.map((s, idx) => (
                <button
                  key={idx}
                  type="button"
                  onClick={() => {
                    setEmailText(s.text);
                    runScan(s.text);
                    showToast(`Loaded "${s.name}"`, 'info');
                  }}
                  className="px-2.5 py-1 rounded-md text-[11px] font-medium bg-slate-100 dark:bg-dark-card border border-slate-200 dark:border-dark-border hover:border-cyan-500/40 text-slate-700 dark:text-slate-300 transition-colors"
                >
                  {s.name}
                </button>
              ))}
            </div>
          </div>

          {/* Safe Inline Highlighted View */}
          <div className="bg-white dark:bg-dark-surface border border-slate-200 dark:border-dark-border rounded-xl p-5 shadow-sm">
            <div className="flex items-center justify-between mb-3">
              <div className="flex items-center gap-2">
                <FileText className="w-4 h-4 text-cyan-500" />
                <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                  Phishing Trigger Mapping (Safe Inline Highlighting)
                </h3>
              </div>
              <span className="text-[10px] text-emerald-600 dark:text-emerald-400 flex items-center gap-1 font-medium">
                <ShieldCheck className="w-3.5 h-3.5" />
                XSS-Protected Native AST
              </span>
            </div>

            {/* Color Legend */}
            <div className="flex items-center gap-3 text-[11px] flex-wrap mb-4 p-2.5 rounded-lg bg-slate-50 dark:bg-dark-card border border-slate-200 dark:border-dark-border">
              <span className="font-semibold text-slate-400">Legend:</span>
              <span className="flex items-center gap-1 text-amber-500">
                <span className="w-2.5 h-2.5 rounded-full bg-amber-500" /> Urgency
              </span>
              <span className="flex items-center gap-1 text-red-500">
                <span className="w-2.5 h-2.5 rounded-full bg-red-500" /> Threat / Coercion
              </span>
              <span className="flex items-center gap-1 text-rose-500">
                <span className="w-2.5 h-2.5 rounded-full bg-rose-500" /> Credential Harvesting
              </span>
              <span className="flex items-center gap-1 text-cyan-500">
                <span className="w-2.5 h-2.5 rounded-full bg-cyan-500" /> Financial Pressure
              </span>
            </div>

            {/* Content segmented safely without dangerouslySetInnerHTML */}
            <div className="p-4 rounded-xl border border-slate-200 dark:border-dark-border bg-slate-50/70 dark:bg-dark-bg/80 text-xs font-mono leading-relaxed whitespace-pre-wrap select-text">
              {scanResult?.segments.map((seg, idx) => {
                if (!seg.isMatch || !seg.match) {
                  return <span key={idx}>{seg.text}</span>;
                }

                const cat = seg.match.category;
                const badgeStyle = getCategoryBadgeClass(cat);

                return (
                  <mark
                    key={idx}
                    className={`inline-block px-1.5 py-0.5 my-0.5 rounded border font-semibold ${badgeStyle}`}
                    title={`${seg.match.category.toUpperCase()} TRIGGER: ${seg.match.explanation}`}
                  >
                    {seg.text}
                  </mark>
                );
              })}
            </div>
          </div>
        </div>

        {/* Right Column: Score Gauge & Findings Breakdown */}
        <div className="space-y-6">
          {scanResult && (
            <div className="bg-white dark:bg-dark-surface border border-slate-200 dark:border-dark-border rounded-xl p-5 shadow-sm">
              <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100 mb-3 text-center">
                Phishing Probability Verdict
              </h3>

              <div className="py-2">
                <ScoreGauge
                  score={scanResult.riskScore}
                  size="lg"
                  label={`Security Score: ${scanResult.riskScore}/100`}
                  sublabel={`Phishing Probability: ${(scanResult.phishingProbability * 100).toFixed(0)}%`}
                />
              </div>

              {/* Categorical Counts */}
              <div className="grid grid-cols-2 gap-2 mt-4 text-xs">
                <div className="p-2.5 rounded-lg bg-amber-500/10 border border-amber-500/20 text-center">
                  <span className="text-[10px] uppercase font-bold text-amber-500 block">Urgency</span>
                  <span className="font-mono font-bold text-slate-800 dark:text-slate-100 text-sm">
                    {scanResult.categoryCounts.urgency} flags
                  </span>
                </div>
                <div className="p-2.5 rounded-lg bg-red-500/10 border border-red-500/20 text-center">
                  <span className="text-[10px] uppercase font-bold text-red-500 block">Threats</span>
                  <span className="font-mono font-bold text-slate-800 dark:text-slate-100 text-sm">
                    {scanResult.categoryCounts.threat} flags
                  </span>
                </div>
                <div className="p-2.5 rounded-lg bg-rose-500/10 border border-rose-500/20 text-center">
                  <span className="text-[10px] uppercase font-bold text-rose-500 block">Credentials</span>
                  <span className="font-mono font-bold text-slate-800 dark:text-slate-100 text-sm">
                    {scanResult.categoryCounts.credential} flags
                  </span>
                </div>
                <div className="p-2.5 rounded-lg bg-cyan-500/10 border border-cyan-500/20 text-center">
                  <span className="text-[10px] uppercase font-bold text-cyan-500 block">Financial</span>
                  <span className="font-mono font-bold text-slate-800 dark:text-slate-100 text-sm">
                    {scanResult.categoryCounts.financial} flags
                  </span>
                </div>
              </div>

              {/* ML DistilBERT Classifier Details */}
              {mlData && (
                <div className="mt-5 pt-4 border-t border-slate-200 dark:border-dark-border text-xs space-y-2">
                  <div className="flex items-center justify-between text-slate-500 dark:text-slate-400">
                    <span className="flex items-center gap-1.5">
                      <Cpu className="w-3.5 h-3.5 text-cyan-500" />
                      NLP Classifier:
                    </span>
                    <span className="font-semibold text-slate-800 dark:text-slate-200">
                      {mlData.modelName}
                    </span>
                  </div>
                  <div className="flex items-center justify-between text-slate-500 dark:text-slate-400">
                    <span>Inference Confidence:</span>
                    <span className="font-mono font-bold text-cyan-600 dark:text-cyan-400">
                      {(mlData.confidence * 100).toFixed(0)}%
                    </span>
                  </div>
                </div>
              )}
            </div>
          )}

          {/* Actionable Findings Card */}
          <div className="bg-white dark:bg-dark-surface border border-slate-200 dark:border-dark-border rounded-xl p-5 shadow-sm">
            <h4 className="text-xs font-semibold text-slate-800 dark:text-slate-200 uppercase tracking-wider mb-3">
              Actionable Defense Recommendations
            </h4>

            {scanResult && scanResult.findings.length > 0 ? (
              <div className="space-y-3">
                {scanResult.findings.map((f, idx) => (
                  <div
                    key={idx}
                    className="p-3 rounded-lg border border-slate-200 dark:border-dark-border bg-slate-50/50 dark:bg-dark-card text-xs space-y-1"
                  >
                    <div className="flex items-center justify-between font-semibold">
                      <span className="capitalize text-slate-900 dark:text-slate-100">{f.category} Flag</span>
                      <span className="text-[10px] uppercase font-bold text-rose-500">{f.severity}</span>
                    </div>
                    <p className="text-[11px] text-slate-600 dark:text-slate-400 leading-relaxed">
                      {f.advice}
                    </p>
                  </div>
                ))}
              </div>
            ) : (
              <p className="text-xs text-slate-400">
                No high-risk social engineering triggers detected in current text.
              </p>
            )}
          </div>
        </div>
      </div>
    </div>
  );
};
