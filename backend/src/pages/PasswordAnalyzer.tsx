import React, { useState, useEffect, useMemo } from 'react';
import {
  calculatePasswordEntropy,
  detectPatterns,
  isCommonPassword,
  estimateCrackTime,
  getCharacterPoolSize,
} from '../lib/entropy';
import { generateSecurePassword, PasswordGenOptions } from '../lib/passwordGen';
import { saveLatestModuleScore } from '../lib/riskEngine';
import { apiClient } from '../api/client';
import { useToast } from '../context/ToastContext';
import {
  KeyRound,
  Eye,
  EyeOff,
  Copy,
  Check,
  RefreshCw,
  Cpu,
  Clock,
  ShieldCheck,
  ShieldAlert,
  AlertTriangle,
  Info,
  CheckCircle2,
  XCircle,
} from 'lucide-react';

export const PasswordAnalyzer: React.FC = () => {
  const { showToast } = useToast();
  const [password, setPassword] = useState('P@ssw0rd!Secure2026#');
  const [showPassword, setShowPassword] = useState(false);
  const [copied, setCopied] = useState(false);

  // Generator Options
  const [genLength, setGenLength] = useState(18);
  const [useUpper, setUseUpper] = useState(true);
  const [useLower, setUseLower] = useState(true);
  const [useDigits, setUseDigits] = useState(true);
  const [useSymbols, setUseSymbols] = useState(true);
  const [avoidAmbiguous, setAvoidAmbiguous] = useState(true);

  // ML verdict state
  const [mlVerdict, setMlVerdict] = useState<any>(null);
  const [isMlLoading, setIsMlLoading] = useState(false);

  // Real-time pure client-side metrics calculation
  const metrics = useMemo(() => {
    const entropyData = calculatePasswordEntropy(password);
    const patterns = detectPatterns(password);
    const isCommon = isCommonPassword(password);
    const pool = getCharacterPoolSize(password);
    const crackTime = estimateCrackTime(entropyData.bitStrength);

    return {
      ...entropyData,
      patterns,
      isCommon,
      pool,
      crackTime,
      length: password.length,
      counts: {
        upper: (password.match(/[A-Z]/g) || []).length,
        lower: (password.match(/[a-z]/g) || []).length,
        digits: (password.match(/[0-9]/g) || []).length,
        symbols: (password.match(/[^a-zA-Z0-9]/g) || []).length,
      },
    };
  }, [password]);

  // Fetch ML verdict debounced (zero-knowledge: sends features only, NEVER the raw password)
  useEffect(() => {
    let active = true;
    const timer = setTimeout(async () => {
      if (!password) {
        setMlVerdict(null);
        return;
      }
      saveLatestModuleScore('password', metrics.score);
      setIsMlLoading(true);
      try {
        const res: any = await apiClient.analyze.password({
          length: metrics.length,
          upper: metrics.counts.upper,
          lower: metrics.counts.lower,
          digits: metrics.counts.digits,
          symbols: metrics.counts.symbols,
          entropy: metrics.shannonEntropy,
          hasRepeats: metrics.patterns.hasRepeated,
          hasSequences: metrics.patterns.hasSequential,
          isCommon: metrics.isCommon,
        });
        if (active) setMlVerdict(res.mlVerdict);
      } catch (err) {
        console.error('Failed to get ML password verdict', err);
      } finally {
        if (active) setIsMlLoading(false);
      }
    }, 400);

    return () => {
      active = false;
      clearTimeout(timer);
    };
  }, [password, metrics]);

  const handleGenerate = () => {
    const options: PasswordGenOptions = {
      length: genLength,
      useUpper,
      useLower,
      useDigits,
      useSymbols,
      avoidAmbiguous,
    };
    const generated = generateSecurePassword(options);
    setPassword(generated);
    showToast('High-entropy password generated via CSPRNG!', 'success');
  };

  const handleCopy = () => {
    if (!password) return;
    navigator.clipboard.writeText(password);
    setCopied(true);
    showToast('Password copied to clipboard safely.', 'info');
    setTimeout(() => setCopied(false), 2000);
  };

  // Criteria checklist items
  const criteria = [
    {
      label: 'Minimum 12 Characters (16+ recommended)',
      passed: metrics.length >= 12,
      detail: `Current length: ${metrics.length}`,
    },
    {
      label: 'Character Diversity (Upper, Lower, Digits, Symbols)',
      passed: metrics.pool.hasLower && metrics.pool.hasUpper && metrics.pool.hasDigit && metrics.pool.hasSymbol,
      detail: `Active pools: ${[
        metrics.pool.hasUpper && 'A-Z',
        metrics.pool.hasLower && 'a-z',
        metrics.pool.hasDigit && '0-9',
        metrics.pool.hasSymbol && 'Symbols',
      ].filter(Boolean).join(', ') || 'None'}`,
    },
    {
      label: 'No Sequential Sequences (e.g. 123, abc, qwerty)',
      passed: !metrics.patterns.hasSequential,
      detail: metrics.patterns.hasSequential ? 'Detected dictionary or keyboard sequence' : 'No sequential patterns found',
    },
    {
      label: 'No Repeated Identical Characters (3+ repeats)',
      passed: !metrics.patterns.hasRepeated,
      detail: metrics.patterns.hasRepeated ? 'Repeated identical characters detected' : 'Good entropy variance',
    },
    {
      label: 'Not in Compromised / Common Dictionary',
      passed: !metrics.isCommon,
      detail: metrics.isCommon ? 'Found in top compromised passwords list!' : 'No match in common weak databases',
    },
    {
      label: 'High Shannon Entropy (> 3.2 bits/char)',
      passed: metrics.shannonEntropy >= 3.2,
      detail: `${metrics.shannonEntropy} bits/character`,
    },
  ];

  const strengthColorMap = {
    Weak: 'bg-rose-500 text-rose-500',
    Medium: 'bg-amber-500 text-amber-500',
    Strong: 'bg-cyan-500 text-cyan-500',
    'Very Strong': 'bg-emerald-500 text-emerald-500',
  };

  return (
    <div className="space-y-6">
      {/* Header */}
      <div>
        <div className="flex items-center gap-2.5 mb-1">
          <div className="p-2 rounded-lg bg-cyan-500/10 text-cyan-500 border border-cyan-500/20">
            <KeyRound className="w-5 h-5" />
          </div>
          <h1 className="text-xl font-bold tracking-tight text-slate-900 dark:text-slate-100">
            Password Analyzer & Generator
          </h1>
        </div>
        <p className="text-xs text-slate-500 dark:text-slate-400">
          Client-side entropy and offline brute-force cracking resistance evaluator. Raw input is never transmitted.
        </p>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* Main Password Input & Realtime Evaluation */}
        <div className="lg:col-span-2 space-y-6">
          <div className="bg-white dark:bg-dark-surface border border-slate-200 dark:border-dark-border rounded-xl p-5 sm:p-6 shadow-sm">
            <div className="flex items-center justify-between mb-2">
              <label className="text-xs font-semibold text-slate-700 dark:text-slate-300">
                Password to Evaluate
              </label>
              <span className="text-[11px] text-emerald-600 dark:text-emerald-400 flex items-center gap-1">
                <ShieldCheck className="w-3.5 h-3.5" />
                In-Memory Client Evaluation
              </span>
            </div>

            <div className="relative mb-3">
              <input
                type={showPassword ? 'text' : 'password'}
                value={password}
                onChange={e => setPassword(e.target.value)}
                placeholder="Type or paste a password..."
                className="w-full pl-4 pr-24 py-3 text-sm font-mono rounded-xl border border-slate-200 dark:border-dark-border bg-slate-50 dark:bg-dark-bg focus:outline-none focus:ring-2 focus:ring-cyan-500"
              />
              <div className="absolute right-2 top-1/2 -translate-y-1/2 flex items-center gap-1">
                <button
                  type="button"
                  onClick={() => setShowPassword(!showPassword)}
                  className="p-2 text-slate-400 hover:text-slate-600 dark:hover:text-slate-200 transition-colors"
                  aria-label={showPassword ? 'Hide password' : 'Show password'}
                >
                  {showPassword ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                </button>
                <button
                  type="button"
                  onClick={handleCopy}
                  className="p-2 text-slate-400 hover:text-slate-600 dark:hover:text-slate-200 transition-colors"
                  title="Copy password"
                >
                  {copied ? <Check className="w-4 h-4 text-emerald-500" /> : <Copy className="w-4 h-4" />}
                </button>
              </div>
            </div>

            {/* Strength Meter Bar */}
            <div className="space-y-1.5 mb-5">
              <div className="flex items-center justify-between text-xs font-semibold">
                <span>Strength Assessment:</span>
                <span className={strengthColorMap[metrics.strengthLabel].split(' ')[1]}>
                  {metrics.strengthLabel} ({metrics.score}/100)
                </span>
              </div>
              <div className="w-full h-2 rounded-full bg-slate-200 dark:bg-dark-border overflow-hidden flex">
                <div
                  className={`h-full transition-all duration-500 ${
                    strengthColorMap[metrics.strengthLabel].split(' ')[0]
                  }`}
                  style={{ width: `${metrics.score}%` }}
                />
              </div>
            </div>

            {/* Quick Metrics Bar */}
            <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 p-3.5 rounded-xl bg-slate-50 dark:bg-dark-card border border-slate-200 dark:border-dark-border text-center">
              <div>
                <p className="text-[10px] uppercase font-bold text-slate-400">Length</p>
                <p className="text-base font-bold text-slate-800 dark:text-slate-100 font-mono mt-0.5">
                  {metrics.length} <span className="text-[10px] font-normal text-slate-400">chars</span>
                </p>
              </div>
              <div>
                <p className="text-[10px] uppercase font-bold text-slate-400">Shannon Entropy</p>
                <p className="text-base font-bold text-slate-800 dark:text-slate-100 font-mono mt-0.5">
                  {metrics.shannonEntropy} <span className="text-[10px] font-normal text-slate-400">bits/c</span>
                </p>
              </div>
              <div>
                <p className="text-[10px] uppercase font-bold text-slate-400">Search Space</p>
                <p className="text-base font-bold text-slate-800 dark:text-slate-100 font-mono mt-0.5">
                  {metrics.bitStrength} <span className="text-[10px] font-normal text-slate-400">bits</span>
                </p>
              </div>
              <div>
                <p className="text-[10px] uppercase font-bold text-slate-400">Offline Crack Time</p>
                <p className="text-xs font-bold text-cyan-600 dark:text-cyan-400 mt-1 truncate" title={metrics.crackTime.display}>
                  {metrics.crackTime.display}
                </p>
              </div>
            </div>

            {/* Character breakdown counts */}
            <div className="flex flex-wrap gap-2 mt-4 text-[11px] text-slate-500 dark:text-slate-400">
              <span className="px-2.5 py-1 rounded-md bg-slate-100 dark:bg-dark-bg border border-slate-200 dark:border-dark-border">
                Uppercase: <b className="text-slate-700 dark:text-slate-200">{metrics.counts.upper}</b>
              </span>
              <span className="px-2.5 py-1 rounded-md bg-slate-100 dark:bg-dark-bg border border-slate-200 dark:border-dark-border">
                Lowercase: <b className="text-slate-700 dark:text-slate-200">{metrics.counts.lower}</b>
              </span>
              <span className="px-2.5 py-1 rounded-md bg-slate-100 dark:bg-dark-bg border border-slate-200 dark:border-dark-border">
                Digits: <b className="text-slate-700 dark:text-slate-200">{metrics.counts.digits}</b>
              </span>
              <span className="px-2.5 py-1 rounded-md bg-slate-100 dark:bg-dark-bg border border-slate-200 dark:border-dark-border">
                Special Symbols: <b className="text-slate-700 dark:text-slate-200">{metrics.counts.symbols}</b>
              </span>
            </div>
          </div>

          {/* Criteria Checklist */}
          <div className="bg-white dark:bg-dark-surface border border-slate-200 dark:border-dark-border rounded-xl p-5 shadow-sm">
            <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100 mb-3 flex items-center gap-2">
              <ShieldAlert className="w-4 h-4 text-cyan-500" />
              <span>Password Security Criteria Checklist</span>
            </h3>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              {criteria.map((item, idx) => (
                <div
                  key={idx}
                  className={`p-3 rounded-lg border flex items-start gap-2.5 text-xs transition-colors ${
                    item.passed
                      ? 'bg-emerald-500/5 border-emerald-500/20 text-slate-700 dark:text-slate-300'
                      : 'bg-rose-500/5 border-rose-500/20 text-slate-700 dark:text-slate-300'
                  }`}
                >
                  {item.passed ? (
                    <CheckCircle2 className="w-4 h-4 text-emerald-500 shrink-0 mt-0.5" />
                  ) : (
                    <XCircle className="w-4 h-4 text-rose-500 shrink-0 mt-0.5" />
                  )}
                  <div>
                    <p className="font-semibold">{item.label}</p>
                    <p className="text-[11px] text-slate-500 dark:text-slate-400 mt-0.5">{item.detail}</p>
                  </div>
                </div>
              ))}
            </div>
          </div>

          {/* ML Classifier Panel */}
          <div className="bg-white dark:bg-dark-surface border border-slate-200 dark:border-dark-border rounded-xl p-5 shadow-sm">
            <div className="flex items-center justify-between mb-3">
              <div className="flex items-center gap-2">
                <Cpu className="w-4 h-4 text-cyan-500" />
                <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                  ML Model Prediction & Mask Resistance
                </h3>
              </div>
              <span className="text-[10px] uppercase font-bold tracking-wider px-2 py-0.5 rounded bg-cyan-500/10 text-cyan-600 dark:text-cyan-400 border border-cyan-500/20">
                Random Forest + Char-CNN Ensemble
              </span>
            </div>

            {isMlLoading ? (
              <div className="p-4 rounded-lg bg-slate-50 dark:bg-dark-card border border-slate-200 dark:border-dark-border flex items-center justify-center gap-2 text-xs text-slate-400 animate-pulse">
                <RefreshCw className="w-3.5 h-3.5 animate-spin text-cyan-500" />
                <span>Evaluating mask patterns with neural classifier...</span>
              </div>
            ) : mlVerdict ? (
              <div className="space-y-3">
                <p className="text-xs text-slate-600 dark:text-slate-300 leading-relaxed">
                  {mlVerdict.modelSummary}
                </p>

                <div className="grid grid-cols-3 gap-3 p-3 rounded-lg bg-slate-50 dark:bg-dark-card border border-slate-200 dark:border-dark-border text-center text-xs">
                  <div>
                    <span className="text-[10px] uppercase text-slate-400 block font-semibold">Classifier Confidence</span>
                    <span className="font-mono font-bold text-slate-800 dark:text-slate-100">
                      {(mlVerdict.confidence * 100).toFixed(0)}%
                    </span>
                  </div>
                  <div>
                    <span className="text-[10px] uppercase text-slate-400 block font-semibold">N-gram Perplexity</span>
                    <span className="font-mono font-bold text-slate-800 dark:text-slate-100">
                      {mlVerdict.ngramPerplexity}
                    </span>
                  </div>
                  <div>
                    <span className="text-[10px] uppercase text-slate-400 block font-semibold">Mask Attack Risk</span>
                    <span
                      className={`font-bold ${
                        mlVerdict.maskAttackVulnerability === 'Negligible'
                          ? 'text-emerald-500'
                          : mlVerdict.maskAttackVulnerability === 'Moderate'
                          ? 'text-amber-500'
                          : 'text-rose-500'
                      }`}
                    >
                      {mlVerdict.maskAttackVulnerability}
                    </span>
                  </div>
                </div>
              </div>
            ) : null}
          </div>
        </div>

        {/* Secure Generator Panel */}
        <div className="space-y-6">
          <div className="bg-white dark:bg-dark-surface border border-slate-200 dark:border-dark-border rounded-xl p-5 shadow-sm">
            <div className="flex items-center gap-2 mb-3">
              <RefreshCw className="w-4 h-4 text-cyan-500" />
              <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                Secure Password Generator
              </h3>
            </div>
            <p className="text-xs text-slate-500 dark:text-slate-400 mb-4">
              Generates unbiased cryptographically secure pseudorandom passwords using Web Crypto API.
            </p>

            <div className="space-y-4 text-xs">
              <div>
                <div className="flex justify-between font-semibold text-slate-700 dark:text-slate-300 mb-1">
                  <span>Length:</span>
                  <span className="font-mono text-cyan-600 dark:text-cyan-400">{genLength} chars</span>
                </div>
                <input
                  type="range"
                  min="8"
                  max="64"
                  value={genLength}
                  onChange={e => setGenLength(Number(e.target.value))}
                  className="w-full accent-cyan-500 cursor-pointer"
                />
              </div>

              <div className="space-y-2.5 pt-1">
                <label className="flex items-center gap-2.5 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={useUpper}
                    onChange={e => setUseUpper(e.target.checked)}
                    className="w-4 h-4 rounded text-cyan-500 accent-cyan-500"
                  />
                  <span>Uppercase Letters (A-Z)</span>
                </label>

                <label className="flex items-center gap-2.5 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={useLower}
                    onChange={e => setUseLower(e.target.checked)}
                    className="w-4 h-4 rounded text-cyan-500 accent-cyan-500"
                  />
                  <span>Lowercase Letters (a-z)</span>
                </label>

                <label className="flex items-center gap-2.5 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={useDigits}
                    onChange={e => setUseDigits(e.target.checked)}
                    className="w-4 h-4 rounded text-cyan-500 accent-cyan-500"
                  />
                  <span>Numerical Digits (0-9)</span>
                </label>

                <label className="flex items-center gap-2.5 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={useSymbols}
                    onChange={e => setUseSymbols(e.target.checked)}
                    className="w-4 h-4 rounded text-cyan-500 accent-cyan-500"
                  />
                  <span>Special Symbols (!@#$%)</span>
                </label>

                <label className="flex items-center gap-2.5 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={avoidAmbiguous}
                    onChange={e => setAvoidAmbiguous(e.target.checked)}
                    className="w-4 h-4 rounded text-cyan-500 accent-cyan-500"
                  />
                  <span>Exclude Ambiguous (0, O, l, 1, I)</span>
                </label>
              </div>

              <button
                type="button"
                onClick={handleGenerate}
                className="w-full mt-3 flex items-center justify-center gap-2 py-2.5 px-4 rounded-lg bg-cyan-500 hover:bg-cyan-600 text-white font-semibold shadow-sm transition-colors"
              >
                <RefreshCw className="w-3.5 h-3.5" />
                <span>Generate Secure Password</span>
              </button>
            </div>
          </div>

          {/* Educational Note */}
          <div className="p-4 rounded-xl bg-cyan-500/5 border border-cyan-500/20 text-xs space-y-2">
            <div className="flex items-center gap-2 text-cyan-600 dark:text-cyan-400 font-semibold">
              <Info className="w-4 h-4 shrink-0" />
              <span>How Entropy Protects You</span>
            </div>
            <p className="text-slate-600 dark:text-slate-400 leading-relaxed">
              Shannon entropy measures the unpredictability of characters in the string. An 18-character password with mixed pools yields over 90 bits of search space, requiring billions of years to exhaust even with distributed ASIC cracking rigs.
            </p>
          </div>
        </div>
      </div>
    </div>
  );
};
