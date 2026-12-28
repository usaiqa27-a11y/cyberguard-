import React, { useState } from 'react';
import {
  BookOpen,
  Shield,
  KeyRound,
  GlobeLock,
  MailWarning,
  Smartphone,
  ExternalLink,
  CheckCircle2,
  HelpCircle,
  Sparkles,
} from 'lucide-react';

interface ResourceCard {
  id: string;
  category: 'Phishing' | 'Passwords' | 'MFA & Auth' | 'Safe Browsing';
  title: string;
  summary: string;
  severity: 'Essential' | 'Advanced';
  takeaways: string[];
  scenario: string;
}

const RESOURCES: ResourceCard[] = [
  {
    id: 'res_1',
    category: 'Phishing',
    title: 'Recognizing Emotional Urgency & BEC Impersonation',
    summary: 'Business Email Compromise (BEC) and spear-phishing leverage cognitive bias to bypass organizational verification safeguards.',
    severity: 'Essential',
    takeaways: [
      'Look for lookalike domains with 1-character typosquat substitutions (e.g. paypa1.com).',
      'Always verify unusual wire, payroll, or gift card requests via a pre-established voice phone call.',
      'Hover over anchor links to inspect full destination hostname before clicking.',
    ],
    scenario: 'An email appearing to originate from the CEO orders an urgent $50,000 wire transfer marked "confidential" due to an imminent merger.',
  },
  {
    id: 'res_2',
    category: 'Passwords',
    title: 'Modern Passphrase Hygiene & Salted Hashing Mechanics',
    summary: 'Why length trumps character randomness and how modern hashcat rigs crack predictable substitution patterns in seconds.',
    severity: 'Essential',
    takeaways: [
      'Four random dictionary words (e.g., correct-horse-battery-staple) exceed 70 bits of entropy and are easy to memorize.',
      'Never reuse passwords across secondary accounts; breach dumps are automated into credential stuffing tools within minutes.',
      'Store all secrets in an encrypted password manager protected by biometric or hardware keys.',
    ],
    scenario: 'Re-using the same password on a low-security forum allows attackers to compromise your corporate email when the forum database leaks.',
  },
  {
    id: 'res_3',
    category: 'MFA & Auth',
    title: 'Migrating from Insecure SMS OTP to FIDO2 / WebAuthn',
    summary: 'SMS-based 2FA is vulnerable to SIM-swapping and adversary-in-the-middle phishing proxies like Evilginx.',
    severity: 'Advanced',
    takeaways: [
      'Hardware security keys (YubiKey, Titan) use origin-bound public key cryptography that cannot be phished.',
      'Authenticator apps (TOTP) provide baseline protection without cellular provider dependency.',
      'Store offline paper backup codes in a physically secure location.',
    ],
    scenario: 'An adversary creates a reverse-proxy phishing page that prompts you for your SMS OTP and immediately replays it to the legitimate bank portal.',
  },
  {
    id: 'res_4',
    category: 'Safe Browsing',
    title: 'DNS-over-HTTPS (DoH) & TLS Certificate Validation',
    summary: 'Preventing local Wi-Fi eavesdropping, ISP telemetry logging, and DNS poisoning attacks.',
    severity: 'Advanced',
    takeaways: [
      'Enable DNS-over-HTTPS (DoH) in your browser settings to encrypt hostname lookup queries.',
      'Never ignore browser SSL/TLS certificate warnings or install untrusted root certificates.',
      'Be cautious of browser extensions requesting "read and change all your data on websites you visit".',
    ],
    scenario: 'A rogue public Wi-Fi access point in an airport redirects search traffic to spoofed credential harvesting portals.',
  },
];

export const ResourcesPage: React.FC = () => {
  const [activeCategory, setActiveCategory] = useState<string>('All');
  const [quizAnswer, setQuizAnswer] = useState<number | null>(null);

  const categories = ['All', 'Phishing', 'Passwords', 'MFA & Auth', 'Safe Browsing'];

  const filtered = activeCategory === 'All'
    ? RESOURCES
    : RESOURCES.filter(r => r.category === activeCategory);

  return (
    <div className="space-y-6">
      {/* Header */}
      <div>
        <div className="flex items-center gap-2.5 mb-1">
          <div className="p-2 rounded-lg bg-cyan-500/10 text-cyan-500 border border-cyan-500/20">
            <BookOpen className="w-5 h-5" />
          </div>
          <h1 className="text-xl font-bold tracking-tight text-slate-900 dark:text-slate-100">
            Security Intelligence & Awareness Guides
          </h1>
        </div>
        <p className="text-xs text-slate-500 dark:text-slate-400">
          Curated defensive playbooks, threat actor tactic breakdowns, and practical cybersecurity hygiene guides.
        </p>
      </div>

      {/* Category Pills */}
      <div className="flex items-center gap-2 flex-wrap">
        {categories.map(cat => (
          <button
            key={cat}
            onClick={() => setActiveCategory(cat)}
            className={`px-3 py-1.5 text-xs font-semibold rounded-lg border transition-all ${
              activeCategory === cat
                ? 'bg-cyan-500 text-white border-cyan-500 shadow-xs'
                : 'border-slate-200 dark:border-dark-border text-slate-600 dark:text-slate-400 hover:bg-slate-50 dark:hover:bg-dark-card'
            }`}
          >
            {cat}
          </button>
        ))}
      </div>

      {/* Resources Cards Grid */}
      <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
        {filtered.map(item => (
          <div
            key={item.id}
            className="bg-white dark:bg-dark-surface border border-slate-200 dark:border-dark-border rounded-xl p-5 sm:p-6 shadow-sm flex flex-col justify-between"
          >
            <div>
              <div className="flex items-center justify-between mb-2">
                <span className="text-[10px] uppercase font-bold tracking-wider px-2 py-0.5 rounded bg-cyan-500/10 text-cyan-600 dark:text-cyan-400 border border-cyan-500/20">
                  {item.category}
                </span>
                <span className="text-[10px] font-semibold text-slate-400">
                  {item.severity} Track
                </span>
              </div>

              <h3 className="text-sm font-bold text-slate-900 dark:text-slate-100 mb-2">
                {item.title}
              </h3>

              <p className="text-xs text-slate-600 dark:text-slate-400 leading-relaxed mb-4">
                {item.summary}
              </p>

              <div className="p-3 rounded-lg bg-slate-50 dark:bg-dark-card border border-slate-200 dark:border-dark-border mb-4">
                <span className="text-[10px] uppercase font-bold text-slate-400 block mb-1">
                  Real-World Threat Scenario
                </span>
                <p className="text-[11px] text-slate-600 dark:text-slate-300 italic">
                  "{item.scenario}"
                </p>
              </div>

              <div className="space-y-1.5">
                <span className="text-[10px] uppercase font-bold text-slate-400 block mb-1">
                  Defensive Best Practices:
                </span>
                {item.takeaways.map((tip, idx) => (
                  <div key={idx} className="flex items-start gap-2 text-xs text-slate-700 dark:text-slate-300">
                    <CheckCircle2 className="w-3.5 h-3.5 text-cyan-500 shrink-0 mt-0.5" />
                    <span>{tip}</span>
                  </div>
                ))}
              </div>
            </div>
          </div>
        ))}
      </div>

      {/* Quick Cyber Hygiene Knowledge Quiz Widget */}
      <div className="bg-white dark:bg-dark-surface border border-slate-200 dark:border-dark-border rounded-xl p-6 shadow-sm">
        <div className="flex items-center gap-2 mb-2">
          <HelpCircle className="w-4 h-4 text-cyan-500" />
          <h3 className="text-sm font-bold text-slate-900 dark:text-slate-100">
            Quick Knowledge Check: Phishing Prevention
          </h3>
        </div>
        <p className="text-xs text-slate-600 dark:text-slate-400 mb-4">
          You receive an email from "accounts@paypa1.com" stating your account has been temporarily restricted due to unauthorized activity, with a button to "Verify Identity Now". What is the correct immediate course of action?
        </p>

        <div className="space-y-2 text-xs">
          {[
            'Click the verification button immediately to ensure your funds remain secure.',
            'Reply directly to the sender requesting proof of identity.',
            'Recognize the "1" homoglyph typosquat and navigate directly to paypal.com in a new browser tab without clicking links.',
            'Forward the email to all colleagues as a general warning.',
          ].map((option, idx) => (
            <button
              key={idx}
              onClick={() => setQuizAnswer(idx)}
              className={`w-full text-left p-3 rounded-lg border transition-all text-xs ${
                quizAnswer === idx
                  ? idx === 2
                    ? 'bg-emerald-500/10 border-emerald-500 text-emerald-600 dark:text-emerald-400 font-semibold'
                    : 'bg-rose-500/10 border-rose-500 text-rose-600 dark:text-rose-400 font-semibold'
                  : 'border-slate-200 dark:border-dark-border hover:bg-slate-50 dark:hover:bg-dark-card text-slate-700 dark:text-slate-300'
              }`}
            >
              {option}
            </button>
          ))}
        </div>

        {quizAnswer !== null && (
          <div className="mt-4 p-3 rounded-lg bg-slate-50 dark:bg-dark-card border border-slate-200 dark:border-dark-border text-xs">
            {quizAnswer === 2 ? (
              <span className="text-emerald-500 font-bold">
                Correct! Navigating out-of-band directly to verified bookmarks is the safest defense against typosquatting phishing.
              </span>
            ) : (
              <span className="text-rose-500 font-bold">
                Incorrect. Notice the "1" instead of "l" in the sender domain — clicking or replying confirms your email is active. Always navigate out-of-band directly.
              </span>
            )}
          </div>
        )}
      </div>
    </div>
  );
};
