import React, { useState } from 'react';
import { CheckCircle2, AlertTriangle, XCircle, Info, ShieldCheck } from 'lucide-react';

export interface PracticeQuestion {
  id: string;
  category: 'Access Control' | 'Device Security' | 'Data Resilience' | 'Network Hygiene';
  question: string;
  rationale: string;
}

export const PRACTICES_QUESTIONS: PracticeQuestion[] = [
  {
    id: 'q_mfa',
    category: 'Access Control',
    question: 'Do you enforce Multi-Factor Authentication (MFA / Authenticator App / Hardware Key) on all critical accounts (email, banking, cloud)?',
    rationale: 'MFA blocks up to 99% of bulk credential stuffing and password spraying attacks.',
  },
  {
    id: 'q_password_manager',
    category: 'Access Control',
    question: 'Do you use a dedicated password manager to generate and store unique, high-entropy passwords for every website?',
    rationale: 'Password re-use across websites is the single primary vector for account takeovers following third-party data breaches.',
  },
  {
    id: 'q_unique_passwords',
    category: 'Access Control',
    question: 'Are your master email and financial accounts secured with completely unique credentials never used anywhere else?',
    rationale: 'Email account compromise grants attackers access to password reset links for all linked services.',
  },
  {
    id: 'q_auto_updates',
    category: 'Device Security',
    question: 'Are automatic security updates enabled on your operating systems, browsers, and mobile devices?',
    rationale: 'Known zero-day and unpatched CVE vulnerabilities are weaponized within days of public disclosure.',
  },
  {
    id: 'q_disk_encryption',
    category: 'Device Security',
    question: 'Is full-disk encryption (FileVault, BitLocker, or LUKS) active on your laptops and mobile devices?',
    rationale: 'Protects confidential data from offline forensic extraction in the event of hardware loss or theft.',
  },
  {
    id: 'q_screen_lock',
    category: 'Device Security',
    question: 'Does your computer and phone automatically lock after a maximum of 3-5 minutes of inactivity?',
    rationale: 'Prevents unauthorized local physical access in coffee shops, offices, and transit hubs.',
  },
  {
    id: 'q_backups',
    category: 'Data Resilience',
    question: 'Do you maintain an isolated or immutable 3-2-1 backup of your essential files and documents?',
    rationale: 'Ransomware and drive failure cannot be remedied without clean, out-of-band backups.',
  },
  {
    id: 'q_public_wifi',
    category: 'Network Hygiene',
    question: 'Do you avoid untrusted public Wi-Fi networks or consistently use a trustworthy VPN when traveling?',
    rationale: 'Rogue access points can execute ARP poisoning, SSL stripping, and DNS hijacking attacks.',
  },
  {
    id: 'q_link_caution',
    category: 'Network Hygiene',
    question: 'Do you independently verify sender addresses and URLs before clicking unsolicited links or attachments?',
    rationale: 'Social engineering and spear-phishing remain the top initial access vector across all threat landscapes.',
  },
  {
    id: 'q_account_cleanup',
    category: 'Access Control',
    question: 'Do you regularly review authorized third-party OAuth app permissions and close unused digital accounts?',
    rationale: 'Forgotten accounts and overprivileged OAuth tokens expand your passive digital attack surface.',
  },
];

type AnswerValue = 'yes' | 'partial' | 'no';

interface PracticesQuestionnaireProps {
  initialAnswers?: Record<string, AnswerValue>;
  onAnswersChange?: (score: number, answers: Record<string, AnswerValue>) => void;
}

export const PracticesQuestionnaire: React.FC<PracticesQuestionnaireProps> = ({
  initialAnswers = {},
  onAnswersChange,
}) => {
  const [answers, setAnswers] = useState<Record<string, AnswerValue>>(() => {
    // Default to 'yes' for initial good hygiene or use passed initial
    const initial: Record<string, AnswerValue> = {};
    for (const q of PRACTICES_QUESTIONS) {
      initial[q.id] = initialAnswers[q.id] || 'yes';
    }
    return initial;
  });

  const calculateScore = (currentAnswers: Record<string, AnswerValue>): number => {
    let totalPoints = 0;
    const maxPoints = PRACTICES_QUESTIONS.length * 10;

    for (const q of PRACTICES_QUESTIONS) {
      const val = currentAnswers[q.id];
      if (val === 'yes') totalPoints += 10;
      else if (val === 'partial') totalPoints += 5;
    }

    return Math.round((totalPoints / maxPoints) * 100);
  };

  const handleSelect = (questionId: string, value: AnswerValue) => {
    const updated = { ...answers, [questionId]: value };
    setAnswers(updated);
    const score = calculateScore(updated);
    onAnswersChange?.(score, updated);
  };

  const currentScore = calculateScore(answers);

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between p-4 rounded-xl bg-slate-50 dark:bg-dark-card border border-slate-200 dark:border-dark-border">
        <div>
          <span className="text-xs uppercase font-bold tracking-wider text-slate-400 block">
            Practices Maturity Index
          </span>
          <span className="text-xl font-bold text-slate-900 dark:text-slate-100">
            {currentScore} / 100 Points
          </span>
        </div>
        <span
          className={`text-xs font-semibold px-3 py-1 rounded-full border ${
            currentScore >= 80
              ? 'bg-emerald-500/10 text-emerald-400 border-emerald-500/30'
              : currentScore >= 60
              ? 'bg-amber-500/10 text-amber-400 border-amber-500/30'
              : 'bg-rose-500/10 text-rose-400 border-rose-500/30'
          }`}
        >
          {currentScore >= 80 ? 'Exemplary Hygiene' : currentScore >= 60 ? 'Moderate Posture' : 'High Exposure'}
        </span>
      </div>

      <div className="space-y-4">
        {PRACTICES_QUESTIONS.map((q, idx) => {
          const selected = answers[q.id] || 'yes';

          return (
            <div
              key={q.id}
              className="p-5 rounded-xl border border-slate-200 dark:border-dark-border bg-white dark:bg-dark-surface shadow-xs transition-all"
            >
              <div className="flex items-start justify-between gap-3 mb-2">
                <div className="flex items-center gap-2">
                  <span className="text-xs font-mono font-bold text-cyan-500">
                    #{String(idx + 1).padStart(2, '0')}
                  </span>
                  <span className="text-[10px] uppercase font-bold tracking-wider px-2 py-0.5 rounded bg-slate-100 dark:bg-dark-card text-slate-500 dark:text-slate-400">
                    {q.category}
                  </span>
                </div>
              </div>

              <p className="text-xs sm:text-sm font-semibold text-slate-900 dark:text-slate-100 mb-2 leading-relaxed">
                {q.question}
              </p>

              <div className="flex items-center gap-1.5 text-[11px] text-slate-500 dark:text-slate-400 mb-4">
                <Info className="w-3.5 h-3.5 text-cyan-500 shrink-0" />
                <span>{q.rationale}</span>
              </div>

              {/* Response Options */}
              <div className="grid grid-cols-3 gap-2">
                <button
                  type="button"
                  onClick={() => handleSelect(q.id, 'yes')}
                  className={`flex items-center justify-center gap-2 py-2 px-3 rounded-lg border text-xs font-semibold transition-all ${
                    selected === 'yes'
                      ? 'bg-emerald-500/10 border-emerald-500 text-emerald-600 dark:text-emerald-400 shadow-xs'
                      : 'border-slate-200 dark:border-dark-border text-slate-600 dark:text-slate-400 hover:bg-slate-50 dark:hover:bg-dark-card'
                  }`}
                >
                  <CheckCircle2 className="w-3.5 h-3.5" />
                  <span>Yes / Always</span>
                </button>

                <button
                  type="button"
                  onClick={() => handleSelect(q.id, 'partial')}
                  className={`flex items-center justify-center gap-2 py-2 px-3 rounded-lg border text-xs font-semibold transition-all ${
                    selected === 'partial'
                      ? 'bg-amber-500/10 border-amber-500 text-amber-600 dark:text-amber-400 shadow-xs'
                      : 'border-slate-200 dark:border-dark-border text-slate-600 dark:text-slate-400 hover:bg-slate-50 dark:hover:bg-dark-card'
                  }`}
                >
                  <AlertTriangle className="w-3.5 h-3.5" />
                  <span>Sometimes</span>
                </button>

                <button
                  type="button"
                  onClick={() => handleSelect(q.id, 'no')}
                  className={`flex items-center justify-center gap-2 py-2 px-3 rounded-lg border text-xs font-semibold transition-all ${
                    selected === 'no'
                      ? 'bg-rose-500/10 border-rose-500 text-rose-600 dark:text-rose-400 shadow-xs'
                      : 'border-slate-200 dark:border-dark-border text-slate-600 dark:text-slate-400 hover:bg-slate-50 dark:hover:bg-dark-card'
                  }`}
                >
                  <XCircle className="w-3.5 h-3.5" />
                  <span>No / Rarely</span>
                </button>
              </div>
            </div>
          );
        })}
      </div>
    </div>
  );
};
