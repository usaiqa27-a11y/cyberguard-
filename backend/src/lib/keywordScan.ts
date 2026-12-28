/**
 * Multi-Pattern Keyword and Threat Scanner for Email Phishing Detection
 * Analyzes psychological manipulation tactics: Urgency, Threats, Credential Harvesting, and Financial Coercion.
 */

export type ThreatCategory = 'urgency' | 'threat' | 'credential' | 'financial';
export type ThreatSeverity = 'critical' | 'high' | 'medium';

export interface KeywordPattern {
  phrase: string;
  category: ThreatCategory;
  severity: ThreatSeverity;
  weight: number; // 1 to 10
  explanation: string;
}

export const PHISHING_DICTIONARY: KeywordPattern[] = [
  // Urgency
  { phrase: 'immediately', category: 'urgency', severity: 'medium', weight: 4, explanation: 'Imposes extreme artificial time pressure to bypass critical thinking.' },
  { phrase: 'urgent action required', category: 'urgency', severity: 'high', weight: 8, explanation: 'Classic phishing trigger asserting immediate imperative.' },
  { phrase: 'within 24 hours', category: 'urgency', severity: 'high', weight: 7, explanation: 'Short artificial deadline to induce panicked response.' },
  { phrase: 'act now', category: 'urgency', severity: 'medium', weight: 5, explanation: 'Coercive call to action.' },
  { phrase: 'suspended today', category: 'urgency', severity: 'critical', weight: 9, explanation: 'Threat of immediate operational disruption.' },
  { phrase: 'final notice', category: 'urgency', severity: 'high', weight: 8, explanation: 'Manufactured finality prompting hasty compliance.' },
  { phrase: 'account will be terminated', category: 'urgency', severity: 'critical', weight: 10, explanation: 'High-severity fear induction tactic.' },

  // Threats & Coercion
  { phrase: 'unauthorized access', category: 'threat', severity: 'high', weight: 7, explanation: 'False alarm regarding security breach to panic recipient.' },
  { phrase: 'legal action', category: 'threat', severity: 'critical', weight: 9, explanation: 'Intimidation tactic involving fictitious litigation.' },
  { phrase: 'arrest warrant', category: 'threat', severity: 'critical', weight: 10, explanation: 'Extremist intimidation tactic rarely legitimate via email.' },
  { phrase: 'security alert', category: 'threat', severity: 'medium', weight: 5, explanation: 'Impersonates automated IT security notifications.' },
  { phrase: 'penalties apply', category: 'threat', severity: 'high', weight: 7, explanation: 'Financial or administrative consequence threat.' },
  { phrase: 'compromised', category: 'threat', severity: 'high', weight: 6, explanation: 'Claims account or credentials are in adversary hands.' },

  // Credential Harvesting
  { phrase: 'verify your password', category: 'credential', severity: 'critical', weight: 10, explanation: 'Direct credential harvesting indicator; legitimate services never ask to verify passwords via email.' },
  { phrase: 'confirm your identity', category: 'credential', severity: 'high', weight: 8, explanation: 'Attempts to solicit identity documents or account secrets.' },
  { phrase: 'click here to log in', category: 'credential', severity: 'high', weight: 8, explanation: 'Generic hyperlink masking malicious destination URL.' },
  { phrase: 'update your billing', category: 'credential', severity: 'high', weight: 7, explanation: 'Requests submission of payment cards or bank details.' },
  { phrase: 'enter your pin', category: 'credential', severity: 'critical', weight: 10, explanation: 'Direct solicitation of banking/device PIN.' },
  { phrase: 'reset credentials', category: 'credential', severity: 'high', weight: 8, explanation: 'Fictitious password reset workflow.' },
  { phrase: 'fill out this form', category: 'credential', severity: 'medium', weight: 6, explanation: 'Exfiltration via external unverified web forms.' },

  // Financial & Wire Pressure
  { phrase: 'wire transfer', category: 'financial', severity: 'high', weight: 8, explanation: 'Irreversible banking transfer request common in CEO fraud / BEC.' },
  { phrase: 'gift cards', category: 'financial', severity: 'critical', weight: 10, explanation: 'Unrecoverable currency scam; hallmark of employee impersonation.' },
  { phrase: 'direct deposit', category: 'financial', severity: 'high', weight: 7, explanation: 'Payroll diversion or account rerouting exploit.' },
  { phrase: 'invoice attached', category: 'financial', severity: 'medium', weight: 5, explanation: 'Lures recipient to open weaponized documents or macros.' },
  { phrase: 'cryptocurrency payment', category: 'financial', severity: 'critical', weight: 9, explanation: 'Demands untraceable digital currency transfer.' },
  { phrase: 'bitcoin wallet', category: 'financial', severity: 'critical', weight: 9, explanation: 'Ransomware or sextortion threat signature.' },
  { phrase: 'overdue payment', category: 'financial', severity: 'medium', weight: 6, explanation: 'Fabricated accounts receivable notice.' },
];

export interface ScanMatch {
  pattern: KeywordPattern;
  startIndex: number;
  endIndex: number;
  matchedText: string;
}

export interface HighlightSegment {
  text: string;
  isMatch: boolean;
  match?: KeywordPattern;
}

export interface EmailScanResult {
  totalMatches: number;
  riskScore: number; // 0 to 100, where 100 = safe, 0 = highly dangerous
  phishingProbability: number; // 0.0 to 1.0 (e.g. 0.85 = 85% probability)
  categoryCounts: Record<ThreatCategory, number>;
  matches: ScanMatch[];
  segments: HighlightSegment[];
  findings: { category: ThreatCategory; count: number; severity: ThreatSeverity; advice: string }[];
}

/**
 * Scans email text using multi-pattern phrase matching.
 * Produces non-overlapping matches and segments text cleanly for HTML-safe rendering.
 */
export function scanEmailContent(text: string): EmailScanResult {
  if (!text || text.trim().length === 0) {
    return {
      totalMatches: 0,
      riskScore: 100,
      phishingProbability: 0,
      categoryCounts: { urgency: 0, threat: 0, credential: 0, financial: 0 },
      matches: [],
      segments: [{ text: text || '', isMatch: false }],
      findings: [],
    };
  }

  const lowerText = text.toLowerCase();
  const rawMatches: ScanMatch[] = [];

  // Match all patterns
  for (const pattern of PHISHING_DICTIONARY) {
    const phrase = pattern.phrase.toLowerCase();
    let pos = 0;

    while (pos < lowerText.length) {
      const idx = lowerText.indexOf(phrase, pos);
      if (idx === -1) break;

      // Word boundary check
      const prevChar = idx > 0 ? lowerText[idx - 1] : ' ';
      const nextChar = idx + phrase.length < lowerText.length ? lowerText[idx + phrase.length] : ' ';
      const isWordBoundary = /[\s.,!?;:'"()[\]{}]/.test(prevChar) && /[\s.,!?;:'"()[\]{}]/.test(nextChar);

      if (isWordBoundary) {
        rawMatches.push({
          pattern,
          startIndex: idx,
          endIndex: idx + phrase.length,
          matchedText: text.substring(idx, idx + phrase.length),
        });
      }
      pos = idx + phrase.length;
    }
  }

  // Sort by start index and resolve overlapping matches by taking highest weight
  rawMatches.sort((a, b) => a.startIndex - b.startIndex || b.pattern.weight - a.pattern.weight);

  const nonOverlapping: ScanMatch[] = [];
  let currentEnd = -1;

  for (const m of rawMatches) {
    if (m.startIndex >= currentEnd) {
      nonOverlapping.push(m);
      currentEnd = m.endIndex;
    }
  }

  // Segment original text for safe rendering
  const segments: HighlightSegment[] = [];
  let cursor = 0;

  for (const m of nonOverlapping) {
    if (m.startIndex > cursor) {
      segments.push({
        text: text.substring(cursor, m.startIndex),
        isMatch: false,
      });
    }
    segments.push({
      text: text.substring(m.startIndex, m.endIndex),
      isMatch: true,
      match: m.pattern,
    });
    cursor = m.endIndex;
  }

  if (cursor < text.length) {
    segments.push({
      text: text.substring(cursor),
      isMatch: false,
    });
  }

  // Calculate statistics
  const categoryCounts: Record<ThreatCategory, number> = {
    urgency: 0,
    threat: 0,
    credential: 0,
    financial: 0,
  };

  let totalWeight = 0;
  for (const m of nonOverlapping) {
    categoryCounts[m.pattern.category] = (categoryCounts[m.pattern.category] || 0) + 1;
    totalWeight += m.pattern.weight;
  }

  // Phishing probability computation based on accumulated weights and distinct categories
  const categoryMultiplier = Object.values(categoryCounts).filter(c => c > 0).length;
  const rawProb = Math.min(1.0, (totalWeight / 28) * (1 + categoryMultiplier * 0.15));
  const phishingProbability = Number(rawProb.toFixed(2));
  
  // Security score: 100 is pristine, 0 is extreme phish
  const riskScore = Math.max(0, Math.round(100 - phishingProbability * 100));

  // Build findings breakdown
  const findings: EmailScanResult['findings'] = [];
  if (categoryCounts.credential > 0) {
    findings.push({
      category: 'credential',
      count: categoryCounts.credential,
      severity: 'critical',
      advice: 'Never enter account passwords or verification codes through unverified links in an email message.'
    });
  }
  if (categoryCounts.urgency > 0) {
    findings.push({
      category: 'urgency',
      count: categoryCounts.urgency,
      severity: 'high',
      advice: 'Urgent ultimatums are standard social engineering tactics to bypass human verification.'
    });
  }
  if (categoryCounts.threat > 0) {
    findings.push({
      category: 'threat',
      count: categoryCounts.threat,
      severity: 'high',
      advice: 'Threats of immediate termination or police action indicate coercion and malicious intimidation.'
    });
  }
  if (categoryCounts.financial > 0) {
    findings.push({
      category: 'financial',
      count: categoryCounts.financial,
      severity: 'high',
      advice: 'Confirm unexpected financial or wire instructions out-of-band via an established phone number.'
    });
  }

  return {
    totalMatches: nonOverlapping.length,
    riskScore,
    phishingProbability,
    categoryCounts,
    matches: nonOverlapping,
    segments,
    findings,
  };
}
