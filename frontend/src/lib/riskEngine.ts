/**
 * Cyber Risk Assessment Engine
 * Combines Password, URL, Email, and Security Practices into an aggregated weighted score.
 * Maps scores to standardized risk tiers and generates prioritized, explainable recommendations.
 */

export type RiskLevel = 'Low' | 'Moderate' | 'High' | 'Critical';

export interface ModuleWeights {
  password: number; // e.g. 0.25 (25%)
  url: number;      // e.g. 0.25 (25%)
  email: number;    // e.g. 0.25 (25%)
  practices: number;// e.g. 0.25 (25%)
}

export const DEFAULT_WEIGHTS: ModuleWeights = {
  password: 0.25,
  url: 0.25,
  email: 0.25,
  practices: 0.25,
};

export interface ModuleScores {
  password: number;  // 0 - 100
  url: number;       // 0 - 100
  email: number;     // 0 - 100
  practices: number; // 0 - 100
}

export interface Recommendation {
  id: string;
  module: 'password' | 'url' | 'email' | 'practices';
  title: string;
  description: string;
  severity: 'Critical' | 'High' | 'Medium' | 'Low';
  impactPoints: number; // Estimated potential score gain
  actionRoute: string;
  actionLabel: string;
}

export interface AssessmentRecord {
  id: string;
  timestamp: string;
  compositeScore: number;
  mlRiskScore: number;
  riskLevel: RiskLevel;
  moduleScores: ModuleScores;
  weights: ModuleWeights;
  recommendations: Recommendation[];
}

/**
 * Maps numeric score (0 - 100) to standardized Risk Level
 */
export function getRiskLevel(score: number): RiskLevel {
  if (score >= 80) return 'Low';
  if (score >= 60) return 'Moderate';
  if (score >= 40) return 'High';
  return 'Critical';
}

/**
 * Returns Tailwind color classes corresponding to risk level
 */
export function getRiskColorClass(level: RiskLevel): {
  badge: string;
  text: string;
  bg: string;
  border: string;
  hex: string;
} {
  switch (level) {
    case 'Low':
      return {
        badge: 'bg-emerald-500/10 text-emerald-400 border-emerald-500/30',
        text: 'text-emerald-500',
        bg: 'bg-emerald-500',
        border: 'border-emerald-500',
        hex: '#10b981',
      };
    case 'Moderate':
      return {
        badge: 'bg-amber-500/10 text-amber-400 border-amber-500/30',
        text: 'text-amber-500',
        bg: 'bg-amber-500',
        border: 'border-amber-500',
        hex: '#f59e0b',
      };
    case 'High':
      return {
        badge: 'bg-orange-500/10 text-orange-400 border-orange-500/30',
        text: 'text-orange-500',
        bg: 'bg-orange-500',
        border: 'border-orange-500',
        hex: '#f97316',
      };
    case 'Critical':
    default:
      return {
        badge: 'bg-rose-500/10 text-rose-400 border-rose-500/30',
        text: 'text-rose-500',
        bg: 'bg-rose-500',
        border: 'border-rose-500',
        hex: '#f43f5e',
      };
  }
}

/**
 * Calculates aggregated score from weighted individual module scores
 */
export function calculateCompositeRisk(
  scores: ModuleScores,
  weights: ModuleWeights = DEFAULT_WEIGHTS
): {
  compositeScore: number;
  mlRiskScore: number;
  riskLevel: RiskLevel;
  recommendations: Recommendation[];
} {
  // Normalize weights in case they do not sum to 1
  const sumWeights = weights.password + weights.url + weights.email + weights.practices;
  const nw = {
    password: weights.password / sumWeights,
    url: weights.url / sumWeights,
    email: weights.email / sumWeights,
    practices: weights.practices / sumWeights,
  };

  const rawScore =
    scores.password * nw.password +
    scores.url * nw.url +
    scores.email * nw.email +
    scores.practices * nw.practices;

  const compositeScore = Math.round(Math.min(100, Math.max(0, rawScore)));
  const riskLevel = getRiskLevel(compositeScore);

  // Simulated compound ML risk model (incorporates non-linear interaction terms)
  // E.g., low password + low practices amplifies credential compromise risk
  let mlAdjustment = 0;
  if (scores.password < 50 && scores.practices < 50) mlAdjustment -= 6;
  if (scores.url < 50 && scores.email < 50) mlAdjustment -= 5;
  if (scores.password > 85 && scores.practices > 85) mlAdjustment += 4;

  const mlRiskScore = Math.round(Math.min(100, Math.max(0, compositeScore + mlAdjustment)));

  // Generate prioritized recommendations
  const recommendations: Recommendation[] = [];

  if (scores.password < 60) {
    recommendations.push({
      id: 'rec_pwd_strengthen',
      module: 'password',
      title: 'Upgrade Master Credential Complexity',
      description: 'Your tested passwords show susceptibility to brute-force or dictionary attacks. Adopt 16+ character passphrases.',
      severity: scores.password < 40 ? 'Critical' : 'High',
      impactPoints: Math.round((100 - scores.password) * nw.password),
      actionRoute: '/analyzer/password',
      actionLabel: 'Generate Strong Password',
    });
  }

  if (scores.url < 60) {
    recommendations.push({
      id: 'rec_url_inspection',
      module: 'url',
      title: 'Review Suspicious Domain & Host Indicators',
      description: 'Recent URLs exhibited typosquatting, missing HTTPS, or high entropy. Validate links before visiting.',
      severity: scores.url < 40 ? 'Critical' : 'High',
      impactPoints: Math.round((100 - scores.url) * nw.url),
      actionRoute: '/analyzer/url',
      actionLabel: 'Inspect URLs',
    });
  }

  if (scores.email < 60) {
    recommendations.push({
      id: 'rec_email_phishing',
      module: 'email',
      title: 'Mitigate High-Urgency Email Threats',
      description: 'Pasted email communications contain severe urgency and credential solicitation flags characteristic of spear-phishing.',
      severity: scores.email < 40 ? 'Critical' : 'High',
      impactPoints: Math.round((100 - scores.email) * nw.email),
      actionRoute: '/analyzer/email',
      actionLabel: 'Scan Email Text',
    });
  }

  if (scores.practices < 75) {
    recommendations.push({
      id: 'rec_practices_mfa',
      module: 'practices',
      title: 'Enable Hardware MFA & Dedicated Password Manager',
      description: 'Survey responses indicate gaps in MFA coverage and automated backup routines. Address key cyber hygiene items.',
      severity: scores.practices < 50 ? 'Critical' : 'Medium',
      impactPoints: Math.round((100 - scores.practices) * nw.practices),
      actionRoute: '/practices',
      actionLabel: 'Update Practices',
    });
  }

  // Sort by severity (Critical -> High -> Medium -> Low)
  const severityOrder: Record<string, number> = { Critical: 0, High: 1, Medium: 2, Low: 3 };
  recommendations.sort((a, b) => severityOrder[a.severity] - severityOrder[b.severity]);

  return {
    compositeScore,
    mlRiskScore,
    riskLevel,
    recommendations,
  };
}

/**
 * Storage helpers for persisting assessments in localStorage
 */
const STORAGE_KEY = 'cyberguard_assessments_history';
const WEIGHTS_KEY = 'cyberguard_module_weights';
const LATEST_SCORES_KEY = 'cyberguard_latest_module_scores';

export function getLatestModuleScores(): ModuleScores {
  try {
    const raw = localStorage.getItem(LATEST_SCORES_KEY);
    if (raw) {
      const parsed = JSON.parse(raw);
      return {
        password: typeof parsed.password === 'number' ? parsed.password : 70,
        url: typeof parsed.url === 'number' ? parsed.url : 75,
        email: typeof parsed.email === 'number' ? parsed.email : 70,
        practices: typeof parsed.practices === 'number' ? parsed.practices : 75,
      };
    }
  } catch (e) {
    console.error('Failed to read latest module scores', e);
  }
  return { password: 70, url: 75, email: 70, practices: 75 };
}

export function saveLatestModuleScore(module: keyof ModuleScores, score: number): void {
  try {
    const current = getLatestModuleScores();
    current[module] = Math.round(Math.min(100, Math.max(0, score)));
    localStorage.setItem(LATEST_SCORES_KEY, JSON.stringify(current));
  } catch (e) {
    console.error('Failed to save latest module score', e);
  }
}

export function getStoredWeights(): ModuleWeights {
  try {
    const raw = localStorage.getItem(WEIGHTS_KEY);
    if (raw) return JSON.parse(raw);
  } catch (e) {
    console.error('Failed to parse weights', e);
  }
  return DEFAULT_WEIGHTS;
}

export function saveStoredWeights(weights: ModuleWeights): void {
  localStorage.setItem(WEIGHTS_KEY, JSON.stringify(weights));
}

export function getStoredHistory(): AssessmentRecord[] {
  try {
    const raw = localStorage.getItem(STORAGE_KEY);
    if (raw) return JSON.parse(raw);
  } catch (e) {
    console.error('Failed to read history', e);
  }
  return [];
}

export function saveAssessmentRecord(record: AssessmentRecord): void {
  try {
    const history = getStoredHistory();
    const updated = [record, ...history.filter(r => r.id !== record.id)].slice(0, 50);
    localStorage.setItem(STORAGE_KEY, JSON.stringify(updated));
  } catch (e) {
    console.error('Failed to save assessment', e);
  }
}

export function deleteAssessmentRecord(id: string): void {
  try {
    const history = getStoredHistory();
    const updated = history.filter(r => r.id !== id);
    localStorage.setItem(STORAGE_KEY, JSON.stringify(updated));
  } catch (e) {
    console.error('Failed to delete assessment', e);
  }
}
