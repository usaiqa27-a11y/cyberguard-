import { calculatePasswordEntropy, detectPatterns, isCommonPassword } from '../../lib/entropy';
import { analyzeUrlString } from '../../lib/urlHeuristics';
import { scanEmailContent } from '../../lib/keywordScan';

export interface PasswordAnalysisResponse {
  score: number;
  strengthLabel: 'Weak' | 'Medium' | 'Strong' | 'Very Strong';
  shannonEntropy: number;
  bitStrength: number;
  patterns: {
    hasRepeated: boolean;
    hasSequential: boolean;
    details: string[];
  };
  isCommon: boolean;
  mlVerdict: {
    classifier: string;
    resistanceScore: number; // 0 - 100
    confidence: number;      // e.g. 0.96
    ngramPerplexity: number;
    maskAttackVulnerability: 'Negligible' | 'Moderate' | 'Critical';
    modelSummary: string;
  };
}

export function mockAnalyzePasswordFeatures(features: {
  length: number;
  upper: number;
  lower: number;
  digits: number;
  symbols: number;
  entropy: number;
  hasRepeats: boolean;
  hasSequences: boolean;
  isCommon: boolean;
}): PasswordAnalysisResponse {
  const poolSize =
    (features.upper > 0 ? 26 : 0) +
    (features.lower > 0 ? 26 : 0) +
    (features.digits > 0 ? 10 : 0) +
    (features.symbols > 0 ? 33 : 0);
  const bitStrength = poolSize > 0 ? Math.floor(features.length * Math.log2(poolSize)) : 0;
  let score = Math.min(100, Math.max(0, Math.round((bitStrength / 90) * 100)));
  if (features.hasRepeats) score = Math.max(0, score - 15);
  if (features.hasSequences) score = Math.max(0, score - 20);
  if (features.isCommon) score = Math.min(score, 15);

  const strengthLabel: PasswordAnalysisResponse['strengthLabel'] =
    score >= 80 ? 'Very Strong' : score >= 60 ? 'Strong' : score >= 40 ? 'Medium' : 'Weak';

  let maskVuln: 'Negligible' | 'Moderate' | 'Critical' = 'Negligible';
  let resistance = score;
  if (features.isCommon || score < 40) {
    maskVuln = 'Critical';
    resistance = Math.min(25, score);
  } else if (score < 70 || features.hasSequences || features.hasRepeats) {
    maskVuln = 'Moderate';
    resistance = Math.max(30, score - 15);
  }

  return {
    score,
    strengthLabel,
    shannonEntropy: features.entropy,
    bitStrength,
    patterns: {
      hasRepeated: features.hasRepeats,
      hasSequential: features.hasSequences,
      details: [],
    },
    isCommon: features.isCommon,
    mlVerdict: {
      classifier: 'RandomForest (mock)',
      resistanceScore: resistance,
      confidence: Number((0.9 + Math.min(0.08, features.length / 100)).toFixed(2)),
      ngramPerplexity: Number((features.entropy * 3.4).toFixed(1)),
      maskAttackVulnerability: maskVuln,
      modelSummary:
        maskVuln === 'Critical'
          ? 'High probability of immediate compromise via dictionary or basic rule-based hashcat masks.'
          : maskVuln === 'Moderate'
          ? 'Resistant to naive brute-force, but exhibits structural repetition patterns susceptible to targeted attack masks.'
          : 'High resistance across Markov chain, dictionary, and character-level language model attacks.',
    },
  };
}

export function mockAnalyzePassword(password: string): PasswordAnalysisResponse {
  const entropyData = calculatePasswordEntropy(password);
  const patterns = detectPatterns(password);
  const isCommon = isCommonPassword(password);

  let maskVuln: 'Negligible' | 'Moderate' | 'Critical' = 'Negligible';
  let resistance = entropyData.score;

  if (isCommon || entropyData.score < 40) {
    maskVuln = 'Critical';
    resistance = Math.min(25, entropyData.score);
  } else if (entropyData.score < 70 || patterns.hasSequential || patterns.hasRepeated) {
    maskVuln = 'Moderate';
    resistance = Math.max(30, entropyData.score - 15);
  }

  const confidence = Number((0.92 + Math.min(0.07, (password.length / 100))).toFixed(2));
  const ngramPerplexity = Number((entropyData.shannonEntropy * 3.4).toFixed(1));

  return {
    score: entropyData.score,
    strengthLabel: entropyData.strengthLabel,
    shannonEntropy: entropyData.shannonEntropy,
    bitStrength: entropyData.bitStrength,
    patterns,
    isCommon,
    mlVerdict: {
      classifier: 'RandomForest + Char-CNN Ensemble v2.4',
      resistanceScore: resistance,
      confidence,
      ngramPerplexity,
      maskAttackVulnerability: maskVuln,
      modelSummary: maskVuln === 'Critical'
        ? 'High probability of immediate compromise via dictionary or basic rule-based hashcat masks.'
        : maskVuln === 'Moderate'
        ? 'Resistant to naive brute-force, but exhibits structural repetition patterns susceptible to targeted attack masks.'
        : 'High resistance across Markov chain, dictionary, and character-level language model attacks.',
    },
  };
}

export function mockAnalyzeUrl(url: string) {
  const realAnalysis = analyzeUrlString(url);
  
  // Blend with mock ML model output
  const mlConfidence = Number((0.88 + Math.random() * 0.08).toFixed(2));
  const mlPhishingProb = realAnalysis.phishingProbability;

  return {
    ...realAnalysis,
    mlPrediction: {
      modelName: 'LightGBM-URL-Guard-v3',
      probability: mlPhishingProb,
      confidence: mlConfidence,
      topContributingFeatures: [
        { name: 'Min Levenshtein Distance', weight: realAnalysis.typosquatMatch.isTyposquat ? 0.42 : 0.08 },
        { name: 'Host Shannon Entropy', weight: 0.28 },
        { name: 'Suspicious Subdomain Nesting', weight: realAnalysis.subdomainDepth > 2 ? 0.35 : 0.05 },
        { name: 'Protocol Encryption Flag', weight: realAnalysis.isHttps ? -0.15 : 0.30 },
      ],
    },
  };
}

export function mockAnalyzeEmail(text: string) {
  const realScan = scanEmailContent(text);

  // Synthetic NLP classifier feature breakdown
  const nlpConfidence = Number((0.91 + Math.random() * 0.06).toFixed(2));

  return {
    ...realScan,
    mlClassification: {
      modelName: 'DistilBERT-PhishSense-Transformer',
      urgencySignal: realScan.categoryCounts.urgency > 0 ? 0.88 : 0.12,
      credentialThreatSignal: realScan.categoryCounts.credential > 0 ? 0.95 : 0.08,
      financialPressureSignal: realScan.categoryCounts.financial > 0 ? 0.91 : 0.05,
      coercionSignal: realScan.categoryCounts.threat > 0 ? 0.84 : 0.09,
      overallPhishingScore: realScan.phishingProbability,
      confidence: nlpConfidence,
    },
  };
}
