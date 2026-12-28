import {
  calculateCompositeRisk,
  getStoredHistory,
  saveAssessmentRecord,
  AssessmentRecord,
  ModuleScores,
  ModuleWeights,
  DEFAULT_WEIGHTS,
} from '../../lib/riskEngine';

// Seed sample historical assessments if storage is empty
const INITIAL_SAMPLE_HISTORY: AssessmentRecord[] = [
  {
    id: 'asmt_2026_0901',
    timestamp: '2026-10-12T14:30:00Z',
    compositeScore: 48,
    mlRiskScore: 44,
    riskLevel: 'High',
    moduleScores: { password: 35, url: 55, email: 42, practices: 60 },
    weights: DEFAULT_WEIGHTS,
    recommendations: [
      {
        id: 'rec_init_1',
        module: 'password',
        title: 'Replace Common Pattern Passwords',
        description: 'Passwords used on key services matched predictable sequential patterns.',
        severity: 'Critical',
        impactPoints: 16,
        actionRoute: '/analyzer/password',
        actionLabel: 'Upgrade Password',
      },
    ],
  },
  {
    id: 'asmt_2026_0902',
    timestamp: '2026-10-14T11:15:00Z',
    compositeScore: 64,
    mlRiskScore: 62,
    riskLevel: 'Moderate',
    moduleScores: { password: 65, url: 60, email: 58, practices: 72 },
    weights: DEFAULT_WEIGHTS,
    recommendations: [
      {
        id: 'rec_init_2',
        module: 'email',
        title: 'Review Phishing Red Flags',
        description: 'Pasted email showed elevated urgency and link ambiguity indicators.',
        severity: 'High',
        impactPoints: 11,
        actionRoute: '/analyzer/email',
        actionLabel: 'Analyze Emails',
      },
    ],
  },
  {
    id: 'asmt_2026_0903',
    timestamp: '2026-10-17T09:45:00Z',
    compositeScore: 82,
    mlRiskScore: 84,
    riskLevel: 'Low',
    moduleScores: { password: 88, url: 80, email: 75, practices: 85 },
    weights: DEFAULT_WEIGHTS,
    recommendations: [
      {
        id: 'rec_init_3',
        module: 'practices',
        title: 'Enforce Hardware FIDO2 Security Keys',
        description: 'Strengthen 2FA coverage by migrating SMS codes to hardware authentication tokens.',
        severity: 'Medium',
        impactPoints: 4,
        actionRoute: '/practices',
        actionLabel: 'Review Practices',
      },
    ],
  },
];

export function mockGetRiskHistory(): AssessmentRecord[] {
  const history = getStoredHistory();
  if (history.length === 0) {
    for (const item of INITIAL_SAMPLE_HISTORY) {
      saveAssessmentRecord(item);
    }
    return INITIAL_SAMPLE_HISTORY;
  }
  return history;
}

export function mockAssessRisk(scores: ModuleScores, weights?: ModuleWeights): AssessmentRecord {
  const effectiveWeights = weights || DEFAULT_WEIGHTS;
  const evaluation = calculateCompositeRisk(scores, effectiveWeights);

  const newRecord: AssessmentRecord = {
    id: `asmt_${Date.now()}`,
    timestamp: new Date().toISOString(),
    compositeScore: evaluation.compositeScore,
    mlRiskScore: evaluation.mlRiskScore,
    riskLevel: evaluation.riskLevel,
    moduleScores: scores,
    weights: effectiveWeights,
    recommendations: evaluation.recommendations,
  };

  saveAssessmentRecord(newRecord);
  return newRecord;
}
