/**
 * API Endpoints & Request/Response Contracts
 * Compatible with future FastAPI backend.
 */

export const API_ENDPOINTS = {
  AUTH_REGISTER: '/auth/register',
  AUTH_LOGIN: '/auth/login',
  AUTH_ME: '/auth/me',
  ANALYZE_PASSWORD: '/analyze/password',
  ANALYZE_PASSWORD_BLOOM: '/analyze/password/bloom',
  ANALYZE_URL: '/analyze/url',
  ANALYZE_EMAIL: '/analyze/email',
  RISK_ASSESS: '/risk/assess',
  RISK_HISTORY: '/risk/history',
  RISK_HISTORY_ITEM: (id: string) => `/risk/history/${encodeURIComponent(id)}`,
  ML_METRICS: (moduleName: string) => `/ml/metrics/${moduleName}`,
  CRYPTO_OP: (operation: string) => `/crypto/${operation}`,
  ANOMALY_EVENTS: '/anomaly/events',
  ANOMALY_REVOKE: (id: string) => `/anomaly/events/${encodeURIComponent(id)}/revoke`,
} as const;

export interface PasswordFeaturesPayload {
  length: number;
  upper: number;
  lower: number;
  digits: number;
  symbols: number;
  entropy: number;
  hasRepeats: boolean;
  hasSequences: boolean;
  isCommon: boolean;
}

export interface UserProfile {
  id: string;
  email: string;
  name: string;
  role: string;
  avatarUrl?: string;
  createdAt: string;
}

export interface AuthResponse {
  token: string;
  user: UserProfile;
}

export interface MlModelMetric {
  algorithm: string;
  accuracy: number;
  precision: number;
  recall: number;
  f1Score: number;
  rocAuc: number;
  latencyMs: number;
  isChampion: boolean;
}

export interface ConfusionMatrixData {
  truePositive: number;
  falsePositive: number;
  falseNegative: number;
  trueNegative: number;
}

export interface RocCurvePoint {
  fpr: number; // False Positive Rate (0 - 1)
  tpr: number; // True Positive Rate (0 - 1)
}

export interface FeatureImportance {
  feature: string;
  importance: number; // 0.0 - 1.0
  description: string;
}

export interface MlModuleMetricsResponse {
  module: string;
  datasetName: string;
  datasetSize: number;
  methodology: {
    split: string;
    validation: string;
    featureCount: number;
    notes: string;
  };
  models: MlModelMetric[];
  confusionMatrix: ConfusionMatrixData;
  rocCurve: RocCurvePoint[];
  featureImportances: FeatureImportance[];
}

export interface LoginEvent {
  id: string;
  timestamp: string;
  ipAddress: string;
  location: string;
  device: string;
  browser: string;
  status: 'SUCCESS' | 'FAILED' | 'BLOCKED';
  anomalyScore: number; // 0 - 100
  isSuspicious: boolean;
  anomalyReason?: string;
}
