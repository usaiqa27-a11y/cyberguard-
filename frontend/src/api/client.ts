/**
 * Swappable API Client Adapter
 * Switches between local browser mock layer and real FastAPI backend based on VITE_USE_MOCK.
 */

import { mockLogin, mockRegister, mockGetMe } from './mock/authMock';
import { mockAnalyzePasswordFeatures, mockAnalyzeUrl, mockAnalyzeEmail } from './mock/analysisMock';
import { mockAssessRisk, mockGetRiskHistory } from './mock/riskMock';
import { mockGetMlMetrics } from './mock/mlMock';
import { mockCryptoOperation } from './mock/cryptoMock';
import { mockGetAnomalyEvents } from './mock/anomalyMock';
import {
  API_ENDPOINTS,
  AuthResponse,
  UserProfile,
  MlModuleMetricsResponse,
  LoginEvent,
  PasswordFeaturesPayload,
} from './endpoints';
import {
  ModuleScores,
  ModuleWeights,
  AssessmentRecord,
  deleteAssessmentRecord,
} from '../lib/riskEngine';

// Default to true when unset; set VITE_USE_MOCK=false in .env to talk to FastAPI backend
const USE_MOCK: boolean = import.meta.env.VITE_USE_MOCK !== 'false';
const BASE_URL: string = (import.meta.env.VITE_API_BASE_URL || 'http://localhost:8000').replace(/\/$/, '');

const TOKEN_KEY = 'cyberguard_auth_token';

export function getStoredToken(): string | null {
  return localStorage.getItem(TOKEN_KEY);
}

export function setStoredToken(token: string | null): void {
  if (token) {
    localStorage.setItem(TOKEN_KEY, token);
  } else {
    localStorage.removeItem(TOKEN_KEY);
  }
}

/**
 * Simulates realistic network roundtrip latency (300ms - 700ms) for mock mode only
 */
async function simulateLatency<T>(result: T | (() => T | Promise<T>)): Promise<T> {
  const delay = Math.floor(Math.random() * 400) + 300;
  await new Promise(resolve => setTimeout(resolve, delay));
  if (typeof result === 'function') {
    return (result as () => T | Promise<T>)();
  }
  return result;
}

function formatErrorDetail(errJson: any, fallback: string): string {
  if (!errJson) return fallback;
  if (typeof errJson.detail === 'string') return errJson.detail;
  if (Array.isArray(errJson.detail) && errJson.detail.length > 0) {
    return errJson.detail
      .map((e: any) => (typeof e === 'string' ? e : e.msg || e.message || JSON.stringify(e)))
      .join('; ');
  }
  if (Array.isArray(errJson.errors) && errJson.errors.length > 0) {
    return errJson.errors.map((e: any) => `${e.field}: ${e.message}`).join('; ');
  }
  if (typeof errJson.message === 'string') return errJson.message;
  return fallback;
}

/**
 * Standard fetch helper for real FastAPI backend
 */
async function request<T>(endpoint: string, options: RequestInit = {}): Promise<T> {
  const token = getStoredToken();
  const headers: Record<string, string> = {
    'Content-Type': 'application/json',
    ...(options.headers as Record<string, string>),
  };

  if (token) {
    headers['Authorization'] = `Bearer ${token}`;
  }

  const response = await fetch(`${BASE_URL}${endpoint}`, {
    ...options,
    headers,
  });

  if (!response.ok) {
    let errorDetail = 'API Request Failed';
    try {
      const errJson = await response.json();
      errorDetail = formatErrorDetail(errJson, response.statusText || errorDetail);
    } catch {
      errorDetail = response.statusText || errorDetail;
    }

    // Trigger global logout on mid-session 401 (exclude login/register attempts)
    if (
      response.status === 401 &&
      !endpoint.startsWith(API_ENDPOINTS.AUTH_LOGIN) &&
      !endpoint.startsWith(API_ENDPOINTS.AUTH_REGISTER)
    ) {
      setStoredToken(null);
      window.dispatchEvent(new CustomEvent('cyberguard:unauthorized'));
    }

    throw new Error(errorDetail);
  }

  if (response.status === 204) {
    return undefined as T;
  }

  return response.json();
}

/**
 * Unified API Client Surface
 */
export const apiClient = {
  isMock: USE_MOCK,
  baseUrl: BASE_URL,

  auth: {
    async login(email: string, password: string): Promise<AuthResponse> {
      if (USE_MOCK) {
        return simulateLatency(() => {
          const res = mockLogin(email, password);
          setStoredToken(res.token);
          return res;
        });
      }
      const res = await request<AuthResponse>(API_ENDPOINTS.AUTH_LOGIN, {
        method: 'POST',
        body: JSON.stringify({ email, password }),
      });
      setStoredToken(res.token);
      return res;
    },

    async register(email: string, password: string, name: string): Promise<AuthResponse> {
      if (USE_MOCK) {
        return simulateLatency(() => {
          const res = mockRegister(email, password, name);
          setStoredToken(res.token);
          return res;
        });
      }
      const res = await request<AuthResponse>(API_ENDPOINTS.AUTH_REGISTER, {
        method: 'POST',
        body: JSON.stringify({ email, password, name }),
      });
      setStoredToken(res.token);
      return res;
    },

    async getMe(): Promise<UserProfile> {
      const token = getStoredToken();
      if (!token) throw new Error('Unauthenticated');

      if (USE_MOCK) {
        return simulateLatency(() => mockGetMe(token));
      }
      return request<UserProfile>(API_ENDPOINTS.AUTH_ME, {
        method: 'GET',
      });
    },

    logout(): void {
      setStoredToken(null);
    },
  },

  analyze: {
    /**
     * Zero-knowledge password verdict: sends extracted feature counts & entropy ONLY.
     * The raw password string is never transmitted to the backend.
     */
    async password(features: PasswordFeaturesPayload) {
      if (USE_MOCK) {
        return simulateLatency(() => mockAnalyzePasswordFeatures(features));
      }
      return request(API_ENDPOINTS.ANALYZE_PASSWORD, {
        method: 'POST',
        body: JSON.stringify(features),
      });
    },

    async getPasswordBloom(): Promise<{ m: number; k: number; bits_b64: string }> {
      if (USE_MOCK) {
        return { m: 0, k: 0, bits_b64: '' };
      }
      return request(API_ENDPOINTS.ANALYZE_PASSWORD_BLOOM, { method: 'GET' });
    },

    async url(url: string) {
      if (USE_MOCK) {
        return simulateLatency(() => mockAnalyzeUrl(url));
      }
      return request(API_ENDPOINTS.ANALYZE_URL, {
        method: 'POST',
        body: JSON.stringify({ url }),
      });
    },

    async email(text: string) {
      if (USE_MOCK) {
        return simulateLatency(() => mockAnalyzeEmail(text));
      }
      return request(API_ENDPOINTS.ANALYZE_EMAIL, {
        method: 'POST',
        body: JSON.stringify({ text }),
      });
    },
  },

  risk: {
    async assess(
      scores: ModuleScores,
      weights?: ModuleWeights,
      practicesAnswers?: Record<string, string>
    ): Promise<AssessmentRecord> {
      if (USE_MOCK) {
        return simulateLatency(() => mockAssessRisk(scores, weights));
      }
      return request<AssessmentRecord>(API_ENDPOINTS.RISK_ASSESS, {
        method: 'POST',
        body: JSON.stringify({
          scores,
          weights,
          ...(practicesAnswers ? { practices_answers: practicesAnswers } : {}),
        }),
      });
    },

    async getHistory(params?: {
      q?: string;
      level?: string;
      limit?: number;
      offset?: number;
    }): Promise<AssessmentRecord[]> {
      if (USE_MOCK) {
        return simulateLatency(() => mockGetRiskHistory());
      }
      const query = new URLSearchParams();
      if (params?.q) query.set('q', params.q);
      if (params?.level) query.set('level', params.level);
      if (params?.limit !== undefined) query.set('limit', String(params.limit));
      if (params?.offset !== undefined) query.set('offset', String(params.offset));
      const qs = query.toString();
      const res = await request<AssessmentRecord[] | { items: AssessmentRecord[] }>(
        `${API_ENDPOINTS.RISK_HISTORY}${qs ? `?${qs}` : ''}`,
        { method: 'GET' }
      );
      return Array.isArray(res) ? res : res.items || [];
    },

    async deleteHistory(id: string): Promise<void> {
      if (USE_MOCK) {
        deleteAssessmentRecord(id);
        return;
      }
      await request<void>(API_ENDPOINTS.RISK_HISTORY_ITEM(id), {
        method: 'DELETE',
      });
    },
  },

  ml: {
    async getMetrics(moduleName: string): Promise<MlModuleMetricsResponse> {
      if (USE_MOCK) {
        return simulateLatency(() => mockGetMlMetrics(moduleName));
      }
      return request<MlModuleMetricsResponse>(API_ENDPOINTS.ML_METRICS(moduleName), {
        method: 'GET',
      });
    },
  },

  crypto: {
    async runOperation(operation: string, payload: any): Promise<any> {
      if (USE_MOCK) {
        return simulateLatency(() => mockCryptoOperation(operation, payload));
      }
      return request(API_ENDPOINTS.CRYPTO_OP(operation), {
        method: 'POST',
        body: JSON.stringify(payload),
      });
    },
  },

  anomaly: {
    async getEvents(): Promise<LoginEvent[]> {
      if (USE_MOCK) {
        return simulateLatency(() => mockGetAnomalyEvents());
      }
      return request<LoginEvent[]>(API_ENDPOINTS.ANOMALY_EVENTS, {
        method: 'GET',
      });
    },

    async revokeEvent(id: string): Promise<{ id: string; status: string }> {
      if (USE_MOCK) {
        return simulateLatency(() => ({ id, status: 'BLOCKED' }));
      }
      return request<{ id: string; status: string }>(API_ENDPOINTS.ANOMALY_REVOKE(id), {
        method: 'POST',
      });
    },
  },
};
