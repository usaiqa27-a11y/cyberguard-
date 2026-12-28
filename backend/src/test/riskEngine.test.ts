import { describe, it, expect } from 'vitest';
import {
  calculateCompositeRisk,
  getRiskLevel,
  DEFAULT_WEIGHTS,
  ModuleScores,
} from '../lib/riskEngine';

describe('Cyber Risk Assessment Engine', () => {
  it('maps scores to correct risk tiers', () => {
    expect(getRiskLevel(95)).toBe('Low');
    expect(getRiskLevel(80)).toBe('Low');
    expect(getRiskLevel(79)).toBe('Moderate');
    expect(getRiskLevel(60)).toBe('Moderate');
    expect(getRiskLevel(59)).toBe('High');
    expect(getRiskLevel(40)).toBe('High');
    expect(getRiskLevel(39)).toBe('Critical');
    expect(getRiskLevel(0)).toBe('Critical');
  });

  it('calculates weighted composite score correctly', () => {
    const scores: ModuleScores = {
      password: 100,
      url: 100,
      email: 100,
      practices: 100,
    };
    const res = calculateCompositeRisk(scores, DEFAULT_WEIGHTS);
    expect(res.compositeScore).toBe(100);
    expect(res.riskLevel).toBe('Low');
    expect(res.recommendations.length).toBe(0);
  });

  it('generates prioritized recommendations for vulnerable modules', () => {
    const vulnerableScores: ModuleScores = {
      password: 20, // Critical vulnerability
      url: 50,      // High
      email: 85,    // Good
      practices: 60,// Moderate
    };

    const res = calculateCompositeRisk(vulnerableScores, DEFAULT_WEIGHTS);
    expect(res.compositeScore).toBeLessThan(60);
    expect(res.recommendations.length).toBeGreaterThan(0);

    // Highest severity recommendation should be first
    expect(res.recommendations[0].module).toBe('password');
    expect(res.recommendations[0].severity).toBe('Critical');
  });

  it('normalizes custom non-standard weight configurations', () => {
    const customWeights = {
      password: 0.5,
      url: 0.5,
      email: 0.5,
      practices: 0.5, // Total sum is 2.0 (200%), must auto-normalize to 25% each
    };

    const scores: ModuleScores = {
      password: 80,
      url: 80,
      email: 80,
      practices: 80,
    };

    const res = calculateCompositeRisk(scores, customWeights);
    expect(res.compositeScore).toBe(80);
  });
});
