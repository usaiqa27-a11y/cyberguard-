import { describe, it, expect } from 'vitest';
import { scanEmailContent } from '../lib/keywordScan';

describe('Multi-Pattern Email Keyword Threat Scanner', () => {
  it('handles empty text cleanly', () => {
    const res = scanEmailContent('');
    expect(res.totalMatches).toBe(0);
    expect(res.riskScore).toBe(100);
    expect(res.phishingProbability).toBe(0);
  });

  it('detects urgency and credential harvesting phrases', () => {
    const sample = 'Please verify your password immediately or your account will be terminated.';
    const res = scanEmailContent(sample);

    expect(res.totalMatches).toBeGreaterThanOrEqual(2);
    expect(res.categoryCounts.credential).toBeGreaterThan(0);
    expect(res.categoryCounts.urgency).toBeGreaterThan(0);
    expect(res.phishingProbability).toBeGreaterThan(0.5);
    expect(res.riskScore).toBeLessThan(50);
  });

  it('detects wire transfer and invoice pressure', () => {
    const sample = 'Please execute the wire transfer for the invoice attached within 24 hours.';
    const res = scanEmailContent(sample);

    expect(res.categoryCounts.financial).toBeGreaterThan(0);
    expect(res.categoryCounts.urgency).toBeGreaterThan(0);
  });

  it('produces clean non-overlapping segments for safe rendering', () => {
    const sample = 'Click here to log in immediately and confirm your identity.';
    const res = scanEmailContent(sample);

    // Reconstructing text from segments should equal the original string
    const reconstructed = res.segments.map(s => s.text).join('');
    expect(reconstructed).toBe(sample);
  });

  it('rates benign text with minimal or zero risk', () => {
    const sample = 'Hi Sarah, let us review the sprint design assets tomorrow at 10 AM in Room 4.';
    const res = scanEmailContent(sample);

    expect(res.totalMatches).toBe(0);
    expect(res.riskScore).toBe(100);
    expect(res.phishingProbability).toBe(0);
  });
});
