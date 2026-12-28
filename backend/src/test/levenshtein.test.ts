import { describe, it, expect } from 'vitest';
import {
  calculateLevenshtein,
  normalizeHomoglyphs,
  checkTyposquatting,
} from '../lib/levenshtein';

describe('Levenshtein Distance & Typosquatting Detection', () => {
  it('computes accurate edit distance between strings', () => {
    expect(calculateLevenshtein('kitten', 'sitting')).toBe(3);
    expect(calculateLevenshtein('paypal', 'paypal')).toBe(0);
    expect(calculateLevenshtein('paypal', 'paypa1')).toBe(1);
    expect(calculateLevenshtein('google', 'g00gle')).toBe(2);
  });

  it('normalizes common homoglyphs and number substitutions', () => {
    expect(normalizeHomoglyphs('paypa1')).toBe('paypal');
    expect(normalizeHomoglyphs('g00gle')).toBe('google');
    expect(normalizeHomoglyphs('micr0s0ft')).toBe('microsoft');
  });

  it('detects typosquatting impersonation for lookalike domains', () => {
    const res1 = checkTyposquatting('paypa1.com');
    expect(res1.isTyposquat).toBe(true);
    expect(res1.matchedTarget).toBe('paypal.com');

    const res2 = checkTyposquatting('https://g00gle.com/search');
    expect(res2.isTyposquat).toBe(true);
    expect(res2.matchedTarget).toBe('google.com');
  });

  it('recognizes exact legitimate domain without false positive', () => {
    const res = checkTyposquatting('paypal.com');
    expect(res.isTyposquat).toBe(false);
    expect(res.similarityRatio).toBe(1.0);
  });

  it('clears unrelated distinct domains', () => {
    const res = checkTyposquatting('randomlocalbakery.org');
    expect(res.isTyposquat).toBe(false);
  });
});
