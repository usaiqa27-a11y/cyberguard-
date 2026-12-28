import { describe, it, expect } from 'vitest';
import {
  calculateShannonEntropy,
  calculatePasswordEntropy,
  detectPatterns,
  isCommonPassword,
  estimateCrackTime,
} from '../lib/entropy';

describe('Shannon Entropy & Password Complexity', () => {
  it('computes 0 entropy for empty string', () => {
    expect(calculateShannonEntropy('')).toBe(0);
  });

  it('computes 0 entropy for repeated single character (e.g. "aaaa")', () => {
    expect(calculateShannonEntropy('aaaa')).toBe(0);
  });

  it('computes higher entropy for high-diversity strings', () => {
    const low = calculateShannonEntropy('abcabc');
    const high = calculateShannonEntropy('aB3!zQ8#');
    expect(high).toBeGreaterThan(low);
  });

  it('identifies common weak passwords', () => {
    expect(isCommonPassword('password')).toBe(true);
    expect(isCommonPassword('123456')).toBe(true);
    expect(isCommonPassword('P@ssw0rd!Unique2026')).toBe(false);
  });

  it('detects sequential and repeated character patterns', () => {
    const resSeq = detectPatterns('myPass123word');
    expect(resSeq.hasSequential).toBe(true);

    const resRepeat = detectPatterns('myPaaassword');
    expect(resRepeat.hasRepeated).toBe(true);

    const resClean = detectPatterns('mY!9vK#2zP');
    expect(resClean.hasSequential).toBe(false);
    expect(resClean.hasRepeated).toBe(false);
  });

  it('calculates password strength label and score accurately', () => {
    const weak = calculatePasswordEntropy('123456');
    expect(weak.strengthLabel).toBe('Weak');
    expect(weak.score).toBeLessThan(40);

    const strong = calculatePasswordEntropy('K9#mQ!99zL@pX8$w');
    expect(strong.strengthLabel).toBe('Very Strong');
    expect(strong.score).toBeGreaterThanOrEqual(85);
  });

  it('estimates crack time correctly for low vs high bit strength', () => {
    const quick = estimateCrackTime(10);
    expect(quick.display).toContain('Instant');

    const longTime = estimateCrackTime(90);
    expect(longTime.display).toContain('Centuries');
  });
});
