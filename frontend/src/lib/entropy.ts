/**
 * Shannon Entropy and Password Complexity Analysis Engine
 * Computes theoretical entropy, search space bit strength, and offline crack time estimates.
 */

// Common weak and compromised passwords list
export const COMMON_PASSWORDS = new Set([
  'password', '123456', '123456789', 'guest', 'qwerty', '12345678', '111111',
  '12345', '123123', 'admin', 'welcome', 'login', 'football', 'iloveyou',
  'master', 'sunshine', 'princess', 'solo', 'monkey', 'dragon', 'starwars',
  'freedom', 'pass123', 'p@ssword', 'letmein', 'shadow', 'trustno1', 'secret',
  'charlie', 'donald', 'superman', 'batman', 'default', 'root', 'hunter2',
  'computer', 'security', 'cisco', 'system', 'access', 'testing', 'killer'
]);

/**
 * Calculates standard Shannon Entropy: H = - sum(p_i * log2(p_i))
 * Returns entropy per character (in bits).
 */
export function calculateShannonEntropy(input: string): number {
  if (!input || input.length === 0) return 0;
  
  const freqMap: Record<string, number> = {};
  for (const char of input) {
    freqMap[char] = (freqMap[char] || 0) + 1;
  }

  const len = input.length;
  let entropy = 0;

  for (const count of Object.values(freqMap)) {
    const p = count / len;
    entropy -= p * Math.log2(p);
  }

  return Number(entropy.toFixed(3));
}

/**
 * Calculates character pool size based on character classes present
 */
export function getCharacterPoolSize(password: string): {
  poolSize: number;
  hasLower: boolean;
  hasUpper: boolean;
  hasDigit: boolean;
  hasSymbol: boolean;
} {
  const hasLower = /[a-z]/.test(password);
  const hasUpper = /[A-Z]/.test(password);
  const hasDigit = /[0-9]/.test(password);
  const hasSymbol = /[^a-zA-Z0-9]/.test(password);

  let poolSize = 0;
  if (hasLower) poolSize += 26;
  if (hasUpper) poolSize += 26;
  if (hasDigit) poolSize += 10;
  if (hasSymbol) poolSize += 33;

  return { poolSize, hasLower, hasUpper, hasDigit, hasSymbol };
}

/**
 * Calculates total password search space entropy: E = L * log2(R)
 * Accounts for penalties (repeated characters, sequential strings, dictionary words).
 */
export function calculatePasswordEntropy(password: string): {
  shannonEntropy: number;
  poolSize: number;
  bitStrength: number;
  score: number; // 0 to 100
  strengthLabel: 'Weak' | 'Medium' | 'Strong' | 'Very Strong';
} {
  if (!password) {
    return {
      shannonEntropy: 0,
      poolSize: 0,
      bitStrength: 0,
      score: 0,
      strengthLabel: 'Weak',
    };
  }

  const shannon = calculateShannonEntropy(password);
  const { poolSize } = getCharacterPoolSize(password);

  // Raw theoretical bits: length * log2(poolSize)
  let rawBits = poolSize > 0 ? password.length * Math.log2(poolSize) : 0;

  // Penalties for poor structure
  const patterns = detectPatterns(password);
  if (patterns.hasRepeated) rawBits *= 0.85;
  if (patterns.hasSequential) rawBits *= 0.85;
  if (isCommonPassword(password)) rawBits = Math.min(rawBits, 18);

  const bitStrength = Math.max(0, Math.round(rawBits));

  // Map bit strength to 0-100 score
  // < 35 bits: Weak (0-39)
  // 35-59 bits: Medium (40-64)
  // 60-79 bits: Strong (65-84)
  // 80+ bits: Very Strong (85-100)
  let score = 0;
  let strengthLabel: 'Weak' | 'Medium' | 'Strong' | 'Very Strong' = 'Weak';

  if (bitStrength < 35) {
    score = Math.min(39, Math.round((bitStrength / 35) * 39));
    strengthLabel = 'Weak';
  } else if (bitStrength < 60) {
    score = 40 + Math.round(((bitStrength - 35) / 25) * 24);
    strengthLabel = 'Medium';
  } else if (bitStrength < 80) {
    score = 65 + Math.round(((bitStrength - 60) / 20) * 19);
    strengthLabel = 'Strong';
  } else {
    score = Math.min(100, 85 + Math.round(((bitStrength - 80) / 40) * 15));
    strengthLabel = 'Very Strong';
  }

  return {
    shannonEntropy: shannon,
    poolSize,
    bitStrength,
    score,
    strengthLabel,
  };
}

/**
 * Estimates offline cracking time assuming high-end GPU cluster (10^10 hashes/second)
 */
export function estimateCrackTime(bitStrength: number): { seconds: number; display: string } {
  if (bitStrength <= 0) return { seconds: 0, display: 'Instant' };
  
  // 10 billion guesses/sec
  const guessesPerSecond = 1e10;
  const totalCombinations = Math.pow(2, bitStrength);
  const seconds = totalCombinations / (2 * guessesPerSecond); // average case (50% keyspace)

  if (seconds < 1) return { seconds, display: 'Instant (< 1 second)' };
  if (seconds < 60) return { seconds, display: `${Math.round(seconds)} seconds` };
  if (seconds < 3600) return { seconds, display: `${Math.round(seconds / 60)} minutes` };
  if (seconds < 86400) return { seconds, display: `${Math.round(seconds / 3600)} hours` };
  if (seconds < 31536000) return { seconds, display: `${Math.round(seconds / 86400)} days` };
  if (seconds < 31536000 * 100) return { seconds, display: `${Math.round(seconds / 31536000)} years` };
  if (seconds < 31536000 * 1000000) return { seconds, display: `${Math.round(seconds / (31536000 * 1000))} millennia` };
  return { seconds, display: 'Centuries (Virtually Uncrackable)' };
}

/**
 * Detects patterns like sequential numbers/letters and repeated substrings
 */
export function detectPatterns(input: string): {
  hasRepeated: boolean;
  hasSequential: boolean;
  details: string[];
} {
  const details: string[] = [];
  const lower = input.toLowerCase();

  // Check 3+ identical consecutive characters (e.g. 'aaa', '111')
  const repeatedRegex = /(.)\1{2,}/;
  const hasRepeated = repeatedRegex.test(lower);
  if (hasRepeated) {
    details.push('Contains 3 or more repeated identical characters');
  }

  // Check sequential sequences (e.g. '123', 'abc', 'xyz', 'qwe')
  let hasSequential = false;
  const sequences = [
    '0123456789',
    '9876543210',
    'abcdefghijklmnopqrstuvwxyz',
    'zyxwvutsrqponmlkjihgfedcba',
    'qwertyuiop',
    'asdfghjkl',
    'zxcvbnm'
  ];

  for (const seq of sequences) {
    for (let i = 0; i <= seq.length - 3; i++) {
      const sub = seq.substring(i, i + 3);
      if (lower.includes(sub)) {
        hasSequential = true;
        details.push(`Contains sequential sequence pattern "${sub}"`);
        break;
      }
    }
    if (hasSequential) break;
  }

  return {
    hasRepeated,
    hasSequential,
    details,
  };
}

/**
 * Checks if password exists in common passwords dictionary
 */
export function isCommonPassword(password: string): boolean {
  if (!password) return false;
  return COMMON_PASSWORDS.has(password.toLowerCase().trim());
}
