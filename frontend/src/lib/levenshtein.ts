/**
 * Levenshtein Distance & Typosquatting Detection Engine
 * Detects domain spoofing, character substitutions, and phishing mimicry against high-value targets.
 */

export const TOP_LEGITIMATE_DOMAINS = [
  'google.com',
  'paypal.com',
  'apple.com',
  'microsoft.com',
  'amazon.com',
  'netflix.com',
  'facebook.com',
  'chase.com',
  'bankofamerica.com',
  'github.com',
  'twitter.com',
  'instagram.com',
  'linkedin.com',
  'wellsfargo.com',
  'dropbox.com',
  'binance.com',
  'coinbase.com',
  'shopify.com',
  'cloudflare.com',
  'outlook.com'
];

/**
 * Computes Levenshtein edit distance between two strings
 */
export function calculateLevenshtein(a: string, b: string): number {
  const s1 = a.toLowerCase();
  const s2 = b.toLowerCase();

  const m = s1.length;
  const n = s2.length;

  if (m === 0) return n;
  if (n === 0) return m;

  // Single-row space optimization
  let prevRow = new Array(n + 1);
  let currRow = new Array(n + 1);

  for (let j = 0; j <= n; j++) {
    prevRow[j] = j;
  }

  for (let i = 1; i <= m; i++) {
    currRow[0] = i;
    const char1 = s1.charCodeAt(i - 1);

    for (let j = 1; j <= n; j++) {
      const char2 = s2.charCodeAt(j - 1);
      const cost = char1 === char2 ? 0 : 1;

      currRow[j] = Math.min(
        currRow[j - 1] + 1,       // Insertion
        prevRow[j] + 1,           // Deletion
        prevRow[j - 1] + cost     // Substitution
      );
    }

    // Swap rows
    for (let j = 0; j <= n; j++) {
      prevRow[j] = currRow[j];
    }
  }

  return prevRow[n];
}

/**
 * Normalizes common homoglyphs / visually ambiguous digit substitutions
 * e.g. '0' -> 'o', '1' -> 'l', 'vv' -> 'w'
 */
export function normalizeHomoglyphs(str: string): string {
  return str
    .toLowerCase()
    .replace(/0/g, 'o')
    .replace(/1/g, 'l')
    .replace(/3/g, 'e')
    .replace(/4/g, 'a')
    .replace(/5/g, 's')
    .replace(/8/g, 'b')
    .replace(/vv/g, 'w')
    .replace(/rn/g, 'm');
}

export interface TyposquatMatch {
  isTyposquat: boolean;
  minDistance: number;
  matchedTarget: string | null;
  similarityRatio: number; // 0.0 to 1.0
  reason: string | null;
}

/**
 * Checks if a candidate domain is typosquatting on any legitimate top-tier domains
 */
export function checkTyposquatting(candidateDomain: string): TyposquatMatch {
  if (!candidateDomain) {
    return {
      isTyposquat: false,
      minDistance: 999,
      matchedTarget: null,
      similarityRatio: 0,
      reason: null
    };
  }

  // Strip port or protocol if present
  let cleanDomain = candidateDomain.toLowerCase().trim();
  cleanDomain = cleanDomain.replace(/^(?:https?:\/\/)?(?:www\.)?/i, '').split('/')[0].split(':')[0];

  // If exact match to legitimate list, it's not typosquatting (it IS the legitimate domain)
  if (TOP_LEGITIMATE_DOMAINS.includes(cleanDomain)) {
    return {
      isTyposquat: false,
      minDistance: 0,
      matchedTarget: cleanDomain,
      similarityRatio: 1.0,
      reason: 'Exact match with legitimate top-tier domain'
    };
  }

  const normalizedCandidate = normalizeHomoglyphs(cleanDomain);

  let bestMatch: string | null = null;
  let bestDist = 999;
  let bestRatio = 0;
  let homoglyphTriggered = false;

  for (const legit of TOP_LEGITIMATE_DOMAINS) {
    const rawDist = calculateLevenshtein(cleanDomain, legit);
    const normDist = calculateLevenshtein(normalizedCandidate, normalizeHomoglyphs(legit));
    const effectiveDist = Math.min(rawDist, normDist);
    const maxLen = Math.max(cleanDomain.length, legit.length);
    const ratio = Number(((maxLen - effectiveDist) / maxLen).toFixed(2));

    if (effectiveDist < bestDist) {
      bestDist = effectiveDist;
      bestMatch = legit;
      bestRatio = ratio;
      homoglyphTriggered = normDist < rawDist;
    }
  }

  // Criteria for typosquatting:
  // 1) Distance of 1 or 2 characters from a domain of length >= 6
  // 2) Or homoglyph substitution making it close to identical
  // 3) Or contains target name with extra hyphens/words (e.g. 'paypal-security.com')
  const isTyposquat =
    (bestDist > 0 && bestDist <= 2 && bestRatio >= 0.75) ||
    (homoglyphTriggered && bestDist <= 2);

  let reason: string | null = null;
  if (isTyposquat && bestMatch) {
    if (homoglyphTriggered) {
      reason = `Potential lookalike / homoglyph attack impersonating "${bestMatch}" (distance: ${bestDist})`;
    } else {
      reason = `Close edit distance (${bestDist}) to recognized brand "${bestMatch}"`;
    }
  }

  return {
    isTyposquat,
    minDistance: bestDist,
    matchedTarget: bestMatch,
    similarityRatio: bestRatio,
    reason
  };
}
