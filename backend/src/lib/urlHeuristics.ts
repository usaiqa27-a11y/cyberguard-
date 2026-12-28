/**
 * URL and Phishing Heuristics Inspection Engine
 * Analyzes URL strings safely strictly in-memory without making network requests.
 */

import { calculateShannonEntropy } from './entropy';
import { checkTyposquatting, TyposquatMatch } from './levenshtein';

export interface UrlIndicator {
  id: string;
  label: string;
  severity: 'critical' | 'high' | 'warning' | 'info';
  description: string;
  impactScore: number; // Penalty points 0-35
}

export interface UrlAnalysisResult {
  inputUrl: string;
  cleanHost: string;
  protocol: string;
  isHttps: boolean;
  isIpAddress: boolean;
  domainEntropy: number;
  subdomainDepth: number;
  urlLength: number;
  typosquatMatch: TyposquatMatch;
  indicators: UrlIndicator[];
  phishingProbability: number; // 0.0 to 1.0
  securityScore: number;       // 0 to 100
  verdict: 'Safe' | 'Suspicious' | 'Malicious';
}

const SUSPICIOUS_KEYWORDS = [
  'login', 'verify', 'banking', 'secure', 'update', 'account', 'wallet',
  'signin', 'free', 'bonus', 'paypal', 'apple', 'microsoft', 'recover',
  'credential', 'confirm', 'auth', 'support', 'billing', 'security'
];

/**
 * Checks if a hostname is an IPv4 or IPv6 literal
 */
export function isIpHostname(hostname: string): boolean {
  // IPv4 regex
  const ipv4Regex = /^(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/;
  // Simple IPv6 test
  const ipv6Regex = /^\[?[a-fA-F0-9:]+\]?$/;
  return ipv4Regex.test(hostname) || (hostname.includes(':') && ipv6Regex.test(hostname));
}

/**
 * Analyzes a URL string purely through heuristics without triggering network connections
 */
export function analyzeUrlString(rawUrl: string): UrlAnalysisResult {
  const trimmed = (rawUrl || '').trim();
  if (!trimmed) {
    return {
      inputUrl: '',
      cleanHost: '',
      protocol: '',
      isHttps: false,
      isIpAddress: false,
      domainEntropy: 0,
      subdomainDepth: 0,
      urlLength: 0,
      typosquatMatch: { isTyposquat: false, minDistance: 0, matchedTarget: null, similarityRatio: 0, reason: null },
      indicators: [],
      phishingProbability: 0,
      securityScore: 100,
      verdict: 'Safe'
    };
  }

  // Prepend protocol if missing for URL parsing
  let parsedUrl: URL;
  let hasExplicitProtocol = /^https?:\/\//i.test(trimmed);
  try {
    parsedUrl = new URL(hasExplicitProtocol ? trimmed : `https://${trimmed}`);
  } catch {
    // Malformed fallback
    return {
      inputUrl: trimmed,
      cleanHost: trimmed.split('/')[0],
      protocol: 'invalid',
      isHttps: false,
      isIpAddress: false,
      domainEntropy: 0,
      subdomainDepth: 0,
      urlLength: trimmed.length,
      typosquatMatch: { isTyposquat: false, minDistance: 0, matchedTarget: null, similarityRatio: 0, reason: null },
      indicators: [{
        id: 'malformed_url',
        label: 'Malformed URL Syntax',
        severity: 'critical',
        description: 'The supplied string cannot be parsed as a valid uniform resource locator.',
        impactScore: 40,
      }],
      phishingProbability: 0.85,
      securityScore: 15,
      verdict: 'Malicious'
    };
  }

  const protocol = hasExplicitProtocol ? parsedUrl.protocol.replace(':', '') : 'http (implicit)';
  const isHttps = protocol.toLowerCase() === 'https';
  const hostname = parsedUrl.hostname.toLowerCase();
  const urlLength = trimmed.length;

  const isIp = isIpHostname(hostname);
  const domainEntropy = calculateShannonEntropy(hostname);

  // Subdomain depth calculation (e.g., sub.sub.example.com -> 2 subdomains)
  const hostParts = hostname.split('.');
  const subdomainDepth = hostParts.length > 2 ? hostParts.length - 2 : 0;

  // Typosquatting check
  const typosquatMatch = checkTyposquatting(hostname);

  const indicators: UrlIndicator[] = [];
  let totalPenalty = 0;

  // 1. Protocol check
  if (!isHttps) {
    indicators.push({
      id: 'no_https',
      label: 'Unencrypted HTTP Protocol',
      severity: 'warning',
      description: 'The connection lacks TLS encryption, leaving data vulnerable to interception and man-in-the-middle attacks.',
      impactScore: 15,
    });
    totalPenalty += 15;
  }

  // 2. IP Host check
  if (isIp) {
    indicators.push({
      id: 'ip_hostname',
      label: 'Direct IP Host Address',
      severity: 'critical',
      description: 'URL relies on raw IP address rather than a registered domain name, a hallmark of evasion in phishing campaigns.',
      impactScore: 35,
    });
    totalPenalty += 35;
  }

  // 3. Typosquatting
  if (typosquatMatch.isTyposquat) {
    indicators.push({
      id: 'typosquat_detected',
      label: 'Typosquatting Domain Imitation',
      severity: 'critical',
      description: typosquatMatch.reason || `Target domain closely mimics reputable brand "${typosquatMatch.matchedTarget}".`,
      impactScore: 40,
    });
    totalPenalty += 40;
  }

  // 4. Subdomain depth
  if (subdomainDepth >= 3) {
    indicators.push({
      id: 'excessive_subdomains',
      label: `Excessive Subdomain Nesting (${subdomainDepth} levels)`,
      severity: 'high',
      description: 'Adversaries frequently stack multiple subdomains to obfuscate actual ownership on mobile screens.',
      impactScore: 20,
    });
    totalPenalty += 20;
  }

  // 5. Length inspection
  if (urlLength > 100) {
    indicators.push({
      id: 'long_url',
      label: `Suspicious URL Length (${urlLength} characters)`,
      severity: 'warning',
      description: 'Excessively long URLs are commonly generated by phishing kits to embed tokenized tracking payloads.',
      impactScore: 12,
    });
    totalPenalty += 12;
  }

  // 6. Suspicious characters
  if (trimmed.includes('@')) {
    indicators.push({
      id: 'auth_at_symbol',
      label: 'Credential "@" Symbol Obfuscation',
      severity: 'critical',
      description: 'The "@" character in URLs can cause browsers to discard leading text as credentials, masking real host destination.',
      impactScore: 35,
    });
    totalPenalty += 35;
  }

  if (hostname.startsWith('xn--') || /[^\x00-\x7F]/.test(hostname)) {
    indicators.push({
      id: 'punycode_homoglyph',
      label: 'Punycode / Internationalized Domain Name',
      severity: 'high',
      description: 'Uses Cyrillic or non-Latin glyphs (IDN homograph attack) to visually counterfeit legitimate ASCII domains.',
      impactScore: 25,
    });
    totalPenalty += 25;
  }

  // 7. Domain Entropy (DGA detection)
  if (domainEntropy > 3.7 && hostname.length > 12) {
    indicators.push({
      id: 'high_entropy_domain',
      label: `High Domain Entropy (${domainEntropy.toFixed(2)} bits/char)`,
      severity: 'high',
      description: 'Unusually randomized domain naming characteristic of algorithmically generated command & control domains.',
      impactScore: 20,
    });
    totalPenalty += 20;
  }

  // 8. Suspicious keywords in path or subdomain
  const foundKeywords = SUSPICIOUS_KEYWORDS.filter(k => trimmed.toLowerCase().includes(k));
  if (foundKeywords.length >= 2 && !typosquatMatch.isTyposquat) {
    indicators.push({
      id: 'suspicious_keywords',
      label: `Security / Authentication Keywords (${foundKeywords.slice(0, 3).join(', ')})`,
      severity: 'warning',
      description: 'Contains concentrated keywords often associated with credential interception portals.',
      impactScore: 15,
    });
    totalPenalty += 15;
  }

  // Calculate final score and probability
  const securityScore = Math.max(0, 100 - totalPenalty);
  const phishingProbability = Number(Math.min(1.0, (totalPenalty / 70)).toFixed(2));

  let verdict: 'Safe' | 'Suspicious' | 'Malicious' = 'Safe';
  if (securityScore < 45 || phishingProbability > 0.65) {
    verdict = 'Malicious';
  } else if (securityScore < 75 || phishingProbability > 0.3) {
    verdict = 'Suspicious';
  }

  return {
    inputUrl: trimmed,
    cleanHost: hostname,
    protocol,
    isHttps,
    isIpAddress: isIp,
    domainEntropy,
    subdomainDepth,
    urlLength,
    typosquatMatch,
    indicators,
    phishingProbability,
    securityScore,
    verdict,
  };
}
