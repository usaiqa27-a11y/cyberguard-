"""Levenshtein edit distance and typosquatting detection against top brands."""

import re
from typing import Any, Dict, List, Optional

TOP_LEGITIMATE_DOMAINS: List[str] = [
    "google.com",
    "paypal.com",
    "apple.com",
    "microsoft.com",
    "amazon.com",
    "netflix.com",
    "facebook.com",
    "chase.com",
    "bankofamerica.com",
    "github.com",
    "twitter.com",
    "instagram.com",
    "linkedin.com",
    "wellsfargo.com",
    "dropbox.com",
    "binance.com",
    "coinbase.com",
    "shopify.com",
    "cloudflare.com",
    "outlook.com",
    "yahoo.com",
    "wikipedia.org",
    "reddit.com",
    "ebay.com",
    "whatsapp.com",
]


def calculate_levenshtein(s1: str, s2: str) -> int:
    """Calculate single-row optimized Levenshtein distance between s1 and s2."""
    s1, s2 = s1.lower(), s2.lower()
    m, n = len(s1), len(s2)
    if m == 0:
        return n
    if n == 0:
        return m

    prev = list(range(n + 1))
    curr = [0] * (n + 1)

    for i in range(1, m + 1):
        curr[0] = i
        c1 = s1[i - 1]
        for j in range(1, n + 1):
            c2 = s2[j - 1]
            cost = 0 if c1 == c2 else 1
            curr[j] = min(curr[j - 1] + 1, prev[j] + 1, prev[j - 1] + cost)
        prev = curr[:]

    return prev[n]


def normalize_homoglyphs(domain: str) -> str:
    """Normalize common homoglyphs / visually ambiguous digit substitutions."""
    d = domain.lower()
    d = d.replace("0", "o")
    d = d.replace("1", "l")
    d = d.replace("3", "e")
    d = d.replace("4", "a")
    d = d.replace("5", "s")
    d = d.replace("8", "b")
    d = d.replace("vv", "w")
    d = d.replace("rn", "m")
    return d


def check_typosquatting(candidate_domain: str) -> Dict[str, Any]:
    """Check if candidate domain is typosquatting on any legitimate top brand."""
    if not candidate_domain:
        return {
            "isTyposquat": False,
            "minDistance": 999,
            "matchedTarget": None,
            "similarityRatio": 0.0,
            "reason": None,
        }

    clean_domain = candidate_domain.lower().strip()
    clean_domain = re.sub(r"^(?:https?://)?(?:www\.)?", "", clean_domain, flags=re.IGNORECASE)
    clean_domain = clean_domain.split("/")[0].split(":")[0]

    if clean_domain in TOP_LEGITIMATE_DOMAINS:
        return {
            "isTyposquat": False,
            "minDistance": 0,
            "matchedTarget": clean_domain,
            "similarityRatio": 1.0,
            "reason": "Exact match with legitimate top-tier domain",
        }

    normalized_candidate = normalize_homoglyphs(clean_domain)

    best_match: Optional[str] = None
    best_dist = 999
    best_ratio = 0.0
    homoglyph_triggered = False

    for legit in TOP_LEGITIMATE_DOMAINS:
        raw_dist = calculate_levenshtein(clean_domain, legit)
        norm_dist = calculate_levenshtein(normalized_candidate, normalize_homoglyphs(legit))
        effective_dist = min(raw_dist, norm_dist)
        max_len = max(len(clean_domain), len(legit))
        ratio = round((max_len - effective_dist) / max_len, 2)

        if effective_dist < best_dist:
            best_dist = effective_dist
            best_match = legit
            best_ratio = ratio
            homoglyph_triggered = norm_dist < raw_dist

    is_typosquat = (best_dist > 0 and best_dist <= 2 and best_ratio >= 0.75) or (
        homoglyph_triggered and best_dist <= 2
    )

    reason: Optional[str] = None
    if is_typosquat and best_match:
        if homoglyph_triggered:
            reason = f'Potential lookalike / homoglyph attack impersonating "{best_match}" (distance: {best_dist})'
        else:
            reason = f'Close edit distance ({best_dist}) to recognized brand "{best_match}"'

    return {
        "isTyposquat": is_typosquat,
        "minDistance": best_dist,
        "matchedTarget": best_match,
        "similarityRatio": best_ratio,
        "reason": reason,
    }
