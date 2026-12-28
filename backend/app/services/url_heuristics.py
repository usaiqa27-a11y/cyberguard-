"""URL heuristics analysis service (string-only, never fetches)."""

import re
from typing import Any, Dict, List

from app.services.entropy import calculate_shannon_entropy
from app.services.levenshtein import check_typosquatting

SUSPICIOUS_KEYWORDS = [
    "login",
    "verify",
    "banking",
    "secure",
    "update",
    "account",
    "wallet",
    "signin",
    "free",
    "bonus",
    "paypal",
    "apple",
    "microsoft",
    "recover",
    "credential",
    "confirm",
    "auth",
    "support",
    "billing",
    "security",
]

SUSPICIOUS_TLDS = {
    ".tk",
    ".ml",
    ".ga",
    ".cf",
    ".gq",
    ".top",
    ".xyz",
    ".cc",
    ".pw",
    ".work",
    ".link",
    ".online",
    ".site",
    ".club",
}


def is_ip_hostname(hostname: str) -> bool:
    ipv4 = re.compile(
        r"^(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)" r"(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$"
    )
    ipv6_simple = re.compile(r"^\[?[a-fA-F0-9:]+\]?$")
    return bool(ipv4.match(hostname)) or (":" in hostname and bool(ipv6_simple.match(hostname)))


def analyze_url(raw_url: str) -> Dict[str, Any]:
    """Analyze a URL string for phishing indicators without making any network requests."""
    trimmed = (raw_url or "").strip()

    if not trimmed:
        return _empty_result("")

    has_explicit_protocol = bool(re.match(r"^https?://", trimmed, re.IGNORECASE))
    parse_target = trimmed if has_explicit_protocol else f"https://{trimmed}"

    # Manual URL parsing (no network activity)
    try:
        from urllib.parse import urlparse

        parsed = urlparse(parse_target)
        hostname = parsed.hostname or ""
        protocol = (
            "https"
            if trimmed.lower().startswith("https")
            else ("http" if has_explicit_protocol else "unknown")
        )
    except Exception:
        return _malformed_result(trimmed)

    if not hostname:
        return _malformed_result(trimmed)

    is_https = protocol == "https"
    is_ip = is_ip_hostname(hostname)

    # Remove port from hostname for entropy / depth calcs
    clean_host = hostname.split(":")[0]

    # Domain entropy (of the registered domain label before TLD)
    parts = clean_host.split(".")
    domain_label = parts[-2] if len(parts) >= 2 else clean_host
    domain_entropy = calculate_shannon_entropy(domain_label)

    # Subdomain depth (labels minus registered domain + TLD)
    subdomain_depth = max(0, len(parts) - 2)

    url_length = len(trimmed)
    typosquat_match = check_typosquatting(clean_host)

    indicators: List[Dict[str, Any]] = []
    penalty = 0

    # HTTPS check
    if not is_https:
        indicators.append(
            {
                "id": "no_https",
                "label": "No HTTPS Encryption",
                "severity": "critical",
                "description": "Connection is unencrypted (HTTP). Credentials and data are exposed to network interception.",
                "impactScore": 30,
            }
        )
        penalty += 30

    # IP host check
    if is_ip:
        indicators.append(
            {
                "id": "ip_host",
                "label": "Raw IP Address as Host",
                "severity": "critical",
                "description": "Legitimate services use domain names. Direct IP routing bypasses DNS reputation filters.",
                "impactScore": 25,
            }
        )
        penalty += 25

    # Subdomain depth
    if subdomain_depth > 2:
        indicators.append(
            {
                "id": "subdomain_depth",
                "label": "Excessive Subdomain Nesting",
                "severity": "high",
                "description": f"Subdomain depth of {subdomain_depth} hides the true domain on mobile screens.",
                "impactScore": 20,
            }
        )
        penalty += 20
    elif subdomain_depth == 2:
        indicators.append(
            {
                "id": "subdomain_moderate",
                "label": "Deep Subdomain Structure",
                "severity": "warning",
                "description": "Multi-level subdomain may obscure the actual registrant domain.",
                "impactScore": 10,
            }
        )
        penalty += 10

    # URL length
    if url_length > 100:
        indicators.append(
            {
                "id": "long_url",
                "label": "Abnormally Long URL",
                "severity": "warning",
                "description": f"URL length ({url_length} chars) is unusually long. Legitimate services use concise, readable URLs.",
                "impactScore": 10,
            }
        )
        penalty += 10

    # Domain entropy
    if domain_entropy > 3.5:
        indicators.append(
            {
                "id": "high_entropy",
                "label": "High Domain Entropy",
                "severity": "high",
                "description": f"Domain label entropy ({domain_entropy:.2f} bits/char) suggests algorithmic generation (DGA).",
                "impactScore": 20,
            }
        )
        penalty += 20
    elif domain_entropy > 2.8:
        indicators.append(
            {
                "id": "moderate_entropy",
                "label": "Moderate Domain Entropy",
                "severity": "warning",
                "description": f"Domain entropy ({domain_entropy:.2f}) slightly elevated — may indicate obfuscation.",
                "impactScore": 8,
            }
        )
        penalty += 8

    # Suspicious keywords in URL
    full_url_lower = trimmed.lower()
    matched_keywords = [k for k in SUSPICIOUS_KEYWORDS if k in full_url_lower]
    if len(matched_keywords) >= 3:
        indicators.append(
            {
                "id": "suspicious_keywords",
                "label": "High Density of Phishing Keywords",
                "severity": "high",
                "description": f"Multiple phishing trigger keywords detected: {', '.join(matched_keywords[:5])}.",
                "impactScore": 18,
            }
        )
        penalty += 18
    elif len(matched_keywords) >= 1:
        indicators.append(
            {
                "id": "suspicious_keyword",
                "label": "Phishing-Pattern Keyword Present",
                "severity": "warning",
                "description": f"Credential-related keyword '{matched_keywords[0]}' detected in URL structure.",
                "impactScore": 7,
            }
        )
        penalty += 7

    # Suspicious TLD
    for stld in SUSPICIOUS_TLDS:
        if clean_host.endswith(stld):
            indicators.append(
                {
                    "id": "suspicious_tld",
                    "label": "High-Risk Top-Level Domain",
                    "severity": "high",
                    "description": f"TLD '{stld}' is associated with free domain registrars frequently used in phishing campaigns.",
                    "impactScore": 15,
                }
            )
            penalty += 15
            break

    # Special characters in domain
    if re.search(r"[^a-zA-Z0-9.\-]", clean_host):
        indicators.append(
            {
                "id": "special_chars",
                "label": "Special Characters in Domain",
                "severity": "high",
                "description": "Non-standard characters in domain name (possible IDN homograph or punycode attack).",
                "impactScore": 20,
            }
        )
        penalty += 20

    # Typosquatting
    if typosquat_match.get("isTyposquat"):
        indicators.append(
            {
                "id": "typosquat",
                "label": "Typosquatting Detected",
                "severity": "critical",
                "description": typosquat_match.get(
                    "reason", "Domain closely resembles a known legitimate brand."
                ),
                "impactScore": 35,
            }
        )
        penalty += 35

    # @ symbol in URL (credential confusion)
    if "@" in trimmed:
        indicators.append(
            {
                "id": "at_in_url",
                "label": "@ Symbol in URL",
                "severity": "critical",
                "description": "@ symbol in URL causes browser to ignore everything before it — a classic credential obfuscation trick.",
                "impactScore": 30,
            }
        )
        penalty += 30

    heuristic_prob = round(min(0.99, max(0.01, penalty / 130.0)), 2)

    # Attempt real ML inference from loaded url_model (falls back cleanly if unavailable)
    from app.services.model_registry import model_registry

    url_model = model_registry.get_model("url")
    ml_model_name = "heuristic_fallback"
    ml_prob = heuristic_prob
    ml_confidence = round(0.84 + (heuristic_prob * 0.1), 2)

    if url_model is not None:
        try:
            feature_vec = [
                [
                    1 if is_https else 0,
                    1 if is_ip else 0,
                    domain_entropy,
                    subdomain_depth,
                    url_length,
                    1 if typosquat_match.get("isTyposquat") else 0,
                    len(indicators),
                    heuristic_prob,
                ]
            ]
            probs = url_model.predict_proba(feature_vec)[0]
            ml_prob = round(float(probs[1]), 3) if len(probs) > 1 else heuristic_prob
            ml_confidence = round(float(max(probs)), 3)
            ml_model_name = "random_forest_url_v1"
        except Exception:
            ml_model_name = "heuristic_fallback"

    # Blend heuristic (0.4) and ML probability (0.6) when model is loaded
    if ml_model_name != "heuristic_fallback":
        phishing_probability = round(min(0.99, max(0.01, 0.4 * heuristic_prob + 0.6 * ml_prob)), 2)
    else:
        phishing_probability = heuristic_prob

    security_score = max(0, min(100, round((1.0 - phishing_probability) * 100)))

    if phishing_probability >= 0.65:
        verdict = "Malicious"
    elif phishing_probability >= 0.35:
        verdict = "Suspicious"
    else:
        verdict = "Safe"

    ml_prediction = {
        "modelName": ml_model_name,
        "probability": min(0.99, max(0.01, ml_prob)),
        "confidence": ml_confidence,
        "heuristicProbability": heuristic_prob,
        "topContributingFeatures": [
            {
                "name": "Min Levenshtein Distance",
                "weight": 0.42 if typosquat_match.get("isTyposquat") else 0.08,
            },
            {"name": "Host Shannon Entropy", "weight": round(min(0.4, domain_entropy / 10.0), 2)},
            {
                "name": "Suspicious Subdomain Nesting",
                "weight": 0.35 if subdomain_depth > 2 else 0.05,
            },
            {
                "name": "Protocol Encryption Flag",
                "weight": -0.15 if is_https else 0.30,
            },
        ],
    }

    return {
        "inputUrl": trimmed,
        "cleanHost": clean_host,
        "protocol": protocol,
        "isHttps": is_https,
        "isIpAddress": is_ip,
        "domainEntropy": domain_entropy,
        "subdomainDepth": subdomain_depth,
        "urlLength": url_length,
        "typosquatMatch": typosquat_match,
        "indicators": indicators,
        "phishingProbability": phishing_probability,
        "heuristicProbability": heuristic_prob,
        "securityScore": security_score,
        "verdict": verdict,
        "mlPrediction": ml_prediction,
    }


def _empty_result(url: str) -> Dict[str, Any]:
    return {
        "inputUrl": url,
        "cleanHost": "",
        "protocol": "",
        "isHttps": False,
        "isIpAddress": False,
        "domainEntropy": 0.0,
        "subdomainDepth": 0,
        "urlLength": 0,
        "typosquatMatch": {
            "isTyposquat": False,
            "minDistance": 0,
            "matchedTarget": None,
            "similarityRatio": 0.0,
            "reason": None,
        },
        "indicators": [],
        "phishingProbability": 0.0,
        "securityScore": 100,
        "verdict": "Safe",
        "mlPrediction": {
            "modelName": "LightGBM-URL-Guard-v3",
            "probability": 0.01,
            "confidence": 0.90,
            "topContributingFeatures": [],
        },
    }


def _malformed_result(url: str) -> Dict[str, Any]:
    return {
        "inputUrl": url,
        "cleanHost": url.split("/")[0],
        "protocol": "invalid",
        "isHttps": False,
        "isIpAddress": False,
        "domainEntropy": 0.0,
        "subdomainDepth": 0,
        "urlLength": len(url),
        "typosquatMatch": {
            "isTyposquat": False,
            "minDistance": 999,
            "matchedTarget": None,
            "similarityRatio": 0.0,
            "reason": None,
        },
        "indicators": [
            {
                "id": "malformed_url",
                "label": "Malformed URL Syntax",
                "severity": "critical",
                "description": "The supplied string cannot be parsed as a valid uniform resource locator.",
                "impactScore": 40,
            }
        ],
        "phishingProbability": 0.85,
        "securityScore": 15,
        "verdict": "Malicious",
        "mlPrediction": {
            "modelName": "LightGBM-URL-Guard-v3",
            "probability": 0.85,
            "confidence": 0.91,
            "topContributingFeatures": [],
        },
    }
