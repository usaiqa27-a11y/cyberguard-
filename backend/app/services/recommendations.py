"""Prioritized explainable recommendations generation."""

from typing import Any, Dict, List


def generate_recommendations(
    scores: Dict[str, float], normalized_weights: Dict[str, float]
) -> List[Dict[str, Any]]:
    """Generate prioritized actionable recommendations sorted by severity and impact."""
    recommendations: List[Dict[str, Any]] = []

    pwd_score = scores.get("password", 100)
    url_score = scores.get("url", 100)
    email_score = scores.get("email", 100)
    practices_score = scores.get("practices", 100)

    nw_pwd = normalized_weights.get("password", 0.25)
    nw_url = normalized_weights.get("url", 0.25)
    nw_email = normalized_weights.get("email", 0.25)
    nw_practices = normalized_weights.get("practices", 0.25)

    if pwd_score < 60:
        recommendations.append(
            {
                "id": "rec_pwd_strengthen",
                "module": "password",
                "title": "Upgrade Master Credential Complexity",
                "description": "Your tested passwords show susceptibility to brute-force or dictionary attacks. Adopt 16+ character passphrases.",
                "severity": "Critical" if pwd_score < 40 else "High",
                "impactPoints": round((100 - pwd_score) * nw_pwd),
                "actionRoute": "/analyzer/password",
                "actionLabel": "Generate Strong Password",
            }
        )

    if url_score < 60:
        recommendations.append(
            {
                "id": "rec_url_inspection",
                "module": "url",
                "title": "Review Suspicious Domain & Host Indicators",
                "description": "Recent URLs exhibited typosquatting, missing HTTPS, or high entropy. Validate links before visiting.",
                "severity": "Critical" if url_score < 40 else "High",
                "impactPoints": round((100 - url_score) * nw_url),
                "actionRoute": "/analyzer/url",
                "actionLabel": "Inspect URLs",
            }
        )

    if email_score < 60:
        recommendations.append(
            {
                "id": "rec_email_phishing",
                "module": "email",
                "title": "Mitigate High-Urgency Email Threats",
                "description": "Pasted email communications contain severe urgency and credential solicitation flags characteristic of spear-phishing.",
                "severity": "Critical" if email_score < 40 else "High",
                "impactPoints": round((100 - email_score) * nw_email),
                "actionRoute": "/analyzer/email",
                "actionLabel": "Scan Email Text",
            }
        )

    if practices_score < 75:
        recommendations.append(
            {
                "id": "rec_practices_mfa",
                "module": "practices",
                "title": "Enable Hardware MFA & Dedicated Password Manager",
                "description": "Survey responses indicate gaps in MFA coverage and automated backup routines. Address key cyber hygiene items.",
                "severity": "Critical" if practices_score < 50 else "Medium",
                "impactPoints": round((100 - practices_score) * nw_practices),
                "actionRoute": "/practices",
                "actionLabel": "Update Practices",
            }
        )

    # If all modules score well, provide a proactive hygiene recommendation
    if not recommendations:
        recommendations.append(
            {
                "id": "rec_proactive_audit",
                "module": "practices",
                "title": "Maintain Proactive Digital Hygiene Audit",
                "description": "All tested modules meet or exceed target security posture thresholds. Continue enforcing 2FA and periodic audits.",
                "severity": "Low",
                "impactPoints": 3,
                "actionRoute": "/practices",
                "actionLabel": "Review Hygiene",
            }
        )

    # Sort by severity (Critical -> High -> Medium -> Low)
    severity_order = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3}
    recommendations.sort(key=lambda r: severity_order.get(r["severity"], 4))

    return recommendations
