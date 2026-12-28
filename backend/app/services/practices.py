"""Security practices questionnaire evaluation and scoring."""

from typing import Dict

PRACTICE_QUESTIONS = [
    {
        "id": "q_mfa",
        "category": "Access Control",
        "question": "Do you enforce Multi-Factor Authentication on all critical accounts?",
        "weight": 10,
    },
    {
        "id": "q_password_manager",
        "category": "Access Control",
        "question": "Do you use a dedicated password manager for unique passwords?",
        "weight": 10,
    },
    {
        "id": "q_unique_passwords",
        "category": "Access Control",
        "question": "Are your master email and financial accounts secured with unique credentials?",
        "weight": 10,
    },
    {
        "id": "q_auto_updates",
        "category": "Device Security",
        "question": "Are automatic security updates enabled on your systems and devices?",
        "weight": 10,
    },
    {
        "id": "q_disk_encryption",
        "category": "Device Security",
        "question": "Is full-disk encryption active on your laptops and mobile devices?",
        "weight": 10,
    },
    {
        "id": "q_screen_lock",
        "category": "Device Security",
        "question": "Does your computer/phone lock after 3-5 minutes of inactivity?",
        "weight": 10,
    },
    {
        "id": "q_backups",
        "category": "Data Resilience",
        "question": "Do you maintain isolated 3-2-1 backups of your essential files?",
        "weight": 10,
    },
    {
        "id": "q_public_wifi",
        "category": "Network Hygiene",
        "question": "Do you avoid untrusted public Wi-Fi or use a VPN?",
        "weight": 10,
    },
    {
        "id": "q_link_caution",
        "category": "Network Hygiene",
        "question": "Do you verify sender addresses and URLs before clicking unsolicited links?",
        "weight": 10,
    },
    {
        "id": "q_account_cleanup",
        "category": "Access Control",
        "question": "Do you review third-party OAuth app permissions and close unused accounts?",
        "weight": 10,
    },
]


def score_practices_answers(answers: Dict[str, str]) -> int:
    """Calculate practices score (0-100) based on questionnaire responses ('yes', 'partial', 'no')."""
    if not answers:
        return 70  # Default baseline score

    total_points = 0
    max_points = len(PRACTICE_QUESTIONS) * 10

    for q in PRACTICE_QUESTIONS:
        qid = q["id"]
        val = str(answers.get(qid, "partial")).lower().strip()
        if val == "yes":
            total_points += 10
        elif val in ("partial", "sometimes"):
            total_points += 5

    return round((total_points / max_points) * 100)
