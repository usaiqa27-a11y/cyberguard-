"""Multi-pattern Aho-Corasick keyword scanner for email phishing indicators."""

from collections import deque
from typing import Any, Dict, List, Optional

PHISHING_DICTIONARY: List[Dict[str, Any]] = [
    # Urgency
    {
        "phrase": "immediately",
        "category": "urgency",
        "severity": "medium",
        "weight": 4,
        "explanation": "Imposes extreme artificial time pressure to bypass critical thinking.",
    },
    {
        "phrase": "urgent action required",
        "category": "urgency",
        "severity": "high",
        "weight": 8,
        "explanation": "Classic phishing trigger asserting immediate imperative.",
    },
    {
        "phrase": "within 24 hours",
        "category": "urgency",
        "severity": "high",
        "weight": 7,
        "explanation": "Short artificial deadline to induce panicked response.",
    },
    {
        "phrase": "act now",
        "category": "urgency",
        "severity": "medium",
        "weight": 5,
        "explanation": "Coercive call to action.",
    },
    {
        "phrase": "suspended today",
        "category": "urgency",
        "severity": "critical",
        "weight": 9,
        "explanation": "Threat of immediate operational disruption.",
    },
    {
        "phrase": "final notice",
        "category": "urgency",
        "severity": "high",
        "weight": 8,
        "explanation": "Manufactured finality prompting hasty compliance.",
    },
    {
        "phrase": "account will be terminated",
        "category": "urgency",
        "severity": "critical",
        "weight": 10,
        "explanation": "High-severity fear induction tactic.",
    },
    # Threats & Coercion
    {
        "phrase": "unauthorized access",
        "category": "threat",
        "severity": "high",
        "weight": 7,
        "explanation": "False alarm regarding security breach to panic recipient.",
    },
    {
        "phrase": "legal action",
        "category": "threat",
        "severity": "critical",
        "weight": 9,
        "explanation": "Intimidation tactic involving fictitious litigation.",
    },
    {
        "phrase": "arrest warrant",
        "category": "threat",
        "severity": "critical",
        "weight": 10,
        "explanation": "Extremist intimidation tactic rarely legitimate via email.",
    },
    {
        "phrase": "security alert",
        "category": "threat",
        "severity": "medium",
        "weight": 5,
        "explanation": "Impersonates automated IT security notifications.",
    },
    {
        "phrase": "penalties apply",
        "category": "threat",
        "severity": "high",
        "weight": 7,
        "explanation": "Financial or administrative consequence threat.",
    },
    {
        "phrase": "compromised",
        "category": "threat",
        "severity": "high",
        "weight": 6,
        "explanation": "Claims account or credentials are in adversary hands.",
    },
    # Credential Harvesting
    {
        "phrase": "verify your password",
        "category": "credential",
        "severity": "critical",
        "weight": 10,
        "explanation": "Direct credential harvesting indicator; legitimate services never ask to verify passwords via email.",
    },
    {
        "phrase": "confirm your identity",
        "category": "credential",
        "severity": "high",
        "weight": 8,
        "explanation": "Attempts to solicit identity documents or account secrets.",
    },
    {
        "phrase": "click here to log in",
        "category": "credential",
        "severity": "high",
        "weight": 8,
        "explanation": "Generic hyperlink masking malicious destination URL.",
    },
    {
        "phrase": "update your billing",
        "category": "credential",
        "severity": "high",
        "weight": 7,
        "explanation": "Requests submission of payment cards or bank details.",
    },
    {
        "phrase": "enter your pin",
        "category": "credential",
        "severity": "critical",
        "weight": 10,
        "explanation": "Direct solicitation of banking/device PIN.",
    },
    {
        "phrase": "reset credentials",
        "category": "credential",
        "severity": "high",
        "weight": 8,
        "explanation": "Fictitious password reset workflow.",
    },
    {
        "phrase": "fill out this form",
        "category": "credential",
        "severity": "medium",
        "weight": 6,
        "explanation": "Exfiltration via external unverified web forms.",
    },
    # Financial & Wire Pressure
    {
        "phrase": "wire transfer",
        "category": "financial",
        "severity": "high",
        "weight": 8,
        "explanation": "Irreversible banking transfer request common in CEO fraud / BEC.",
    },
    {
        "phrase": "gift cards",
        "category": "financial",
        "severity": "critical",
        "weight": 10,
        "explanation": "Unrecoverable currency scam; hallmark of employee impersonation.",
    },
    {
        "phrase": "direct deposit",
        "category": "financial",
        "severity": "high",
        "weight": 7,
        "explanation": "Payroll diversion or account rerouting exploit.",
    },
    {
        "phrase": "invoice attached",
        "category": "financial",
        "severity": "medium",
        "weight": 5,
        "explanation": "Lures recipient to open weaponized documents or macros.",
    },
    {
        "phrase": "cryptocurrency payment",
        "category": "financial",
        "severity": "critical",
        "weight": 9,
        "explanation": "Demands untraceable digital currency transfer.",
    },
    {
        "phrase": "bitcoin wallet",
        "category": "financial",
        "severity": "critical",
        "weight": 9,
        "explanation": "Ransomware or sextortion threat signature.",
    },
    {
        "phrase": "overdue payment",
        "category": "financial",
        "severity": "medium",
        "weight": 6,
        "explanation": "Fabricated accounts receivable notice.",
    },
]


class AhoCorasickNode:
    def __init__(self):
        self.children: Dict[str, AhoCorasickNode] = {}
        self.fail: Optional[AhoCorasickNode] = None
        self.outputs: List[Dict[str, Any]] = []


class AhoCorasickAutomaton:
    """Aho-Corasick multi-pattern trie string matching automaton."""

    def __init__(self, patterns: List[Dict[str, Any]]):
        self.root = AhoCorasickNode()
        self._build_trie(patterns)
        self._build_fail_transitions()

    def _build_trie(self, patterns: List[Dict[str, Any]]):
        for pattern in patterns:
            node = self.root
            phrase = pattern["phrase"].lower()
            for char in phrase:
                if char not in node.children:
                    node.children[char] = AhoCorasickNode()
                node = node.children[char]
            node.outputs.append(pattern)

    def _build_fail_transitions(self):
        queue = deque()
        for char, child in self.root.children.items():
            child.fail = self.root
            queue.append(child)

        while queue:
            curr = queue.popleft()
            for char, child in curr.children.items():
                queue.append(child)
                f = curr.fail
                while f is not None and char not in f.children:
                    f = f.fail
                child.fail = f.children[char] if f is not None else self.root
                child.outputs.extend(child.fail.outputs)

    def search(self, text: str) -> List[Dict[str, Any]]:
        """Search text and return list of raw matches with exact string offsets."""
        lower_text = text.lower()
        node = self.root
        raw_matches: List[Dict[str, Any]] = []

        for idx, char in enumerate(lower_text):
            while node is not None and char not in node.children:
                node = node.fail
            if node is None:
                node = self.root
                continue
            node = node.children[char]
            for pattern in node.outputs:
                phrase_len = len(pattern["phrase"])
                start = idx - phrase_len + 1
                end = idx + 1
                raw_matches.append(
                    {
                        "pattern": pattern,
                        "startIndex": start,
                        "endIndex": end,
                        "matchedText": text[start:end],
                    }
                )

        return raw_matches


_scanner = AhoCorasickAutomaton(PHISHING_DICTIONARY)


def scan_email_text(text: str) -> Dict[str, Any]:
    """Scan email text for phishing indicators and psychological manipulation tactics."""
    if not text:
        return {
            "totalMatches": 0,
            "riskScore": 100,
            "phishingProbability": 0.0,
            "categoryCounts": {"urgency": 0, "threat": 0, "credential": 0, "financial": 0},
            "matches": [],
            "segments": [{"text": "", "isMatch": False}],
            "findings": [],
        }

    raw_matches = _scanner.search(text)

    # Sort matches by start index, then descending length
    raw_matches.sort(key=lambda m: (m["startIndex"], -(m["endIndex"] - m["startIndex"])))

    # Deduplicate / non-overlapping filter
    deduped: List[Dict[str, Any]] = []
    last_end = -1
    for m in raw_matches:
        if m["startIndex"] >= last_end:
            deduped.append(m)
            last_end = m["endIndex"]

    # Compute category counts and total threat penalty
    category_counts = {"urgency": 0, "threat": 0, "credential": 0, "financial": 0}
    total_penalty = 0

    for m in deduped:
        cat = m["pattern"]["category"]
        if cat in category_counts:
            category_counts[cat] += 1
        total_penalty += m["pattern"]["weight"] * 7

    # Multi-category synergy penalty (e.g., urgency + credential)
    distinct_categories = sum(1 for c in category_counts.values() if c > 0)
    if distinct_categories >= 2:
        total_penalty += 15
    if distinct_categories >= 3:
        total_penalty += 20

    risk_score = max(0, min(100, 100 - total_penalty))
    phishing_prob = round(min(0.99, max(0.02, (100 - risk_score) / 100.0)), 2)

    # Build segments for safe rendering
    segments: List[Dict[str, Any]] = []
    curr_idx = 0
    for m in deduped:
        if m["startIndex"] > curr_idx:
            segments.append({"text": text[curr_idx : m["startIndex"]], "isMatch": False})
        segments.append(
            {
                "text": text[m["startIndex"] : m["endIndex"]],
                "isMatch": True,
                "match": m["pattern"],
            }
        )
        curr_idx = m["endIndex"]
    if curr_idx < len(text):
        segments.append({"text": text[curr_idx:], "isMatch": False})

    # Summary findings
    findings: List[Dict[str, Any]] = []
    advice_map = {
        "urgency": "Verify request through an out-of-band communication channel (phone, chat). Do not succumb to manufactured deadlines.",
        "threat": "Adversaries use intimidation and simulated legal or operational threats to induce panic. Remain calm and inspect sender headers.",
        "credential": "Legitimate enterprise portals never request password confirmation or PIN entry via unsecured email or third-party links.",
        "financial": "Always adhere to dual-control authorization policies for wire transfers, gift cards, and invoice changes.",
    }

    for cat, count in category_counts.items():
        if count > 0:
            sev = "critical" if count >= 3 else ("high" if count >= 2 else "medium")
            findings.append(
                {
                    "category": cat,
                    "count": count,
                    "severity": sev,
                    "advice": advice_map.get(cat, "Inspect carefully."),
                }
            )

    return {
        "totalMatches": len(deduped),
        "riskScore": risk_score,
        "phishingProbability": phishing_prob,
        "categoryCounts": category_counts,
        "matches": deduped,
        "segments": segments,
        "findings": findings,
    }
