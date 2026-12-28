"""Entropy and pattern analysis utilities for passwords and text strings."""

import math
from typing import Any, Dict, List


def calculate_shannon_entropy(s: str) -> float:
    """Calculate Shannon entropy in bits per character."""
    if not s:
        return 0.0
    length = len(s)
    freq: Dict[str, int] = {}
    for char in s:
        freq[char] = freq.get(char, 0) + 1

    entropy = 0.0
    for count in freq.values():
        p = count / length
        entropy -= p * math.log2(p)

    return round(entropy, 2)


def calculate_password_features(password: str) -> Dict[str, Any]:
    """Calculate password character counts, entropy, and bit strength."""
    upper = sum(1 for c in password if c.isupper())
    lower = sum(1 for c in password if c.islower())
    digits = sum(1 for c in password if c.isdigit())
    symbols = sum(1 for c in password if not c.isalnum())
    length = len(password)

    pool_size = 0
    if upper > 0:
        pool_size += 26
    if lower > 0:
        pool_size += 26
    if digits > 0:
        pool_size += 10
    if symbols > 0:
        pool_size += 33

    bit_strength = int(length * math.log2(pool_size)) if pool_size > 0 else 0
    shannon_entropy = calculate_shannon_entropy(password)

    patterns = detect_password_patterns(password)

    # Score from 0 to 100
    score = 0
    if length >= 8:
        score += 20
    if length >= 12:
        score += 20
    if length >= 16:
        score += 15
    if upper > 0 and lower > 0:
        score += 15
    if digits > 0:
        score += 15
    if symbols > 0:
        score += 15

    # Penalties
    if patterns["hasRepeated"]:
        score = max(0, score - 15)
    if patterns["hasSequential"]:
        score = max(0, score - 20)

    score = min(100, max(0, score))

    if score >= 80:
        strength_label = "Very Strong"
    elif score >= 60:
        strength_label = "Strong"
    elif score >= 40:
        strength_label = "Medium"
    else:
        strength_label = "Weak"

    return {
        "length": length,
        "upper": upper,
        "lower": lower,
        "digits": digits,
        "symbols": symbols,
        "pool_size": pool_size,
        "shannon_entropy": shannon_entropy,
        "bit_strength": bit_strength,
        "score": score,
        "strength_label": strength_label,
        "patterns": patterns,
    }


def detect_password_patterns(s: str) -> Dict[str, Any]:
    """Detect repetitive substrings and sequential runs (e.g. 1234, abcd, qwerty)."""
    if not s:
        return {"hasRepeated": False, "hasSequential": False, "details": []}

    details: List[str] = []
    has_repeated = False
    has_sequential = False
    lower = s.lower()

    # Repeated consecutive characters (3+)
    for i in range(len(s) - 2):
        if s[i] == s[i + 1] == s[i + 2]:
            has_repeated = True
            details.append(f"Repeated character run '{s[i]*3}' detected")
            break

    # Sequential alphabetical or numerical runs (3+)
    for i in range(len(s) - 2):
        c1, c2, c3 = ord(lower[i]), ord(lower[i + 1]), ord(lower[i + 2])
        if (c2 == c1 + 1 and c3 == c2 + 1) or (c2 == c1 - 1 and c3 == c2 - 1):
            has_sequential = True
            details.append(f"Sequential run '{s[i:i+3]}' detected")
            break

    # Common keyboard sequences
    qwerty_runs = ["qwerty", "asdfgh", "zxcvbn", "12345", "password"]
    for qrun in qwerty_runs:
        if qrun in lower:
            has_sequential = True
            details.append(f"Keyboard pattern '{qrun}' detected")
            break

    return {
        "hasRepeated": has_repeated,
        "hasSequential": has_sequential,
        "details": details,
    }
