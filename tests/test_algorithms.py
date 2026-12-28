"""Unit tests for core algorithm services."""

from app.services.entropy import calculate_shannon_entropy, detect_password_patterns
from app.services.keyword_scan import scan_email_text
from app.services.levenshtein import (
    calculate_levenshtein,
    check_typosquatting,
    normalize_homoglyphs,
)
from app.services.url_heuristics import analyze_url, is_ip_hostname

# ── Entropy Tests ────────────────────────────────────────────────────────────


class TestShannonEntropy:
    def test_empty_string_returns_zero(self):
        assert calculate_shannon_entropy("") == 0.0

    def test_single_char_returns_zero(self):
        assert calculate_shannon_entropy("a") == 0.0

    def test_all_same_chars_returns_zero(self):
        assert calculate_shannon_entropy("aaaa") == 0.0

    def test_binary_string_returns_one(self):
        result = calculate_shannon_entropy("abababab")
        assert abs(result - 1.0) < 0.01

    def test_high_entropy_random_string(self):
        result = calculate_shannon_entropy("aB3!xZ9@qR5#mN2$")
        assert result > 3.0


class TestPasswordPatterns:
    def test_no_patterns(self):
        # Use a string with no repeated runs and no sequential character runs
        result = detect_password_patterns("Tr!mX@7Qz")
        assert result["hasRepeated"] is False
        assert result["hasSequential"] is False

    def test_repeated_chars_detected(self):
        result = detect_password_patterns("aaabcde")
        assert result["hasRepeated"] is True

    def test_sequential_numbers_detected(self):
        result = detect_password_patterns("pass123abc")
        assert result["hasSequential"] is True

    def test_qwerty_pattern_detected(self):
        result = detect_password_patterns("myqwerty123")
        assert result["hasSequential"] is True

    def test_empty_string(self):
        result = detect_password_patterns("")
        assert result["hasRepeated"] is False
        assert result["hasSequential"] is False


# ── Levenshtein Tests ────────────────────────────────────────────────────────


class TestLevenshtein:
    def test_identical_strings(self):
        assert calculate_levenshtein("paypal", "paypal") == 0

    def test_one_char_diff(self):
        assert calculate_levenshtein("paypal", "paypa1") == 1

    def test_empty_strings(self):
        assert calculate_levenshtein("", "") == 0

    def test_one_empty(self):
        assert calculate_levenshtein("abc", "") == 3

    def test_case_insensitive(self):
        assert calculate_levenshtein("PayPal", "paypal") == 0


class TestHomoglyphNormalization:
    def test_zero_to_o(self):
        assert normalize_homoglyphs("pay0al") == "payoal"

    def test_one_to_l(self):
        assert normalize_homoglyphs("pay1al") == "paylal"

    def test_vv_to_w(self):
        assert normalize_homoglyphs("vvikipedia") == "wikipedia"


class TestTyposquatting:
    def test_exact_match_not_typosquat(self):
        result = check_typosquatting("paypal.com")
        assert result["isTyposquat"] is False

    def test_one_char_diff_is_typosquat(self):
        result = check_typosquatting("paypa1.com")
        assert result["isTyposquat"] is True

    def test_unrelated_domain_not_typosquat(self):
        result = check_typosquatting("completely-unrelated-xyz.org")
        assert result["isTyposquat"] is False

    def test_empty_domain(self):
        result = check_typosquatting("")
        assert result["isTyposquat"] is False


# ── Keyword Scan Tests ───────────────────────────────────────────────────────


class TestKeywordScan:
    def test_clean_email_low_risk(self):
        result = scan_email_text("Dear customer, your order has been shipped.")
        assert result["totalMatches"] == 0
        assert result["phishingProbability"] < 0.2

    def test_phishing_keywords_detected(self):
        text = "Please verify your password immediately or your account will be terminated."
        result = scan_email_text(text)
        assert result["totalMatches"] > 0
        assert result["phishingProbability"] > 0.5

    def test_financial_scam_detected(self):
        text = "Transfer via wire transfer or buy gift cards and send bitcoin wallet address."
        result = scan_email_text(text)
        cats = result["categoryCounts"]
        assert cats.get("financial", 0) > 0

    def test_empty_email(self):
        result = scan_email_text("")
        assert result["totalMatches"] == 0
        assert result["riskScore"] == 100

    def test_segments_cover_full_text(self):
        text = "Act now! Verify your password to avoid suspension."
        result = scan_email_text(text)
        reconstructed = "".join(s["text"] for s in result["segments"])
        assert reconstructed == text


# ── URL Heuristics Tests ─────────────────────────────────────────────────────


class TestIpHostname:
    def test_valid_ipv4(self):
        assert is_ip_hostname("192.168.1.1") is True

    def test_domain_not_ip(self):
        assert is_ip_hostname("google.com") is False

    def test_localhost(self):
        assert is_ip_hostname("127.0.0.1") is True


class TestUrlAnalysis:
    def test_https_url_safe(self):
        result = analyze_url("https://google.com")
        assert result["isHttps"] is True
        assert result["verdict"] in ("Safe", "Suspicious")

    def test_http_url_flagged(self):
        result = analyze_url("http://google.com")
        indicator_ids = [i["id"] for i in result["indicators"]]
        assert "no_https" in indicator_ids

    def test_ip_host_flagged(self):
        result = analyze_url("http://192.168.1.1/login")
        indicator_ids = [i["id"] for i in result["indicators"]]
        assert "ip_host" in indicator_ids

    def test_typosquat_flagged(self):
        result = analyze_url("https://paypa1.com")
        indicator_ids = [i["id"] for i in result["indicators"]]
        assert "typosquat" in indicator_ids

    def test_empty_url_safe(self):
        result = analyze_url("")
        assert result["securityScore"] == 100
        assert result["phishingProbability"] == 0.0

    def test_ml_prediction_present(self):
        result = analyze_url("https://example.com")
        assert "mlPrediction" in result
        assert "probability" in result["mlPrediction"]
