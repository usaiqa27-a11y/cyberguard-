"""Integration / contract tests for all API endpoints."""

import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient

from app.main import app

pytestmark = pytest.mark.asyncio


@pytest_asyncio.fixture
async def client():
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
        yield ac


@pytest_asyncio.fixture
async def auth_token(client):
    """Register or login a test user and return bearer token."""
    resp = await client.post(
        "/auth/register",
        json={
            "email": "test.user@cyberguard.io",
            "password": "TestPass!2026",
            "name": "Test User",
        },
    )
    if resp.status_code == 201:
        return resp.json()["token"]
    login = await client.post(
        "/auth/login",
        json={
            "email": "test.user@cyberguard.io",
            "password": "TestPass!2026",
        },
    )
    data = login.json()
    if "token" not in data:
        raise RuntimeError(f"Login failed: {data}")
    return data["token"]


@pytest_asyncio.fixture
async def authed_headers(auth_token):
    return {"Authorization": f"Bearer {auth_token}"}


# ── Health ───────────────────────────────────────────────────────────────────


async def test_health(client):
    r = await client.get("/health")
    assert r.status_code == 200
    data = r.json()
    assert data["status"] == "healthy"


# ── Auth ─────────────────────────────────────────────────────────────────────


async def test_register_success(client):
    r = await client.post(
        "/auth/register",
        json={
            "email": "new.user999@example.com",
            "password": "StrongPass!99",
            "name": "New User",
        },
    )
    assert r.status_code == 201
    body = r.json()
    assert "token" in body
    assert body["user"]["email"] == "new.user999@example.com"


async def test_register_duplicate_conflict(client):
    payload = {"email": "dupe@example.com", "password": "Pass!2026", "name": "Dupe"}
    await client.post("/auth/register", json=payload)
    r = await client.post("/auth/register", json=payload)
    assert r.status_code == 409


async def test_login_demo_account(client):
    r = await client.post(
        "/auth/login",
        json={
            "email": "demo@cyberguard.io",
            "password": "CyberGuard!2026",
        },
    )
    assert r.status_code == 200
    body = r.json()
    # Must be a real signed JWT (3 dot-separated segments), never a hardcoded static string
    assert body["token"].count(".") == 2
    assert body["user"]["name"] == "Alex Rivera"


async def test_login_invalid_password(client):
    r1 = await client.post(
        "/auth/login",
        json={
            "email": "demo@cyberguard.io",
            "password": "WRONG",
        },
    )
    assert r1.status_code == 401
    r2 = await client.post(
        "/auth/login",
        json={
            "email": "nonexistent@example.com",
            "password": "wrong",
        },
    )
    assert r2.status_code == 401


async def test_get_me_authenticated(client, authed_headers):
    r = await client.get("/auth/me", headers=authed_headers)
    assert r.status_code == 200
    body = r.json()
    assert "email" in body
    assert "name" in body


async def test_get_me_unauthenticated(client):
    r = await client.get("/auth/me")
    assert r.status_code == 401


# ── Analyze: Password ────────────────────────────────────────────────────────


async def test_analyze_password_features(client, authed_headers):
    r = await client.post(
        "/analyze/password",
        headers=authed_headers,
        json={
            "length": 16,
            "upper": 3,
            "lower": 7,
            "digits": 3,
            "symbols": 3,
            "entropy": 4.1,
            "hasRepeats": False,
            "hasSequences": False,
            "isCommon": False,
        },
    )
    assert r.status_code == 200
    body = r.json()
    assert "mlVerdict" in body
    assert "classifier" in body["mlVerdict"]


async def test_analyze_password_rejects_raw_password(client, authed_headers):
    r = await client.post(
        "/analyze/password", headers=authed_headers, json={"password": "MySecret123!"}
    )
    assert r.status_code == 422
    body = r.json()
    assert body.get("code") == "RAW_PASSWORD_NOT_ALLOWED" or "password" in str(body).lower()


# ── Analyze: URL ─────────────────────────────────────────────────────────────


async def test_analyze_url_safe(client, authed_headers):
    r = await client.post(
        "/analyze/url", headers=authed_headers, json={"url": "https://www.google.com/search?q=test"}
    )
    assert r.status_code == 200
    body = r.json()
    assert body["isHttps"] is True
    assert "mlPrediction" in body


async def test_analyze_url_phishing(client, authed_headers):
    r = await client.post(
        "/analyze/url",
        headers=authed_headers,
        json={"url": "http://paypa1.com/login/verify?account=update&billing=confirm"},
    )
    assert r.status_code == 200
    body = r.json()
    assert body["phishingProbability"] > 0.5
    assert any(i["id"] == "typosquat" for i in body["indicators"])


async def test_analyze_url_missing_field(client, authed_headers):
    r = await client.post("/analyze/url", headers=authed_headers, json={})
    assert r.status_code == 422


# ── Analyze: Email ───────────────────────────────────────────────────────────


async def test_analyze_email_clean(client, authed_headers):
    r = await client.post(
        "/analyze/email",
        headers=authed_headers,
        json={
            "text": "Hi there, your order has been shipped and will arrive in 3-5 business days."
        },
    )
    assert r.status_code == 200
    body = r.json()
    assert body["totalMatches"] == 0
    assert body["phishingProbability"] < 0.3


async def test_analyze_email_phishing(client, authed_headers):
    r = await client.post(
        "/analyze/email",
        headers=authed_headers,
        json={
            "text": (
                "URGENT ACTION REQUIRED: Your account will be terminated within 24 hours. "
                "Please verify your password immediately and enter your PIN on the form. "
                "Legal action will follow if you do not confirm your identity now."
            )
        },
    )
    assert r.status_code == 200
    body = r.json()
    assert body["totalMatches"] > 0
    assert body["phishingProbability"] > 0.7
    assert "mlClassification" in body


async def test_analyze_email_segments_complete(client, authed_headers):
    text = "Act now to verify your password before legal action is taken."
    r = await client.post("/analyze/email", headers=authed_headers, json={"text": text})
    body = r.json()
    reconstructed = "".join(s["text"] for s in body["segments"])
    assert reconstructed == text


# ── Risk Engine ──────────────────────────────────────────────────────────────


async def test_risk_assess(client, authed_headers):
    r = await client.post(
        "/risk/assess",
        headers=authed_headers,
        json={"scores": {"password": 70, "url": 80, "email": 65, "practices": 75}},
    )
    assert r.status_code == 200
    body = r.json()
    assert "compositeScore" in body
    assert "mlRiskScore" in body
    assert "riskLevel" in body
    assert body["riskLevel"] in ("Low", "Moderate", "High", "Critical")


async def test_risk_assess_with_weights(client, authed_headers):
    r = await client.post(
        "/risk/assess",
        headers=authed_headers,
        json={
            "scores": {"password": 20, "url": 90, "email": 90, "practices": 90},
            "weights": {"password": 0.5, "url": 0.2, "email": 0.2, "practices": 0.1},
        },
    )
    assert r.status_code == 200
    body = r.json()
    assert body["compositeScore"] < 60  # password heavily weighted and low


async def test_risk_history_returns_list(client, authed_headers):
    # First do an assessment to ensure history is non-empty
    await client.post(
        "/risk/assess",
        headers=authed_headers,
        json={"scores": {"password": 60, "url": 70, "email": 65, "practices": 80}},
    )
    r = await client.get("/risk/history", headers=authed_headers)
    assert r.status_code == 200
    body = r.json()
    assert isinstance(body, list)
    assert len(body) > 0
    assert "compositeScore" in body[0]


async def test_risk_history_paginated(client, authed_headers):
    r = await client.get("/risk/history?limit=2&offset=0", headers=authed_headers)
    assert r.status_code == 200
    body = r.json()
    assert "items" in body
    assert "total" in body
    assert len(body["items"]) <= 2


async def test_risk_history_delete(client, authed_headers):
    # Create a record to delete
    assess = await client.post(
        "/risk/assess",
        headers=authed_headers,
        json={"scores": {"password": 55, "url": 55, "email": 55, "practices": 55}},
    )
    rid = assess.json()["id"]
    r = await client.delete(f"/risk/history/{rid}", headers=authed_headers)
    assert r.status_code == 204


# ── Crypto Lab ───────────────────────────────────────────────────────────────


async def test_crypto_hash_sha256(client, authed_headers):
    r = await client.post(
        "/crypto/hash",
        headers=authed_headers,
        json={"algorithm": "SHA-256", "text": "Hello, CyberGuard!"},
    )
    assert r.status_code == 200
    body = r.json()
    assert "hash" in body
    assert len(body["hash"]) == 64  # SHA-256 hex = 64 chars
    assert body["isDeprecated"] is False


async def test_crypto_hash_md5_deprecated(client, authed_headers):
    r = await client.post(
        "/crypto/hash", headers=authed_headers, json={"algorithm": "MD5", "text": "test"}
    )
    assert r.status_code == 200
    body = r.json()
    assert body["isDeprecated"] is True
    assert "warning" in body


async def test_crypto_hash_sha3(client, authed_headers):
    r = await client.post(
        "/crypto/hash", headers=authed_headers, json={"algorithm": "SHA-3", "text": "test sha3"}
    )
    assert r.status_code == 200
    assert "hash" in r.json()


async def test_crypto_hmac(client, authed_headers):
    r = await client.post(
        "/crypto/hmac",
        headers=authed_headers,
        json={"algorithm": "SHA-256", "secretKey": "my-secret", "message": "authenticate this"},
    )
    assert r.status_code == 200
    body = r.json()
    assert "hmac" in body
    assert len(body["hmac"]) == 64


async def test_crypto_aes_roundtrip(client, authed_headers):
    # Encrypt
    enc = await client.post(
        "/crypto/aes-encrypt",
        headers=authed_headers,
        json={"passphrase": "super-secret-pass", "plaintext": "CyberGuard secret message"},
    )
    assert enc.status_code == 200
    enc_body = enc.json()
    assert "ciphertext" in enc_body

    # Decrypt
    dec = await client.post(
        "/crypto/aes-decrypt",
        headers=authed_headers,
        json={
            "passphrase": "super-secret-pass",
            "ciphertext": enc_body["ciphertext"],
            "salt": enc_body["salt"],
            "iv": enc_body["iv"],
        },
    )
    assert dec.status_code == 200
    assert dec.json()["plaintext"] == "CyberGuard secret message"


async def test_crypto_rsa_keygen(client, authed_headers):
    r = await client.post("/crypto/rsa-keygen", headers=authed_headers, json={})
    assert r.status_code == 200
    body = r.json()
    assert "publicKeyPem" in body
    assert "privateKeyPem" in body
    assert "RSA" in body["keyType"]


async def test_crypto_unsupported_operation(client, authed_headers):
    r = await client.post("/crypto/unknown-op", headers=authed_headers, json={})
    assert r.status_code == 422


# ── ML Lab ───────────────────────────────────────────────────────────────────


async def test_ml_metrics_url(client, authed_headers):
    r = await client.get("/ml/metrics/url", headers=authed_headers)
    assert r.status_code == 200
    body = r.json()
    assert body["module"] == "url"
    assert len(body["models"]) > 0
    assert any(m["isChampion"] for m in body["models"])


async def test_ml_metrics_email(client, authed_headers):
    r = await client.get("/ml/metrics/email", headers=authed_headers)
    assert r.status_code == 200
    assert r.json()["module"] == "email"


async def test_ml_metrics_password(client, authed_headers):
    r = await client.get("/ml/metrics/password", headers=authed_headers)
    assert r.status_code == 200
    assert r.json()["module"] == "password"


async def test_ml_metrics_login_anomaly(client, authed_headers):
    r = await client.get("/ml/metrics/login-anomaly", headers=authed_headers)
    assert r.status_code == 200
    assert r.json()["module"] == "login-anomaly"


async def test_ml_metrics_intrusion(client, authed_headers):
    r = await client.get("/ml/metrics/intrusion", headers=authed_headers)
    assert r.status_code == 200
    assert r.json()["module"] == "intrusion"


async def test_ml_metrics_shape(client, authed_headers):
    r = await client.get("/ml/metrics/url", headers=authed_headers)
    body = r.json()
    assert "confusionMatrix" in body
    assert "rocCurve" in body
    assert "featureImportances" in body
    assert "methodology" in body


# ── Anomaly Events ───────────────────────────────────────────────────────────


async def test_crypto_rsa_roundtrip(client, authed_headers):
    keygen = await client.post("/crypto/rsa-keygen", headers=authed_headers, json={})
    assert keygen.status_code == 200
    keys = keygen.json()
    assert "publicKeyPem" in keys and "privateKeyPem" in keys

    enc = await client.post(
        "/crypto/rsa-encrypt",
        headers=authed_headers,
        json={"publicKeyPem": keys["publicKeyPem"], "plaintext": "hello-rsa"},
    )
    assert enc.status_code == 200
    dec = await client.post(
        "/crypto/rsa-decrypt",
        headers=authed_headers,
        json={"privateKeyPem": keys["privateKeyPem"], "ciphertext": enc.json()["ciphertext"]},
    )
    assert dec.status_code == 200
    assert dec.json()["plaintext"] == "hello-rsa"


async def test_crypto_ecdsa_sign_verify(client, authed_headers):
    keygen = await client.post("/crypto/ecdsa-keygen", headers=authed_headers, json={})
    assert keygen.status_code == 200
    keys = keygen.json()

    sig = await client.post(
        "/crypto/sign",
        headers=authed_headers,
        json={"privateKeyPem": keys["privateKeyPem"], "message": "Authorize #42"},
    )
    assert sig.status_code == 200
    verify_ok = await client.post(
        "/crypto/verify",
        headers=authed_headers,
        json={
            "publicKeyPem": keys["publicKeyPem"],
            "signature": sig.json()["signature"],
            "message": "Authorize #42",
        },
    )
    assert verify_ok.status_code == 200
    assert verify_ok.json()["valid"] is True

    verify_bad = await client.post(
        "/crypto/verify",
        headers=authed_headers,
        json={
            "publicKeyPem": keys["publicKeyPem"],
            "signature": sig.json()["signature"],
            "message": "Tampered!",
        },
    )
    assert verify_bad.status_code == 200
    assert verify_bad.json()["valid"] is False


async def test_analyze_password_bloom(client):
    r = await client.get("/analyze/password/bloom")
    assert r.status_code == 200
    body = r.json()
    assert body["m"] > 0 and body["k"] > 0 and len(body["bits_b64"]) > 0


async def test_risk_assess_practices_answers(client, authed_headers):
    r = await client.post(
        "/risk/assess",
        headers=authed_headers,
        json={
            "scores": {"password": 80, "url": 80, "email": 80, "practices": 10},
            "practices_answers": {
                "q_mfa": "yes",
                "q_password_manager": "yes",
                "q_unique_passwords": "yes",
                "q_auto_updates": "yes",
                "q_disk_encryption": "yes",
                "q_screen_lock": "yes",
                "q_backups": "yes",
                "q_public_wifi": "yes",
                "q_link_caution": "yes",
                "q_account_cleanup": "yes",
            },
        },
    )
    assert r.status_code == 200
    # Server recomputed practices from answers -> 100 (overriding supplied 10)
    assert r.json()["moduleScores"]["practices"] == 100.0


async def test_ml_metrics_unknown_404(client, authed_headers):
    r = await client.get("/ml/metrics/does-not-exist", headers=authed_headers)
    assert r.status_code == 404


async def test_anomaly_events(client, authed_headers):
    # Trigger a real login so the user has at least one recorded login event
    await client.post(
        "/auth/login",
        json={"email": "demo@cyberguard.io", "password": "CyberGuard!2026"},
    )
    demo_login = await client.post(
        "/auth/login",
        json={"email": "demo@cyberguard.io", "password": "CyberGuard!2026"},
    )
    demo_headers = {"Authorization": f"Bearer {demo_login.json()['token']}"}
    r = await client.get("/anomaly/events", headers=demo_headers)
    assert r.status_code == 200
    events = r.json()
    assert isinstance(events, list)
    assert len(events) > 0
    event = events[0]
    assert "id" in event
    assert "anomalyScore" in event
    assert "isSuspicious" in event
    assert "status" in event

    # Revoke an event and verify status persists
    rev = await client.post(f"/anomaly/events/{event['id']}/revoke", headers=demo_headers)
    assert rev.status_code == 200
    assert rev.json()["status"] == "BLOCKED"
