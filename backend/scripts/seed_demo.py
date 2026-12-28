"""Demo account seeder — creates demo accounts with Argon2id hashes, sample history, and login events."""

import asyncio
import logging

logger = logging.getLogger("cyberguard.seed")

SAMPLE_LOGIN_EVENTS = [
    {
        "suffix": "9011",
        "timestamp": "2026-10-18T16:42:10Z",
        "ipAddress": "198.51.100.44",
        "location": "St. Petersburg, Russia",
        "device": "Unknown Linux Server",
        "browser": "Python-requests/2.31.0",
        "status": "BLOCKED",
        "anomalyScore": 94,
        "isSuspicious": True,
        "anomalyReason": "Headless automated client attempting rapid credential stuffing against OAuth endpoint.",
    },
    {
        "suffix": "9010",
        "timestamp": "2026-10-18T15:20:04Z",
        "ipAddress": "103.251.167.22",
        "location": "Tokyo, Japan",
        "device": "Windows 11 PC",
        "browser": "Chrome 130.0",
        "status": "FAILED",
        "anomalyScore": 88,
        "isSuspicious": True,
        "anomalyReason": "Impossible Travel Velocity: Prior successful login originated from New York, USA 45 minutes prior.",
    },
    {
        "suffix": "9009",
        "timestamp": "2026-10-18T14:35:12Z",
        "ipAddress": "72.229.28.185",
        "location": "New York, NY, USA",
        "device": "Apple MacBook Pro M3",
        "browser": "Safari 18.1",
        "status": "SUCCESS",
        "anomalyScore": 12,
        "isSuspicious": False,
        "anomalyReason": None,
    },
    {
        "suffix": "9008",
        "timestamp": "2026-10-17T21:40:15Z",
        "ipAddress": "185.220.101.5",
        "location": "Frankfurt, Germany",
        "device": "Firefox Private Browser",
        "browser": "Firefox 131.0",
        "status": "BLOCKED",
        "anomalyScore": 91,
        "isSuspicious": True,
        "anomalyReason": "Recognized TOR Exit Node targeting privileged admin route.",
    },
    {
        "suffix": "9007",
        "timestamp": "2026-10-17T11:05:50Z",
        "ipAddress": "72.229.28.185",
        "location": "New York, NY, USA",
        "device": "iPhone 16 Pro",
        "browser": "Mobile Safari 18.1",
        "status": "SUCCESS",
        "anomalyScore": 14,
        "isSuspicious": False,
        "anomalyReason": None,
    },
    {
        "suffix": "9006",
        "timestamp": "2026-10-16T18:22:40Z",
        "ipAddress": "194.26.29.112",
        "location": "Amsterdam, Netherlands",
        "device": "Android 14 Phone",
        "browser": "Chrome Mobile 129.0",
        "status": "FAILED",
        "anomalyScore": 68,
        "isSuspicious": True,
        "anomalyReason": "Commercial proxy connection with 3 consecutive invalid MFA attempts.",
    },
    {
        "suffix": "9005",
        "timestamp": "2026-10-16T08:55:18Z",
        "ipAddress": "72.229.28.185",
        "location": "New York, NY, USA",
        "device": "Apple MacBook Pro M3",
        "browser": "Safari 18.1",
        "status": "SUCCESS",
        "anomalyScore": 8,
        "isSuspicious": False,
        "anomalyReason": None,
    },
]

SAMPLE_ASSESSMENTS = [
    ("2026-10-12T14:30:00Z", {"password": 35, "url": 55, "email": 42, "practices": 60}),
    ("2026-10-14T11:15:00Z", {"password": 65, "url": 60, "email": 58, "practices": 72}),
    ("2026-10-17T09:45:00Z", {"password": 88, "url": 80, "email": 75, "practices": 85}),
]


async def seed_demo_accounts(db):
    """Seed canonical demo accounts, their assessment history, and login events."""
    from app.core.security import hash_password
    from app.services.risk_engine import DEFAULT_WEIGHTS, calculate_composite_risk

    demo_accounts = [
        {
            "id": "usr_demo_882194",
            "email": "demo@cyberguard.io",
            "name": "Alex Rivera",
            "role": "Senior Cyber Analyst",
            "password": "CyberGuard!2026",
            "avatarUrl": "https://images.unsplash.com/photo-1534528741775-53994a69daeb?auto=format&fit=crop&q=80&w=256",
            "created_at": "2026-01-15T09:00:00Z",
        },
        {
            "id": "usr_demo_app_001",
            "email": "demo@cyberguard.app",
            "name": "Alex Rivera",
            "role": "Senior Cyber Analyst",
            "password": "Demo@12345",
            "avatarUrl": "https://images.unsplash.com/photo-1534528741775-53994a69daeb?auto=format&fit=crop&q=80&w=256",
            "created_at": "2026-01-15T09:00:00Z",
        },
        {
            "id": "usr_analyst_002",
            "email": "security.analyst@cyberguard.io",
            "name": "Alex Rivera",
            "role": "Senior Cyber Analyst",
            "password": "CyberGuard!2026",
            "avatarUrl": "https://images.unsplash.com/photo-1534528741775-53994a69daeb?auto=format&fit=crop&q=80&w=256",
            "created_at": "2026-01-15T09:00:00Z",
        },
    ]

    for account in demo_accounts:
        existing = await db["users"].find_one({"email": account["email"]})
        if not existing:
            doc = {
                "id": account["id"],
                "email": account["email"],
                "name": account["name"],
                "role": account["role"],
                "avatar_url": account["avatarUrl"],
                "avatarUrl": account["avatarUrl"],
                "password_hash": hash_password(account["password"]),
                "created_at": account["created_at"],
                "createdAt": account["created_at"],
            }
            await db["users"].insert_one(doc)
            logger.info(f"Seeded demo account: {account['email']}")
            uid = account["id"]
        else:
            uid = existing.get("id", account["id"])

        # Seed assessment history only if empty for this demo account
        existing_asmt = await db["assessments"].count_documents({"user_id": uid})
        if existing_asmt == 0:
            for idx, (ts, scores) in enumerate(SAMPLE_ASSESSMENTS):
                r = calculate_composite_risk(scores)
                rec_id = f"asmt_{uid}_init_{idx + 1}"
                await db["assessments"].insert_one(
                    {
                        "id": rec_id,
                        "user_id": uid,
                        "timestamp": ts,
                        "created_at": ts,
                        "compositeScore": r["compositeScore"],
                        "composite_score": r["compositeScore"],
                        "mlRiskScore": r["mlRiskScore"],
                        "ml_risk_score": r["mlRiskScore"],
                        "ml_based": r["ml_based"],
                        "riskLevel": r["riskLevel"],
                        "risk_level": r["riskLevel"],
                        "moduleScores": scores,
                        "module_scores": scores,
                        "weights": dict(DEFAULT_WEIGHTS),
                        "recommendations": r["recommendations"],
                    }
                )

        # Seed login events only if empty for this demo account
        existing_evt = await db["login_events"].count_documents({"user_id": uid})
        if existing_evt == 0:
            for evt in SAMPLE_LOGIN_EVENTS:
                await db["login_events"].insert_one(
                    {
                        "id": f"evt_{uid}_{evt['suffix']}",
                        "user_id": uid,
                        "timestamp": evt["timestamp"],
                        "ipAddress": evt["ipAddress"],
                        "location": evt["location"],
                        "device": evt["device"],
                        "browser": evt["browser"],
                        "status": evt["status"],
                        "anomalyScore": evt["anomalyScore"],
                        "isSuspicious": evt["isSuspicious"],
                        "anomalyReason": evt["anomalyReason"],
                    }
                )


if __name__ == "__main__":
    import sys

    sys.path.insert(0, ".")

    async def main():
        from app.db.mongo import db_manager

        await db_manager.connect()
        await seed_demo_accounts(db_manager.db)
        await db_manager.close()
        print("Demo accounts, history, and login events seeded successfully.")

    asyncio.run(main())
