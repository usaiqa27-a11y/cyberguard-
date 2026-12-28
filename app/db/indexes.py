"""Database index initialization for MongoDB collections."""

import logging

from pymongo import ASCENDING, DESCENDING

logger = logging.getLogger("cyberguard.db")


async def ensure_indexes(db):
    """Create essential unique and search indexes on MongoDB collections."""
    try:
        users = db["users"]
        await users.create_index([("email", ASCENDING)], unique=True)
        await users.create_index([("id", ASCENDING)], unique=True)

        assessments = db["assessments"]
        await assessments.create_index([("user_id", ASCENDING), ("created_at", DESCENDING)])
        await assessments.create_index([("id", ASCENDING)], unique=True)

        login_events = db["login_events"]
        await login_events.create_index([("user_id", ASCENDING), ("timestamp", DESCENDING)])
        await login_events.create_index([("id", ASCENDING)], unique=True)

        logger.info("Database indexes successfully ensured.")
    except Exception as e:
        logger.warning(f"Could not create database indexes: {e}")
