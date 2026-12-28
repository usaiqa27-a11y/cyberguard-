"""MongoDB asynchronous database adapter with automatic in-memory fallback for offline operation."""

import copy
import logging
from typing import Any, Dict, List, Optional

from motor.motor_asyncio import AsyncIOMotorClient

from app.core.config import settings

logger = logging.getLogger("cyberguard.db")


class InMemoryCollection:
    """Thread-safe async in-memory collection mimicking Mongo collection API."""

    def __init__(self, name: str):
        self.name = name
        self._docs: List[Dict[str, Any]] = []
        self._indexes: List[Dict[str, Any]] = []

    async def create_index(self, keys: Any, **kwargs) -> str:
        self._indexes.append({"keys": keys, "kwargs": kwargs})
        return str(keys)

    async def insert_one(self, doc: Dict[str, Any]) -> Any:
        record = copy.deepcopy(doc)
        if "id" not in record and "_id" not in record:
            import uuid

            record["id"] = str(uuid.uuid4())
        self._docs.append(record)

        class InsertResult:
            def __init__(self, inserted_id):
                self.inserted_id = inserted_id

        return InsertResult(record.get("id") or record.get("_id"))

    def _matches(self, doc: Dict[str, Any], query: Dict[str, Any]) -> bool:
        for k, v in query.items():
            if k == "$or" and isinstance(v, list):
                if not any(self._matches(doc, branch) for branch in v):
                    return False
            elif isinstance(v, dict):
                # Simple operator support ($gte, $lte, $in, $regex)
                doc_val = doc.get(k)
                for op, op_val in v.items():
                    if op == "$gte" and not (doc_val is not None and doc_val >= op_val):
                        return False
                    elif op == "$lte" and not (doc_val is not None and doc_val <= op_val):
                        return False
                    elif op == "$in" and doc_val not in op_val:
                        return False
                    elif op == "$regex":
                        import re

                        pattern = re.compile(op_val, re.IGNORECASE)
                        if not (doc_val and pattern.search(str(doc_val))):
                            return False
            else:
                if doc.get(k) != v:
                    return False
        return True

    async def find_one(
        self, query: Dict[str, Any], projection: Optional[Dict[str, Any]] = None
    ) -> Optional[Dict[str, Any]]:
        for doc in self._docs:
            if self._matches(doc, query):
                return copy.deepcopy(doc)
        return None

    def find(
        self, query: Optional[Dict[str, Any]] = None, projection: Optional[Dict[str, Any]] = None
    ):
        q = query or {}
        matched = [copy.deepcopy(d) for d in self._docs if self._matches(d, q)]

        class Cursor:
            def __init__(self, items):
                self.items = items

            def sort(self, key_or_list, direction=1):
                if isinstance(key_or_list, list):
                    for k, d in reversed(key_or_list):
                        reverse = d == -1
                        self.items.sort(key=lambda x: x.get(k, ""), reverse=reverse)
                elif isinstance(key_or_list, str):
                    reverse = direction == -1
                    self.items.sort(key=lambda x: x.get(key_or_list, ""), reverse=reverse)
                return self

            def skip(self, count: int):
                self.items = self.items[count:]
                return self

            def limit(self, count: int):
                self.items = self.items[:count]
                return self

            async def to_list(self, length: Optional[int] = None) -> List[Dict[str, Any]]:
                if length is not None:
                    return self.items[:length]
                return self.items

            def __aiter__(self):
                self._iter = iter(self.items)
                return self

            async def __anext__(self):
                try:
                    return next(self._iter)
                except StopIteration:
                    raise StopAsyncIteration

        return Cursor(matched)

    async def update_one(
        self, query: Dict[str, Any], update: Dict[str, Any], upsert: bool = False
    ) -> Any:
        for idx, doc in enumerate(self._docs):
            if self._matches(doc, query):
                if "$set" in update:
                    self._docs[idx].update(update["$set"])
                return True
        if upsert:
            new_doc = copy.deepcopy(query)
            if "$set" in update:
                new_doc.update(update["$set"])
            await self.insert_one(new_doc)
            return True
        return False

    async def delete_one(self, query: Dict[str, Any]) -> Any:
        for idx, doc in enumerate(self._docs):
            if self._matches(doc, query):
                self._docs.pop(idx)

                class DeleteResult:
                    deleted_count = 1

                return DeleteResult()

        class DeleteResultEmpty:
            deleted_count = 0

        return DeleteResultEmpty()

    async def count_documents(self, query: Dict[str, Any]) -> int:
        return sum(1 for d in self._docs if self._matches(d, query))

    async def delete_many(self, query: Dict[str, Any]) -> Any:
        to_keep = [d for d in self._docs if not self._matches(d, query)]
        removed = len(self._docs) - len(to_keep)
        self._docs = to_keep

        class DeleteResult:
            deleted_count = removed

        return DeleteResult()


class InMemoryDatabase:
    """In-memory database storing collections."""

    def __init__(self, name: str):
        self.name = name
        self._collections: Dict[str, InMemoryCollection] = {}

    def __getitem__(self, name: str) -> InMemoryCollection:
        if name not in self._collections:
            self._collections[name] = InMemoryCollection(name)
        return self._collections[name]

    def get_collection(self, name: str) -> InMemoryCollection:
        return self[name]


class MongoManager:
    """Manages MongoDB connections with automatic fallback to in-memory store."""

    def __init__(self):
        self.client: Optional[AsyncIOMotorClient] = None
        self.db: Optional[Any] = None
        self.is_in_memory: bool = False

    async def connect(self, db_name: Optional[str] = None):
        target_db = db_name or settings.DATABASE_NAME
        try:
            # Short timeout to avoid blocking startup if local mongod is down
            client = AsyncIOMotorClient(
                settings.MONGODB_URL,
                serverSelectionTimeoutMS=1500,
            )
            # Ping database to verify connection
            await client.admin.command("ping")
            self.client = client
            self.db = client[target_db]
            self.is_in_memory = False
            logger.info(f"Connected successfully to MongoDB at {settings.MONGODB_URL}/{target_db}")
        except Exception as e:
            logger.warning(
                f"Could not connect to MongoDB ({e}). Falling back to local in-memory store for offline mode."
            )
            self.client = None
            self.db = InMemoryDatabase(target_db)
            self.is_in_memory = True

    async def close(self):
        if self.client:
            self.client.close()
            logger.info("MongoDB connection closed.")


db_manager = MongoManager()


async def get_database():
    """Dependency / helper to get database instance."""
    if db_manager.db is None:
        await db_manager.connect()
    return db_manager.db
