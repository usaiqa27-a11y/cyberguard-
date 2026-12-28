"""Bloom filter for high-speed offline check against common compromised passwords."""

import hashlib
from pathlib import Path
from typing import List, Optional

from app.core.config import settings

DEFAULT_COMMON_PASSWORDS: List[str] = [
    "123456",
    "password",
    "12345678",
    "qwerty",
    "123456789",
    "12345",
    "1234",
    "111111",
    "1234567",
    "dragon",
    "123123",
    "baseball",
    "football",
    "welcome",
    "monkey",
    "charlie",
    "letmein",
    "sunshine",
    "shadow",
    "master",
    "666666",
    "princess",
    "123321",
    "trustno1",
    "pass123",
    "admin",
    "admin123",
    "root",
    "toor",
    "guest",
    "default",
    "qwertyuiop",
    "iloveyou",
    "superman",
    "starwars",
    "batman",
    "killer",
    "login",
    "secret",
    "testing",
    "p@ssword",
    "password123",
    "cyberguard",
    "security",
    "passphrase",
    "hacker",
    "hunter2",
]


class BloomFilter:
    """Bit-array Bloom filter with murmur/sha256 double-hashing."""

    def __init__(self, size: int = 100000, hash_count: int = 5):
        self.size = size
        self.hash_count = hash_count
        self.bit_array = bytearray((size + 7) // 8)

    def _get_hashes(self, item: str) -> List[int]:
        encoded = item.encode("utf-8")
        h1 = int(hashlib.sha256(encoded).hexdigest()[:16], 16)
        h2 = int(hashlib.md5(encoded).hexdigest()[:16], 16)
        return [(h1 + i * h2) % self.size for i in range(self.hash_count)]

    def add(self, item: str) -> None:
        norm = item.strip().lower()
        for bit_index in self._get_hashes(norm):
            byte_idx = bit_index // 8
            bit_offset = bit_index % 8
            self.bit_array[byte_idx] |= 1 << bit_offset

    def contains(self, item: str) -> bool:
        norm = item.strip().lower()
        for bit_index in self._get_hashes(norm):
            byte_idx = bit_index // 8
            bit_offset = bit_index % 8
            if not (self.bit_array[byte_idx] & (1 << bit_offset)):
                return False
        return True

    def save(self, filepath: Path) -> None:
        filepath.parent.mkdir(parents=True, exist_ok=True)
        with open(filepath, "wb") as f:
            f.write(self.size.to_bytes(4, byteorder="big"))
            f.write(self.hash_count.to_bytes(2, byteorder="big"))
            f.write(self.bit_array)

    @classmethod
    def load(cls, filepath: Path) -> Optional["BloomFilter"]:
        if not filepath.exists():
            return None
        try:
            with open(filepath, "rb") as f:
                size = int.from_bytes(f.read(4), byteorder="big")
                hash_count = int.from_bytes(f.read(2), byteorder="big")
                bit_array = bytearray(f.read())
                bf = cls(size=size, hash_count=hash_count)
                bf.bit_array = bit_array
                return bf
        except Exception:
            return None


_bloom_path = settings.BLOOM_DIR / "common_passwords.bloom"
_bloom_filter: Optional[BloomFilter] = None


def get_bloom_filter() -> BloomFilter:
    global _bloom_filter
    if _bloom_filter is None:
        bf = BloomFilter.load(_bloom_path)
        if bf is None:
            bf = BloomFilter(size=100000, hash_count=5)
            for pwd in DEFAULT_COMMON_PASSWORDS:
                bf.add(pwd)
            bf.save(_bloom_path)
        _bloom_filter = bf
    return _bloom_filter


def is_common_password(password: str) -> bool:
    """Check if candidate password matches common compromised dictionary passwords."""
    bf = get_bloom_filter()
    return bf.contains(password)
