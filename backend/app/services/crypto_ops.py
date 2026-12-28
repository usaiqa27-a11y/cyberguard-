"""Cryptographic operations mirror matching Web Crypto API functionality."""

import base64
import hashlib
import hmac
import os
import time
from typing import Any, Dict, Optional

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.hazmat.primitives.asymmetric import padding as asym_padding
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC


def perform_hash(algorithm: str, text: str) -> Dict[str, Any]:
    """Compute cryptographic hash with warnings for deprecated algorithms."""
    algo = (algorithm or "SHA-256").upper().replace("_", "-")
    data = (text or "").encode("utf-8")

    if algo == "MD5":
        h = hashlib.md5(data).hexdigest()
        return {
            "algorithm": algo,
            "hash": h,
            "isDeprecated": True,
            "warning": "MD5 is cryptographically compromised due to collision vulnerabilities. Never use in security contexts.",
        }
    elif algo in ("SHA-1", "SHA1"):
        h = hashlib.sha1(data).hexdigest()
        return {
            "algorithm": algo,
            "hash": h,
            "isDeprecated": True,
            "warning": "SHA-1 is cryptographically broken due to theoretical and practical collision attacks. Deprecated by NIST.",
        }
    elif algo in ("SHA-3", "SHA3", "SHA3-256"):
        h = hashlib.sha3_256(data).hexdigest()
        return {"algorithm": "SHA-3", "hash": h, "isDeprecated": False}
    elif algo in ("SHA3-512",):
        h = hashlib.sha3_512(data).hexdigest()
        return {"algorithm": algo, "hash": h, "isDeprecated": False}
    elif algo == "SHA-512":
        h = hashlib.sha512(data).hexdigest()
        return {"algorithm": algo, "hash": h, "isDeprecated": False}
    else:
        # Default SHA-256
        h = hashlib.sha256(data).hexdigest()
        return {"algorithm": "SHA-256", "hash": h, "isDeprecated": False}


def perform_hmac(algorithm: str, secret_key: str, message: str) -> Dict[str, Any]:
    """Compute HMAC digest with designated hash algorithm."""
    algo_name = (algorithm or "SHA-256").upper().replace("_", "-")
    digestmod = hashlib.sha512 if algo_name == "SHA-512" else hashlib.sha256
    secret_bytes = (secret_key or "").encode("utf-8")
    msg_bytes = (message or "").encode("utf-8")

    mac = hmac.new(secret_bytes, msg_bytes, digestmod).hexdigest()
    return {"algorithm": algo_name, "hmac": mac}


def perform_aes_encrypt(passphrase: str, plaintext: str) -> Dict[str, str]:
    """Encrypt plaintext with AES-256-GCM using PBKDF2 key derivation."""
    salt = os.urandom(16)
    iv = os.urandom(12)  # Standard 96-bit IV for AES-GCM

    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=100000,
        backend=default_backend(),
    )
    key = kdf.derive((passphrase or "").encode("utf-8"))

    aesgcm = AESGCM(key)
    # AESGCM.encrypt appends 16-byte authentication tag to ciphertext
    ciphertext_bytes = aesgcm.encrypt(iv, (plaintext or "").encode("utf-8"), None)

    return {
        "ciphertext": base64.b64encode(ciphertext_bytes).decode("ascii"),
        "salt": salt.hex(),
        "iv": iv.hex(),
    }


def perform_aes_decrypt(
    passphrase: str, ciphertext_b64: str, salt_hex: str, iv_hex: str
) -> Dict[str, str]:
    """Decrypt AES-256-GCM ciphertext using derived key."""
    salt = bytes.fromhex(salt_hex.strip())
    iv = bytes.fromhex(iv_hex.strip())
    ciphertext = base64.b64decode(ciphertext_b64.strip())

    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=100000,
        backend=default_backend(),
    )
    key = kdf.derive((passphrase or "").encode("utf-8"))

    aesgcm = AESGCM(key)
    decrypted_bytes = aesgcm.decrypt(iv, ciphertext, None)
    return {"plaintext": decrypted_bytes.decode("utf-8")}


def generate_rsa_keypair(key_size: int = 2048) -> Dict[str, Any]:
    """Generate RSA keypair in PEM format."""
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=key_size,
        backend=default_backend(),
    )

    private_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("ascii")

    public_pem = (
        private_key.public_key()
        .public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        .decode("ascii")
    )

    return {
        "keyType": f"RSA-OAEP {key_size}-bit",
        "publicKeyPem": public_pem,
        "privateKeyPem": private_pem,
    }


def perform_rsa_encrypt(public_key_pem: str, plaintext: str) -> Dict[str, str]:
    """Encrypt plaintext with an RSA-OAEP SHA-256 public key in PEM format."""
    public_key = serialization.load_pem_public_key(
        (public_key_pem or "").encode("utf-8"),
        backend=default_backend(),
    )
    ciphertext = public_key.encrypt(
        (plaintext or "").encode("utf-8"),
        asym_padding.OAEP(
            mgf=asym_padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )
    return {"ciphertext": base64.b64encode(ciphertext).decode("ascii")}


def perform_rsa_decrypt(private_key_pem: str, ciphertext_b64: str) -> Dict[str, str]:
    """Decrypt RSA-OAEP SHA-256 ciphertext using a private key in PEM format."""
    private_key = serialization.load_pem_private_key(
        (private_key_pem or "").encode("utf-8"),
        password=None,
        backend=default_backend(),
    )
    plaintext = private_key.decrypt(
        base64.b64decode((ciphertext_b64 or "").strip()),
        asym_padding.OAEP(
            mgf=asym_padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )
    return {"plaintext": plaintext.decode("utf-8")}


def generate_ecdsa_keypair() -> Dict[str, str]:
    """Generate an ECDSA P-256 keypair in PEM format plus hex-encoded raw public point."""
    private_key = ec.generate_private_key(ec.SECP256R1(), backend=default_backend())
    public_key = private_key.public_key()

    private_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("ascii")

    public_pem = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("ascii")

    raw_pub = public_key.public_bytes(
        encoding=serialization.Encoding.X962,
        format=serialization.PublicFormat.UncompressedPoint,
    )

    return {
        "keyType": "ECDSA P-256 (SECP256R1)",
        "publicKeyHex": raw_pub.hex(),
        "publicKeyPem": public_pem,
        "privateKeyPem": private_pem,
    }


def perform_ecdsa_sign(private_key_pem: str, message: str) -> Dict[str, str]:
    """Sign message with ECDSA P-256 + SHA-256 and return hex signature."""
    private_key = serialization.load_pem_private_key(
        (private_key_pem or "").encode("utf-8"),
        password=None,
        backend=default_backend(),
    )
    signature = private_key.sign(
        (message or "").encode("utf-8"),
        ec.ECDSA(hashes.SHA256()),
    )
    return {"algorithm": "ECDSA-P256-SHA256", "signature": signature.hex()}


def perform_ecdsa_verify(public_key_pem: str, signature_hex: str, message: str) -> Dict[str, Any]:
    """Verify an ECDSA P-256 + SHA-256 signature against a message."""
    public_key = serialization.load_pem_public_key(
        (public_key_pem or "").encode("utf-8"),
        backend=default_backend(),
    )
    try:
        public_key.verify(
            bytes.fromhex((signature_hex or "").strip()),
            (message or "").encode("utf-8"),
            ec.ECDSA(hashes.SHA256()),
        )
        return {"valid": True, "algorithm": "ECDSA-P256-SHA256"}
    except (InvalidSignature, ValueError):
        return {"valid": False, "algorithm": "ECDSA-P256-SHA256"}


def perform_password_benchmark(
    password: str, salt_hex: Optional[str] = None, iterations: int = 100000
) -> Dict[str, Any]:
    """PBKDF2-HMAC-SHA256 password hashing benchmark."""
    start_time = time.perf_counter()
    salt = bytes.fromhex(salt_hex.strip()) if salt_hex else os.urandom(16)

    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=iterations,
        backend=default_backend(),
    )
    derived = kdf.derive((password or "").encode("utf-8"))
    duration_ms = round((time.perf_counter() - start_time) * 1000, 2)

    return {
        "hash": derived.hex(),
        "durationMs": duration_ms,
        "algorithm": "PBKDF2-HMAC-SHA256",
        "iterations": iterations,
        "salt": salt.hex(),
    }
