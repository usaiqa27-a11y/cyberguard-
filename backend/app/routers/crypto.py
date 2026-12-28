"""Crypto & Hash Lab endpoints — full server-side mirror of Web Crypto API operations."""

from fastapi import APIRouter, Depends, HTTPException, Request, status

from app.core.deps import get_current_user
from app.core.rate_limit import limiter
from app.schemas.auth import UserProfile
from app.services.crypto_ops import (
    generate_ecdsa_keypair,
    generate_rsa_keypair,
    perform_aes_decrypt,
    perform_aes_encrypt,
    perform_ecdsa_sign,
    perform_ecdsa_verify,
    perform_hash,
    perform_hmac,
    perform_password_benchmark,
    perform_rsa_decrypt,
    perform_rsa_encrypt,
)

router = APIRouter(prefix="/crypto", tags=["Crypto & Hash Lab"])


@router.post("/{operation}", summary="Execute a cryptographic lab operation")
@limiter.limit("30/minute")
async def crypto_operation(
    request: Request,
    operation: str,
    current_user: UserProfile = Depends(get_current_user),
):
    """
    Dispatches crypto lab operations:
    - hash: SHA-256 | SHA-512 | SHA-3 | MD5 (warning) | SHA-1 (warning)
    - hmac: HMAC-SHA256 | HMAC-SHA512
    - aes-encrypt / aes-decrypt: AES-256-GCM with PBKDF2 key derivation
    - rsa-keygen / rsa-encrypt / rsa-decrypt: RSA-OAEP 2048-bit
    - ecdsa-keygen / sign / verify: ECDSA P-256 digital signatures
    - password-benchmark: PBKDF2 cost/timing benchmark
    """
    try:
        body = await request.json()
    except Exception:
        body = {}

    op = operation.lower().strip()

    try:
        if op == "hash":
            algo = body.get("algorithm", "SHA-256")
            text = body.get("text", "")
            return perform_hash(algo, text)

        elif op == "hmac":
            algo = body.get("algorithm", "SHA-256")
            secret = body.get("secretKey") or body.get("secret_key", "")
            message = body.get("message", "")
            return perform_hmac(algo, secret, message)

        elif op == "aes-encrypt":
            passphrase = body.get("passphrase", "")
            plaintext = body.get("plaintext", "")
            if not passphrase:
                raise HTTPException(
                    status_code=400, detail="passphrase is required for AES encryption"
                )
            return perform_aes_encrypt(passphrase, plaintext)

        elif op == "aes-decrypt":
            passphrase = body.get("passphrase", "")
            ciphertext = body.get("ciphertext", "")
            salt = body.get("salt", "")
            iv = body.get("iv", "")
            if not all([passphrase, ciphertext, salt, iv]):
                raise HTTPException(
                    status_code=400, detail="passphrase, ciphertext, salt, and iv are required"
                )
            return perform_aes_decrypt(passphrase, ciphertext, salt, iv)

        elif op == "rsa-keygen":
            key_size = int(body.get("keySize", 2048))
            return generate_rsa_keypair(key_size)

        elif op == "rsa-encrypt":
            public_key_pem = body.get("publicKeyPem") or body.get("public_key_pem", "")
            plaintext = body.get("plaintext", "")
            if not public_key_pem:
                raise HTTPException(status_code=400, detail="publicKeyPem is required")
            return perform_rsa_encrypt(public_key_pem, plaintext)

        elif op == "rsa-decrypt":
            private_key_pem = body.get("privateKeyPem") or body.get("private_key_pem", "")
            ciphertext = body.get("ciphertext", "")
            if not private_key_pem or not ciphertext:
                raise HTTPException(
                    status_code=400, detail="privateKeyPem and ciphertext are required"
                )
            return perform_rsa_decrypt(private_key_pem, ciphertext)

        elif op == "ecdsa-keygen":
            return generate_ecdsa_keypair()

        elif op == "sign":
            private_key_pem = body.get("privateKeyPem") or body.get("private_key_pem", "")
            message = body.get("message", "")
            if not private_key_pem:
                raise HTTPException(status_code=400, detail="privateKeyPem is required")
            return perform_ecdsa_sign(private_key_pem, message)

        elif op == "verify":
            public_key_pem = body.get("publicKeyPem") or body.get("public_key_pem", "")
            signature = body.get("signature", "")
            message = body.get("message", "")
            if not public_key_pem or not signature:
                raise HTTPException(
                    status_code=400, detail="publicKeyPem and signature are required"
                )
            return perform_ecdsa_verify(public_key_pem, signature, message)

        elif op == "password-benchmark":
            password = body.get("password", "test")
            salt_hex = body.get("saltHex") or body.get("salt_hex")
            iterations = min(500000, max(1000, int(body.get("iterations", 100000))))
            return perform_password_benchmark(password, salt_hex, iterations)

        else:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail=f"Unsupported crypto operation: '{operation}'.",
            )

    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Crypto operation failed: {str(exc)}",
        )
