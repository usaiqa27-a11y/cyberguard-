"""Cryptographic lab request and response schemas."""

from typing import Optional

from pydantic import BaseModel, ConfigDict, Field


class CryptoHashRequest(BaseModel):
    algorithm: str = Field(default="SHA-256")
    text: str = Field(default="")


class CryptoHmacRequest(BaseModel):
    algorithm: str = Field(default="SHA-256")
    secretKey: str = Field(default="", alias="secret_key")
    message: str = Field(default="")

    model_config = ConfigDict(populate_by_name=True)


class CryptoAesEncryptRequest(BaseModel):
    passphrase: str
    plaintext: str


class CryptoAesDecryptRequest(BaseModel):
    passphrase: str
    ciphertext: str
    salt: str
    iv: str


class CryptoBenchmarkRequest(BaseModel):
    password: str
    saltHex: Optional[str] = Field(default=None, alias="salt_hex")
    iterations: int = Field(default=100000)

    model_config = ConfigDict(populate_by_name=True)
