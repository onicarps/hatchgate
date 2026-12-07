"""Cryptographic, hashing, and canonical serialization helpers."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.serialization import (
    load_pem_private_key,
    load_pem_public_key,
)


def canonical_json_bytes(obj: Any) -> bytes:
    """Serialize JSON deterministically (sorted keys, minimal separators, no NaN)."""
    return json.dumps(
        obj,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


def sha256_hex(data: bytes) -> str:
    """Return lowercase hex SHA-256 digest."""
    return hashlib.sha256(data).hexdigest()


def sha256_prefixed(data: bytes) -> str:
    """Return 'sha256:<hex>' digest string."""
    return f"sha256:{sha256_hex(data)}"


def hmac_sha256_bytes(key: bytes, message: bytes) -> bytes:
    """Compute raw HMAC-SHA256 bytes."""
    return hmac.new(key, message, hashlib.sha256).digest()


def hmac_sha256_hex(key: bytes, message: bytes) -> str:
    """Compute lowercase hex HMAC-SHA256."""
    return hmac.new(key, message, hashlib.sha256).hexdigest()


def constant_time_equal(a: str | bytes, b: str | bytes) -> bool:
    """Compare two strings or byte sequences in constant time."""
    left = a.encode("utf-8") if isinstance(a, str) else a
    right = b.encode("utf-8") if isinstance(b, str) else b
    return hmac.compare_digest(left, right)


def b64url_encode(data: bytes) -> str:
    """Encode bytes as unpadded base64url ASCII."""
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64url_decode(value: str) -> bytes:
    """Decode unpadded base64url ASCII string strictly."""
    pad_len = (-len(value)) % 4
    return base64.urlsafe_b64decode(value + ("=" * pad_len))


def sign_ed25519(private_key_pem: bytes, message: bytes) -> bytes:
    """Sign message using an Ed25519 PEM private key."""
    key = load_pem_private_key(private_key_pem, password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise ValueError("Expected Ed25519 private key")
    return key.sign(message)


def verify_ed25519(public_key_pem: bytes, message: bytes, signature: bytes) -> bool:
    """Verify an Ed25519 signature; returns False on any malformed input."""
    try:
        key = load_pem_public_key(public_key_pem)
        if not isinstance(key, Ed25519PublicKey):
            return False
        key.verify(signature, message)
        return True
    except (InvalidSignature, ValueError, TypeError):
        return False
