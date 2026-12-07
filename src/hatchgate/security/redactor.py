"""Deterministic path, internal-bus, and credential redaction."""

from __future__ import annotations

import re
from typing import Any

# Host filesystem paths that must never leak to external callers or chat digests.
_UNIX_PATH_RE = re.compile(r"(?:/home|/Users|/var/lib|/root|/tmp)/[^\s\"'`,;)>]+")
_WIN_PATH_RE = re.compile(r"[A-Za-z]:\\[^\s\"'`,;)>]+")
_INTERNAL_DOTDIR_RE = re.compile(r"\.(?:agentbus|hatchgate)/[^\s\"'`,;)>]+")

# Token / secret patterns scrubbed deterministically before persistence or egress.
_BEARER_RE = re.compile(r"(?i)\b(bearer)\s+[A-Za-z0-9._~+/=-]{8,}")
_SGW_TOKEN_RE = re.compile(r"\b(?:sgw|hg)_(?:tok|ref)_[A-Za-z0-9_-]{8,}")
_GENERIC_SECRET_KV_RE = re.compile(
    r"(?i)\b(auth_token|api_key|secret|password|token|authorization)\s*[:=]\s*[^\s,;\"'}]+"
)

SENSITIVE_KEYS = frozenset(
    {
        "auth_token",
        "token",
        "access_token",
        "refresh_token",
        "bootstrap_secret",
        "confirmation_code",
        "code_verifier",
        "secret",
        "api_key",
        "password",
        "authorization",
        "server_pepper",
    }
)


def redact_text(text: str, *, max_chars: int = 1024) -> str:
    """Scrub host paths and secret literals, then truncate deterministically."""
    cleaned = _UNIX_PATH_RE.sub("<redacted-path>", text)
    cleaned = _WIN_PATH_RE.sub("<redacted-path>", cleaned)
    cleaned = _INTERNAL_DOTDIR_RE.sub("<redacted-internal>", cleaned)
    cleaned = _BEARER_RE.sub(r"\1 <redacted-secret>", cleaned)
    cleaned = _SGW_TOKEN_RE.sub("<redacted-token>", cleaned)
    cleaned = _GENERIC_SECRET_KV_RE.sub(r"\1=<redacted>", cleaned)
    cleaned = " ".join(cleaned.split())
    if len(cleaned) > max_chars:
        return cleaned[: max(0, max_chars - 3)].rstrip() + "..."
    return cleaned


def redact_value(value: Any) -> Any:
    """Recursively redact sensitive dictionary keys and string values."""
    if isinstance(value, str):
        return redact_text(value, max_chars=2048)
    if isinstance(value, list):
        return [redact_value(item) for item in value]
    if isinstance(value, dict):
        sanitized: dict[str, Any] = {}
        for k, v in value.items():
            key_str = str(k)
            if key_str.lower() in SENSITIVE_KEYS:
                sanitized[key_str] = "<redacted>"
            else:
                sanitized[key_str] = redact_value(v)
        return sanitized
    return value
