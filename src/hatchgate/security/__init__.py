"""Security primitives: crypto, redaction, auth/pairing, and SSRF protection."""

from hatchgate.security.auth import AuthService, VerifiedPrincipal
from hatchgate.security.crypto import (
    b64url_decode,
    b64url_encode,
    canonical_json_bytes,
    constant_time_equal,
    hmac_sha256_bytes,
    sha256_hex,
    sha256_prefixed,
)
from hatchgate.security.redactor import redact_text, redact_value
from hatchgate.security.ssrf import (
    PinnedIPNetworkBackend,
    SSRFBlockedError,
    resolve_and_validate_ips,
    validate_outbound_url,
)

__all__ = [
    "AuthService",
    "PinnedIPNetworkBackend",
    "SSRFBlockedError",
    "VerifiedPrincipal",
    "b64url_decode",
    "b64url_encode",
    "canonical_json_bytes",
    "constant_time_equal",
    "hmac_sha256_bytes",
    "redact_text",
    "redact_value",
    "resolve_and_validate_ips",
    "sha256_hex",
    "sha256_prefixed",
    "validate_outbound_url",
]
