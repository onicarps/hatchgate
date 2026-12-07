"""Pairing, token hashing, single-transaction redeem, refresh reuse detection, and auth."""

from __future__ import annotations

import hmac
import json
import re
import secrets
import sqlite3
import time
from dataclasses import dataclass
from typing import Any

from hatchgate.config.models import AuthConfig
from hatchgate.core.models import GatewayError, Tier
from hatchgate.security.crypto import (
    b64url_encode,
    hmac_sha256_bytes,
    sha256_hex,
)
from hatchgate.storage.db import GatewayDatabase

_PAIR_ID_RE = re.compile(r"^pair_[0-9a-f]{32}$")
_CODE_6DIGIT_RE = re.compile(r"^[0-9]{6}$")
_PKCE_VERIFIER_RE = re.compile(r"^[A-Za-z0-9._~-]{43,128}$")
_PEPPER_KID_PREFIX = "pep_"

# Dummy constant-time work buffer so invalid/missing tickets execute the exact same crypto work.
_DUMMY_HMAC_KEY = b"\x00" * 32
_DUMMY_HMAC_TARGET = b"\xff" * 32
_DUMMY_PKCE_TARGET = "A" * 43


@dataclass(frozen=True, slots=True)
class VerifiedPrincipal:
    """Server-derived identity and capability context from a verified credential."""

    principal_id: str
    principal_type: str
    tenant_id: str
    device_id: str
    scopes: frozenset[str]
    max_tier: Tier
    human_verified: bool
    credential_id: str
    family_id: str


@dataclass(frozen=True, slots=True)
class PairingTicketCreated:
    """One-time bootstrap ticket returned only to the local CLI operator."""

    pair_id: str
    bootstrap_secret: str
    confirmation_code: str | None
    expires_at: int
    tenant_id: str
    principal_id: str


class AuthService:
    """Manages server peppers, pairing tickets, token minting/refresh, and revocation."""

    def __init__(
        self,
        db: GatewayDatabase,
        auth_cfg: AuthConfig,
        *,
        initial_pepper_hex: str | None = None,
    ) -> None:
        self._db = db
        self._cfg = auth_cfg
        self._token_cache: dict[str, tuple[VerifiedPrincipal, int]] = {}
        self._ip_redeem_window: dict[str, list[int]] = {}
        self._device_refresh_window: dict[str, list[int]] = {}
        self._ensure_active_pepper(initial_pepper_hex)

    def _ensure_active_pepper(self, initial_pepper_hex: str | None) -> None:
        with self._db.write_tx() as conn:
            row = conn.execute(
                "SELECT key_id FROM server_peppers WHERE status = 'active' LIMIT 1"
            ).fetchone()
            if row is not None:
                return
            secret_hex = initial_pepper_hex or secrets.token_hex(32)
            kid = f"{_PEPPER_KID_PREFIX}{secrets.token_hex(4)}"
            conn.execute(
                "INSERT INTO server_peppers (key_id, secret_hex, status, created_at) "
                "VALUES (?, ?, 'active', ?)",
                (kid, secret_hex, str(int(time.time()))),
            )

    def _get_active_pepper(self, conn: sqlite3.Connection) -> tuple[str, bytes]:
        row = conn.execute(
            "SELECT key_id, secret_hex FROM server_peppers WHERE status = 'active' LIMIT 1"
        ).fetchone()
        if row is None:
            raise RuntimeError("No active server pepper configured")
        return str(row["key_id"]), bytes.fromhex(str(row["secret_hex"]))

    def _get_pepper_by_kid(self, conn: sqlite3.Connection, kid: str) -> bytes | None:
        row = conn.execute(
            "SELECT secret_hex FROM server_peppers "
            "WHERE key_id = ? AND status IN ('active', 'verify_only')",
            (kid,),
        ).fetchone()
        if row is None:
            return None
        return bytes.fromhex(str(row["secret_hex"]))

    def rotate_pepper(self, new_pepper_hex: str | None = None) -> str:
        """Promote a new active pepper while retaining the prior key as verify_only."""
        now = int(time.time())
        secret_hex = new_pepper_hex or secrets.token_hex(32)
        new_kid = f"{_PEPPER_KID_PREFIX}{secrets.token_hex(4)}"
        with self._db.write_tx() as conn:
            conn.execute("UPDATE server_peppers SET status = 'verify_only' WHERE status = 'active'")
            conn.execute(
                "INSERT INTO server_peppers (key_id, secret_hex, status, created_at) "
                "VALUES (?, ?, 'active', ?)",
                (new_kid, secret_hex, str(now)),
            )
            self._audit(
                conn,
                event_name="auth.pepper_rotated",
                outcome="ok",
                reason=f"new_kid={new_kid}",
                now=now,
            )
        self._token_cache.clear()
        return new_kid

    def create_pairing_ticket(
        self,
        *,
        tenant_id: str,
        device_name: str,
        scopes: list[str],
        max_tier: Tier = Tier.TIER1,
        principal_id: str | None = None,
        human_verified: bool = True,
        provider: str | None = None,
        external_id: str | None = None,
        ttl_seconds: int = 600,
        require_code: bool = False,
        pkce_code_challenge: str | None = None,
    ) -> PairingTicketCreated:
        """Create a single-use pairing ticket stored only via HMAC digests."""
        if ttl_seconds < 60 or ttl_seconds > 900:
            raise ValueError("ttl_seconds must be between 60 and 900")
        now = int(time.time())
        pair_id = f"pair_{secrets.token_hex(16)}"
        bootstrap_secret = secrets.token_urlsafe(32)
        confirmation_code = f"{secrets.randbelow(1_000_000):06d}" if require_code else None
        resolved_principal = principal_id or f"usr_{tenant_id}_{secrets.token_hex(4)}"

        with self._db.write_tx() as conn:
            pepper_kid, pepper_bytes = self._get_active_pepper(conn)
            bs_hmac = hmac_sha256_bytes(pepper_bytes, f"{pair_id}:{bootstrap_secret}".encode())
            code_hmac = (
                hmac_sha256_bytes(pepper_bytes, f"{pair_id}:{confirmation_code}".encode())
                if confirmation_code is not None
                else None
            )
            conn.execute(
                """
                INSERT INTO pairing_tickets (
                    pair_id, tenant_id, principal_id, device_name, scopes_json, max_tier,
                    human_verified, provider, external_id, pepper_kid, bootstrap_secret_hmac,
                    confirmation_code_hmac, pkce_code_challenge, failed_attempts, max_attempts,
                    created_at, expires_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, 5, ?, ?)
                """,
                (
                    pair_id,
                    tenant_id,
                    resolved_principal,
                    device_name,
                    json.dumps(sorted(set(scopes))),
                    max_tier.value,
                    1 if human_verified else 0,
                    provider,
                    external_id,
                    pepper_kid,
                    bs_hmac,
                    code_hmac,
                    pkce_code_challenge,
                    now,
                    now + ttl_seconds,
                ),
            )
            self._audit(
                conn,
                event_name="pair.ticket_created",
                tenant_id=tenant_id,
                principal_id=resolved_principal,
                outcome="ok",
                now=now,
            )

        return PairingTicketCreated(
            pair_id=pair_id,
            bootstrap_secret=bootstrap_secret,
            confirmation_code=confirmation_code,
            expires_at=now + ttl_seconds,
            tenant_id=tenant_id,
            principal_id=resolved_principal,
        )

    def _check_rate_limit(self, buckets: dict[str, list[int]], key: str, limit: int) -> bool:
        now = int(time.time())
        cutoff = now - 60
        entries = [ts for ts in buckets.get(key, []) if ts > cutoff]
        if len(entries) >= limit:
            buckets[key] = entries
            return False
        entries.append(now)
        buckets[key] = entries
        return True

    def redeem_pairing_ticket(
        self,
        body: dict[str, Any],
        *,
        source_ip: str = "127.0.0.1",
    ) -> dict[str, Any]:
        """Single-transaction locked atomic redeem with indistinguishable 401 on any failure."""
        if not self._check_rate_limit(self._ip_redeem_window, source_ip, limit=10):
            raise GatewayError(429, "rate_limited", "Too many pairing attempts")

        raw_pair_id = body.get("pair_id")
        raw_secret = body.get("bootstrap_secret")
        raw_code = body.get("confirmation_code")
        raw_verifier = body.get("code_verifier")
        now = int(time.time())

        def _invalid_ticket_error() -> GatewayError:
            return GatewayError(
                401,
                "invalid_or_expired_pairing_ticket",
                "Pairing ticket is invalid, expired, or exhausted",
            )

        pending_err: GatewayError | None = None
        response_data: dict[str, Any] | None = None

        with self._db.write_tx() as conn:
            pair_id_valid = isinstance(raw_pair_id, str) and bool(_PAIR_ID_RE.match(raw_pair_id))
            row = (
                conn.execute(
                    "SELECT * FROM pairing_tickets WHERE pair_id = ?", (raw_pair_id,)
                ).fetchone()
                if pair_id_valid
                else None
            )

            eligible = (
                row is not None
                and row["redeemed_at"] is None
                and row["burned_at"] is None
                and int(row["expires_at"]) > now
                and int(row["failed_attempts"]) < int(row["max_attempts"])
            )

            if not eligible:
                # Run dummy constant-time crypto work matching Step 2 so timing stays uniform.
                _ = hmac.compare_digest(
                    hmac_sha256_bytes(_DUMMY_HMAC_KEY, b"dummy:secret"), _DUMMY_HMAC_TARGET
                )
                _ = hmac.compare_digest(
                    hmac_sha256_bytes(_DUMMY_HMAC_KEY, b"dummy:code"), _DUMMY_HMAC_TARGET
                )
                _ = hmac.compare_digest(
                    b64url_encode(bytes.fromhex(sha256_hex(_DUMMY_PKCE_TARGET.encode()))),
                    _DUMMY_PKCE_TARGET,
                )
                self._audit(
                    conn,
                    event_name="pair.redeem_failed",
                    source_ip=source_ip,
                    outcome="denied",
                    reason="missing_or_ineligible_ticket",
                    now=now,
                )
                pending_err = _invalid_ticket_error()
            else:
                assert row is not None
                pepper_bytes = (
                    self._get_pepper_by_kid(conn, str(row["pepper_kid"])) or _DUMMY_HMAC_KEY
                )
                pair_id = str(row["pair_id"])

                # Non-short-circuiting constant-time proof checks across all 3 proofs.
                secret_ok_fmt = (
                    isinstance(raw_secret, str) and 1 <= len(raw_secret.encode("utf-8")) <= 256
                )
                secret_digest = hmac_sha256_bytes(
                    pepper_bytes,
                    f"{pair_id}:{raw_secret if secret_ok_fmt else 'dummy'}".encode(),
                )
                secret_match = hmac.compare_digest(
                    secret_digest, bytes(row["bootstrap_secret_hmac"])
                )
                secret_ok = secret_ok_fmt and secret_match and pepper_bytes != _DUMMY_HMAC_KEY

                req_code_hmac = row["confirmation_code_hmac"]
                if req_code_hmac is not None:
                    code_fmt = isinstance(raw_code, str) and bool(_CODE_6DIGIT_RE.match(raw_code))
                    code_digest = hmac_sha256_bytes(
                        pepper_bytes, f"{pair_id}:{raw_code if code_fmt else '000000'}".encode()
                    )
                    code_ok = code_fmt and hmac.compare_digest(code_digest, bytes(req_code_hmac))
                else:
                    _ = hmac.compare_digest(
                        hmac_sha256_bytes(_DUMMY_HMAC_KEY, b"dummy:code"), _DUMMY_HMAC_TARGET
                    )
                    code_ok = True

                req_pkce = row["pkce_code_challenge"]
                if req_pkce is not None:
                    pkce_fmt = isinstance(raw_verifier, str) and bool(
                        _PKCE_VERIFIER_RE.match(raw_verifier)
                    )
                    verifier_input = str(raw_verifier) if pkce_fmt else _DUMMY_PKCE_TARGET
                    cand_challenge = b64url_encode(
                        bytes.fromhex(sha256_hex(verifier_input.encode("ascii")))
                    )
                    pkce_ok = pkce_fmt and hmac.compare_digest(cand_challenge, str(req_pkce))
                else:
                    _ = hmac.compare_digest(
                        b64url_encode(bytes.fromhex(sha256_hex(_DUMMY_PKCE_TARGET.encode()))),
                        _DUMMY_PKCE_TARGET,
                    )
                    pkce_ok = True

                if not (secret_ok and code_ok and pkce_ok):
                    updated = conn.execute(
                        """
                        UPDATE pairing_tickets
                        SET failed_attempts = failed_attempts + 1,
                            burned_at = CASE
                                WHEN failed_attempts + 1 >= max_attempts THEN ?
                                ELSE burned_at
                            END,
                            burn_reason = CASE
                                WHEN failed_attempts + 1 >= max_attempts THEN 'max_failed_attempts'
                                ELSE burn_reason
                            END
                        WHERE pair_id = ?
                          AND redeemed_at IS NULL
                          AND burned_at IS NULL
                          AND failed_attempts < max_attempts
                        RETURNING failed_attempts, burned_at
                        """,
                        (now, pair_id),
                    ).fetchone()
                    self._audit(
                        conn,
                        event_name="pair.redeem_failed",
                        tenant_id=str(row["tenant_id"]),
                        principal_id=str(row["principal_id"]),
                        source_ip=source_ip,
                        outcome="denied",
                        reason="proof_mismatch",
                        now=now,
                    )
                    if updated is not None and updated["burned_at"] is not None:
                        self._audit(
                            conn,
                            event_name="pair.ticket_burned",
                            tenant_id=str(row["tenant_id"]),
                            principal_id=str(row["principal_id"]),
                            source_ip=source_ip,
                            outcome="burned",
                            reason="max_failed_attempts",
                            now=now,
                        )
                    pending_err = _invalid_ticket_error()
                else:
                    # Step 3B: Proofs succeeded; validate device metadata only now.
                    device_id = body.get("device_id")
                    device_pubkey = body.get("device_pubkey_ed25519")
                    if not isinstance(device_id, str) or not (1 <= len(device_id) <= 128):
                        raise GatewayError(
                            400, "invalid_device_metadata", "device_id must be a non-empty string"
                        )
                    if device_pubkey is not None and (
                        not isinstance(device_pubkey, str) or len(device_pubkey) > 128
                    ):
                        raise GatewayError(
                            400, "invalid_device_metadata", "device_pubkey_ed25519 is invalid"
                        )

                    redeemed = conn.execute(
                        """
                        UPDATE pairing_tickets
                        SET redeemed_at = ?,
                            redeemed_device_id = ?,
                            redeemed_pubkey_ed25519 = ?
                        WHERE pair_id = ?
                          AND redeemed_at IS NULL
                          AND burned_at IS NULL
                          AND expires_at > ?
                          AND failed_attempts < max_attempts
                        RETURNING *
                        """,
                        (now, device_id, device_pubkey, pair_id, now),
                    ).fetchone()
                    if redeemed is None:
                        pending_err = _invalid_ticket_error()
                    else:
                        family_id = f"fam_{secrets.token_hex(12)}"
                        access_token, refresh_token = self._mint_token_pair(
                            conn,
                            family_id=family_id,
                            generation=1,
                            tenant_id=str(row["tenant_id"]),
                            principal_id=str(row["principal_id"]),
                            device_id=device_id,
                            device_pubkey=device_pubkey,
                            scopes_json=str(row["scopes_json"]),
                            max_tier=str(row["max_tier"]),
                            human_verified=int(row["human_verified"]),
                            family_created_at=now,
                            now=now,
                        )

                        if row["provider"] and row["external_id"]:
                            conn.execute(
                                """
                                INSERT OR REPLACE INTO external_identity_bindings (
                                    provider, external_workspace_id, external_actor_id,
                                    tenant_id, principal_id, allowed_scopes_json,
                                    human_verified, bound_at, bound_by
                                ) VALUES (?, 'default', ?, ?, ?, ?, ?, ?, ?)
                                """,
                                (
                                    str(row["provider"]),
                                    str(row["external_id"]),
                                    str(row["tenant_id"]),
                                    str(row["principal_id"]),
                                    str(row["scopes_json"]),
                                    int(row["human_verified"]),
                                    now,
                                    "cli_pair",
                                ),
                            )

                        self._audit(
                            conn,
                            event_name="pair.redeemed",
                            tenant_id=str(row["tenant_id"]),
                            principal_id=str(row["principal_id"]),
                            device_id=device_id,
                            source_ip=source_ip,
                            outcome="ok",
                            now=now,
                        )
                        response_data = {
                            "token_type": "Bearer",
                            "access_token": access_token,
                            "expires_in": self._cfg.access_ttl_seconds,
                            "refresh_token": refresh_token,
                            "tenant_id": str(row["tenant_id"]),
                            "principal_id": str(row["principal_id"]),
                            "max_tier": str(row["max_tier"]),
                            "scopes": json.loads(str(row["scopes_json"])),
                        }

        if pending_err is not None:
            raise pending_err
        assert response_data is not None
        return response_data

    def _mint_token_pair(
        self,
        conn: sqlite3.Connection,
        *,
        family_id: str,
        generation: int,
        tenant_id: str,
        principal_id: str,
        device_id: str,
        device_pubkey: str | None,
        scopes_json: str,
        max_tier: str,
        human_verified: int,
        family_created_at: int,
        now: int,
    ) -> tuple[str, str]:
        pepper_kid, pepper_bytes = self._get_active_pepper(conn)
        raw_access = f"sgw_tok_{pepper_kid}_{secrets.token_urlsafe(32)}"
        raw_refresh = f"sgw_ref_{pepper_kid}_{secrets.token_urlsafe(32)}"

        access_exp = now + self._cfg.access_ttl_seconds
        refresh_exp = min(
            now + self._cfg.refresh_idle_ttl_seconds,
            family_created_at + self._cfg.refresh_max_lifetime_seconds,
        )

        for kind, raw_tok, exp in (
            ("access", raw_access, access_exp),
            ("refresh", raw_refresh, refresh_exp),
        ):
            tok_hash = hmac_sha256_bytes(pepper_bytes, raw_tok.encode("utf-8"))
            conn.execute(
                """
                INSERT INTO api_credentials (
                    credential_id, token_hash, pepper_kid, token_kind, family_id, generation,
                    tenant_id, principal_id, principal_type, device_id, device_pubkey_ed25519,
                    scopes_json, max_tier, human_verified, created_at, family_created_at, expires_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    f"crd_{secrets.token_hex(12)}",
                    tok_hash,
                    pepper_kid,
                    kind,
                    family_id,
                    generation,
                    tenant_id,
                    principal_id,
                    "human" if human_verified else "service",
                    device_id,
                    device_pubkey,
                    scopes_json,
                    max_tier,
                    human_verified,
                    now,
                    family_created_at,
                    exp,
                ),
            )
        return raw_access, raw_refresh

    def refresh_access_token(
        self, raw_refresh_token: str, *, source_ip: str = "127.0.0.1"
    ) -> dict[str, Any]:
        """Rotate refresh token atomically; reuse of a rotated token revokes the entire family."""
        kid = self._extract_kid(raw_refresh_token, prefix="sgw_ref_")
        if kid is None:
            raise GatewayError(401, "invalid_refresh_token", "Refresh token is invalid")

        now = int(time.time())
        reuse_err: GatewayError | None = None
        refresh_result: dict[str, Any] | None = None

        with self._db.write_tx() as conn:
            pepper_bytes = self._get_pepper_by_kid(conn, kid)
            if pepper_bytes is None:
                raise GatewayError(401, "invalid_refresh_token", "Refresh token is invalid")
            tok_hash = hmac_sha256_bytes(pepper_bytes, raw_refresh_token.encode("utf-8"))
            row = conn.execute(
                "SELECT * FROM api_credentials WHERE token_hash = ? AND token_kind = 'refresh'",
                (tok_hash,),
            ).fetchone()
            if row is None:
                raise GatewayError(401, "invalid_refresh_token", "Refresh token is invalid")

            device_id = str(row["device_id"])
            if not self._check_rate_limit(self._device_refresh_window, device_id, limit=20):
                raise GatewayError(429, "rate_limited", "Too many refresh requests")

            family_id = str(row["family_id"])
            if row["revoked_at"] is not None or int(row["expires_at"]) <= now:
                raise GatewayError(401, "invalid_refresh_token", "Refresh token expired or revoked")

            if row["used_at"] is not None:
                # Reuse detected: immediately revoke the entire token family, then commit.
                conn.execute(
                    "UPDATE api_credentials SET revoked_at = ?, "
                    "revoke_reason = 'refresh_token_reuse_detected' "
                    "WHERE family_id = ? AND revoked_at IS NULL",
                    (now, family_id),
                )
                self._audit(
                    conn,
                    event_name="auth.refresh_reuse_detected",
                    tenant_id=str(row["tenant_id"]),
                    principal_id=str(row["principal_id"]),
                    device_id=device_id,
                    source_ip=source_ip,
                    outcome="revoked",
                    reason="refresh_token_reuse_detected",
                    now=now,
                )
                self._evict_family_cache(family_id)
                reuse_err = GatewayError(
                    401, "refresh_token_reuse_detected", "Refresh token reuse detected"
                )
            else:
                conn.execute(
                    "UPDATE api_credentials SET used_at = ?, last_used_at = ? "
                    "WHERE credential_id = ?",
                    (now, now, str(row["credential_id"])),
                )
                new_access, new_refresh = self._mint_token_pair(
                    conn,
                    family_id=family_id,
                    generation=int(row["generation"]) + 1,
                    tenant_id=str(row["tenant_id"]),
                    principal_id=str(row["principal_id"]),
                    device_id=device_id,
                    device_pubkey=row["device_pubkey_ed25519"],
                    scopes_json=str(row["scopes_json"]),
                    max_tier=str(row["max_tier"]),
                    human_verified=int(row["human_verified"]),
                    family_created_at=int(row["family_created_at"]),
                    now=now,
                )
                self._audit(
                    conn,
                    event_name="auth.refreshed",
                    tenant_id=str(row["tenant_id"]),
                    principal_id=str(row["principal_id"]),
                    device_id=device_id,
                    source_ip=source_ip,
                    outcome="ok",
                    now=now,
                )
                refresh_result = {
                    "token_type": "Bearer",
                    "access_token": new_access,
                    "expires_in": self._cfg.access_ttl_seconds,
                    "refresh_token": new_refresh,
                }

        if reuse_err is not None:
            raise reuse_err
        assert refresh_result is not None
        return refresh_result

    def revoke(
        self,
        *,
        tenant_id: str | None = None,
        device_id: str | None = None,
        principal_id: str | None = None,
        revoke_all: bool = False,
        reason: str = "operator_revoked",
    ) -> int:
        """Revoke matching credentials and synchronously clear cache."""
        if not (revoke_all or tenant_id or device_id or principal_id):
            raise ValueError("Specify at least one revocation target or revoke_all=True")
        now = int(time.time())
        clauses = ["revoked_at IS NULL"]
        params: list[Any] = [now, reason]
        if tenant_id:
            clauses.append("tenant_id = ?")
            params.append(tenant_id)
        if device_id:
            clauses.append("device_id = ?")
            params.append(device_id)
        if principal_id:
            clauses.append("principal_id = ?")
            params.append(principal_id)

        sql = (
            "UPDATE api_credentials SET revoked_at = ?, revoke_reason = ? "
            f"WHERE {' AND '.join(clauses)}"
        )
        with self._db.write_tx() as conn:
            cur = conn.execute(sql, params)
            count = cur.rowcount
            self._audit(
                conn,
                event_name="auth.revoked",
                tenant_id=tenant_id,
                principal_id=principal_id,
                device_id=device_id,
                outcome="ok",
                reason=f"{reason} count={count}",
                now=now,
            )
        self._token_cache.clear()
        return count

    def resolve_bearer_token(self, authorization_header: str | None) -> VerifiedPrincipal:
        """Verify an HTTP Authorization Bearer header strictly against gateway.db."""
        if not authorization_header:
            raise GatewayError(401, "missing_credentials", "Authorization Bearer token required")
        parts = authorization_header.split(" ", 1)
        if len(parts) != 2 or parts[0].lower() != "bearer" or not parts[1].strip():
            raise GatewayError(401, "invalid_credentials", "Malformed Authorization header")

        raw_token = parts[1].strip()
        kid = self._extract_kid(raw_token, prefix="sgw_tok_")
        if kid is None:
            raise GatewayError(401, "invalid_credentials", "Invalid access token")

        now = int(time.time())
        cached = self._token_cache.get(raw_token)
        if cached is not None:
            principal, expires_at = cached
            if expires_at > now:
                return principal
            self._token_cache.pop(raw_token, None)

        with self._db.read_tx() as conn:
            pepper_bytes = self._get_pepper_by_kid(conn, kid)
            if pepper_bytes is None:
                raise GatewayError(401, "invalid_credentials", "Invalid access token")
            tok_hash = hmac_sha256_bytes(pepper_bytes, raw_token.encode("utf-8"))
            row = conn.execute(
                "SELECT * FROM api_credentials WHERE token_hash = ? AND token_kind = 'access'",
                (tok_hash,),
            ).fetchone()
            if row is None or row["revoked_at"] is not None or int(row["expires_at"]) <= now:
                raise GatewayError(
                    401, "invalid_credentials", "Token is invalid, expired, or revoked"
                )

            principal = VerifiedPrincipal(
                principal_id=str(row["principal_id"]),
                principal_type=str(row["principal_type"]),
                tenant_id=str(row["tenant_id"]),
                device_id=str(row["device_id"]),
                scopes=frozenset(json.loads(str(row["scopes_json"]))),
                max_tier=Tier(str(row["max_tier"])),
                human_verified=bool(row["human_verified"]),
                credential_id=str(row["credential_id"]),
                family_id=str(row["family_id"]),
            )
            self._token_cache[raw_token] = (principal, int(row["expires_at"]))
            return principal

    def _evict_family_cache(self, family_id: str) -> None:
        stale = [k for k, (p, _) in self._token_cache.items() if p.family_id == family_id]
        for k in stale:
            self._token_cache.pop(k, None)

    @staticmethod
    def _extract_kid(raw_token: str, *, prefix: str) -> str | None:
        if not raw_token.startswith(prefix):
            return None
        rest = raw_token[len(prefix) :]
        # Format: pep_<8hex>_<random>
        parts = rest.split("_", 2)
        if len(parts) != 3 or parts[0] != "pep":
            return None
        return f"pep_{parts[1]}"

    @staticmethod
    def _audit(
        conn: sqlite3.Connection,
        *,
        event_name: str,
        outcome: str,
        now: int,
        tenant_id: str | None = None,
        principal_id: str | None = None,
        device_id: str | None = None,
        source_ip: str | None = None,
        reason: str | None = None,
    ) -> None:
        conn.execute(
            """
            INSERT INTO audit_log (
                event_name, tenant_id, principal_id, device_id,
                source_ip, outcome, reason, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (event_name, tenant_id, principal_id, device_id, source_ip, outcome, reason, now),
        )
