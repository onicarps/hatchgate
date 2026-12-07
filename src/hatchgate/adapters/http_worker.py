"""HttpWorkerAdapter implementing Section 9 signed trust protocol and SSRF dialer."""

from __future__ import annotations

import asyncio
import json
import random
import secrets
import time
from collections.abc import AsyncIterator
from datetime import UTC, datetime
from typing import Any, Literal

import httpx

from hatchgate.adapters.protocol import (
    AdapterApprovalAck,
    AdapterCancelAck,
    AdapterCapabilities,
    AdapterEvent,
    AdapterHealth,
    AdapterSubmitReceipt,
    AdapterTaskRef,
    AdapterTaskSnapshot,
    AdapterTaskSubmission,
)
from hatchgate.config.models import SigningKeyConfig, WorkerConfig, resolve_secret_value
from hatchgate.core.models import GatewayError, TaskState, Tier
from hatchgate.security.auth import VerifiedPrincipal
from hatchgate.security.crypto import (
    b64url_decode,
    b64url_encode,
    hmac_sha256_bytes,
    sha256_hex,
    sign_ed25519,
    verify_ed25519,
)
from hatchgate.security.redactor import redact_text
from hatchgate.security.ssrf import (
    PinnedIPNetworkBackend,
    SSRFBlockedError,
    resolve_and_validate_ips,
    validate_outbound_url,
)
from hatchgate.storage.db import GatewayDatabase

_MAX_CLOCK_SKEW_SECONDS = 300
_NONCE_TTL_SECONDS = 600
_RETRY_BASE_DELAYS = (1.0, 2.0, 4.0, 8.0, 16.0)
_ALLOWED_CALLBACK_STATES = frozenset(
    {
        TaskState.WORKING.value,
        TaskState.INPUT_REQUIRED.value,
        TaskState.COMPLETED.value,
        TaskState.FAILED.value,
        TaskState.CANCELED.value,
    }
)


def build_worker_signing_input(
    *,
    method: str,
    path_and_query: str,
    timestamp: int,
    nonce: str,
    kid: str,
    body_sha256: str,
) -> bytes:
    """Build exact 7-line sgw-http-worker-v1 canonical signing input."""
    return "\n".join(
        [
            "sgw-http-worker-v1",
            method.upper(),
            path_and_query,
            str(timestamp),
            nonce,
            kid,
            body_sha256,
        ]
    ).encode("ascii")


def sign_worker_headers(
    *,
    key_cfg: SigningKeyConfig,
    secrets_map: dict[str, str],
    method: str,
    path_and_query: str,
    body_bytes: bytes,
    timestamp: int | None = None,
    nonce: str | None = None,
) -> dict[str, str]:
    """Produce sgw-http-worker-v1 signature headers using a pinned key entry."""
    ts = timestamp if timestamp is not None else int(time.time())
    req_nonce = nonce or secrets.token_urlsafe(18)
    body_hash = sha256_hex(body_bytes)
    signing_input = build_worker_signing_input(
        method=method,
        path_and_query=path_and_query,
        timestamp=ts,
        nonce=req_nonce,
        kid=key_cfg.kid,
        body_sha256=body_hash,
    )

    if key_cfg.alg == "hmac-sha256":
        if not key_cfg.secret_env:
            raise ValueError(f"Key {key_cfg.kid} missing secret_env")
        raw_secret = resolve_secret_value(key_cfg.secret_env, secrets=secrets_map)
        if not raw_secret:
            raise ValueError(f"Secret env {key_cfg.secret_env!r} is unset for key {key_cfg.kid}")
        sig_bytes = hmac_sha256_bytes(raw_secret.encode("utf-8"), signing_input)
    elif key_cfg.alg == "ed25519":
        if not key_cfg.private_key_env:
            raise ValueError(f"Key {key_cfg.kid} missing private_key_env")
        pem = resolve_secret_value(key_cfg.private_key_env, secrets=secrets_map)
        if not pem:
            raise ValueError(f"Private key env {key_cfg.private_key_env!r} is unset")
        sig_bytes = sign_ed25519(pem.encode("utf-8"), signing_input)
    else:  # pragma: no cover
        raise ValueError(f"Unsupported alg {key_cfg.alg}")

    return {
        "X-SGW-Signature-Alg": key_cfg.alg,
        "X-SGW-Key-Id": key_cfg.kid,
        "X-SGW-Timestamp": str(ts),
        "X-SGW-Nonce": req_nonce,
        "X-SGW-Content-SHA256": body_hash,
        "X-SGW-Signature": b64url_encode(sig_bytes),
    }


class HttpWorkerAdapter:
    """Adapter dispatching signed tasks to pre-registered HTTP worker services."""

    adapter_type = "http_worker"

    def __init__(
        self,
        *,
        worker_cfg: WorkerConfig,
        db: GatewayDatabase,
        secrets_map: dict[str, str],
        public_callback_base_url: str,
        allow_loopback_http: bool = False,
        transport_override: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self.worker_cfg = worker_cfg
        self.adapter_id = f"http-worker:{worker_cfg.worker_id}"
        self._db = db
        self._secrets = secrets_map
        self._callback_base = public_callback_base_url.rstrip("/")
        self._allow_loopback_http = allow_loopback_http
        self._transport_override = transport_override

    def supports_tenant(self, tenant_id: str) -> bool:
        return (
            "*" in self.worker_cfg.allowed_tenants or tenant_id in self.worker_cfg.allowed_tenants
        )

    async def capabilities(self) -> AdapterCapabilities:
        return AdapterCapabilities(
            adapter_id=self.adapter_id,
            adapter_type=self.adapter_type,
            supports_streaming=True,
            supports_cancel=True,
            supports_approvals=False,
            supports_artifacts=False,
            max_inline_bytes=65536,
            supported_tiers=(Tier.TIER1,),
        )

    async def health(self) -> AdapterHealth:
        try:
            validate_outbound_url(
                self.worker_cfg.base_url,
                allow_any_public_https=True,
                allow_loopback_http=self._allow_loopback_http,
            )
            active_out = [k for k in self.worker_cfg.outbound_signing_keys if k.status == "active"]
            if not active_out:
                return AdapterHealth(healthy=False, detail="no active outbound signing key")
            return AdapterHealth(healthy=True, detail=f"worker={self.worker_cfg.worker_id}")
        except SSRFBlockedError as exc:
            return AdapterHealth(healthy=False, detail=f"url_invalid:{exc.code}")

    def _active_outbound_key(self) -> SigningKeyConfig:
        for key in self.worker_cfg.outbound_signing_keys:
            if key.status == "active":
                return key
        raise GatewayError(
            500,
            "worker_signing_key_missing",
            f"No active outbound signing key for {self.worker_cfg.worker_id}",
        )

    async def _send_signed_request(
        self,
        *,
        method: str,
        relative_path: str,
        payload: dict[str, Any] | None,
    ) -> httpx.Response:
        full_url = f"{self.worker_cfg.base_url}{relative_path}"
        dest = validate_outbound_url(
            full_url,
            allow_any_public_https=True,
            allow_loopback_http=self._allow_loopback_http,
        )
        body_bytes = (
            json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
            if payload is not None
            else b""
        )
        key_cfg = self._active_outbound_key()

        last_exc: Exception | None = None
        for attempt_idx, base_delay in enumerate(_RETRY_BASE_DELAYS):
            headers = sign_worker_headers(
                key_cfg=key_cfg,
                secrets_map=self._secrets,
                method=method,
                path_and_query=dest.path_and_query,
                body_bytes=body_bytes,
            )
            headers["Host"] = dest.host_header
            if payload is not None:
                headers["Content-Type"] = "application/json; charset=utf-8"

            try:
                if self._transport_override is not None:
                    async with httpx.AsyncClient(
                        transport=self._transport_override,
                        follow_redirects=False,
                        timeout=httpx.Timeout(10.0, connect=5.0),
                    ) as client:
                        resp = await client.request(
                            method, full_url, content=body_bytes, headers=headers
                        )
                else:
                    pinned_ips = await resolve_and_validate_ips(
                        dest.punycode_host,
                        dest.port,
                        allow_loopback=self._allow_loopback_http,
                    )
                    backend = PinnedIPNetworkBackend(
                        expected_hostname=dest.punycode_host,
                        pinned_ips=pinned_ips,
                    )
                    pool = httpx.AsyncHTTPTransport(
                        limits=httpx.Limits(max_connections=4, keepalive_expiry=0.0),
                    )
                    # Wire custom httpcore network backend for TOCTOU-free IP-pinned dialing.
                    pool._pool._network_backend = backend
                    async with httpx.AsyncClient(
                        transport=pool,
                        follow_redirects=False,
                        timeout=httpx.Timeout(10.0, connect=5.0),
                    ) as client:
                        resp = await client.request(
                            method, full_url, content=body_bytes, headers=headers
                        )

                if 200 <= resp.status_code < 300:
                    return resp
                if 300 <= resp.status_code < 400:
                    raise GatewayError(502, "worker_redirect_rejected", "Worker redirect forbidden")
                if resp.status_code in {400, 401, 403, 404, 422}:
                    raise GatewayError(
                        502,
                        "worker_rejected_request",
                        f"Worker permanently rejected request with HTTP {resp.status_code}",
                    )
                if resp.status_code == 429 or resp.status_code >= 500:
                    if attempt_idx + 1 >= len(_RETRY_BASE_DELAYS):
                        raise GatewayError(
                            502,
                            "worker_unavailable",
                            f"Worker failed after retries with HTTP {resp.status_code}",
                        )
            except SSRFBlockedError as exc:
                raise GatewayError(502, exc.code, str(exc)) from exc
            except httpx.HTTPError as exc:
                last_exc = exc
                if attempt_idx + 1 >= len(_RETRY_BASE_DELAYS):
                    raise GatewayError(502, "worker_transport_error", str(exc)) from exc

            jitter = base_delay * random.uniform(0.8, 1.2)
            await asyncio.sleep(jitter)

        raise GatewayError(502, "worker_unavailable", f"Worker dispatch failed: {last_exc}")

    async def submit_task(self, req: AdapterTaskSubmission) -> AdapterSubmitReceipt:
        if not self.supports_tenant(req.tenant_id):
            raise GatewayError(403, "worker_tenant_forbidden", "Tenant not permitted on worker")

        deadline_iso = datetime.fromtimestamp(req.deadline_at, tz=UTC).isoformat()
        callback_url = (
            f"{self._callback_base}/v1/adapters/http-worker/{self.worker_cfg.worker_id}/callbacks"
        )
        payload = {
            "schema_version": "1",
            "tenant_id": req.tenant_id,
            "task_id": req.task_id,
            "attempt_id": req.attempt_id,
            "attempt_number": req.attempt_number,
            "dispatch_key": f"gw:{req.task_id}:{req.attempt_id}",
            "cancel_generation": req.cancel_generation,
            "callback_url": callback_url,
            "task_kind": req.task_kind,
            "input": {"prompt": req.prompt, "metadata": req.metadata},
            "artifact_urls": [],
            "deadline_at": deadline_iso,
        }
        resp = await self._send_signed_request(
            method="POST",
            relative_path="/v1/tasks",
            payload=payload,
        )
        data = resp.json() if resp.content else {}
        worker_ref = str(data.get("adapter_task_ref") or req.task_id)
        return AdapterSubmitReceipt(
            accepted=True,
            adapter_task_ref=worker_ref,
            initial_state=TaskState.WORKING,
            summary=redact_text(str(data.get("summary") or "Task dispatched to HTTP worker.")),
        )

    async def get_status(self, ref: AdapterTaskRef) -> AdapterTaskSnapshot:
        resp = await self._send_signed_request(
            method="GET",
            relative_path=f"/v1/tasks/{ref.task_id}",
            payload=None,
        )
        data = resp.json()
        raw_state = str(data.get("state") or TaskState.WORKING.value)
        state = TaskState(raw_state)
        return AdapterTaskSnapshot(
            state=state,
            summary=redact_text(str(data.get("summary") or "")),
            sequence=int(data.get("sequence") or 1),
            error_code=data.get("error_code"),
            error_message=data.get("error_message"),
        )

    async def stream_events(
        self, ref: AdapterTaskRef, *, since_cursor: str | None = None
    ) -> AsyncIterator[AdapterEvent]:
        if False:  # pragma: no cover
            yield AdapterEvent(0, "", TaskState.WORKING, "", 0)

    async def cancel_task(
        self, ref: AdapterTaskRef, *, cancel_generation: int, reason: str
    ) -> AdapterCancelAck:
        payload = {
            "schema_version": "1",
            "tenant_id": ref.tenant_id,
            "task_id": ref.task_id,
            "attempt_id": ref.attempt_id,
            "cancel_generation": cancel_generation,
            "reason": reason[:256],
        }
        resp = await self._send_signed_request(
            method="POST",
            relative_path=f"/v1/tasks/{ref.task_id}/cancel",
            payload=payload,
        )
        data = resp.json() if resp.content else {}
        raw_state = str(data.get("state") or TaskState.CANCEL_REQUESTED.value)
        state = TaskState(raw_state)
        return AdapterCancelAck(
            accepted=True,
            terminal=state == TaskState.CANCELED,
            state=state,
        )

    async def resolve_approval(
        self,
        ref: AdapterTaskRef,
        *,
        approval_id: str,
        decision: Literal["approve", "reject"],
        actor: VerifiedPrincipal,
        reason: str | None = None,
    ) -> AdapterApprovalAck:
        raise GatewayError(400, "approvals_unsupported", "Approvals not enabled in v0.1")

    def verify_inbound_callback(
        self,
        *,
        method: str,
        path_and_query: str,
        headers: dict[str, str],
        raw_body: bytes,
    ) -> tuple[dict[str, Any], bool]:
        """Verify callback signature, clock skew, replay nonce, and receipt idempotency."""
        lower_headers = {k.lower(): v for k, v in headers.items()}
        alg = lower_headers.get("x-sgw-signature-alg", "")
        kid = lower_headers.get("x-sgw-key-id", "")
        ts_raw = lower_headers.get("x-sgw-timestamp", "")
        nonce = lower_headers.get("x-sgw-nonce", "")
        content_sha = lower_headers.get("x-sgw-content-sha256", "")
        sig_b64 = lower_headers.get("x-sgw-signature", "")

        if not (alg and kid and ts_raw and nonce and content_sha and sig_b64):
            raise GatewayError(
                401, "missing_signature_headers", "Required signature headers missing"
            )

        try:
            timestamp = int(ts_raw)
        except ValueError as exc:
            raise GatewayError(401, "invalid_signature_timestamp", "Malformed timestamp") from exc

        now = int(time.time())
        if abs(now - timestamp) > _MAX_CLOCK_SKEW_SECONDS:
            raise GatewayError(
                401, "signature_timestamp_expired", "Callback timestamp outside skew window"
            )

        if not (16 <= len(nonce) <= 64):
            raise GatewayError(401, "invalid_signature_nonce", "Malformed callback nonce")

        actual_sha = sha256_hex(raw_body)
        if not secrets.compare_digest(actual_sha, content_sha.lower()):
            raise GatewayError(401, "signature_digest_mismatch", "Content SHA-256 mismatch")

        key_cfg = next(
            (
                k
                for k in self.worker_cfg.inbound_callback_keys
                if k.kid == kid and k.status in {"active", "verify_only"}
            ),
            None,
        )
        if key_cfg is None:
            raise GatewayError(401, "unknown_or_revoked_key_id", "Unknown or revoked callback kid")
        if key_cfg.alg != alg:
            raise GatewayError(401, "signature_algorithm_mismatch", "Key algorithm mismatch")

        signing_input = build_worker_signing_input(
            method=method,
            path_and_query=path_and_query,
            timestamp=timestamp,
            nonce=nonce,
            kid=kid,
            body_sha256=actual_sha,
        )

        try:
            sig_bytes = b64url_decode(sig_b64)
        except Exception as exc:
            raise GatewayError(401, "invalid_signature", "Malformed base64url signature") from exc

        if key_cfg.alg == "hmac-sha256":
            raw_secret = (
                resolve_secret_value(key_cfg.secret_env, secrets=self._secrets)
                if key_cfg.secret_env
                else None
            )
            if not raw_secret:
                raise GatewayError(500, "callback_key_unconfigured", "Callback secret unset")
            expected_sig = hmac_sha256_bytes(raw_secret.encode("utf-8"), signing_input)
            sig_valid = secrets.compare_digest(expected_sig, sig_bytes)
        else:
            if not key_cfg.public_key_pem:
                raise GatewayError(500, "callback_key_unconfigured", "Callback public key unset")
            sig_valid = verify_ed25519(
                key_cfg.public_key_pem.encode("utf-8"), signing_input, sig_bytes
            )

        if not sig_valid:
            raise GatewayError(401, "invalid_signature", "Callback signature verification failed")

        try:
            body_obj = json.loads(raw_body.decode("utf-8"))
        except Exception as exc:
            raise GatewayError(
                400, "invalid_callback_json", "Callback body must be valid JSON"
            ) from exc
        if not isinstance(body_obj, dict):
            raise GatewayError(400, "invalid_callback_json", "Callback body must be JSON object")

        callback_id = body_obj.get("callback_id")
        state = body_obj.get("state")
        if not isinstance(callback_id, str) or not callback_id:
            raise GatewayError(400, "invalid_callback_payload", "callback_id is required")
        if state not in _ALLOWED_CALLBACK_STATES:
            raise GatewayError(400, "invalid_callback_payload", f"Unsupported state {state!r}")

        with self._db.write_tx() as conn:
            # Purge expired nonces opportunistically, then enforce single-use replay check.
            conn.execute("DELETE FROM worker_replay_nonces WHERE expires_at <= ?", (now,))
            existing_nonce = conn.execute(
                "SELECT 1 FROM worker_replay_nonces "
                "WHERE direction = 'inbound' AND key_id = ? AND nonce = ?",
                (kid, nonce),
            ).fetchone()
            if existing_nonce is not None:
                raise GatewayError(401, "signature_nonce_replayed", "Callback nonce replayed")
            conn.execute(
                "INSERT INTO worker_replay_nonces (direction, key_id, nonce, expires_at) "
                "VALUES ('inbound', ?, ?, ?)",
                (kid, nonce, now + _NONCE_TTL_SECONDS),
            )

            receipt = conn.execute(
                "SELECT payload_sha256 FROM worker_callback_receipts "
                "WHERE worker_id = ? AND callback_id = ?",
                (self.worker_cfg.worker_id, callback_id),
            ).fetchone()
            if receipt is not None:
                if str(receipt["payload_sha256"]) != actual_sha:
                    raise GatewayError(
                        409,
                        "callback_idempotency_mismatch",
                        "callback_id reused with different payload digest",
                    )
                return body_obj, True

            conn.execute(
                "INSERT INTO worker_callback_receipts "
                "(worker_id, callback_id, payload_sha256, received_at) VALUES (?, ?, ?, ?)",
                (self.worker_cfg.worker_id, callback_id, actual_sha, now),
            )

        return body_obj, False
