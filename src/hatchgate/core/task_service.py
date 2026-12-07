"""Canonical TaskService implementing the 7-state machine, outbox, idempotency, and quotas."""

from __future__ import annotations

import asyncio
import json
import secrets
import sqlite3
import time
from dataclasses import dataclass
from typing import Any

from hatchgate.adapters.http_worker import HttpWorkerAdapter
from hatchgate.adapters.projection_tier0 import Tier0ProjectionAdapter
from hatchgate.adapters.protocol import AdapterTaskRef, AdapterTaskSubmission, SwarmAdapter
from hatchgate.config.models import GatewayConfig
from hatchgate.core.models import (
    TERMINAL_STATES,
    GatewayError,
    Presentation,
    TaskSnapshot,
    TaskState,
    Tier,
)
from hatchgate.security.auth import VerifiedPrincipal
from hatchgate.security.crypto import canonical_json_bytes, sha256_prefixed
from hatchgate.security.redactor import redact_text
from hatchgate.storage.db import GatewayDatabase

_FORBIDDEN_AUTHORITY_KEYS = frozenset(
    {
        "tier",
        "producer_id",
        "actor",
        "from",
        "to",
        "topic",
        "causation_id",
        "routing",
        "auto_approve",
        "auto_sign",
        "skip_intercept",
        "skip_rbac",
        "callback_url",
    }
)
_ALLOWED_SUBMIT_KEYS = frozenset(
    {"task_kind", "prompt", "adapter_id", "metadata", "deadline_seconds", "idempotency_key"}
)
_TIER0_KINDS = frozenset({"ask_factory", "ops_query"})
_TIER1_KINDS = frozenset({"analysis", "review", "code_change"})
_IDEMPOTENCY_RETENTION_SECONDS = 7 * 86400
_MAX_METADATA_KEYS = 16


@dataclass(frozen=True, slots=True)
class SubmitOutcome:
    """Result returned by TaskService.submit_task."""

    snapshot: TaskSnapshot
    replayed: bool
    completed_inline: bool


class TaskService:
    """Canonical orchestrator owning tasks, quotas, idempotency, outbox, and projection."""

    def __init__(
        self,
        *,
        db: GatewayDatabase,
        cfg: GatewayConfig,
        tier0_adapter: Tier0ProjectionAdapter,
        adapters: dict[str, SwarmAdapter] | None = None,
    ) -> None:
        self._db = db
        self._cfg = cfg
        self._tier0 = tier0_adapter
        self._adapters: dict[str, SwarmAdapter] = dict(adapters or {})
        self._adapters[self._tier0.adapter_id] = self._tier0
        self._waiters: dict[str, list[asyncio.Event]] = {}
        self._sync_waits_global = 0
        self._sync_waits_by_tenant: dict[str, int] = {}

    def register_adapter(self, adapter: SwarmAdapter) -> None:
        """Register an additional SwarmAdapter instance."""
        self._adapters[adapter.adapter_id] = adapter

    def get_adapter(self, adapter_id: str) -> SwarmAdapter | None:
        """Retrieve a registered adapter by ID."""
        return self._adapters.get(adapter_id)

    def _validate_submit_body(self, body: dict[str, Any]) -> dict[str, Any]:
        for key in body:
            if key in _FORBIDDEN_AUTHORITY_KEYS:
                raise GatewayError(
                    403,
                    "forbidden_authority_field",
                    f"Caller cannot supply authority field {key!r}",
                )
            if key not in _ALLOWED_SUBMIT_KEYS:
                raise GatewayError(
                    422,
                    "unknown_request_field",
                    f"Unsupported request field {key!r}",
                )

        task_kind = body.get("task_kind")
        if not isinstance(task_kind, str) or task_kind not in (_TIER0_KINDS | _TIER1_KINDS):
            raise GatewayError(
                422,
                "invalid_task_kind",
                "task_kind must be ask_factory, ops_query, analysis, review, or code_change",
            )

        prompt = body.get("prompt")
        if not isinstance(prompt, str) or not (1 <= len(prompt.encode("utf-8")) <= 65536):
            raise GatewayError(422, "invalid_prompt", "prompt must be 1..65536 UTF-8 bytes")

        raw_meta = body.get("metadata") or {}
        if not isinstance(raw_meta, dict) or len(raw_meta) > _MAX_METADATA_KEYS:
            raise GatewayError(422, "invalid_metadata", "metadata must be <= 16 scalar entries")
        metadata: dict[str, str | int | float | bool] = {}
        for k, v in raw_meta.items():
            if not isinstance(k, str) or k in _FORBIDDEN_AUTHORITY_KEYS:
                raise GatewayError(
                    403, "forbidden_authority_field", f"Forbidden metadata key {k!r}"
                )
            if not isinstance(v, (str, int, float, bool)):
                raise GatewayError(422, "invalid_metadata", "metadata values must be scalar")
            metadata[k] = v

        deadline_seconds = body.get("deadline_seconds", 900)
        if not isinstance(deadline_seconds, int) or isinstance(deadline_seconds, bool):
            raise GatewayError(422, "invalid_deadline", "deadline_seconds must be an integer")
        if not (30 <= deadline_seconds <= 86400):
            raise GatewayError(422, "invalid_deadline", "deadline_seconds must be 30..86400")

        adapter_id = body.get("adapter_id")
        if adapter_id is not None and not isinstance(adapter_id, str):
            raise GatewayError(422, "invalid_adapter_id", "adapter_id must be a string")

        return {
            "task_kind": task_kind,
            "prompt": prompt,
            "metadata": metadata,
            "deadline_seconds": deadline_seconds,
            "adapter_id": adapter_id,
        }

    def _resolve_tier_and_adapter(
        self,
        *,
        principal: VerifiedPrincipal,
        task_kind: str,
        requested_adapter_id: str | None,
    ) -> tuple[Tier, SwarmAdapter]:
        if task_kind in _TIER0_KINDS:
            if "tier0:read" not in principal.scopes:
                raise GatewayError(403, "missing_scope", "Scope tier0:read required")
            return Tier.TIER0, self._tier0

        if "tier1:submit" not in principal.scopes or principal.max_tier == Tier.TIER0:
            raise GatewayError(403, "tier_not_permitted", "Caller is not authorized for Tier 1")

        # Select Tier 1 adapter (explicitly named or sole registered HttpWorkerAdapter).
        if requested_adapter_id is not None:
            adapter = self._adapters.get(requested_adapter_id)
            if adapter is None or adapter is self._tier0:
                raise GatewayError(
                    422, "adapter_not_found", f"Unknown Tier 1 adapter {requested_adapter_id!r}"
                )
        else:
            tier1_adapters = [
                a for aid, a in self._adapters.items() if aid != self._tier0.adapter_id
            ]
            if not tier1_adapters:
                raise GatewayError(
                    503, "no_tier1_adapter_configured", "No Tier 1 adapter registered"
                )
            adapter = tier1_adapters[0]

        if isinstance(adapter, HttpWorkerAdapter) and not adapter.supports_tenant(
            principal.tenant_id
        ):
            raise GatewayError(403, "adapter_tenant_forbidden", "Tenant not allowed on adapter")

        return Tier.TIER1, adapter

    async def submit_task(
        self,
        *,
        principal: VerifiedPrincipal,
        body: dict[str, Any],
        idempotency_key: str | None = None,
        provider_id: str = "rest",
        wait_seconds: int = 0,
    ) -> SubmitOutcome:
        """Validate, reserve quota, persist ACID task+outbox, and optionally wait up to 15s."""
        validated = self._validate_submit_body(body)
        effective_idem = idempotency_key or body.get("idempotency_key")
        if effective_idem is not None and (
            not isinstance(effective_idem, str) or not (1 <= len(effective_idem) <= 128)
        ):
            raise GatewayError(
                422, "invalid_idempotency_key", "Idempotency-Key must be 1..128 chars"
            )

        tier, adapter = self._resolve_tier_and_adapter(
            principal=principal,
            task_kind=validated["task_kind"],
            requested_adapter_id=validated["adapter_id"],
        )

        digest_payload = {
            "task_kind": validated["task_kind"],
            "prompt": validated["prompt"],
            "metadata": validated["metadata"],
            "deadline_seconds": validated["deadline_seconds"],
            "adapter_id": adapter.adapter_id,
        }
        request_digest = sha256_prefixed(canonical_json_bytes(digest_payload))
        now = int(time.time())
        task_id = f"tsk_{secrets.token_hex(12)}"
        attempt_id = f"att_{secrets.token_hex(8)}"
        redacted_prompt = redact_text(validated["prompt"], max_chars=2048)

        # Tier 0 executes deterministically inline in <500ms after quota check (zero runner wake).
        if tier == Tier.TIER0:
            self._enforce_tier0_quota(principal.tenant_id, now=now)
            submission = AdapterTaskSubmission(
                task_id=task_id,
                attempt_id=attempt_id,
                attempt_number=1,
                dispatch_key=f"hg:{task_id}",
                tenant_id=principal.tenant_id,
                cancel_generation=0,
                tier=Tier.TIER0,
                task_kind=validated["task_kind"],
                prompt=redacted_prompt,
                metadata=validated["metadata"],
                deadline_at=now + 15,
            )
            receipt = await self._tier0.submit_task(submission)
            summary = redact_text(receipt.summary or "", max_chars=600)
            presentation = Presentation(short_summary=summary, chat_ack=summary)
            with self._db.write_tx() as conn:
                if effective_idem is not None:
                    replay_snap = self._check_or_insert_idempotency(
                        conn,
                        tenant_id=principal.tenant_id,
                        provider_id=provider_id,
                        idempotency_key=effective_idem,
                        request_digest=request_digest,
                        task_id=task_id,
                        now=now,
                    )
                    if replay_snap is not None:
                        return SubmitOutcome(
                            snapshot=replay_snap,
                            replayed=True,
                            completed_inline=replay_snap.state in TERMINAL_STATES,
                        )
                self._insert_task_row(
                    conn,
                    task_id=task_id,
                    tenant_id=principal.tenant_id,
                    submitter_principal_id=principal.principal_id,
                    adapter_id=adapter.adapter_id,
                    tier=Tier.TIER0,
                    task_kind=validated["task_kind"],
                    state=TaskState.COMPLETED,
                    request_digest=request_digest,
                    prompt_redacted=redacted_prompt,
                    presentation=presentation,
                    adapter_task_ref=receipt.adapter_task_ref,
                    active_attempt_id=attempt_id,
                    now=now,
                    deadline_at=now + 15,
                )
                self._record_event(
                    conn,
                    task_id=task_id,
                    tenant_id=principal.tenant_id,
                    event_type="task.completed",
                    state=TaskState.COMPLETED,
                    cancel_generation=0,
                    presentation=presentation,
                    now=now,
                )
            return SubmitOutcome(
                snapshot=self._get_task_unchecked(task_id),
                replayed=False,
                completed_inline=True,
            )

        # Tier 1: ACID commit of quota reservation, idempotency, task, and outbox before 202.
        deadline_at = now + int(validated["deadline_seconds"])
        chat_ack = redact_text(
            f"Started {task_id} via {adapter.adapter_id}. "
            "I'll update you when it finishes or needs input.",
            max_chars=600,
        )
        initial_pres = Presentation(short_summary=chat_ack, chat_ack=chat_ack)
        outbox_payload = {
            "task_id": task_id,
            "attempt_id": attempt_id,
            "attempt_number": 1,
            "dispatch_key": f"hg:{task_id}",
            "tenant_id": principal.tenant_id,
            "cancel_generation": 0,
            "tier": tier.value,
            "task_kind": validated["task_kind"],
            "prompt": redacted_prompt,
            "metadata": validated["metadata"],
            "deadline_at": deadline_at,
        }

        with self._db.write_tx() as conn:
            if effective_idem is not None:
                replay_snap = self._check_or_insert_idempotency(
                    conn,
                    tenant_id=principal.tenant_id,
                    provider_id=provider_id,
                    idempotency_key=effective_idem,
                    request_digest=request_digest,
                    task_id=task_id,
                    now=now,
                )
                if replay_snap is not None:
                    return SubmitOutcome(
                        snapshot=replay_snap,
                        replayed=True,
                        completed_inline=replay_snap.state in TERMINAL_STATES,
                    )

            self._reserve_tier1_quota(conn, tenant_id=principal.tenant_id, task_id=task_id, now=now)
            self._insert_task_row(
                conn,
                task_id=task_id,
                tenant_id=principal.tenant_id,
                submitter_principal_id=principal.principal_id,
                adapter_id=adapter.adapter_id,
                tier=tier,
                task_kind=validated["task_kind"],
                state=TaskState.SUBMITTED,
                request_digest=request_digest,
                prompt_redacted=redacted_prompt,
                presentation=initial_pres,
                adapter_task_ref=None,
                active_attempt_id=attempt_id,
                now=now,
                deadline_at=deadline_at,
            )
            conn.execute(
                """
                INSERT INTO task_outbox (
                    task_id, tenant_id, adapter_id, dispatch_key, payload_json,
                    attempt, status, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, 0, 'pending', ?, ?)
                """,
                (
                    task_id,
                    principal.tenant_id,
                    adapter.adapter_id,
                    f"hg:{task_id}",
                    json.dumps(outbox_payload, separators=(",", ":"), sort_keys=True),
                    now,
                    now,
                ),
            )
            self._record_event(
                conn,
                task_id=task_id,
                tenant_id=principal.tenant_id,
                event_type="task.submitted",
                state=TaskState.SUBMITTED,
                cancel_generation=0,
                presentation=initial_pres,
                now=now,
            )

        # Trigger immediate outbox dispatch attempt.
        await self.pump_outbox_once()
        current = self._get_task_unchecked(task_id)

        capped_wait = min(max(wait_seconds, 0), self._cfg.quotas.default_max_sync_wait_seconds)
        if (
            capped_wait > 0
            and current.state not in TERMINAL_STATES
            and current.state != TaskState.INPUT_REQUIRED
        ):
            current = await self._await_short_window(
                task_id=task_id,
                tenant_id=principal.tenant_id,
                wait_seconds=capped_wait,
            )

        completed_inline = (
            current.state in TERMINAL_STATES or current.state == TaskState.INPUT_REQUIRED
        )
        return SubmitOutcome(snapshot=current, replayed=False, completed_inline=completed_inline)

    async def _await_short_window(
        self, *, task_id: str, tenant_id: str, wait_seconds: int
    ) -> TaskSnapshot:
        tenant_waits = self._sync_waits_by_tenant.get(tenant_id, 0)
        if (
            self._sync_waits_global >= self._cfg.quotas.max_sync_waits_global
            or tenant_waits >= self._cfg.quotas.max_sync_waits_per_tenant
        ):
            # Capacity saturated: degrade cleanly to async 202 snapshot.
            return self._get_task_unchecked(task_id)

        ev = asyncio.Event()
        self._waiters.setdefault(task_id, []).append(ev)
        self._sync_waits_global += 1
        self._sync_waits_by_tenant[tenant_id] = tenant_waits + 1
        try:
            current = self._get_task_unchecked(task_id)
            if current.state in TERMINAL_STATES or current.state == TaskState.INPUT_REQUIRED:
                return current
            try:
                await asyncio.wait_for(ev.wait(), timeout=float(wait_seconds))
            except TimeoutError:
                pass
            return self._get_task_unchecked(task_id)
        finally:
            self._sync_waits_global = max(0, self._sync_waits_global - 1)
            rem = max(0, self._sync_waits_by_tenant.get(tenant_id, 1) - 1)
            if rem == 0:
                self._sync_waits_by_tenant.pop(tenant_id, None)
            else:
                self._sync_waits_by_tenant[tenant_id] = rem
            wait_list = self._waiters.get(task_id, [])
            if ev in wait_list:
                wait_list.remove(ev)
            if not wait_list:
                self._waiters.pop(task_id, None)

    def _notify_waiters(self, task_id: str) -> None:
        for ev in self._waiters.get(task_id, ()):
            ev.set()

    def _enforce_tier0_quota(self, tenant_id: str, *, now: int) -> None:
        cutoff = now - 3600
        with self._db.read_tx() as conn:
            row = conn.execute(
                "SELECT COUNT(*) AS cnt FROM tasks "
                "WHERE tenant_id = ? AND tier = 'tier0' AND created_at >= ?",
                (tenant_id, cutoff),
            ).fetchone()
            count = int(row["cnt"]) if row is not None else 0
            if count >= self._cfg.quotas.tier0_synth_max_per_hour:
                raise GatewayError(
                    429, "tier0_quota_exceeded", "Tier 0 hourly query quota exceeded"
                )

    def _reserve_tier1_quota(
        self, conn: sqlite3.Connection, *, tenant_id: str, task_id: str, now: int
    ) -> None:
        active_row = conn.execute(
            "SELECT COUNT(*) AS cnt FROM quota_reservations "
            "WHERE tenant_id = ? AND status = 'active'",
            (tenant_id,),
        ).fetchone()
        active_cnt = int(active_row["cnt"]) if active_row is not None else 0
        if active_cnt >= self._cfg.quotas.default_max_concurrent_tasks:
            raise GatewayError(
                429, "tenant_concurrency_quota_exceeded", "Max concurrent Tier 1 tasks reached"
            )

        hourly_row = conn.execute(
            "SELECT COUNT(*) AS cnt FROM quota_reservations "
            "WHERE tenant_id = ? AND created_at >= ?",
            (tenant_id, now - 3600),
        ).fetchone()
        hourly_cnt = int(hourly_row["cnt"]) if hourly_row is not None else 0
        if hourly_cnt >= self._cfg.quotas.default_max_tasks_per_hour:
            raise GatewayError(
                429, "tenant_hourly_quota_exceeded", "Hourly Tier 1 task quota exceeded"
            )

        conn.execute(
            "INSERT INTO quota_reservations "
            "(reservation_id, tenant_id, task_id, tier, status, created_at) "
            "VALUES (?, ?, ?, 'tier1', 'active', ?)",
            (f"qrs_{secrets.token_hex(8)}", tenant_id, task_id, now),
        )

    def _check_or_insert_idempotency(
        self,
        conn: sqlite3.Connection,
        *,
        tenant_id: str,
        provider_id: str,
        idempotency_key: str,
        request_digest: str,
        task_id: str,
        now: int,
    ) -> TaskSnapshot | None:
        existing = conn.execute(
            "SELECT task_id, request_digest FROM idempotency_records "
            "WHERE tenant_id = ? AND provider_id = ? AND idempotency_key = ?",
            (tenant_id, provider_id, idempotency_key),
        ).fetchone()
        if existing is not None:
            if str(existing["request_digest"]) != request_digest:
                raise GatewayError(
                    409,
                    "idempotency_digest_mismatch",
                    "Idempotency-Key reused with different request payload",
                )
            return self._row_to_snapshot(
                conn.execute(
                    "SELECT * FROM tasks WHERE task_id = ?", (str(existing["task_id"]),)
                ).fetchone()
            )
        conn.execute(
            "INSERT INTO idempotency_records "
            "(tenant_id, provider_id, idempotency_key, request_digest, "
            "task_id, created_at, retained_until) "
            "VALUES (?, ?, ?, ?, ?, ?, ?)",
            (
                tenant_id,
                provider_id,
                idempotency_key,
                request_digest,
                task_id,
                now,
                now + _IDEMPOTENCY_RETENTION_SECONDS,
            ),
        )
        return None

    async def pump_outbox_once(self, *, limit: int = 10) -> int:
        """Lease pending outbox items and dispatch them to their registered adapters."""
        now = int(time.time())
        lease_owner = f"pump_{secrets.token_hex(4)}"
        claimed: list[sqlite3.Row] = []

        with self._db.write_tx() as conn:
            rows = conn.execute(
                """
                SELECT o.*, t.state AS task_state, t.cancel_generation AS cancel_generation
                FROM task_outbox o
                JOIN tasks t ON t.task_id = o.task_id
                WHERE o.status = 'pending'
                  AND (o.lease_until IS NULL OR o.lease_until <= ?)
                ORDER BY o.outbox_id ASC
                LIMIT ?
                """,
                (now, limit),
            ).fetchall()
            for r in rows:
                if str(r["task_state"]) in {
                    TaskState.CANCEL_REQUESTED.value,
                    TaskState.CANCELED.value,
                }:
                    conn.execute(
                        "UPDATE task_outbox SET status = 'failed', "
                        "last_error = 'canceled_before_dispatch', "
                        "updated_at = ? WHERE outbox_id = ?",
                        (now, int(r["outbox_id"])),
                    )
                    continue
                conn.execute(
                    "UPDATE task_outbox SET lease_owner = ?, lease_until = ?, "
                    "attempt = attempt + 1, updated_at = ? WHERE outbox_id = ?",
                    (lease_owner, now + 30, now, int(r["outbox_id"])),
                )
                claimed.append(r)

        dispatched = 0
        for row in claimed:
            task_id = str(row["task_id"])
            adapter_id = str(row["adapter_id"])
            expected_gen = int(row["cancel_generation"])
            adapter = self._adapters.get(adapter_id)
            if adapter is None:
                self._mark_task_failed(
                    task_id=task_id,
                    expected_gen=expected_gen,
                    error_code="adapter_not_found",
                    error_message="Configured adapter unavailable",
                )
                continue

            payload = json.loads(str(row["payload_json"]))
            req = AdapterTaskSubmission(
                task_id=task_id,
                attempt_id=str(payload["attempt_id"]),
                attempt_number=int(payload["attempt_number"]),
                dispatch_key=str(payload["dispatch_key"]),
                tenant_id=str(payload["tenant_id"]),
                cancel_generation=expected_gen,
                tier=Tier(str(payload["tier"])),
                task_kind=str(payload["task_kind"]),
                prompt=str(payload["prompt"]),
                metadata=dict(payload["metadata"]),
                deadline_at=int(payload["deadline_at"]),
            )
            try:
                receipt = await adapter.submit_task(req)
                dispatched += 1
                with self._db.write_tx() as conn:
                    conn.execute(
                        "UPDATE task_outbox SET status = 'dispatched', lease_owner = NULL, "
                        "lease_until = NULL, updated_at = ? WHERE outbox_id = ?",
                        (int(time.time()), int(row["outbox_id"])),
                    )
                    trow = conn.execute(
                        "SELECT * FROM tasks WHERE task_id = ?", (task_id,)
                    ).fetchone()
                    if (
                        trow is not None
                        and int(trow["cancel_generation"]) == expected_gen
                        and str(trow["state"]) == TaskState.SUBMITTED.value
                    ):
                        pres_dict = json.loads(str(trow["presentation_json"]))
                        if receipt.summary:
                            pres_dict["short_summary"] = redact_text(receipt.summary, max_chars=600)
                        pres = Presentation(
                            short_summary=str(pres_dict["short_summary"]),
                            chat_ack=str(pres_dict["chat_ack"]),
                        )
                        conn.execute(
                            "UPDATE tasks SET state = ?, state_version = state_version + 1, "
                            "adapter_task_ref = ?, presentation_json = ?, updated_at = ? "
                            "WHERE task_id = ?",
                            (
                                receipt.initial_state.value,
                                receipt.adapter_task_ref,
                                json.dumps(pres.to_dict()),
                                int(time.time()),
                                task_id,
                            ),
                        )
                        self._record_event(
                            conn,
                            task_id=task_id,
                            tenant_id=str(trow["tenant_id"]),
                            event_type=f"task.{receipt.initial_state.value}",
                            state=receipt.initial_state,
                            cancel_generation=expected_gen,
                            presentation=pres,
                            now=int(time.time()),
                        )
            except GatewayError as exc:
                with self._db.write_tx() as conn:
                    conn.execute(
                        "UPDATE task_outbox SET status = 'failed', last_error = ?, "
                        "lease_owner = NULL, lease_until = NULL, updated_at = ? "
                        "WHERE outbox_id = ?",
                        (exc.code, int(time.time()), int(row["outbox_id"])),
                    )
                self._mark_task_failed(
                    task_id=task_id,
                    expected_gen=expected_gen,
                    error_code=exc.code,
                    error_message=redact_text(exc.message, max_chars=256),
                )
        return dispatched

    def _mark_task_failed(
        self, *, task_id: str, expected_gen: int, error_code: str, error_message: str
    ) -> None:
        now = int(time.time())
        with self._db.write_tx() as conn:
            trow = conn.execute("SELECT * FROM tasks WHERE task_id = ?", (task_id,)).fetchone()
            if trow is None or str(trow["state"]) in {s.value for s in TERMINAL_STATES}:
                return
            if int(trow["cancel_generation"]) != expected_gen:
                return
            msg = redact_text(f"Task failed ({error_code}): {error_message}", max_chars=600)
            pres = Presentation(short_summary=msg, chat_ack=msg)
            conn.execute(
                "UPDATE tasks SET state = 'failed', state_version = state_version + 1, "
                "error_code = ?, error_message = ?, presentation_json = ?, updated_at = ? "
                "WHERE task_id = ?",
                (error_code, error_message, json.dumps(pres.to_dict()), now, task_id),
            )
            conn.execute(
                "UPDATE quota_reservations SET status = 'released' WHERE task_id = ?", (task_id,)
            )
            self._record_event(
                conn,
                task_id=task_id,
                tenant_id=str(trow["tenant_id"]),
                event_type="task.failed",
                state=TaskState.FAILED,
                cancel_generation=expected_gen,
                presentation=pres,
                now=now,
            )
        self._notify_waiters(task_id)

    def apply_http_worker_callback(
        self, *, worker_id: str, callback_obj: dict[str, Any]
    ) -> dict[str, Any]:
        """Apply a verified HttpWorker callback enforcing attempt and cancel_generation fences."""
        task_id = str(callback_obj.get("task_id") or "")
        tenant_id = str(callback_obj.get("tenant_id") or "")
        attempt_id = str(callback_obj.get("attempt_id") or "")
        cb_gen = callback_obj.get("cancel_generation")
        cb_seq = callback_obj.get("sequence")
        cb_state = TaskState(str(callback_obj["state"]))

        if not (isinstance(cb_gen, int) and isinstance(cb_seq, int) and cb_seq >= 1):
            raise GatewayError(
                400, "invalid_callback_payload", "Valid cancel_generation and sequence required"
            )

        now = int(time.time())
        with self._db.write_tx() as conn:
            trow = conn.execute(
                "SELECT * FROM tasks WHERE task_id = ? AND tenant_id = ?",
                (task_id, tenant_id),
            ).fetchone()
            if trow is None or str(trow["adapter_id"]) != f"http-worker:{worker_id}":
                return {"accepted": False, "ignored_reason": "task_not_found_for_worker"}
            if str(trow["active_attempt_id"] or "") != attempt_id:
                return {"accepted": False, "ignored_reason": "stale_attempt_id"}

            cur_state = TaskState(str(trow["state"]))
            cur_gen = int(trow["cancel_generation"])
            if cur_state in TERMINAL_STATES:
                return {"accepted": False, "ignored_reason": "task_already_terminal"}
            if cb_gen != cur_gen:
                return {"accepted": False, "ignored_reason": "stale_cancel_generation"}
            if cur_state == TaskState.CANCEL_REQUESTED and cb_state != TaskState.CANCELED:
                return {"accepted": False, "ignored_reason": "awaiting_canceled_acknowledgement"}
            if cb_seq <= int(trow["last_callback_sequence"]):
                return {"accepted": False, "ignored_reason": "stale_sequence"}

            raw_summary = str(callback_obj.get("summary") or f"Task is {cb_state.value}.")
            clean_summary = redact_text(raw_summary, max_chars=600)
            pres = Presentation(short_summary=clean_summary, chat_ack=clean_summary)
            err_obj = callback_obj.get("error")
            err_code = (
                str(err_obj.get("code"))
                if isinstance(err_obj, dict) and err_obj.get("code")
                else None
            )
            err_msg = (
                redact_text(str(err_obj.get("message")), max_chars=256)
                if isinstance(err_obj, dict) and err_obj.get("message")
                else None
            )

            conn.execute(
                "UPDATE tasks SET state = ?, state_version = state_version + 1, "
                "last_callback_sequence = ?, presentation_json = ?, error_code = ?, "
                "error_message = ?, updated_at = ? WHERE task_id = ?",
                (
                    cb_state.value,
                    cb_seq,
                    json.dumps(pres.to_dict()),
                    err_code,
                    err_msg,
                    now,
                    task_id,
                ),
            )
            if cb_state in TERMINAL_STATES:
                conn.execute(
                    "UPDATE quota_reservations SET status = 'released' WHERE task_id = ?",
                    (task_id,),
                )
            self._record_event(
                conn,
                task_id=task_id,
                tenant_id=tenant_id,
                event_type=f"task.{cb_state.value}",
                state=cb_state,
                cancel_generation=cur_gen,
                presentation=pres,
                now=now,
            )

        if cb_state in TERMINAL_STATES or cb_state == TaskState.INPUT_REQUIRED:
            self._notify_waiters(task_id)
        return {"accepted": True, "duplicate": False}

    async def cancel_task(
        self,
        *,
        principal: VerifiedPrincipal,
        task_id: str,
        reason: str = "operator_requested",
    ) -> TaskSnapshot:
        """Increment cancel_generation atomically and trigger adapter cancellation."""
        if "tier1:submit" not in principal.scopes and "task:cancel" not in principal.scopes:
            raise GatewayError(403, "missing_scope", "Cancel capability required")

        now = int(time.time())
        adapter_id: str | None = None
        ref: AdapterTaskRef | None = None
        new_gen = 0

        with self._db.write_tx() as conn:
            trow = conn.execute(
                "SELECT * FROM tasks WHERE task_id = ? AND tenant_id = ?",
                (task_id, principal.tenant_id),
            ).fetchone()
            if trow is None:
                raise GatewayError(404, "task_not_found", "Task not found")

            cur_state = TaskState(str(trow["state"]))
            if cur_state in TERMINAL_STATES:
                return self._row_to_snapshot(trow)

            new_gen = int(trow["cancel_generation"]) + 1
            if cur_state == TaskState.SUBMITTED:
                next_state = TaskState.CANCELED
                msg = "Task canceled before dispatch."
                conn.execute(
                    "UPDATE quota_reservations SET status = 'released' WHERE task_id = ?",
                    (task_id,),
                )
            else:
                next_state = TaskState.CANCEL_REQUESTED
                msg = "Cancellation requested; awaiting worker teardown."

            pres = Presentation(short_summary=msg, chat_ack=msg)
            conn.execute(
                "UPDATE tasks SET state = ?, state_version = state_version + 1, "
                "cancel_generation = ?, presentation_json = ?, updated_at = ? WHERE task_id = ?",
                (next_state.value, new_gen, json.dumps(pres.to_dict()), now, task_id),
            )
            self._record_event(
                conn,
                task_id=task_id,
                tenant_id=principal.tenant_id,
                event_type=f"task.{next_state.value}",
                state=next_state,
                cancel_generation=new_gen,
                presentation=pres,
                now=now,
            )
            adapter_id = str(trow["adapter_id"])
            ref = AdapterTaskRef(
                task_id=task_id,
                tenant_id=principal.tenant_id,
                attempt_id=str(trow["active_attempt_id"] or ""),
                adapter_task_ref=trow["adapter_task_ref"],
                cancel_generation=new_gen,
            )

        if cur_state != TaskState.SUBMITTED and adapter_id and ref:
            adapter = self._adapters.get(adapter_id)
            if adapter is not None:
                try:
                    ack = await adapter.cancel_task(ref, cancel_generation=new_gen, reason=reason)
                    if ack.terminal:
                        with self._db.write_tx() as conn:
                            pres = Presentation(
                                short_summary="Task canceled.", chat_ack="Task canceled."
                            )
                            conn.execute(
                                "UPDATE tasks SET state = 'canceled', "
                                "state_version = state_version + 1, "
                                "presentation_json = ?, updated_at = ? "
                                "WHERE task_id = ? AND cancel_generation = ?",
                                (json.dumps(pres.to_dict()), int(time.time()), task_id, new_gen),
                            )
                            conn.execute(
                                "UPDATE quota_reservations SET status = 'released' "
                                "WHERE task_id = ?",
                                (task_id,),
                            )
                            self._record_event(
                                conn,
                                task_id=task_id,
                                tenant_id=principal.tenant_id,
                                event_type="task.canceled",
                                state=TaskState.CANCELED,
                                cancel_generation=new_gen,
                                presentation=pres,
                                now=int(time.time()),
                            )
                        self._notify_waiters(task_id)
                except GatewayError:
                    # Leave in cancel_requested for reconciler to finish teardown.
                    pass

        return self.get_task(principal=principal, task_id=task_id)

    def get_task(self, *, principal: VerifiedPrincipal, task_id: str) -> TaskSnapshot:
        """Fetch a single task scoped strictly to principal.tenant_id."""
        with self._db.read_tx() as conn:
            row = conn.execute(
                "SELECT * FROM tasks WHERE task_id = ? AND tenant_id = ?",
                (task_id, principal.tenant_id),
            ).fetchone()
            if row is None:
                raise GatewayError(404, "task_not_found", "Task not found")
            return self._row_to_snapshot(row)

    def list_tasks(self, *, principal: VerifiedPrincipal, limit: int = 20) -> list[TaskSnapshot]:
        """List recent tasks strictly for principal.tenant_id."""
        bounded_limit = max(1, min(limit, 100))
        with self._db.read_tx() as conn:
            rows = conn.execute(
                "SELECT * FROM tasks WHERE tenant_id = ? ORDER BY updated_at DESC LIMIT ?",
                (principal.tenant_id, bounded_limit),
            ).fetchall()
            return [self._row_to_snapshot(r) for r in rows]

    def _get_task_unchecked(self, task_id: str) -> TaskSnapshot:
        with self._db.read_tx() as conn:
            row = conn.execute("SELECT * FROM tasks WHERE task_id = ?", (task_id,)).fetchone()
            if row is None:
                raise GatewayError(404, "task_not_found", "Task not found")
            return self._row_to_snapshot(row)

    @staticmethod
    def _insert_task_row(
        conn: sqlite3.Connection,
        *,
        task_id: str,
        tenant_id: str,
        submitter_principal_id: str,
        adapter_id: str,
        tier: Tier,
        task_kind: str,
        state: TaskState,
        request_digest: str,
        prompt_redacted: str,
        presentation: Presentation,
        adapter_task_ref: str | None,
        active_attempt_id: str,
        now: int,
        deadline_at: int,
    ) -> None:
        conn.execute(
            """
            INSERT INTO tasks (
                task_id, tenant_id, submitter_principal_id, adapter_id, tier, task_kind,
                state, state_version, cancel_generation, request_digest, prompt_redacted,
                presentation_json, adapter_task_ref, active_attempt_id, created_at,
                updated_at, deadline_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, 1, 0, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                task_id,
                tenant_id,
                submitter_principal_id,
                adapter_id,
                tier.value,
                task_kind,
                state.value,
                request_digest,
                prompt_redacted,
                json.dumps(presentation.to_dict()),
                adapter_task_ref,
                active_attempt_id,
                now,
                now,
                deadline_at,
            ),
        )

    @staticmethod
    def _record_event(
        conn: sqlite3.Connection,
        *,
        task_id: str,
        tenant_id: str,
        event_type: str,
        state: TaskState,
        cancel_generation: int,
        presentation: Presentation,
        now: int,
    ) -> None:
        conn.execute(
            """
            INSERT INTO task_events (
                task_id, tenant_id, event_type, state, cancel_generation,
                presentation_json, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                task_id,
                tenant_id,
                event_type,
                state.value,
                cancel_generation,
                json.dumps(presentation.to_dict()),
                now,
            ),
        )

    @staticmethod
    def _row_to_snapshot(row: sqlite3.Row | None) -> TaskSnapshot:
        if row is None:
            raise GatewayError(404, "task_not_found", "Task not found")
        pres_raw = json.loads(str(row["presentation_json"]))
        pres = Presentation(
            short_summary=str(pres_raw.get("short_summary") or ""),
            chat_ack=str(pres_raw.get("chat_ack") or ""),
            action_prompt=pres_raw.get("action_prompt"),
            redacted_artifacts=tuple(pres_raw.get("redacted_artifacts") or ()),
        )
        return TaskSnapshot(
            task_id=str(row["task_id"]),
            tenant_id=str(row["tenant_id"]),
            adapter_id=str(row["adapter_id"]),
            tier=Tier(str(row["tier"])),
            task_kind=str(row["task_kind"]),
            state=TaskState(str(row["state"])),
            state_version=int(row["state_version"]),
            cancel_generation=int(row["cancel_generation"]),
            presentation=pres,
            error_code=row["error_code"],
            error_message=row["error_message"],
            created_at=int(row["created_at"]),
            updated_at=int(row["updated_at"]),
            deadline_at=int(row["deadline_at"]),
        )
