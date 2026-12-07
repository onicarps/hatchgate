"""Tier 0 read-only deterministic Q&A adapter over redacted gateway.db projections."""

from __future__ import annotations

import time
from collections.abc import AsyncIterator
from typing import Literal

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
from hatchgate.core.models import GatewayError, TaskState, Tier
from hatchgate.security.auth import VerifiedPrincipal
from hatchgate.security.redactor import redact_text
from hatchgate.storage.db import GatewayDatabase


class Tier0ProjectionAdapter:
    """Deterministic projection query adapter (zero tools, zero runner wake, zero FS/bus)."""

    adapter_id = "tier0-projection"
    adapter_type = "tier0_projection"

    def __init__(self, db: GatewayDatabase) -> None:
        self._db = db

    async def capabilities(self) -> AdapterCapabilities:
        return AdapterCapabilities(
            adapter_id=self.adapter_id,
            adapter_type=self.adapter_type,
            supports_streaming=False,
            supports_cancel=True,
            supports_approvals=False,
            supports_artifacts=False,
            max_inline_bytes=8192,
            supported_tiers=(Tier.TIER0,),
        )

    async def health(self) -> AdapterHealth:
        with self._db.read_tx() as conn:
            row = conn.execute("SELECT COUNT(*) AS cnt FROM tier0_projections").fetchone()
            count = int(row["cnt"]) if row is not None else 0
        return AdapterHealth(healthy=True, detail=f"tier0_projections={count}")

    def upsert_projection(
        self,
        *,
        projection_id: str,
        tenant_id: str,
        project_name: str,
        status_label: str,
        summary: str,
    ) -> None:
        """Store a pre-redacted project status entry inside gateway.db."""
        now = int(time.time())
        clean_summary = redact_text(summary, max_chars=1024)
        with self._db.write_tx() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO tier0_projections (
                    projection_id, tenant_id, project_name, status_label,
                    summary_redacted, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?)
                """,
                (projection_id, tenant_id, project_name, status_label, clean_summary, now),
            )

    async def submit_task(self, req: AdapterTaskSubmission) -> AdapterSubmitReceipt:
        """Query redacted tenant projections deterministically without spawning any runner."""
        if req.tier != Tier.TIER0:
            raise GatewayError(403, "tier_not_permitted", "Tier0 adapter accepts Tier 0 only")

        query_lower = req.prompt.lower()
        with self._db.read_tx() as conn:
            proj_rows = conn.execute(
                """
                SELECT project_name, status_label, summary_redacted, updated_at
                FROM tier0_projections
                WHERE tenant_id = ?
                ORDER BY updated_at DESC
                LIMIT 20
                """,
                (req.tenant_id,),
            ).fetchall()
            recent_tasks = conn.execute(
                """
                SELECT task_id, task_kind, state
                FROM tasks
                WHERE tenant_id = ? AND task_id != ?
                ORDER BY updated_at DESC
                LIMIT 5
                """,
                (req.tenant_id, req.task_id),
            ).fetchall()

        matched = [r for r in proj_rows if str(r["project_name"]).lower() in query_lower] or list(
            proj_rows[:3]
        )

        if matched:
            parts = [
                f"{r['project_name']} [{r['status_label']}]: {r['summary_redacted']}"
                for r in matched
            ]
            answer = redact_text(" | ".join(parts), max_chars=600)
        elif recent_tasks:
            parts = [f"{r['task_id']} ({r['task_kind']}={r['state']})" for r in recent_tasks]
            answer = redact_text(
                "No project projections seeded yet. Recent tasks: " + ", ".join(parts),
                max_chars=600,
            )
        else:
            answer = (
                "Hatchgate Tier 0 projection is online. "
                "No projects or tasks have been recorded for this tenant yet."
            )

        return AdapterSubmitReceipt(
            accepted=True,
            adapter_task_ref=f"proj:{req.task_id}",
            initial_state=TaskState.COMPLETED,
            summary=answer,
        )

    async def get_status(self, ref: AdapterTaskRef) -> AdapterTaskSnapshot:
        return AdapterTaskSnapshot(
            state=TaskState.COMPLETED,
            summary="Tier 0 projection query completed.",
            sequence=1,
        )

    async def stream_events(
        self, ref: AdapterTaskRef, *, since_cursor: str | None = None
    ) -> AsyncIterator[AdapterEvent]:
        if False:  # pragma: no cover - empty async generator
            yield AdapterEvent(0, "", TaskState.COMPLETED, "", 0)

    async def cancel_task(
        self, ref: AdapterTaskRef, *, cancel_generation: int, reason: str
    ) -> AdapterCancelAck:
        return AdapterCancelAck(accepted=True, terminal=True, state=TaskState.CANCELED)

    async def resolve_approval(
        self,
        ref: AdapterTaskRef,
        *,
        approval_id: str,
        decision: Literal["approve", "reject"],
        actor: VerifiedPrincipal,
        reason: str | None = None,
    ) -> AdapterApprovalAck:
        raise GatewayError(400, "approvals_unsupported", "Tier 0 adapter has no approval gates")
