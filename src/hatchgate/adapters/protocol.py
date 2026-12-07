"""Canonical SwarmAdapter SPI protocol and data transfer objects."""

from __future__ import annotations

from collections.abc import AsyncIterator
from dataclasses import dataclass
from typing import Literal, Protocol

from hatchgate.core.models import TaskState, Tier
from hatchgate.security.auth import VerifiedPrincipal


@dataclass(frozen=True, slots=True)
class AdapterCapabilities:
    """Declared feature capabilities of a backend adapter."""

    adapter_id: str
    adapter_type: str
    supports_streaming: bool
    supports_cancel: bool
    supports_approvals: bool
    supports_artifacts: bool
    max_inline_bytes: int
    supported_tiers: tuple[Tier, ...]


@dataclass(frozen=True, slots=True)
class AdapterHealth:
    """Backend health check result."""

    healthy: bool
    detail: str


@dataclass(frozen=True, slots=True)
class AdapterTaskSubmission:
    """Sanitized adapter submission payload (zero internal routing/authority fields)."""

    task_id: str
    attempt_id: str
    attempt_number: int
    dispatch_key: str
    tenant_id: str
    cancel_generation: int
    tier: Tier
    task_kind: str
    prompt: str
    metadata: dict[str, str | int | float | bool]
    deadline_at: int


@dataclass(frozen=True, slots=True)
class AdapterSubmitReceipt:
    """Receipt returned by an adapter upon accepting work."""

    accepted: bool
    adapter_task_ref: str
    initial_state: TaskState = TaskState.WORKING
    summary: str | None = None


@dataclass(frozen=True, slots=True)
class AdapterTaskRef:
    """Reference locating an existing task inside an adapter."""

    task_id: str
    tenant_id: str
    attempt_id: str
    adapter_task_ref: str | None
    cancel_generation: int


@dataclass(frozen=True, slots=True)
class AdapterTaskSnapshot:
    """Authoritative status snapshot fetched from an adapter."""

    state: TaskState
    summary: str
    sequence: int = 1
    error_code: str | None = None
    error_message: str | None = None


@dataclass(frozen=True, slots=True)
class AdapterEvent:
    """Incremental adapter progress event."""

    sequence: int
    event_type: str
    state: TaskState
    summary: str
    cancel_generation: int


@dataclass(frozen=True, slots=True)
class AdapterCancelAck:
    """Adapter acknowledgement of a cancel request."""

    accepted: bool
    terminal: bool
    state: TaskState


@dataclass(frozen=True, slots=True)
class AdapterApprovalAck:
    """Adapter acknowledgement of an approval decision."""

    accepted: bool
    resulting_state: TaskState


class SwarmAdapter(Protocol):
    """Framework-agnostic backend adapter interface."""

    adapter_id: str
    adapter_type: str

    async def capabilities(self) -> AdapterCapabilities: ...

    async def health(self) -> AdapterHealth: ...

    async def submit_task(self, req: AdapterTaskSubmission) -> AdapterSubmitReceipt: ...

    async def get_status(self, ref: AdapterTaskRef) -> AdapterTaskSnapshot: ...

    def stream_events(
        self, ref: AdapterTaskRef, *, since_cursor: str | None = None
    ) -> AsyncIterator[AdapterEvent]: ...

    async def cancel_task(
        self, ref: AdapterTaskRef, *, cancel_generation: int, reason: str
    ) -> AdapterCancelAck: ...

    async def resolve_approval(
        self,
        ref: AdapterTaskRef,
        *,
        approval_id: str,
        decision: Literal["approve", "reject"],
        actor: VerifiedPrincipal,
        reason: str | None = None,
    ) -> AdapterApprovalAck: ...
