"""Core domain models, state machine, and typed errors."""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum
from typing import Any


class TaskState(StrEnum):
    """Canonical 7-state Hatchgate task lifecycle."""

    SUBMITTED = "submitted"
    WORKING = "working"
    INPUT_REQUIRED = "input_required"
    CANCEL_REQUESTED = "cancel_requested"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELED = "canceled"


TERMINAL_STATES = frozenset(
    {
        TaskState.COMPLETED,
        TaskState.FAILED,
        TaskState.CANCELED,
    }
)


class Tier(StrEnum):
    """Server-derived execution privilege tier."""

    TIER0 = "tier0"
    TIER1 = "tier1"
    TIER2 = "tier2"


class GatewayError(Exception):
    """Structured gateway exception mapped cleanly to HTTP/JSON errors."""

    def __init__(self, status_code: int, code: str, message: str) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.code = code
        self.message = message


@dataclass(frozen=True, slots=True)
class Presentation:
    """Deterministic redacted presentation fields for chat/API consumers."""

    short_summary: str
    chat_ack: str
    action_prompt: str | None = None
    redacted_artifacts: tuple[dict[str, Any], ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "short_summary": self.short_summary,
            "chat_ack": self.chat_ack,
            "action_prompt": self.action_prompt,
            "redacted_artifacts": list(self.redacted_artifacts),
        }


@dataclass(frozen=True, slots=True)
class TaskSnapshot:
    """Canonical external view of a task."""

    task_id: str
    tenant_id: str
    adapter_id: str
    tier: Tier
    task_kind: str
    state: TaskState
    state_version: int
    cancel_generation: int
    presentation: Presentation
    error_code: str | None
    error_message: str | None
    created_at: int
    updated_at: int
    deadline_at: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "task_id": self.task_id,
            "tenant_id": self.tenant_id,
            "adapter_id": self.adapter_id,
            "tier": self.tier.value,
            "task_kind": self.task_kind,
            "state": self.state.value,
            "state_version": self.state_version,
            "cancel_generation": self.cancel_generation,
            "presentation": self.presentation.to_dict(),
            "error_code": self.error_code,
            "error_message": self.error_message,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
            "deadline_at": self.deadline_at,
        }
