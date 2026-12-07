"""Pluggable SwarmAdapter SPI and built-in adapters."""

from hatchgate.adapters.http_worker import HttpWorkerAdapter
from hatchgate.adapters.projection_tier0 import Tier0ProjectionAdapter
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
    SwarmAdapter,
)

__all__ = [
    "AdapterApprovalAck",
    "AdapterCancelAck",
    "AdapterCapabilities",
    "AdapterEvent",
    "AdapterHealth",
    "AdapterSubmitReceipt",
    "AdapterTaskRef",
    "AdapterTaskSnapshot",
    "AdapterTaskSubmission",
    "HttpWorkerAdapter",
    "SwarmAdapter",
    "Tier0ProjectionAdapter",
]
