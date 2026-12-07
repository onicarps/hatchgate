"""SQLite WAL connection, schema initialization, and ACID transaction helpers."""

from __future__ import annotations

import sqlite3
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS server_peppers (
    key_id TEXT PRIMARY KEY,
    secret_hex TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('active', 'verify_only', 'revoked')),
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS pairing_tickets (
    pair_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    principal_id TEXT NOT NULL,
    device_name TEXT NOT NULL,
    scopes_json TEXT NOT NULL,
    max_tier TEXT NOT NULL CHECK (max_tier IN ('tier0', 'tier1', 'tier2')),
    human_verified INTEGER NOT NULL DEFAULT 1,
    provider TEXT,
    external_id TEXT,
    pepper_kid TEXT NOT NULL,
    bootstrap_secret_hmac BLOB NOT NULL,
    confirmation_code_hmac BLOB,
    pkce_code_challenge TEXT,
    failed_attempts INTEGER NOT NULL DEFAULT 0,
    max_attempts INTEGER NOT NULL DEFAULT 5,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    redeemed_at INTEGER,
    redeemed_device_id TEXT,
    redeemed_pubkey_ed25519 TEXT,
    burned_at INTEGER,
    burn_reason TEXT
);

CREATE TABLE IF NOT EXISTS api_credentials (
    credential_id TEXT PRIMARY KEY,
    token_hash BLOB NOT NULL UNIQUE,
    pepper_kid TEXT NOT NULL,
    token_kind TEXT NOT NULL CHECK (token_kind IN ('access', 'refresh')),
    family_id TEXT NOT NULL,
    generation INTEGER NOT NULL DEFAULT 1,
    tenant_id TEXT NOT NULL,
    principal_id TEXT NOT NULL,
    principal_type TEXT NOT NULL DEFAULT 'human',
    device_id TEXT NOT NULL,
    device_pubkey_ed25519 TEXT,
    scopes_json TEXT NOT NULL,
    max_tier TEXT NOT NULL CHECK (max_tier IN ('tier0', 'tier1', 'tier2')),
    human_verified INTEGER NOT NULL DEFAULT 1,
    created_at INTEGER NOT NULL,
    family_created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    used_at INTEGER,
    last_used_at INTEGER,
    revoked_at INTEGER,
    revoke_reason TEXT
);
CREATE INDEX IF NOT EXISTS idx_api_credentials_family ON api_credentials (family_id);
CREATE INDEX IF NOT EXISTS idx_api_credentials_tenant ON api_credentials (tenant_id, principal_id);

CREATE TABLE IF NOT EXISTS external_identity_bindings (
    provider TEXT NOT NULL,
    external_workspace_id TEXT NOT NULL,
    external_actor_id TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    principal_id TEXT NOT NULL,
    allowed_scopes_json TEXT NOT NULL,
    human_verified INTEGER NOT NULL DEFAULT 0,
    bound_at INTEGER NOT NULL,
    bound_by TEXT NOT NULL,
    revoked_at INTEGER,
    PRIMARY KEY (provider, external_workspace_id, external_actor_id)
);

CREATE TABLE IF NOT EXISTS tasks (
    task_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    submitter_principal_id TEXT NOT NULL,
    adapter_id TEXT NOT NULL,
    tier TEXT NOT NULL CHECK (tier IN ('tier0', 'tier1', 'tier2')),
    task_kind TEXT NOT NULL,
    state TEXT NOT NULL CHECK (
        state IN (
            'submitted',
            'working',
            'input_required',
            'cancel_requested',
            'completed',
            'failed',
            'canceled'
        )
    ),
    state_version INTEGER NOT NULL DEFAULT 1,
    cancel_generation INTEGER NOT NULL DEFAULT 0,
    request_digest TEXT NOT NULL,
    prompt_redacted TEXT NOT NULL,
    presentation_json TEXT NOT NULL,
    adapter_task_ref TEXT,
    active_attempt_id TEXT,
    last_callback_sequence INTEGER NOT NULL DEFAULT 0,
    error_code TEXT,
    error_message TEXT,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    deadline_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_tasks_tenant_state ON tasks (tenant_id, state);

CREATE TABLE IF NOT EXISTS task_events (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    task_id TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    event_type TEXT NOT NULL,
    state TEXT NOT NULL,
    cancel_generation INTEGER NOT NULL,
    presentation_json TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    FOREIGN KEY (task_id) REFERENCES tasks(task_id)
);
CREATE INDEX IF NOT EXISTS idx_task_events_task_seq ON task_events (task_id, seq);

CREATE TABLE IF NOT EXISTS task_outbox (
    outbox_id INTEGER PRIMARY KEY AUTOINCREMENT,
    task_id TEXT NOT NULL UNIQUE,
    tenant_id TEXT NOT NULL,
    adapter_id TEXT NOT NULL,
    dispatch_key TEXT NOT NULL UNIQUE,
    payload_json TEXT NOT NULL,
    attempt INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL CHECK (status IN ('pending', 'dispatched', 'failed')),
    lease_owner TEXT,
    lease_until INTEGER,
    last_error TEXT,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    FOREIGN KEY (task_id) REFERENCES tasks(task_id)
);

CREATE TABLE IF NOT EXISTS idempotency_records (
    tenant_id TEXT NOT NULL,
    provider_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    request_digest TEXT NOT NULL,
    task_id TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    retained_until INTEGER NOT NULL,
    PRIMARY KEY (tenant_id, provider_id, idempotency_key)
);

CREATE TABLE IF NOT EXISTS quota_reservations (
    reservation_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    task_id TEXT NOT NULL,
    tier TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('active', 'released')),
    created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_quota_tenant_status
    ON quota_reservations (tenant_id, status, created_at);

CREATE TABLE IF NOT EXISTS tier0_projections (
    projection_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    project_name TEXT NOT NULL,
    status_label TEXT NOT NULL,
    summary_redacted TEXT NOT NULL,
    updated_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_tier0_proj_tenant ON tier0_projections (tenant_id, project_name);

CREATE TABLE IF NOT EXISTS worker_replay_nonces (
    direction TEXT NOT NULL CHECK (direction IN ('outbound', 'inbound')),
    key_id TEXT NOT NULL,
    nonce TEXT NOT NULL,
    expires_at INTEGER NOT NULL,
    PRIMARY KEY (direction, key_id, nonce)
);

CREATE TABLE IF NOT EXISTS worker_callback_receipts (
    worker_id TEXT NOT NULL,
    callback_id TEXT NOT NULL,
    payload_sha256 TEXT NOT NULL,
    received_at INTEGER NOT NULL,
    PRIMARY KEY (worker_id, callback_id)
);

CREATE TABLE IF NOT EXISTS audit_log (
    audit_id INTEGER PRIMARY KEY AUTOINCREMENT,
    event_name TEXT NOT NULL,
    tenant_id TEXT,
    principal_id TEXT,
    device_id TEXT,
    source_ip TEXT,
    outcome TEXT NOT NULL,
    reason TEXT,
    created_at INTEGER NOT NULL
);
"""


class GatewayDatabase:
    """Thread-safe SQLite WAL database wrapper for gateway.db."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(
            str(self.db_path),
            timeout=5.0,
            isolation_level=None,
            check_same_thread=False,
        )
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            self._conn.execute("PRAGMA journal_mode=WAL;")
            self._conn.execute("PRAGMA synchronous=NORMAL;")
            self._conn.execute("PRAGMA foreign_keys=ON;")
            self._conn.execute("PRAGMA busy_timeout=5000;")
            self._conn.executescript(_SCHEMA_SQL)

    def close(self) -> None:
        """Close the underlying SQLite connection."""
        with self._lock:
            self._conn.close()

    @contextmanager
    def read_tx(self) -> Iterator[sqlite3.Connection]:
        """Yield connection under the thread lock for consistent reads."""
        with self._lock:
            yield self._conn

    @contextmanager
    def write_tx(self) -> Iterator[sqlite3.Connection]:
        """Execute an atomic BEGIN IMMEDIATE write transaction."""
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE;")
            try:
                yield self._conn
            except Exception:
                self._conn.execute("ROLLBACK;")
                raise
            else:
                self._conn.execute("COMMIT;")
