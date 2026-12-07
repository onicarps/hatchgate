"""Pydantic configuration schema and secret loader."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, Field, field_validator


class BindConfig(BaseModel):
    """Network bind and ingress proxy settings."""

    host: str = "127.0.0.1"
    port: int = Field(default=8787, ge=1, le=65535)
    tls_verified: bool = False
    trust_proxy_headers: bool = False
    allowed_hosts: list[str] = Field(default_factory=lambda: ["127.0.0.1", "localhost"])


class StorageConfig(BaseModel):
    """Persistence configuration for gateway.db."""

    db_path: str = ".hatchgate/gateway.db"


class AuthConfig(BaseModel):
    """Server pepper and credential lifecycle settings."""

    pepper_env: str = "HATCHGATE_SERVER_PEPPER"
    secrets_file: str | None = ".hatchgate/.env.secrets"
    access_ttl_seconds: int = Field(default=3600, ge=60, le=86400)
    refresh_idle_ttl_seconds: int = Field(default=30 * 86400, ge=3600)
    refresh_max_lifetime_seconds: int = Field(default=90 * 86400, ge=3600)


class QuotaConfig(BaseModel):
    """Per-tenant and global admission/sync-wait capacity limits."""

    default_max_concurrent_tasks: int = Field(default=4, ge=1, le=1000)
    default_max_tasks_per_hour: int = Field(default=60, ge=1, le=100000)
    default_max_sync_wait_seconds: int = Field(default=15, ge=0, le=30)
    max_sync_waits_per_tenant: int = Field(default=4, ge=1, le=64)
    max_sync_waits_global: int = Field(default=32, ge=1, le=256)
    tier0_synth_max_per_hour: int = Field(default=120, ge=1, le=100000)


class SandboxConfig(BaseModel):
    """Tier 1 sandbox settings."""

    mode: Literal["disabled", "bwrap", "container"] = "disabled"
    allow_unsafe_dev_no_sandbox: bool = False


class SigningKeyConfig(BaseModel):
    """Pinned signing/verification key entry for HttpWorkerAdapter."""

    kid: str = Field(min_length=1, max_length=64, pattern=r"^[a-zA-Z0-9._-]+$")
    alg: Literal["ed25519", "hmac-sha256"]
    secret_env: str | None = None
    public_key_pem: str | None = None
    private_key_env: str | None = None
    status: Literal["active", "verify_only", "revoked"] = "active"


class WorkerConfig(BaseModel):
    """Pre-registered downstream HttpWorkerAdapter target."""

    worker_id: str = Field(min_length=2, max_length=64, pattern=r"^[a-z0-9][a-z0-9_-]{1,63}$")
    base_url: str
    allowed_tenants: list[str] = Field(min_length=1)
    callback_heartbeat_timeout_seconds: int = Field(default=60, ge=5, le=3600)
    outbound_signing_keys: list[SigningKeyConfig] = Field(default_factory=list)
    inbound_callback_keys: list[SigningKeyConfig] = Field(default_factory=list)

    @field_validator("base_url")
    @classmethod
    def _strip_trailing_slash(cls, value: str) -> str:
        return value.rstrip("/")


class GatewayConfig(BaseModel):
    """Root declarative configuration loaded from gateway.yaml."""

    version: Literal["1.0"] = "1.0"
    profile: Literal["local", "prod"] = "local"
    bind: BindConfig = Field(default_factory=BindConfig)
    storage: StorageConfig = Field(default_factory=StorageConfig)
    auth: AuthConfig = Field(default_factory=AuthConfig)
    quotas: QuotaConfig = Field(default_factory=QuotaConfig)
    sandbox: SandboxConfig = Field(default_factory=SandboxConfig)
    workers: list[WorkerConfig] = Field(default_factory=list)
    forbidden_workspace_paths: list[str] = Field(default_factory=list)


def load_secrets_env(secrets_path: Path) -> dict[str, str]:
    """Parse KEY=VALUE lines from an explicit 0600 secrets file without mutating os.environ."""
    result: dict[str, str] = {}
    if not secrets_path.exists():
        return result
    for raw_line in secrets_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        result[key.strip()] = value.strip().strip('"').strip("'")
    return result


def resolve_secret_value(env_name: str, *, secrets: dict[str, str] | None = None) -> str | None:
    """Resolve a secret from process environment first, then parsed secrets_file."""
    val = os.environ.get(env_name)
    if val:
        return val
    if secrets and env_name in secrets and secrets[env_name]:
        return secrets[env_name]
    return None


def load_config(path: Path) -> GatewayConfig:
    """Load and validate a YAML gateway configuration file."""
    raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    if raw is None:
        raw = {}
    if not isinstance(raw, dict):
        raise ValueError("Gateway config root must be a YAML mapping")
    return GatewayConfig.model_validate(raw)
