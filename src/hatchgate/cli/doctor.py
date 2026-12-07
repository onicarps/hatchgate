"""Fail-closed preflight diagnostics (`hatchgate doctor`)."""

from __future__ import annotations

import os
import stat
from dataclasses import dataclass
from pathlib import Path

from hatchgate.config.models import GatewayConfig, load_secrets_env, resolve_secret_value

_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})


@dataclass(frozen=True, slots=True)
class DoctorCheck:
    """Single doctor check outcome."""

    name: str
    ok: bool
    detail: str


@dataclass(frozen=True, slots=True)
class DoctorReport:
    """Aggregated preflight report."""

    checks: tuple[DoctorCheck, ...]

    @property
    def ok(self) -> bool:
        return all(c.ok for c in self.checks)


def run_doctor(
    cfg: GatewayConfig,
    *,
    base_dir: Path,
    strict: bool = False,
    unsafe_dev_no_sandbox: bool = False,
    allow_root: bool = False,
) -> DoctorReport:
    """Execute fail-closed security, permission, and isolation diagnostics."""
    checks: list[DoctorCheck] = []

    # 1. Never run as UID 0 in production/strict mode.
    is_root = os.geteuid() == 0 if hasattr(os, "geteuid") else False
    checks.append(
        DoctorCheck(
            name="non_root_uid",
            ok=(not is_root) or allow_root,
            detail="running as non-root UID" if not is_root else "running as UID 0 (forbidden)",
        )
    )

    # 2. Non-loopback bind requires verified TLS + prod profile + quotas.
    is_loopback = cfg.bind.host in _LOOPBACK_HOSTS
    if not is_loopback:
        bind_ok = cfg.bind.tls_verified and cfg.profile == "prod" and not unsafe_dev_no_sandbox
        detail = (
            "non-loopback bind with verified TLS and prod profile"
            if bind_ok
            else (
                "non-loopback bind refused without tls_verified=true, "
                "profile=prod, and no unsafe flags"
            )
        )
    else:
        bind_ok = True
        detail = f"loopback bind ({cfg.bind.host}:{cfg.bind.port})"
    checks.append(DoctorCheck(name="bind_posture", ok=bind_ok, detail=detail))

    # 3. --unsafe-dev-no-sandbox cannot coexist with non-loopback or AGENTBUS_BROKER_SOCKET.
    if unsafe_dev_no_sandbox:
        broker_env = bool(os.environ.get("AGENTBUS_BROKER_SOCKET"))
        unsafe_ok = is_loopback and not broker_env
        checks.append(
            DoctorCheck(
                name="unsafe_dev_lockout",
                ok=unsafe_ok,
                detail=(
                    "sandbox_bypassed=true (127.0.0.1-only, proxy lockout enabled)"
                    if unsafe_ok
                    else (
                        "--unsafe-dev-no-sandbox requires loopback host "
                        "and no AGENTBUS_BROKER_SOCKET"
                    )
                ),
            )
        )

    # 4. DB parent dir must not be /tmp or world-writable, and must not overlap .agentbus/events.db.
    db_path = (base_dir / cfg.storage.db_path).resolve()
    db_parent = db_path.parent
    in_tmp = str(db_path).startswith("/tmp/")
    world_writable = False
    if db_parent.exists():
        mode = db_parent.stat().st_mode
        world_writable = bool(mode & stat.S_IWOTH) or (strict and bool(mode & stat.S_IWGRP))
    checks.append(
        DoctorCheck(
            name="storage_path_hygiene",
            ok=(not in_tmp) and (not world_writable),
            detail=(
                f"gateway.db dir clean ({db_parent})"
                if (not in_tmp and not world_writable)
                else f"unsafe db path/permissions ({db_parent})"
            ),
        )
    )

    # 5. Live orchestration workspace isolation: refuse overlap with .agentbus/events.db.
    overlap_reason: str | None = None
    for candidate_root in [base_dir, *[Path(p) for p in cfg.forbidden_workspace_paths]]:
        if (candidate_root / ".agentbus" / "events.db").exists():
            overlap_reason = f"found live .agentbus/events.db under {candidate_root}"
            break
    checks.append(
        DoctorCheck(
            name="workspace_isolation",
            ok=overlap_reason is None,
            detail=overlap_reason or "no live .agentbus/events.db overlap detected",
        )
    )

    # 6. Server pepper availability check.
    secrets_map: dict[str, str] = {}
    if cfg.auth.secrets_file:
        secrets_map = load_secrets_env((base_dir / cfg.auth.secrets_file).resolve())
    pepper_val = resolve_secret_value(cfg.auth.pepper_env, secrets=secrets_map)
    checks.append(
        DoctorCheck(
            name="server_pepper",
            ok=(pepper_val is not None and len(pepper_val) >= 32) or (not strict),
            detail=(
                "server pepper configured"
                if pepper_val
                else (
                    "missing server pepper (strict fail)"
                    if strict
                    else "will auto-seed pepper in gateway.db"
                )
            ),
        )
    )

    return DoctorReport(checks=tuple(checks))
