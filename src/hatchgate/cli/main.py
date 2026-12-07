"""Hatchgate CLI (`init`, `doctor`, `serve`, `pair`, `auth`, `status`, `tail`, `projection`)."""

from __future__ import annotations

import json
import os
import secrets
from pathlib import Path

import click
import uvicorn
import yaml
from rich.console import Console
from rich.table import Table

from hatchgate.adapters.http_worker import HttpWorkerAdapter
from hatchgate.adapters.projection_tier0 import Tier0ProjectionAdapter
from hatchgate.api.app import create_app
from hatchgate.cli.doctor import run_doctor
from hatchgate.config.models import (
    GatewayConfig,
    load_config,
    load_secrets_env,
    resolve_secret_value,
)
from hatchgate.core.models import Tier
from hatchgate.core.task_service import TaskService
from hatchgate.security.auth import AuthService
from hatchgate.storage.db import GatewayDatabase

_console = Console()


def _load_runtime(
    config_path: Path,
) -> tuple[
    GatewayConfig,
    Path,
    GatewayDatabase,
    AuthService,
    Tier0ProjectionAdapter,
    TaskService,
    dict[str, str],
]:
    cfg = load_config(config_path)
    base_dir = config_path.resolve().parent
    db_path = (base_dir / cfg.storage.db_path).resolve()
    secrets_map: dict[str, str] = {}
    if cfg.auth.secrets_file:
        secrets_map = load_secrets_env((base_dir / cfg.auth.secrets_file).resolve())
    pepper_hex = resolve_secret_value(cfg.auth.pepper_env, secrets=secrets_map)

    db = GatewayDatabase(db_path)
    auth = AuthService(db, cfg.auth, initial_pepper_hex=pepper_hex)
    tier0 = Tier0ProjectionAdapter(db)
    tasks = TaskService(db=db, cfg=cfg, tier0_adapter=tier0)

    callback_base = f"http://{cfg.bind.host}:{cfg.bind.port}"
    for wcfg in cfg.workers:
        tasks.register_adapter(
            HttpWorkerAdapter(
                worker_cfg=wcfg,
                db=db,
                secrets_map=secrets_map,
                public_callback_base_url=callback_base,
                allow_loopback_http=(cfg.profile == "local"),
            )
        )
    return cfg, base_dir, db, auth, tier0, tasks, secrets_map


@click.group()
def main() -> None:
    """Hatchgate — Zero-trust DMZ gateway for AI factories, fleets, and harnesses."""


@main.command()
@click.option("--dir", "target_dir", type=click.Path(path_type=Path), default=Path("."))
@click.option("--profile", type=click.Choice(["local", "prod"]), default="local")
def init(target_dir: Path, profile: str) -> None:
    """Initialize gateway.yaml, 0600 secrets file, and isolated gateway.db."""
    base = target_dir.resolve()
    state_dir = base / ".hatchgate"
    state_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(state_dir, 0o700)

    secrets_path = state_dir / ".env.secrets"
    if not secrets_path.exists():
        pepper = secrets.token_hex(32)
        secrets_path.write_text(f"HATCHGATE_SERVER_PEPPER={pepper}\n", encoding="utf-8")
        os.chmod(secrets_path, 0o600)

    cfg_path = base / "gateway.yaml"
    if not cfg_path.exists():
        cfg = {
            "version": "1.0",
            "profile": profile,
            "bind": {
                "host": "127.0.0.1",
                "port": 8787,
                "tls_verified": profile == "prod",
                "trust_proxy_headers": False,
                "allowed_hosts": ["127.0.0.1", "localhost"],
            },
            "storage": {"db_path": ".hatchgate/gateway.db"},
            "auth": {
                "pepper_env": "HATCHGATE_SERVER_PEPPER",
                "secrets_file": ".hatchgate/.env.secrets",
            },
            "sandbox": {"mode": "disabled", "allow_unsafe_dev_no_sandbox": False},
            "workers": [],
        }
        cfg_path.write_text(yaml.safe_dump(cfg, sort_keys=False), encoding="utf-8")

    # Initialize gateway.db and initial active pepper immediately.
    _, _, db, _, _, _, _ = _load_runtime(cfg_path)
    db.close()

    _console.print(f"[green]Initialized Hatchgate[/green] at {base}")
    _console.print(f"  Config:  {cfg_path}")
    _console.print(f"  Secrets: {secrets_path} (mode 0600)")
    _console.print("Next steps:")
    _console.print("  1. hatchgate doctor")
    _console.print(
        "  2. hatchgate pair --tenant default --device-name my-laptop "
        "--scopes tier0:read,tier1:submit"
    )
    _console.print("  3. hatchgate serve")


@main.command()
@click.option(
    "--config", "config_path", type=click.Path(path_type=Path), default=Path("gateway.yaml")
)
@click.option("--strict", is_flag=True, default=False)
@click.option("--unsafe-dev-no-sandbox", is_flag=True, default=False)
def doctor(config_path: Path, strict: bool, unsafe_dev_no_sandbox: bool) -> None:
    """Run fail-closed security and workspace isolation checks."""
    cfg = load_config(config_path)
    report = run_doctor(
        cfg,
        base_dir=config_path.resolve().parent,
        strict=strict,
        unsafe_dev_no_sandbox=unsafe_dev_no_sandbox,
    )
    table = Table(title="Hatchgate Doctor")
    table.add_column("Check")
    table.add_column("Status")
    table.add_column("Detail")
    for chk in report.checks:
        table.add_row(chk.name, "[green]OK[/green]" if chk.ok else "[red]BLOCKED[/red]", chk.detail)
    _console.print(table)
    if not report.ok:
        raise SystemExit(1)


@main.command()
@click.option(
    "--config", "config_path", type=click.Path(path_type=Path), default=Path("gateway.yaml")
)
@click.option("--strict", is_flag=True, default=False)
@click.option("--unsafe-dev-no-sandbox", is_flag=True, default=False)
def serve(config_path: Path, strict: bool, unsafe_dev_no_sandbox: bool) -> None:
    """Start the Hatchgate HTTP/REST server after fail-closed doctor verification."""
    cfg, base_dir, db, auth, _, tasks, _ = _load_runtime(config_path)
    report = run_doctor(
        cfg,
        base_dir=base_dir,
        strict=strict or cfg.profile == "prod",
        unsafe_dev_no_sandbox=unsafe_dev_no_sandbox,
    )
    if not report.ok:
        for chk in report.checks:
            if not chk.ok:
                click.echo(f"DOCTOR FAILED [{chk.name}]: {chk.detail}", err=True)
        db.close()
        raise SystemExit(1)

    app = create_app(
        cfg=cfg,
        db=db,
        auth=auth,
        tasks=tasks,
        unsafe_dev_no_sandbox=unsafe_dev_no_sandbox,
    )
    try:
        uvicorn.run(app, host=cfg.bind.host, port=cfg.bind.port, log_level="info")
    finally:
        db.close()


@main.group(invoke_without_command=True)
@click.pass_context
@click.option(
    "--config", "config_path", type=click.Path(path_type=Path), default=Path("gateway.yaml")
)
@click.option("--tenant", "tenant_id", default="default")
@click.option("--device-name", default="cli-device")
@click.option("--scopes", default="tier0:read")
@click.option("--max-tier", type=click.Choice(["tier0", "tier1"]), default="tier1")
@click.option("--provider", default=None)
@click.option("--external-id", default=None)
@click.option("--ttl", "ttl_seconds", type=int, default=600)
@click.option("--require-code", is_flag=True, default=False)
def pair(
    ctx: click.Context,
    config_path: Path,
    tenant_id: str,
    device_name: str,
    scopes: str,
    max_tier: str,
    provider: str | None,
    external_id: str | None,
    ttl_seconds: int,
    require_code: bool,
) -> None:
    """Create a one-time pairing ticket (or manage revocations)."""
    if ctx.invoked_subcommand is not None:
        return
    _, _, db, auth, _, _, _ = _load_runtime(config_path)
    try:
        ticket = auth.create_pairing_ticket(
            tenant_id=tenant_id,
            device_name=device_name,
            scopes=[s.strip() for s in scopes.split(",") if s.strip()],
            max_tier=Tier(max_tier),
            provider=provider,
            external_id=external_id,
            ttl_seconds=ttl_seconds,
            require_code=require_code,
        )
        click.echo(
            json.dumps(
                {
                    "pair_id": ticket.pair_id,
                    "bootstrap_secret": ticket.bootstrap_secret,
                    "confirmation_code": ticket.confirmation_code,
                    "expires_at": ticket.expires_at,
                    "tenant_id": ticket.tenant_id,
                    "principal_id": ticket.principal_id,
                },
                indent=2,
            )
        )
    finally:
        db.close()


@pair.command("revoke")
@click.option(
    "--config", "config_path", type=click.Path(path_type=Path), default=Path("gateway.yaml")
)
@click.option("--tenant", "tenant_id", default=None)
@click.option("--device", "device_id", default=None)
@click.option("--principal", "principal_id", default=None)
@click.option("--all", "revoke_all", is_flag=True, default=False)
def pair_revoke(
    config_path: Path,
    tenant_id: str | None,
    device_id: str | None,
    principal_id: str | None,
    revoke_all: bool,
) -> None:
    """Revoke issued credentials immediately."""
    _, _, db, auth, _, _, _ = _load_runtime(config_path)
    try:
        count = auth.revoke(
            tenant_id=tenant_id,
            device_id=device_id,
            principal_id=principal_id,
            revoke_all=revoke_all,
        )
        click.echo(json.dumps({"revoked_count": count}))
    finally:
        db.close()


@main.group()
def auth() -> None:
    """Authentication management commands."""


@auth.command("rotate-pepper")
@click.option(
    "--config", "config_path", type=click.Path(path_type=Path), default=Path("gateway.yaml")
)
def rotate_pepper(config_path: Path) -> None:
    """Rotate server pepper while retaining prior pepper for verification."""
    _, _, db, auth_svc, _, _, _ = _load_runtime(config_path)
    try:
        new_kid = auth_svc.rotate_pepper()
        click.echo(json.dumps({"active_pepper_kid": new_kid}))
    finally:
        db.close()


@main.command()
@click.option(
    "--config", "config_path", type=click.Path(path_type=Path), default=Path("gateway.yaml")
)
def status(config_path: Path) -> None:
    """Show gateway database, outbox, and task status summary."""
    cfg, _, db, _, _, _, _ = _load_runtime(config_path)
    try:
        with db.read_tx() as conn:
            task_cnt = int(conn.execute("SELECT COUNT(*) FROM tasks").fetchone()[0])
            pending_outbox = int(
                conn.execute(
                    "SELECT COUNT(*) FROM task_outbox WHERE status = 'pending'"
                ).fetchone()[0]
            )
            proj_cnt = int(conn.execute("SELECT COUNT(*) FROM tier0_projections").fetchone()[0])
            cred_cnt = int(
                conn.execute(
                    "SELECT COUNT(*) FROM api_credentials WHERE revoked_at IS NULL"
                ).fetchone()[0]
            )
        click.echo(
            json.dumps(
                {
                    "profile": cfg.profile,
                    "bind": f"{cfg.bind.host}:{cfg.bind.port}",
                    "tasks_total": task_cnt,
                    "outbox_pending": pending_outbox,
                    "tier0_projections": proj_cnt,
                    "active_credentials": cred_cnt,
                },
                indent=2,
            )
        )
    finally:
        db.close()


@main.command()
@click.option(
    "--config", "config_path", type=click.Path(path_type=Path), default=Path("gateway.yaml")
)
@click.option("--limit", type=int, default=20)
def tail(config_path: Path, limit: int) -> None:
    """Show recent redacted task events and audit log entries."""
    _, _, db, _, _, _, _ = _load_runtime(config_path)
    try:
        with db.read_tx() as conn:
            rows = conn.execute(
                "SELECT seq, task_id, tenant_id, event_type, state, created_at "
                "FROM task_events ORDER BY seq DESC LIMIT ?",
                (max(1, min(limit, 100)),),
            ).fetchall()
        click.echo(json.dumps([dict(r) for r in rows], indent=2))
    finally:
        db.close()


@main.group()
def projection() -> None:
    """Manage redacted Tier 0 read-only project summaries."""


@projection.command("set")
@click.option(
    "--config", "config_path", type=click.Path(path_type=Path), default=Path("gateway.yaml")
)
@click.option("--tenant", "tenant_id", default="default")
@click.option("--project", "project_name", required=True)
@click.option("--status-label", required=True)
@click.option("--summary", required=True)
def set_projection(
    config_path: Path, tenant_id: str, project_name: str, status_label: str, summary: str
) -> None:
    """Seed or update a redacted Tier 0 project status summary."""
    _, _, db, _, tier0, _, _ = _load_runtime(config_path)
    try:
        tier0.upsert_projection(
            projection_id=f"{tenant_id}:{project_name}",
            tenant_id=tenant_id,
            project_name=project_name,
            status_label=status_label,
            summary=summary,
        )
        click.echo(json.dumps({"ok": True, "tenant_id": tenant_id, "project": project_name}))
    finally:
        db.close()
