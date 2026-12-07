"""Contract tests for TaskService, Tier 0 ask_factory, Prefer wait, and fencing."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any

import httpx
from starlette.testclient import TestClient

from hatchgate.adapters.http_worker import HttpWorkerAdapter, sign_worker_headers
from hatchgate.adapters.projection_tier0 import Tier0ProjectionAdapter
from hatchgate.api.app import create_app
from hatchgate.config.models import AuthConfig, GatewayConfig, SigningKeyConfig, WorkerConfig
from hatchgate.core.models import Tier
from hatchgate.core.task_service import TaskService
from hatchgate.security.auth import AuthService
from hatchgate.storage.db import GatewayDatabase


def _pair_and_token(
    client: TestClient, auth: AuthService, *, tenant_id: str, scopes: list[str]
) -> str:
    ticket = auth.create_pairing_ticket(
        tenant_id=tenant_id,
        device_name="test-dev",
        scopes=scopes,
        max_tier=Tier.TIER1,
    )
    resp = client.post(
        "/v1/pair/redeem",
        json={
            "pair_id": ticket.pair_id,
            "bootstrap_secret": ticket.bootstrap_secret,
            "device_id": f"dev-{tenant_id}",
        },
    )
    assert resp.status_code == 200
    return str(resp.json()["access_token"])


def test_tier0_ask_factory_redaction_and_authority_rejection(tmp_path: Path) -> None:
    cfg = GatewayConfig()
    db = GatewayDatabase(tmp_path / "gateway.db")
    auth = AuthService(db, AuthConfig())
    tier0 = Tier0ProjectionAdapter(db)
    tier0.upsert_projection(
        projection_id="p1",
        tenant_id="acme",
        project_name="payments-api",
        status_label="green",
        summary=(
            "Tests clean; path /home/oni/secret/repo/.agentbus/events.db "
            "authorization=Bearer supersecrettoken123"
        ),
    )
    tasks = TaskService(db=db, cfg=cfg, tier0_adapter=tier0)
    client = TestClient(create_app(cfg=cfg, db=db, auth=auth, tasks=tasks))

    try:
        tok_acme = _pair_and_token(
            client, auth, tenant_id="acme", scopes=["tier0:read", "tier1:submit"]
        )
        tok_other = _pair_and_token(client, auth, tenant_id="other", scopes=["tier0:read"])

        # Authority override fields rejected 403.
        bad = client.post(
            "/v1/tasks",
            headers={"Authorization": f"Bearer {tok_acme}"},
            json={"task_kind": "ask_factory", "prompt": "hi", "tier": "tier2"},
        )
        assert bad.status_code == 403
        assert bad.json()["error"]["code"] == "forbidden_authority_field"

        # Tier 0 ask_factory answers inline (200) with host paths and tokens redacted.
        ok = client.post(
            "/v1/tasks",
            headers={"Authorization": f"Bearer {tok_acme}"},
            json={"task_kind": "ask_factory", "prompt": "What is the status of payments-api?"},
        )
        assert ok.status_code == 200
        data = ok.json()
        assert data["state"] == "completed"
        summary = data["presentation"]["short_summary"]
        assert "payments-api" in summary
        assert "/home/oni" not in summary
        assert "supersecrettoken123" not in summary

        # Cross-tenant isolation: other tenant cannot see acme's projection or task.
        cross = client.get(
            f"/v1/tasks/{data['task_id']}",
            headers={"Authorization": f"Bearer {tok_other}"},
        )
        assert cross.status_code == 404
    finally:
        db.close()


def test_tier1_http_worker_idempotency_callback_and_cancel_generation_fence(
    tmp_path: Path, monkeypatch: Any
) -> None:
    monkeypatch.setenv("W_OUT", "out-secret-1234567890")
    monkeypatch.setenv("W_IN", "in-secret-1234567890")
    out_key = SigningKeyConfig(kid="out1", alg="hmac-sha256", secret_env="W_OUT")
    in_key = SigningKeyConfig(kid="in1", alg="hmac-sha256", secret_env="W_IN")
    wcfg = WorkerConfig(
        worker_id="lg1",
        base_url="http://127.0.0.1:9999",
        allowed_tenants=["acme"],
        outbound_signing_keys=[out_key],
        inbound_callback_keys=[in_key],
    )
    cfg = GatewayConfig(workers=[wcfg])
    db = GatewayDatabase(tmp_path / "gateway.db")
    auth = AuthService(db, AuthConfig())
    tier0 = Tier0ProjectionAdapter(db)
    tasks = TaskService(db=db, cfg=cfg, tier0_adapter=tier0)

    dispatched: list[dict[str, Any]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        dispatched.append({"path": request.url.path, "body": body})
        if request.url.path.endswith("/cancel"):
            return httpx.Response(200, json={"state": "cancel_requested"})
        return httpx.Response(202, json={"adapter_task_ref": f"ref:{body['task_id']}"})

    adapter = HttpWorkerAdapter(
        worker_cfg=wcfg,
        db=db,
        secrets_map={},
        public_callback_base_url="http://127.0.0.1:8787",
        allow_loopback_http=True,
        transport_override=httpx.MockTransport(handler),
    )
    tasks.register_adapter(adapter)
    client = TestClient(create_app(cfg=cfg, db=db, auth=auth, tasks=tasks))

    try:
        tok = _pair_and_token(client, auth, tenant_id="acme", scopes=["tier0:read", "tier1:submit"])
        headers = {"Authorization": f"Bearer {tok}", "Idempotency-Key": "req-1"}
        r1 = client.post(
            "/v1/tasks",
            headers=headers,
            json={"task_kind": "analysis", "prompt": "Audit module X"},
        )
        assert r1.status_code == 202
        t1 = r1.json()
        assert t1["state"] == "working"
        assert len(dispatched) == 1
        attempt_id = dispatched[0]["body"]["attempt_id"]

        # Same key + same digest replays without duplicate dispatch.
        r_replay = client.post(
            "/v1/tasks",
            headers=headers,
            json={"task_kind": "analysis", "prompt": "Audit module X"},
        )
        assert r_replay.status_code == 202
        assert r_replay.headers.get("Idempotency-Replayed") == "true"
        assert r_replay.json()["task_id"] == t1["task_id"]
        assert len(dispatched) == 1

        # Same key + mismatched digest returns 409 Conflict.
        r_conflict = client.post(
            "/v1/tasks",
            headers=headers,
            json={"task_kind": "analysis", "prompt": "Different prompt"},
        )
        assert r_conflict.status_code == 409

        # Cancel increments cancel_generation from 0 -> 1.
        r_cancel = client.post(
            f"/v1/tasks/{t1['task_id']}/cancel",
            headers={"Authorization": f"Bearer {tok}"},
            json={"reason": "user_stopped"},
        )
        assert r_cancel.status_code == 200
        assert r_cancel.json()["state"] == "cancel_requested"
        assert r_cancel.json()["cancel_generation"] == 1

        # Late completion callback carrying stale cancel_generation=0 is ignored.
        stale_cb = json.dumps(
            {
                "schema_version": "1",
                "callback_id": "cb_stale",
                "tenant_id": "acme",
                "task_id": t1["task_id"],
                "attempt_id": attempt_id,
                "cancel_generation": 0,
                "sequence": 1,
                "state": "completed",
                "summary": "Finished late",
                "artifacts": [],
                "error": None,
            }
        ).encode("utf-8")
        cb_path = "/v1/adapters/http-worker/lg1/callbacks"
        cb_headers = sign_worker_headers(
            key_cfg=in_key,
            secrets_map={},
            method="POST",
            path_and_query=cb_path,
            body_bytes=stale_cb,
            nonce="nonce-fence-000001",
        )
        r_cb = client.post(cb_path, content=stale_cb, headers=cb_headers)
        assert r_cb.status_code == 200
        assert r_cb.json()["accepted"] is False
        assert r_cb.json()["ignored_reason"] == "stale_cancel_generation"

        # Worker confirming cancel with cancel_generation=1 transitions task to terminal canceled.
        ok_cancel_cb = json.dumps(
            {
                "schema_version": "1",
                "callback_id": "cb_canceled",
                "tenant_id": "acme",
                "task_id": t1["task_id"],
                "attempt_id": attempt_id,
                "cancel_generation": 1,
                "sequence": 1,
                "state": "canceled",
                "summary": "Worker stopped cleanly",
                "artifacts": [],
                "error": None,
            }
        ).encode("utf-8")
        cb_headers2 = sign_worker_headers(
            key_cfg=in_key,
            secrets_map={},
            method="POST",
            path_and_query=cb_path,
            body_bytes=ok_cancel_cb,
            nonce="nonce-fence-000002",
        )
        r_cb2 = client.post(cb_path, content=ok_cancel_cb, headers=cb_headers2)
        assert r_cb2.status_code == 200
        assert r_cb2.json()["accepted"] is True

        final = client.get(
            f"/v1/tasks/{t1['task_id']}", headers={"Authorization": f"Bearer {tok}"}
        ).json()
        assert final["state"] == "canceled"
    finally:
        db.close()


async def test_prefer_wait_returns_200_when_callback_completes_within_window(
    tmp_path: Path, monkeypatch: Any
) -> None:
    monkeypatch.setenv("W_OUT", "out-secret-1234567890")
    monkeypatch.setenv("W_IN", "in-secret-1234567890")
    out_key = SigningKeyConfig(kid="out1", alg="hmac-sha256", secret_env="W_OUT")
    in_key = SigningKeyConfig(kid="in1", alg="hmac-sha256", secret_env="W_IN")
    wcfg = WorkerConfig(
        worker_id="fast",
        base_url="http://127.0.0.1:9999",
        allowed_tenants=["acme"],
        outbound_signing_keys=[out_key],
        inbound_callback_keys=[in_key],
    )
    cfg = GatewayConfig(workers=[wcfg])
    db = GatewayDatabase(tmp_path / "gateway.db")
    auth = AuthService(db, AuthConfig())
    tier0 = Tier0ProjectionAdapter(db)
    tasks = TaskService(db=db, cfg=cfg, tier0_adapter=tier0)

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        # Simulate callback completion shortly after dispatch.
        tasks.apply_http_worker_callback(
            worker_id="fast",
            callback_obj={
                "callback_id": f"cb_{body['task_id']}",
                "tenant_id": "acme",
                "task_id": body["task_id"],
                "attempt_id": body["attempt_id"],
                "cancel_generation": 0,
                "sequence": 1,
                "state": "completed",
                "summary": "Fast worker finished!",
            },
        )
        return httpx.Response(202, json={"adapter_task_ref": body["task_id"]})

    tasks.register_adapter(
        HttpWorkerAdapter(
            worker_cfg=wcfg,
            db=db,
            secrets_map={},
            public_callback_base_url="http://127.0.0.1:8787",
            allow_loopback_http=True,
            transport_override=httpx.MockTransport(handler),
        )
    )
    app = create_app(cfg=cfg, db=db, auth=auth, tasks=tasks)
    transport = httpx.ASGITransport(app=app)
    try:
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as ac:
            ticket = auth.create_pairing_ticket(
                tenant_id="acme",
                device_name="chat",
                scopes=["tier0:read", "tier1:submit"],
            )
            redeem = await ac.post(
                "/v1/pair/redeem",
                json={
                    "pair_id": ticket.pair_id,
                    "bootstrap_secret": ticket.bootstrap_secret,
                    "device_id": "chat-1",
                },
            )
            tok = redeem.json()["access_token"]
            resp = await ac.post(
                "/v1/tasks",
                headers={"Authorization": f"Bearer {tok}", "Prefer": "wait=5"},
                json={"task_kind": "analysis", "prompt": "Quick check"},
            )
            assert resp.status_code == 200
            assert resp.headers.get("Preference-Applied") == "wait=5"
            assert resp.json()["state"] == "completed"
            await asyncio.sleep(0)
    finally:
        db.close()
