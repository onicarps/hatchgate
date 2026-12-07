"""Security tests for HttpWorkerAdapter signatures, replay nonces, and unsafe dev lockout."""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
)
from starlette.testclient import TestClient

from hatchgate.adapters.http_worker import HttpWorkerAdapter, sign_worker_headers
from hatchgate.adapters.projection_tier0 import Tier0ProjectionAdapter
from hatchgate.api.app import create_app
from hatchgate.config.models import AuthConfig, GatewayConfig, SigningKeyConfig, WorkerConfig
from hatchgate.core.task_service import TaskService
from hatchgate.security.auth import AuthService
from hatchgate.storage.db import GatewayDatabase


def _generate_ed25519_pair() -> tuple[str, str]:
    priv = Ed25519PrivateKey.generate()
    priv_pem = priv.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()).decode("utf-8")
    pub_pem = (
        priv.public_key()
        .public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)
        .decode("utf-8")
    )
    return priv_pem, pub_pem


def test_http_worker_ed25519_replay_skew_alg_mismatch_and_idempotency(
    tmp_path: Path, monkeypatch: Any
) -> None:
    priv_pem, pub_pem = _generate_ed25519_pair()
    monkeypatch.setenv("TEST_IN_PRIV", priv_pem)
    monkeypatch.setenv("TEST_OUT_SECRET", "out-secret-1234567890")

    in_key = SigningKeyConfig(
        kid="in-ed1", alg="ed25519", public_key_pem=pub_pem, private_key_env="TEST_IN_PRIV"
    )
    out_key = SigningKeyConfig(kid="out-h1", alg="hmac-sha256", secret_env="TEST_OUT_SECRET")
    wcfg = WorkerConfig(
        worker_id="w1",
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
    adapter = HttpWorkerAdapter(
        worker_cfg=wcfg,
        db=db,
        secrets_map={},
        public_callback_base_url="http://127.0.0.1:8787",
        allow_loopback_http=True,
    )
    tasks.register_adapter(adapter)
    client = TestClient(create_app(cfg=cfg, db=db, auth=auth, tasks=tasks))

    try:
        cb_body = json.dumps(
            {
                "schema_version": "1",
                "callback_id": "cb_1",
                "tenant_id": "acme",
                "task_id": "tsk_missing",
                "attempt_id": "att_1",
                "cancel_generation": 0,
                "sequence": 1,
                "state": "working",
                "summary": "working",
                "artifacts": [],
                "error": None,
            }
        ).encode("utf-8")
        path = "/v1/adapters/http-worker/w1/callbacks"
        headers = sign_worker_headers(
            key_cfg=in_key,
            secrets_map={},
            method="POST",
            path_and_query=path,
            body_bytes=cb_body,
            nonce="nonce-unique-000001",
        )

        # Valid signed callback succeeds.
        r1 = client.post(path, content=cb_body, headers=headers)
        assert r1.status_code == 200

        # Reusing exact nonce fails closed.
        r_replay = client.post(path, content=cb_body, headers=headers)
        assert r_replay.status_code == 401
        assert r_replay.json()["error"]["code"] == "signature_nonce_replayed"

        # Fresh nonce with same callback_id + same digest returns duplicate=True.
        headers2 = sign_worker_headers(
            key_cfg=in_key,
            secrets_map={},
            method="POST",
            path_and_query=path,
            body_bytes=cb_body,
            nonce="nonce-unique-000002",
        )
        r_dup = client.post(path, content=cb_body, headers=headers2)
        assert r_dup.status_code == 200
        assert r_dup.json()["duplicate"] is True

        # Same callback_id with different digest returns 409.
        diff_body = cb_body.replace(b'"working"', b'"completed"')
        headers3 = sign_worker_headers(
            key_cfg=in_key,
            secrets_map={},
            method="POST",
            path_and_query=path,
            body_bytes=diff_body,
            nonce="nonce-unique-000003",
        )
        r_mismatch = client.post(path, content=diff_body, headers=headers3)
        assert r_mismatch.status_code == 409

        # Algorithm downgrade/mismatch rejected.
        bad_alg = dict(headers3)
        bad_alg["X-SGW-Signature-Alg"] = "hmac-sha256"
        bad_alg["X-SGW-Nonce"] = "nonce-unique-000004"
        r_alg = client.post(path, content=diff_body, headers=bad_alg)
        assert r_alg.status_code == 401
        assert r_alg.json()["error"]["code"] == "signature_algorithm_mismatch"

        # Expired timestamp rejected.
        old_headers = sign_worker_headers(
            key_cfg=in_key,
            secrets_map={},
            method="POST",
            path_and_query=path,
            body_bytes=cb_body,
            timestamp=int(time.time()) - 305,
            nonce="nonce-unique-000005",
        )
        r_old = client.post(path, content=cb_body, headers=old_headers)
        assert r_old.status_code == 401
        assert r_old.json()["error"]["code"] == "signature_timestamp_expired"
    finally:
        db.close()


def test_unsafe_dev_no_sandbox_rejects_proxy_headers_and_remote_host(tmp_path: Path) -> None:
    cfg = GatewayConfig()
    db = GatewayDatabase(tmp_path / "gateway.db")
    auth = AuthService(db, AuthConfig())
    tier0 = Tier0ProjectionAdapter(db)
    tasks = TaskService(db=db, cfg=cfg, tier0_adapter=tier0)
    app = create_app(cfg=cfg, db=db, auth=auth, tasks=tasks, unsafe_dev_no_sandbox=True)
    client = TestClient(app)

    try:
        ok = client.get("/healthz")
        assert ok.status_code == 200
        assert ok.json()["sandbox_bypassed"] is True

        for proxy_hdr in ["X-Forwarded-For", "Forwarded", "CF-Connecting-IP"]:
            r = client.get("/healthz", headers={proxy_hdr: "1.2.3.4"})
            assert r.status_code == 403
            assert r.json()["error"]["code"] == "unsafe_dev_proxy_forbidden"

        r_host = client.get("/healthz", headers={"Host": "evil.example.com"})
        assert r_host.status_code == 403
        assert r_host.json()["error"]["code"] == "unsafe_dev_host_forbidden"

        r_origin = client.get("/healthz", headers={"Origin": "https://evil.example.com"})
        assert r_origin.status_code == 403
        assert r_origin.json()["error"]["code"] == "unsafe_dev_origin_forbidden"
    finally:
        db.close()
