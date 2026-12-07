"""Security tests for single-transaction pairing, 5-attempt burn, PKCE, and refresh reuse."""

from __future__ import annotations

import hashlib
from pathlib import Path

from starlette.testclient import TestClient

from hatchgate.adapters.projection_tier0 import Tier0ProjectionAdapter
from hatchgate.api.app import create_app
from hatchgate.config.models import AuthConfig, GatewayConfig
from hatchgate.core.models import Tier
from hatchgate.core.task_service import TaskService
from hatchgate.security.auth import AuthService
from hatchgate.security.crypto import b64url_encode
from hatchgate.storage.db import GatewayDatabase


def _make_app(tmp_path: Path) -> tuple[TestClient, AuthService, GatewayDatabase]:
    cfg = GatewayConfig()
    db = GatewayDatabase(tmp_path / "gateway.db")
    auth = AuthService(db, AuthConfig())
    tier0 = Tier0ProjectionAdapter(db)
    tasks = TaskService(db=db, cfg=cfg, tier0_adapter=tier0)
    app = create_app(cfg=cfg, db=db, auth=auth, tasks=tasks)
    return TestClient(app), auth, db


def test_pairing_indistinguishable_401_across_all_invalid_and_missing_inputs(
    tmp_path: Path,
) -> None:
    client, auth, db = _make_app(tmp_path)
    try:
        verifier = "v" * 48
        challenge = b64url_encode(hashlib.sha256(verifier.encode("ascii")).digest())
        ticket = auth.create_pairing_ticket(
            tenant_id="acme",
            device_name="phone",
            scopes=["tier0:read", "tier1:submit"],
            require_code=True,
            pkce_code_challenge=challenge,
        )

        # Missing pair_id, malformed pair_id, unknown pair_id, missing secret, bad code, bad PKCE
        # MUST all return the exact same HTTP 401 body without leaking existence.
        bad_payloads = [
            {},
            {"pair_id": 123, "bootstrap_secret": "x"},
            {"pair_id": "not-a-pair-id", "bootstrap_secret": "x", "device_id": "d1"},
            {"pair_id": "pair_" + ("0" * 32), "bootstrap_secret": "x", "device_id": "d1"},
            {"pair_id": ticket.pair_id, "device_id": "d1"},
            {
                "pair_id": ticket.pair_id,
                "bootstrap_secret": "wrong-secret",
                "confirmation_code": ticket.confirmation_code,
                "code_verifier": verifier,
                "device_id": "d1",
            },
            {
                "pair_id": ticket.pair_id,
                "bootstrap_secret": ticket.bootstrap_secret,
                "confirmation_code": "999999" if ticket.confirmation_code != "999999" else "000000",
                "code_verifier": verifier,
                "device_id": "d1",
            },
            {
                "pair_id": ticket.pair_id,
                "bootstrap_secret": ticket.bootstrap_secret,
                "confirmation_code": ticket.confirmation_code,
                "code_verifier": "z" * 48,
                "device_id": "d1",
            },
        ]

        expected_body = {
            "error": {
                "code": "invalid_or_expired_pairing_ticket",
                "message": "Pairing ticket is invalid, expired, or exhausted",
            }
        }
        for payload in bad_payloads:
            resp = client.post("/v1/pair/redeem", json=payload)
            assert resp.status_code == 401
            assert resp.json() == expected_body

        # After 5 failed attempts on ticket (indices 4..7 were 4 attempts; do 1 more missing code),
        # ticket MUST be burned and reject even valid credentials.
        resp5 = client.post(
            "/v1/pair/redeem",
            json={"pair_id": ticket.pair_id, "bootstrap_secret": ticket.bootstrap_secret},
        )
        assert resp5.status_code == 401
        assert resp5.json() == expected_body

        resp_after_burn = client.post(
            "/v1/pair/redeem",
            json={
                "pair_id": ticket.pair_id,
                "bootstrap_secret": ticket.bootstrap_secret,
                "confirmation_code": ticket.confirmation_code,
                "code_verifier": verifier,
                "device_id": "phone-1",
            },
        )
        assert resp_after_burn.status_code == 401
        assert resp_after_burn.json() == expected_body
    finally:
        db.close()


def test_pairing_success_device_validation_and_refresh_reuse_revocation(tmp_path: Path) -> None:
    client, auth, db = _make_app(tmp_path)
    try:
        ticket = auth.create_pairing_ticket(
            tenant_id="acme",
            device_name="instinct",
            scopes=["tier0:read", "tier1:submit"],
            max_tier=Tier.TIER1,
            provider="instinct_ai",
            external_id="oni-imessage",
        )

        # Invalid device_id after valid proofs returns 400 without redeeming or burning.
        bad_dev = client.post(
            "/v1/pair/redeem",
            json={
                "pair_id": ticket.pair_id,
                "bootstrap_secret": ticket.bootstrap_secret,
                "device_id": "",
            },
        )
        assert bad_dev.status_code == 400
        assert bad_dev.json()["error"]["code"] == "invalid_device_metadata"

        # Valid redeem succeeds once.
        ok = client.post(
            "/v1/pair/redeem",
            json={
                "pair_id": ticket.pair_id,
                "bootstrap_secret": ticket.bootstrap_secret,
                "device_id": "instinct-1",
            },
        )
        assert ok.status_code == 200
        creds = ok.json()
        assert creds["tenant_id"] == "acme"

        # Replay of redeemed ticket returns indistinguishable 401.
        replay_ticket = client.post(
            "/v1/pair/redeem",
            json={
                "pair_id": ticket.pair_id,
                "bootstrap_secret": ticket.bootstrap_secret,
                "device_id": "instinct-1",
            },
        )
        assert replay_ticket.status_code == 401

        # Pepper rotation preserves verification of existing token.
        new_kid = auth.rotate_pepper()
        assert new_kid.startswith("pep_")

        # Access token works; omitted token fails closed (no disk fallback).
        assert client.get("/v1/tasks").status_code == 401
        assert (
            client.get(
                "/v1/tasks", headers={"Authorization": f"Bearer {creds['access_token']}"}
            ).status_code
            == 200
        )

        # Refresh once succeeds and issues new pair.
        ref1 = client.post("/v1/auth/refresh", json={"refresh_token": creds["refresh_token"]})
        assert ref1.status_code == 200
        creds2 = ref1.json()
        assert creds2["access_token"] != creds["access_token"]

        # Replaying the old refresh token triggers immediate family revocation.
        reuse = client.post("/v1/auth/refresh", json={"refresh_token": creds["refresh_token"]})
        assert reuse.status_code == 401
        assert reuse.json()["error"]["code"] == "refresh_token_reuse_detected"

        # Both old and rotated access tokens are now revoked synchronously.
        assert (
            client.get(
                "/v1/tasks", headers={"Authorization": f"Bearer {creds2['access_token']}"}
            ).status_code
            == 401
        )
    finally:
        db.close()
