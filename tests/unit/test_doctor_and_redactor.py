"""Unit tests for hatchgate doctor fail-closed isolation and redaction."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from hatchgate.cli.doctor import run_doctor
from hatchgate.config.models import GatewayConfig
from hatchgate.security.redactor import redact_text, redact_value


def test_doctor_refuses_non_loopback_without_tls_and_refuses_live_agentbus_overlap(
    tmp_path: Path, monkeypatch: Any
) -> None:
    cfg = GatewayConfig()
    cfg.bind.host = "0.0.0.0"
    report = run_doctor(cfg, base_dir=tmp_path, strict=False, allow_root=True)
    assert report.ok is False
    failed_names = {c.name for c in report.checks if not c.ok}
    assert "bind_posture" in failed_names

    # Live .agentbus/events.db overlap must fail closed.
    cfg_local = GatewayConfig()
    (tmp_path / ".agentbus").mkdir()
    (tmp_path / ".agentbus" / "events.db").write_bytes(b"sqlite")
    rep_overlap = run_doctor(cfg_local, base_dir=tmp_path, strict=False, allow_root=True)
    assert rep_overlap.ok is False
    assert "workspace_isolation" in {c.name for c in rep_overlap.checks if not c.ok}

    # AGENTBUS_BROKER_SOCKET with --unsafe-dev-no-sandbox must fail closed.
    clean_dir = tmp_path / "clean"
    clean_dir.mkdir()
    monkeypatch.setenv("AGENTBUS_BROKER_SOCKET", "/tmp/broker.sock")
    rep_unsafe = run_doctor(
        cfg_local,
        base_dir=clean_dir,
        strict=False,
        unsafe_dev_no_sandbox=True,
        allow_root=True,
    )
    assert rep_unsafe.ok is False
    assert "unsafe_dev_lockout" in {c.name for c in rep_unsafe.checks if not c.ok}


def test_redactor_scrubs_paths_and_tokens() -> None:
    txt = redact_text("Checked /home/oni/secret/file.py and sgw_tok_pep_1234_abcdef123456")
    assert "/home/oni" not in txt
    assert "sgw_tok_" not in txt

    val = redact_value({"refresh_token": "abc", "nested": {"summary": "C:\\Users\\oni\\x.txt"}})
    assert val["refresh_token"] == "<redacted>"
    assert "C:\\Users" not in val["nested"]["summary"]
