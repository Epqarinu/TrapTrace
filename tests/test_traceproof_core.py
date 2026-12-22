from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

from traceproof import (
    GENESIS_HASH,
    calculate_event_hash,
    create_checkpoint,
    create_report,
    verify_checkpoint,
    verify_report,
)

KEY = bytes.fromhex("35" * 32)


def _sample_event(sequence: int, previous_hash: str) -> dict:
    event = {
        "event_id": sequence,
        "token_id": 11,
        "sequence_number": sequence,
        "occurred_at": f"2026-12-22T00:00:0{sequence}.000Z",
        "ip_address": "192.0.2.0",
        "user_agent": "Mozilla/5.0",
        "referer": "",
        "http_method": "GET",
        "noise_classification": "Browser",
        "noise_reason": "Browser-like request indicators.",
        "noise_confidence": 80,
        "noise_indicators": ["Accept-Language present"],
        "previous_hash": previous_hash,
    }
    event["event_hash"] = calculate_event_hash(event)
    return event


def _sample_report() -> dict:
    first = _sample_event(1, GENESIS_HASH)
    second = _sample_event(2, first["event_hash"])
    return create_report(
        token={"id": 11, "name": "Core test", "token_type": "url", "created_at": "2026-12-22T00:00:00Z"},
        events=[first, second],
        legacy_unsealed_count=0,
        generated_at_utc="2026-12-22T00:05:00Z",
        key_id="core-test-v1",
        key=KEY,
    )


def test_report_is_valid_and_chain_fields_are_consistent():
    report = _sample_report()
    assert verify_report(report, KEY) == []
    assert report["chain"]["event_count"] == 2
    assert report["chain"]["last_sequence"] == 2


def test_tampering_with_event_data_is_detected():
    report = _sample_report()
    report["events"][0]["user_agent"] = "modified"
    errors = verify_report(report, KEY)
    assert any("HMAC verification failed" in error for error in errors)
    assert any("event_hash" in error for error in errors)


def test_wrong_hmac_key_is_rejected():
    report = _sample_report()
    errors = verify_report(report, bytes.fromhex("44" * 32))
    assert any("HMAC verification failed" in error for error in errors)


def test_external_checkpoint_matches_and_detects_rollback():
    report = _sample_report()
    checkpoint = create_checkpoint(
        token_id=11,
        sequence=1,
        head_hash=report["events"][0]["event_hash"],
        created_at_utc="2026-12-22T00:04:00Z",
        key_id="core-test-v1",
        key=KEY,
    )
    assert verify_checkpoint(checkpoint, KEY) == []
    assert verify_report(report, KEY, checkpoint) == []

    later_checkpoint = create_checkpoint(
        token_id=11,
        sequence=3,
        head_hash="f" * 64,
        created_at_utc="2026-12-22T00:06:00Z",
        key_id="core-test-v1",
        key=KEY,
    )
    errors = verify_report(report, KEY, later_checkpoint)
    assert any("predates the external checkpoint" in error for error in errors)


def test_offline_cli_returns_valid_for_signed_report(tmp_path):
    report = _sample_report()
    report_file = tmp_path / "report.json"
    key_file = tmp_path / "report.key"
    report_file.write_text(json.dumps(report), encoding="utf-8")
    key_file.write_text(("35" * 32), encoding="utf-8")

    script = Path(__file__).resolve().parents[1] / "verify.py"
    result = subprocess.run(
        [sys.executable, str(script), str(report_file), "--key-file", str(key_file)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert result.stdout.startswith("VALID")


def test_offline_cli_catches_type_error_from_nonstandard_signature_data(tmp_path, monkeypatch, capsys):
    import verify as verify_cli

    report_file = tmp_path / "malformed-report.json"
    key_file = tmp_path / "report.key"
    report_file.write_text("{}", encoding="utf-8")
    key_file.write_text("35" * 32, encoding="utf-8")

    def raise_type_error(*_args, **_kwargs):
        raise TypeError("non-standard signature representation")

    monkeypatch.setattr(verify_cli, "verify_report", raise_type_error)
    result = verify_cli.main([str(report_file), "--key-file", str(key_file)])
    output = capsys.readouterr().out

    assert result == 1
    assert output.startswith("INVALID\n")
    assert "non-standard signature representation" in output
