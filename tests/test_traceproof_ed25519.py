from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from traceproof import (
    GENESIS_HASH,
    REPORT_VERSION_ED25519,
    calculate_event_hash,
    create_report,
    create_report_v2,
    ed25519_public_key_fingerprint,
    ed25519_public_key_pem,
    verify_report,
)


@pytest.fixture()
def key_pair():
    private_key = Ed25519PrivateKey.generate()
    public_key = private_key.public_key()
    return private_key, public_key


def make_event(sequence: int = 1, previous_hash: str = GENESIS_HASH) -> dict:
    event = {
        "event_id": sequence,
        "token_id": 41,
        "sequence_number": sequence,
        "occurred_at": "2026-12-22T12:00:00.000Z",
        "ip_address": "192.0.2.0",
        "user_agent": "Mozilla/5.0",
        "referer": "",
        "http_method": "GET",
        "noise_classification": "Browser",
        "noise_reason": "Browser-like request indicators.",
        "noise_confidence": 75,
        "noise_indicators": ["Accept header"],
        "previous_hash": previous_hash,
    }
    event["event_hash"] = calculate_event_hash(event)
    return event


def make_v2_report(private_key: Ed25519PrivateKey) -> dict:
    event = make_event()
    return create_report_v2(
        token={
            "id": 41,
            "name": "Ed25519 Test",
            "token_type": "url",
            "created_at": "2026-12-22T11:59:00Z",
        },
        events=[event],
        legacy_unsealed_count=0,
        generated_at_utc="2026-12-22T12:01:00Z",
        key_id="test-ed25519-2026",
        private_key=private_key,
    )


def test_v2_report_and_checkpoint_are_ed25519_signed(key_pair):
    private_key, public_key = key_pair
    report = make_v2_report(private_key)

    assert report["report_version"] == REPORT_VERSION_ED25519
    assert report["signature"]["algorithm"] == "Ed25519"
    assert report["signature"]["key_id"] == "test-ed25519-2026"
    assert report["signature"]["public_key_fingerprint"] == ed25519_public_key_fingerprint(public_key)
    assert report["checkpoint"]["checkpoint_version"] == 2
    assert report["checkpoint"]["signature"]["algorithm"] == "Ed25519"
    assert verify_report(report, public_key=public_key) == []


def test_v2_tampering_is_detected(key_pair):
    private_key, public_key = key_pair
    report = make_v2_report(private_key)
    report["events"][0]["user_agent"] = "tampered-agent"

    errors = verify_report(report, public_key=public_key)
    assert any("Report Ed25519 signature verification failed" in item for item in errors)
    assert any("event_hash" in item for item in errors)


def test_v2_wrong_public_key_is_rejected(key_pair):
    private_key, _public_key = key_pair
    other_key = Ed25519PrivateKey.generate().public_key()
    report = make_v2_report(private_key)

    errors = verify_report(report, public_key=other_key)
    assert any("fingerprint does not match" in item for item in errors)
    assert any("signature verification failed" in item for item in errors)


def test_v2_external_checkpoint_matches_and_detects_rollback(key_pair):
    private_key, public_key = key_pair
    report = make_v2_report(private_key)
    checkpoint = report["checkpoint"]
    assert verify_report(report, external_checkpoint=checkpoint, public_key=public_key) == []

    later_report = create_report_v2(
        token={"id": 41, "name": "Ed25519 Test", "token_type": "url", "created_at": "2026-12-22T11:59:00Z"},
        events=[make_event()],
        legacy_unsealed_count=0,
        generated_at_utc="2026-12-22T12:02:00Z",
        key_id="test-ed25519-2026",
        private_key=private_key,
    )
    later_checkpoint = dict(later_report["checkpoint"])
    later_checkpoint["sequence"] = 2
    # Re-sign an intentionally ahead checkpoint with the same private key.
    from traceproof import create_checkpoint_v2
    later_checkpoint = create_checkpoint_v2(
        token_id=41,
        sequence=2,
        head_hash="f" * 64,
        created_at_utc="2026-12-22T12:02:00Z",
        key_id="test-ed25519-2026",
        private_key=private_key,
    )
    errors = verify_report(report, external_checkpoint=later_checkpoint, public_key=public_key)
    assert any("predates the external checkpoint" in item for item in errors)


def test_key_rotation_verifier_accepts_matching_public_key_from_map(key_pair):
    private_key, public_key = key_pair
    report = make_v2_report(private_key)
    fingerprint = ed25519_public_key_fingerprint(public_key)
    assert verify_report(report, public_key={fingerprint: public_key}) == []


def test_v1_hmac_report_remains_verifiable(key_pair):
    del key_pair
    hmac_key = bytes.fromhex("6a" * 32)
    report = create_report(
        token={"id": 41, "name": "Legacy", "token_type": "url", "created_at": "2026-12-22T11:59:00Z"},
        events=[make_event()],
        legacy_unsealed_count=0,
        generated_at_utc="2026-12-22T12:01:00Z",
        key_id="legacy-v1",
        key=hmac_key,
    )
    assert report["report_version"] == 1
    assert report["signature"]["algorithm"] == "HMAC-SHA256"
    assert verify_report(report, hmac_key) == []


def test_v2_cli_verifies_with_external_public_pem(key_pair, tmp_path):
    private_key, public_key = key_pair
    report = make_v2_report(private_key)
    report_path = tmp_path / "report-v2.json"
    public_path = tmp_path / "trusted-public.pem"
    report_path.write_text(json.dumps(report), encoding="utf-8")
    public_path.write_bytes(ed25519_public_key_pem(public_key))

    script = Path(__file__).resolve().parents[1] / "verify.py"
    result = subprocess.run(
        [sys.executable, str(script), str(report_path), "--public-key", str(public_path)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert result.stdout.startswith("VALID")
    assert "Report version: 2" in result.stdout
    assert "Signature algorithm: Ed25519" in result.stdout


def test_v2_cli_rejects_missing_public_key(key_pair, tmp_path):
    private_key, _public_key = key_pair
    report_path = tmp_path / "report-v2.json"
    report_path.write_text(json.dumps(make_v2_report(private_key)), encoding="utf-8")
    script = Path(__file__).resolve().parents[1] / "verify.py"
    result = subprocess.run(
        [sys.executable, str(script), str(report_path)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 1
    assert result.stdout.startswith("INVALID")
    assert "requires at least one --public-key" in result.stdout


def test_v2_report_accepts_trusted_older_key_checkpoint_after_rotation():
    old_private = Ed25519PrivateKey.generate()
    new_private = Ed25519PrivateKey.generate()
    event = make_event()
    previous_checkpoint = __import__("traceproof").create_checkpoint_v2(
        token_id=41,
        sequence=1,
        head_hash=event["event_hash"],
        created_at_utc="2026-12-22T12:00:30Z",
        key_id="old-signing-key",
        private_key=old_private,
    )
    current_report = create_report_v2(
        token={"id": 41, "name": "Rotated", "token_type": "url", "created_at": "2026-12-22T11:59:00Z"},
        events=[event],
        legacy_unsealed_count=0,
        generated_at_utc="2026-12-22T12:02:00Z",
        key_id="new-signing-key",
        private_key=new_private,
    )
    trusted_keys = {
        ed25519_public_key_fingerprint(old_private.public_key()): old_private.public_key(),
        ed25519_public_key_fingerprint(new_private.public_key()): new_private.public_key(),
    }
    assert verify_report(
        current_report,
        external_checkpoint=previous_checkpoint,
        public_key=trusted_keys,
    ) == []


def test_legacy_v1_verification_still_works_without_cryptography_import(monkeypatch):
    import traceproof as module

    monkeypatch.setattr(module, "serialization", None)
    monkeypatch.setattr(module, "Ed25519PrivateKey", None)
    monkeypatch.setattr(module, "Ed25519PublicKey", None)
    monkeypatch.setattr(module, "InvalidSignature", None)
    key = bytes.fromhex("27" * 32)
    legacy = create_report(
        token={"id": 41, "name": "Legacy no crypto", "token_type": "url", "created_at": "2026-12-22T11:59:00Z"},
        events=[make_event()],
        legacy_unsealed_count=0,
        generated_at_utc="2026-12-22T12:01:00Z",
        key_id="legacy-v1",
        key=key,
    )
    assert module.verify_report(legacy, key) == []
