from __future__ import annotations

import hashlib
import json
import re
import sqlite3
from io import BytesIO
from pathlib import Path
from urllib.parse import urlsplit
from zipfile import ZipFile

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from werkzeug.security import generate_password_hash

import app as app_module
from app import create_app


def _write_key_pair(tmp_path: Path):
    private_key = Ed25519PrivateKey.generate()
    public_key = private_key.public_key()
    private_path = tmp_path / "ed25519-private.pem"
    public_path = tmp_path / "ed25519-public.pem"
    private_path.write_bytes(private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ))
    public_path.write_bytes(public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ))
    return private_path, public_path


def _csrf(client) -> str:
    response = client.get("/login")
    assert response.status_code == 200
    match = re.search(rb'name="csrf_token" value="([^"]+)"', response.data)
    assert match
    return match.group(1).decode("utf-8")


def _login_and_create_token(client) -> None:
    response = client.post(
        "/login",
        data={"password": "Correct-Horse-Battery-27!", "csrf_token": _csrf(client)},
    )
    assert response.status_code == 302

    page = client.get("/tokens")
    match = re.search(rb'name="csrf_token" value="([^"]+)"', page.data)
    assert match
    created = client.post(
        "/tokens",
        data={
            "csrf_token": match.group(1).decode("utf-8"),
            "name": "OTS integration test",
            "token_type": "url",
        },
    )
    assert created.status_code == 303
    destination = client.get(created.headers["Location"])
    token_match = re.search(rb'id="created-token-url"[^>]*value="([^"]+)"', destination.data)
    assert token_match
    token_url = token_match.group(1).decode("utf-8")
    assert client.get(urlsplit(token_url).path).status_code == 204


def _csrf_from_session(client) -> str:
    with client.session_transaction() as session:
        return session["csrf_token"]


@pytest.fixture()
def app(tmp_path):
    private_path, public_path = _write_key_pair(tmp_path)
    test_app = create_app({
        "TESTING": True,
        "SECRET_KEY": "test-only-secret-key-that-is-at-least-32-bytes-long",
        "ADMIN_PASSWORD_HASH": generate_password_hash("Correct-Horse-Battery-27!"),
        "SESSION_COOKIE_SECURE": False,
        "DATABASE": str(tmp_path / "traptrace-ots.sqlite3"),
        "TRUSTED_HOSTS": ["localhost", "127.0.0.1"],
        "ED25519_PRIVATE_KEY_PATH": str(private_path),
        "ED25519_PUBLIC_KEY_PATH": str(public_path),
        "ED25519_KEY_ID": "ots-app-test-v2",
        "OTS_DATA_DIR": str(tmp_path / "ots-artifacts"),
        "OTS_COMMAND": "ots",
        "OTS_TIMEOUT_SECONDS": 5,
    })
    yield test_app


@pytest.fixture()
def client(app):
    return app.test_client()


def _fake_stamp(checkpoint_path: Path, **kwargs):
    proof_path = Path(str(checkpoint_path) + ".ots")
    proof_path.write_bytes(b"fake-open-timestamps-proof")
    return {
        "proof_path": proof_path,
        "status": "PENDING",
        "detail": "mock calendar submission succeeded",
        "returncode": 0,
        "proof_size": proof_path.stat().st_size,
    }


def _stamp_once(client, monkeypatch):
    calls = []

    def fake(checkpoint_path, **kwargs):
        calls.append(Path(checkpoint_path))
        return _fake_stamp(Path(checkpoint_path), **kwargs)

    monkeypatch.setattr(app_module, "stamp_checkpoint_file", fake)
    response = client.post(
        "/integrity/1/ots/stamp",
        data={"csrf_token": _csrf_from_session(client)},
    )
    assert response.status_code == 303
    return calls


def test_ots_stamp_route_persists_exact_signed_checkpoint_and_pending_proof(client, app, monkeypatch):
    _login_and_create_token(client)
    calls = _stamp_once(client, monkeypatch)
    assert len(calls) == 1

    db = sqlite3.connect(app.config["DATABASE"])
    db.row_factory = sqlite3.Row
    row = db.execute("SELECT * FROM ots_anchors").fetchone()
    db.close()
    assert row is not None
    assert row["status"] == "PENDING"

    checkpoint_path = Path(app.config["OTS_DATA_DIR"]) / row["checkpoint_filename"]
    proof_path = Path(app.config["OTS_DATA_DIR"]) / row["proof_filename"]
    checkpoint_bytes = checkpoint_path.read_bytes()
    checkpoint = json.loads(checkpoint_bytes)
    assert checkpoint["checkpoint_version"] == 2
    assert checkpoint["token_id"] == 1
    assert hashlib.sha256(checkpoint_bytes).hexdigest() == row["checkpoint_sha256"]
    assert hashlib.sha256(proof_path.read_bytes()).hexdigest() == row["proof_sha256"]
    assert proof_path.read_bytes() == b"fake-open-timestamps-proof"


def test_ots_stamp_is_idempotent_for_same_token_sequence_and_head(client, app, monkeypatch):
    _login_and_create_token(client)
    calls = _stamp_once(client, monkeypatch)
    second = client.post(
        "/integrity/1/ots/stamp",
        data={"csrf_token": _csrf_from_session(client)},
    )
    assert second.status_code == 303
    assert len(calls) == 1
    with app.app_context():
        db = app_module.get_db()
        assert db.execute("SELECT COUNT(*) FROM ots_anchors").fetchone()[0] == 1


def test_ots_stamp_requires_csrf(client):
    _login_and_create_token(client)
    response = client.post("/integrity/1/ots/stamp", data={})
    assert response.status_code == 400


def test_ots_upgrade_updates_status_without_claiming_full_verification(client, app, monkeypatch):
    _login_and_create_token(client)
    _stamp_once(client, monkeypatch)
    captured = {}

    def fake_upgrade(proof_path, **kwargs):
        captured["path"] = Path(proof_path)
        return {
            "proof_path": Path(proof_path),
            "status": "BITCOIN_ATTESTATION_PRESENT",
            "detail": "Success! Timestamp complete",
            "returncode": 0,
            "changed": True,
            "proof_size": 100,
        }

    monkeypatch.setattr(app_module, "upgrade_timestamp_file", fake_upgrade)
    response = client.post(
        "/integrity/1/ots/1/upgrade",
        data={"csrf_token": _csrf_from_session(client)},
    )
    assert response.status_code == 303
    assert captured["path"].is_file()
    with app.app_context():
        db = app_module.get_db()
        row = db.execute("SELECT status, detail FROM ots_anchors WHERE id = 1").fetchone()
        assert row["status"] == "BITCOIN_ATTESTATION_PRESENT"
        assert "Timestamp complete" in row["detail"]


def test_ots_upgrade_keeps_pending_when_no_bitcoin_attestation(client, app, monkeypatch):
    _login_and_create_token(client)
    _stamp_once(client, monkeypatch)

    monkeypatch.setattr(
        app_module,
        "upgrade_timestamp_file",
        lambda proof_path, **kwargs: {
            "proof_path": Path(proof_path),
            "status": "PENDING",
            "detail": "No Bitcoin attestation available yet",
            "returncode": 1,
            "changed": False,
            "proof_size": 20,
        },
    )
    response = client.post(
        "/integrity/1/ots/1/upgrade",
        data={"csrf_token": _csrf_from_session(client)},
    )
    assert response.status_code == 303
    with app.app_context():
        row = app_module.get_db().execute(
            "SELECT status FROM ots_anchors WHERE id = 1"
        ).fetchone()
        assert row["status"] == "PENDING"


def test_ots_download_routes_return_saved_checkpoint_and_proof(client, app, monkeypatch):
    _login_and_create_token(client)
    _stamp_once(client, monkeypatch)
    checkpoint = client.get("/integrity/1/ots/1/checkpoint.json")
    proof = client.get("/integrity/1/ots/1/proof.ots")
    assert checkpoint.status_code == 200
    assert json.loads(checkpoint.data)["checkpoint_version"] == 2
    assert proof.status_code == 200
    assert proof.data == b"fake-open-timestamps-proof"


def test_evidence_bundle_contains_exact_ots_anchor_artifacts(client, monkeypatch):
    _login_and_create_token(client)
    _stamp_once(client, monkeypatch)
    response = client.get("/integrity/1/evidence-bundle.zip")
    assert response.status_code == 200
    with ZipFile(BytesIO(response.data)) as archive:
        names = set(archive.namelist())
        assert "ots-checkpoint.json" in names
        assert "ots-checkpoint.json.ots" in names
        assert "ots-anchor.json" in names
        checkpoint = json.loads(archive.read("ots-checkpoint.json"))
        metadata = json.loads(archive.read("ots-anchor.json"))
        assert checkpoint["checkpoint_version"] == 2
        assert metadata["status"] == "PENDING"
        assert "recorded_at_utc" in metadata
        assert "anchored_at_utc" not in metadata
        assert "submitted_at_utc" not in metadata
        proof_bytes = archive.read("ots-checkpoint.json.ots")
        assert hashlib.sha256(proof_bytes).hexdigest() == metadata["proof_sha256"]
        assert proof_bytes == b"fake-open-timestamps-proof"
        custody = archive.read("CHAIN_OF_CUSTODY.txt").decode("utf-8")
        assert "OpenTimestamps timestamps the exact checkpoint snapshot" in custody
        assert "not that validation" in custody
        assert "private" not in " ".join(names).casefold()


def test_modified_ots_proof_is_rejected_by_download_and_bundle(client, app, monkeypatch):
    _login_and_create_token(client)
    _stamp_once(client, monkeypatch)
    with app.app_context():
        db = app_module.get_db()
        row = db.execute("SELECT proof_filename FROM ots_anchors WHERE id = 1").fetchone()
    proof_path = Path(app.config["OTS_DATA_DIR"]) / row["proof_filename"]
    proof_path.write_bytes(b"tampered-proof")

    download = client.get("/integrity/1/ots/1/proof.ots")
    bundle = client.get("/integrity/1/evidence-bundle.zip")
    assert download.status_code == 409
    assert bundle.status_code == 409
