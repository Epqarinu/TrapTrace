from __future__ import annotations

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

from app import create_app
from traceproof import load_ed25519_public_key, verify_report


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


def _login(client):
    page = client.get("/login")
    csrf = re.search(rb'name="csrf_token" value="([^\"]+)"', page.data).group(1).decode()
    response = client.post(
        "/login",
        data={"password": "Correct-Horse-Battery-27!", "csrf_token": csrf},
    )
    assert response.status_code == 302


def _create_token_and_visit(client):
    page = client.get("/tokens")
    csrf = re.search(rb'name="csrf_token" value="([^\"]+)"', page.data).group(1).decode()
    response = client.post(
        "/tokens",
        data={"csrf_token": csrf, "name": "Ed25519 app test", "token_type": "url"},
    )
    assert response.status_code == 303
    destination = client.get(response.headers["Location"])
    token_url = re.search(rb'id="created-token-url"[^>]*value="([^\"]+)"', destination.data).group(1).decode()
    assert client.get(urlsplit(token_url).path).status_code == 204


@pytest.fixture()
def app(tmp_path):
    private_path, public_path = _write_key_pair(tmp_path)
    test_app = create_app({
        "TESTING": True,
        "SECRET_KEY": "test-only-secret-key-that-is-at-least-32-bytes-long",
        "ADMIN_PASSWORD_HASH": generate_password_hash("Correct-Horse-Battery-27!"),
        "SESSION_COOKIE_SECURE": False,
        "DATABASE": str(tmp_path / "traptrace-ed25519.sqlite3"),
        "TRUSTED_HOSTS": ["localhost", "127.0.0.1"],
        "ED25519_PRIVATE_KEY_PATH": str(private_path),
        "ED25519_PUBLIC_KEY_PATH": str(public_path),
        "ED25519_KEY_ID": "app-integration-key-v2",
    })
    yield test_app


@pytest.fixture()
def client(app):
    return app.test_client()


def test_app_exports_v2_report_and_checkpoint_with_matching_public_key(client, app):
    _login(client)
    _create_token_and_visit(client)

    report_response = client.get("/integrity/1/report.json")
    checkpoint_response = client.get("/integrity/1/checkpoint.json")
    assert report_response.status_code == 200
    assert checkpoint_response.status_code == 200

    report = report_response.get_json()
    public_pem = Path(app.config["ED25519_PUBLIC_KEY_PATH"]).read_bytes()
    public_key = load_ed25519_public_key(public_pem)
    assert report["report_version"] == 2
    assert report["signature"]["algorithm"] == "Ed25519"
    assert report["signature"]["key_id"] == "app-integration-key-v2"
    assert verify_report(report, public_key=public_key) == []
    assert verify_report(report, external_checkpoint=checkpoint_response.get_json(), public_key=public_key) == []


def test_v2_evidence_bundle_includes_public_key_but_never_private_key(client, app):
    _login(client)
    _create_token_and_visit(client)
    response = client.get("/integrity/1/evidence-bundle.zip")
    assert response.status_code == 200

    with ZipFile(BytesIO(response.data)) as archive:
        names = set(archive.namelist())
        assert "public-key.pem" in names
        assert "evidence-report.json" in names
        assert "checkpoint.json" in names
        assert "verify.py" in names
        assert not any("private" in name.lower() or name.endswith((".key", ".env", ".sqlite3")) for name in names)
        report = json.loads(archive.read("evidence-report.json"))
        assert report["report_version"] == 2
        assert b"independent channel" in archive.read("CHAIN_OF_CUSTODY.txt")


def test_app_rejects_mismatched_ed25519_public_and_private_keys(client, app, tmp_path):
    another_key = Ed25519PrivateKey.generate().public_key()
    mismatched_path = tmp_path / "other-public.pem"
    mismatched_path.write_bytes(another_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ))
    app.config["ED25519_PUBLIC_KEY_PATH"] = str(mismatched_path)
    _login(client)
    _create_token_and_visit(client)
    response = client.get("/integrity/1/report.json")
    assert response.status_code == 503
