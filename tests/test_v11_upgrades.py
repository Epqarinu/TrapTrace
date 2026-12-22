from __future__ import annotations

import json
import re
import sqlite3
import xml.etree.ElementTree as ET
from io import BytesIO
from urllib.parse import urlsplit
from zipfile import ZipFile

import pytest
from werkzeug.security import generate_password_hash

from app import _verify_database_chain, create_app, process_pending_telegram_notifications
from telegram_alerts import build_telegram_message


class FakeTelegramResponse:
    status_code = 200

    @staticmethod
    def json():
        return {"ok": True, "result": {"message_id": 77}}


@pytest.fixture()
def app(tmp_path):
    return create_app(
        {
            "TESTING": True,
            "SECRET_KEY": "test-only-secret-key-that-is-at-least-32-bytes-long",
            "ADMIN_PASSWORD_HASH": generate_password_hash("Correct-Horse-Battery-27!"),
            "SESSION_COOKIE_SECURE": False,
            "DATABASE": str(tmp_path / "traptrace-v11.sqlite3"),
            "TRUSTED_HOSTS": ["localhost", "127.0.0.1", "traptrace.example.test"],
            "REPORT_HMAC_KEY": "5a" * 32,
            "REPORT_SIGNING_KEY_ID": "v11-test",
            "TELEGRAM_BOT_TOKEN": "test-bot-token",
            "TELEGRAM_CHAT_ID": "123456",
            "PUBLIC_BASE_URL": "https://traptrace.example.test",
            "TRACKING_RATE_LIMIT_MAX": 2,
            "TRACKING_GLOBAL_RATE_LIMIT_MAX": 2,
            "TRACKING_RATE_LIMIT_WINDOW_SECONDS": 60,
            "TRACKING_RATE_LIMIT_MAX_KEYS": 256,
        }
    )


@pytest.fixture()
def client(app):
    return app.test_client()


def csrf(client, path="/login"):
    response = client.get(path)
    match = re.search(rb'name="csrf_token" value="([^\"]+)"', response.data)
    assert match, response.data.decode("utf-8", errors="replace")
    return match.group(1).decode()


def login(client):
    response = client.post(
        "/login",
        data={"password": "Correct-Horse-Battery-27!", "csrf_token": csrf(client)},
    )
    assert response.status_code == 302


def create_token(client, name="v1.1 Test Token", token_type="document"):
    response = client.get("/tokens")
    token_csrf = re.search(rb'name="csrf_token" value="([^\"]+)"', response.data).group(1).decode()
    created = client.post(
        "/tokens",
        data={"csrf_token": token_csrf, "name": name, "token_type": token_type},
    )
    assert created.status_code == 303
    page = client.get(created.headers["Location"])
    match = re.search(rb'id="created-token-url"[^>]*value="([^\"]+)"', page.data)
    assert match, page.data.decode("utf-8", errors="replace")
    url = match.group(1).decode()
    token_id_match = re.search(rb"TOKEN CREATED.*?#(\d+)", page.data, re.S)
    if token_id_match:
        token_id = int(token_id_match.group(1))
    else:
        with client.application.app_context():
            from app import get_db
            token_id = int(get_db().execute("SELECT MAX(id) FROM tokens").fetchone()[0])
    return token_id, urlsplit(url).path, page



def test_client_rate_limit_rejection_does_not_touch_per_token_bucket(client, app, monkeypatch):
    login(client)
    _token_id, tracking_path, _ = create_token(client, "Limiter ordering regression", "url")
    client_limiter = app.extensions["traptrace_tracking_client_limiter"]
    token_limiter = app.extensions["traptrace_tracking_limiter"]

    def reject_client(_key):
        return False, 17

    def token_bucket_must_not_be_touched(_key):
        raise AssertionError("per-token limiter must not be called after client-wide rejection")

    monkeypatch.setattr(client_limiter, "allow", reject_client)
    monkeypatch.setattr(token_limiter, "allow", token_bucket_must_not_be_touched)

    response = client.get(tracking_path)
    assert response.status_code == 429
    assert response.headers["Retry-After"] == "17"
    with sqlite3.connect(app.config["DATABASE"]) as connection:
        assert connection.execute("SELECT COUNT(*) FROM events").fetchone()[0] == 0



def test_browser_event_timeline_shows_note_without_mitre_technique(client):
    login(client)
    _token_id, tracking_path, _ = create_token(client, "Browser note regression", "url")
    response = client.get(
        tracking_path,
        headers={"User-Agent": "Mozilla/5.0 Chrome/130.0", "Accept": "text/html"},
    )
    assert response.status_code == 204

    page = client.get("/events")
    assert page.status_code == 200
    assert b"No MITRE ATT&amp;CK technique is assigned" in page.data
    assert b"normal web browsing alone is not evidence of command-and-control" in page.data
    assert b"T1071.001" not in page.data


def test_browser_telegram_alert_keeps_explanation_without_attack_tag():
    from telegram_alerts import build_telegram_message

    message = build_telegram_message({
        "event_id": 7,
        "token_name": "Browser event",
        "noise_classification": "Browser",
        "noise_reason": "Browser request headers matched.",
        "noise_confidence": 72,
        "noise_indicators_json": '["Accept header", "Sec-Fetch-Mode"]',
        "occurred_at": "2026-12-22T00:00:00Z",
        "ip_address": "192.0.2.0",
    })
    assert "T1071.001" not in message
    assert "alone is not evidence of command-and-control" in message
    assert "not evidence of command-and-control" in message



def test_tracking_rate_limit_returns_429_without_extra_database_event(client, app):
    login(client)
    _, tracking_path, _ = create_token(client)
    assert client.get(tracking_path).status_code == 204
    assert client.get(tracking_path).status_code == 204
    limited = client.get(tracking_path)
    assert limited.status_code == 429
    assert int(limited.headers["Retry-After"]) >= 1
    with sqlite3.connect(app.config["DATABASE"]) as connection:
        assert connection.execute("SELECT COUNT(*) FROM events").fetchone()[0] == 2



def test_client_wide_rate_limit_applies_across_different_tokens(client):
    login(client)
    paths = [create_token(client, f"Global Limit {index}", "url")[1] for index in range(3)]
    assert client.get(paths[0]).status_code == 204
    assert client.get(paths[1]).status_code == 204
    limited = client.get(paths[2])
    assert limited.status_code == 429
    assert "Retry-After" in limited.headers


def test_hash_verification_uses_exact_untruncated_indicator_json(client, app, monkeypatch):
    long_indicator = "indicator-" + ("x" * 300)
    monkeypatch.setattr(
        "app.classify_visit",
        lambda headers, method="GET", **_: {
            "classification": "Unknown",
            "reason": "Regression fixture with long indicator.",
            "confidence": 13,
            "indicators": [long_indicator],
        },
    )
    login(client)
    _, tracking_path, _ = create_token(client)
    assert client.get(tracking_path).status_code == 204

    with app.app_context():
        from app import get_db
        row = get_db().execute("SELECT noise_indicators_json FROM events").fetchone()
        assert json.loads(row["noise_indicators_json"]) == [long_indicator]
        result = _verify_database_chain(get_db(), 1)
    assert result["valid"] is True


def test_docx_builder_creates_child_document_token_and_pixel_beacon(client, app):
    login(client)
    parent_id, _parent_path, _ = create_token(client, "Parent URL Token", "url")
    tokens_page = client.get("/tokens")
    token_csrf = re.search(rb'name="csrf_token" value="([^\"]+)"', tokens_page.data).group(1).decode()
    nonce = re.search(rb'name="docx_nonce" value="([^\"]+)"', tokens_page.data).group(1).decode()

    response = client.post(
        f"/tokens/{parent_id}/decoy.docx",
        data={"csrf_token": token_csrf, "docx_nonce": nonce, "authorized_use": "1"},
    )
    assert response.status_code == 200
    assert response.mimetype == "application/vnd.openxmlformats-officedocument.wordprocessingml.document"

    with ZipFile(BytesIO(response.data)) as archive:
        assert archive.testzip() is None
        relationships = ET.fromstring(archive.read("word/_rels/document.xml.rels"))
        rel = next(item for item in relationships if item.attrib.get("Id") == "rIdBeacon")
        assert rel.attrib.get("TargetMode") == "External"
        beacon_path = urlsplit(rel.attrib["Target"]).path

    pixel = client.get(beacon_path)
    assert pixel.status_code == 200
    assert pixel.mimetype == "image/png"
    assert pixel.data.startswith(b"\x89PNG\r\n\x1a\n")
    with sqlite3.connect(app.config["DATABASE"]) as connection:
        child = connection.execute(
            "SELECT id, token_type FROM tokens WHERE token_type='document' ORDER BY id DESC LIMIT 1"
        ).fetchone()
        assert child is not None
        event = connection.execute(
            "SELECT noise_indicators_json FROM events WHERE token_id=?",
            (child[0],),
        ).fetchone()
        assert "TrapTrace DOCX remote-image beacon" in event[0]

    replay = client.post(
        f"/tokens/{parent_id}/decoy.docx",
        data={"csrf_token": token_csrf, "docx_nonce": nonce, "authorized_use": "1"},
    )
    assert replay.status_code == 409


def test_docx_generation_requires_explicit_authorization(client, app):
    login(client)
    parent_id, _, _ = create_token(client, "Consent check", "url")
    page = client.get("/tokens")
    token_csrf = re.search(rb'name="csrf_token" value="([^\"]+)"', page.data).group(1).decode()
    nonce = re.search(rb'name="docx_nonce" value="([^\"]+)"', page.data).group(1).decode()
    response = client.post(
        f"/tokens/{parent_id}/decoy.docx",
        data={"csrf_token": token_csrf, "docx_nonce": nonce},
    )
    assert response.status_code == 400


def test_evidence_bundle_contains_report_checkpoint_offline_verifier_and_custody(client):
    login(client)
    _, tracking_path, _ = create_token(client)
    assert client.get(tracking_path).status_code == 204
    response = client.get("/integrity/1/evidence-bundle.zip")
    assert response.status_code == 200
    with ZipFile(BytesIO(response.data)) as archive:
        names = set(archive.namelist())
        assert {
            "evidence-report.json",
            "checkpoint.json",
            "verify.py",
            "traceproof.py",
            "CHAIN_OF_CUSTODY.txt",
        }.issubset(names)
        assert not any(name.endswith((".key", ".env", ".sqlite3")) for name in names)
        report = json.loads(archive.read("evidence-report.json"))
        assert report["chain"]["event_count"] == 1
        custody = archive.read("CHAIN_OF_CUSTODY.txt").decode()
        assert "HMAC-SHA256 is a shared-secret MAC" in custody


def test_telegram_checkpoint_anchor_sends_signed_checkpoint(client, monkeypatch):
    login(client)
    _, tracking_path, _ = create_token(client)
    assert client.get(tracking_path).status_code == 204
    sent = []

    def fake_post(url, json, timeout, allow_redirects):
        sent.append((url, json, timeout, allow_redirects))
        return FakeTelegramResponse()

    monkeypatch.setattr("telegram_alerts.requests.post", fake_post)
    token_csrf = csrf(client, "/integrity")
    response = client.post(
        "/integrity/1/checkpoint/telegram",
        data={"csrf_token": token_csrf},
    )
    assert response.status_code == 303
    assert len(sent) == 1
    assert "EXTERNAL CHECKPOINT ANCHOR" in sent[0][1]["text"]
    assert "Signed checkpoint JSON" in sent[0][1]["text"]


def test_fire_drill_records_synthetic_event_and_sends_telegram(client, app, monkeypatch):
    login(client)
    _, _tracking_path, _ = create_token(client, "Fire Drill Target", "url")

    settings_csrf = csrf(client, "/settings")
    enabled = client.post(
        "/settings",
        data={"csrf_token": settings_csrf, "telegram_enabled": "1"},
    )
    assert enabled.status_code == 303

    fire_csrf = csrf(client, "/settings")
    drill = client.post(
        "/settings/fire-drill",
        data={"csrf_token": fire_csrf, "token_id": "1"},
    )
    assert drill.status_code == 303

    with sqlite3.connect(app.config["DATABASE"]) as connection:
        event = connection.execute(
            "SELECT noise_indicators_json, user_agent FROM events ORDER BY id DESC LIMIT 1"
        ).fetchone()
        assert "TrapTrace Fire Drill synthetic event" in event[0]
        assert event[1] == "TrapTrace-Fire-Drill/1.1"
        assert connection.execute("SELECT status FROM telegram_outbox").fetchone()[0] == "pending"

    sent = []
    monkeypatch.setattr(
        "telegram_alerts.requests.post",
        lambda url, json, timeout, allow_redirects: (sent.append(json["text"]) or FakeTelegramResponse()),
    )
    attempted, delivered = process_pending_telegram_notifications(app, limit=1)
    assert (attempted, delivered) == (1, 1)
    assert len(sent) == 1
    assert "FIRE DRILL" in sent[0]
    assert "not a real visitor" in sent[0].lower()
    with app.app_context():
        from app import get_db
        integrity = _verify_database_chain(get_db(), 1)
    assert integrity["valid"] is True


def test_templates_and_client_scripts_do_not_use_unsafe_rendering():
    from pathlib import Path
    root = Path(__file__).resolve().parents[1]
    for template in (root / "templates").glob("*.html"):
        assert "|safe" not in template.read_text(encoding="utf-8")
    for script in (root / "static").glob("*.js"):
        assert "innerHTML" not in script.read_text(encoding="utf-8")


def test_gitignore_excludes_local_secrets_and_bundles():
    from pathlib import Path
    root = Path(__file__).resolve().parents[1]
    text = (root / ".gitignore").read_text(encoding="utf-8")
    for pattern in (".env", "instance/", "*.db", "*.key", "*.zip"):
        assert pattern in text
