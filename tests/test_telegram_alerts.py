from __future__ import annotations

import re

import pytest
import requests
from werkzeug.security import generate_password_hash

from app import create_app
from telegram_alerts import build_telegram_message, deliver_telegram_message


class FakeResponse:
    def __init__(self, status_code=200, payload=None):
        self.status_code = status_code
        self._payload = payload if payload is not None else {"ok": True, "result": {"message_id": 1}}

    def json(self):
        return self._payload


@pytest.fixture()
def app(tmp_path):
    return create_app(
        {
            "TESTING": True,
            "SECRET_KEY": "test-only-secret-key-that-is-at-least-32-bytes-long",
            "ADMIN_PASSWORD_HASH": generate_password_hash("Correct-Horse-Battery-27!"),
            "SESSION_COOKIE_SECURE": False,
            "DATABASE": str(tmp_path / "telegram-tests.sqlite3"),
            "TRUSTED_HOSTS": ["localhost", "127.0.0.1"],
            "TELEGRAM_BOT_TOKEN": "test-bot-token-do-not-display",
            "TELEGRAM_CHAT_ID": "123456",
            "TELEGRAM_TIMEOUT": (0.1, 0.2),
            # Test client connects from 127.0.0.1; only this fixture trusts that
            # address for Telegram preview tests. Production defaults trust none.
            "PREVIEW_BOT_TRUSTED_CIDRS": {"telegram": ["127.0.0.1/32"]},
        }
    )


@pytest.fixture()
def client(app):
    return app.test_client()


def csrf(client, path="/login"):
    response = client.get(path)
    match = re.search(rb'name="csrf_token" value="([^\"]+)"', response.data)
    assert match
    return match.group(1).decode()


def login(client):
    token = csrf(client)
    response = client.post(
        "/login",
        data={"password": "Correct-Horse-Battery-27!", "csrf_token": token},
    )
    assert response.status_code == 302


def create_tracking_path(client):
    token = csrf(client, "/tokens")
    response = client.post(
        "/tokens",
        data={"csrf_token": token, "name": "Telegram Test", "token_type": "url"},
    )
    assert response.status_code == 303
    page = client.get(response.headers["Location"])
    match = re.search(rb'id="created-token-url"[^>]*value="([^\"]+)"', page.data)
    assert match
    from urllib.parse import urlsplit
    return urlsplit(match.group(1).decode()).path


def enable_alerts(client, ignore_preview=True):
    token = csrf(client, "/settings")
    data = {"csrf_token": token, "telegram_enabled": "1"}
    if ignore_preview:
        data["ignore_preview_bots"] = "1"
    response = client.post("/settings", data=data)
    assert response.status_code == 303


def test_settings_page_is_admin_protected(client):
    assert client.get("/settings").status_code == 302
    login(client)
    response = client.get("/settings")
    assert response.status_code == 200
    assert b"Telegram notifications" in response.data
    assert b"test-bot-token-do-not-display" not in response.data


def test_settings_post_requires_csrf(client):
    login(client)
    response = client.post("/settings", data={"telegram_enabled": "1"})
    assert response.status_code == 400


def test_alerts_cannot_be_enabled_without_credentials(tmp_path):
    app = create_app(
        {
            "TESTING": True,
            "SECRET_KEY": "test-only-secret-key-that-is-at-least-32-bytes-long",
            "ADMIN_PASSWORD_HASH": generate_password_hash("Correct-Horse-Battery-27!"),
            "DATABASE": str(tmp_path / "no-telegram-creds.sqlite3"),
            "TRUSTED_HOSTS": ["localhost", "127.0.0.1"],
        }
    )
    client = app.test_client()
    login(client)
    token = csrf(client, "/settings")
    response = client.post(
        "/settings",
        data={"csrf_token": token, "telegram_enabled": "1", "ignore_preview_bots": "1"},
        follow_redirects=True,
    )
    assert response.status_code == 200
    assert b"cannot be enabled yet" in response.data
    with app.app_context():
        from app import get_db
        assert get_db().execute(
            "SELECT setting_value FROM app_settings WHERE setting_key='telegram_enabled'"
        ).fetchone()[0] == "0"


def test_preview_bot_events_are_recorded_but_alert_suppressed(app, client, monkeypatch):
    login(client)
    path = create_tracking_path(client)
    enable_alerts(client, ignore_preview=True)

    def should_not_send(*args, **kwargs):
        raise AssertionError("Preview Bot notifications must be suppressed")

    monkeypatch.setattr("telegram_alerts.requests.post", should_not_send)
    response = client.get(path, headers={"User-Agent": "TelegramBot (like TwitterBot)"})
    assert response.status_code == 204

    with app.app_context():
        from app import get_db
        connection = get_db()
        assert connection.execute("SELECT COUNT(*) FROM events").fetchone()[0] == 1
        row = connection.execute("SELECT status FROM telegram_outbox").fetchone()
        assert row[0] == "suppressed"


def test_unverified_preview_claim_is_not_suppressed_as_a_trusted_preview_bot(app, client):
    login(client)
    path = create_tracking_path(client)
    enable_alerts(client, ignore_preview=True)

    # The test app trusts 127.0.0.1 only for Telegram. This WhatsApp claim must
    # remain unverified and therefore must not use the trusted-preview suppressor.
    response = client.get(path, headers={"User-Agent": "WhatsApp/2.24.5 i"})
    assert response.status_code == 204

    with app.app_context():
        from app import get_db
        connection = get_db()
        event = connection.execute(
            "SELECT noise_classification FROM events ORDER BY id DESC LIMIT 1"
        ).fetchone()
        outbox = connection.execute(
            "SELECT status, last_error FROM telegram_outbox ORDER BY id DESC LIMIT 1"
        ).fetchone()
    assert event[0] == "Claimed Preview Bot (Unverified)"
    assert outbox[0] == "pending"


def test_browser_event_is_queued_then_sent_by_background_worker(app, client, monkeypatch):
    login(client)
    path = create_tracking_path(client)
    enable_alerts(client, ignore_preview=True)
    calls = []

    def fake_post(url, json, timeout, allow_redirects):
        calls.append((url, json, timeout, allow_redirects))
        return FakeResponse()

    monkeypatch.setattr("telegram_alerts.requests.post", fake_post)
    response = client.get(path, headers={"User-Agent": "Mozilla/5.0 Chrome/130.0", "Accept": "text/html"})
    assert response.status_code == 204
    assert calls == []  # No network I/O in the public tracking request.
    from app import process_pending_telegram_notifications
    attempted, delivered = process_pending_telegram_notifications(app)
    assert (attempted, delivered) == (1, 1)
    assert len(calls) == 1
    assert "test-bot-token-do-not-display" in calls[0][0]
    assert "TrapTrace | New canary event" in calls[0][1]["text"]
    assert calls[0][3] is False

    with app.app_context():
        from app import get_db
        row = get_db().execute("SELECT status, attempts, last_error FROM telegram_outbox").fetchone()
        assert tuple(row) == ("sent", 1, "")
        assert get_db().execute("SELECT COUNT(*) FROM events").fetchone()[0] == 1


def test_telegram_timeout_does_not_lose_event_and_retry_can_deliver(app, client, monkeypatch):
    login(client)
    path = create_tracking_path(client)
    enable_alerts(client)

    def timeout(*args, **kwargs):
        raise requests.Timeout("simulated timeout")

    monkeypatch.setattr("telegram_alerts.requests.post", timeout)
    response = client.get(path, headers={"User-Agent": "Mozilla/5.0 Chrome/130.0", "Accept": "text/html"})
    assert response.status_code == 204
    from app import process_pending_telegram_notifications
    attempted, delivered = process_pending_telegram_notifications(app)
    assert (attempted, delivered) == (1, 0)
    with app.app_context():
        from app import get_db
        connection = get_db()
        assert connection.execute("SELECT COUNT(*) FROM events").fetchone()[0] == 1
        row = connection.execute("SELECT status, attempts FROM telegram_outbox").fetchone()
        assert tuple(row) == ("failed", 1)

    monkeypatch.setattr("telegram_alerts.requests.post", lambda *a, **kw: FakeResponse())
    token = csrf(client, "/settings")
    retry = client.post("/settings/telegram/retry", data={"csrf_token": token})
    assert retry.status_code == 303
    with app.app_context():
        from app import get_db
        row = get_db().execute("SELECT status, attempts FROM telegram_outbox").fetchone()
        assert tuple(row) == ("pending", 1)
    from app import process_pending_telegram_notifications
    attempted, delivered = process_pending_telegram_notifications(app)
    assert (attempted, delivered) == (1, 1)
    with app.app_context():
        from app import get_db
        row = get_db().execute("SELECT status, attempts FROM telegram_outbox").fetchone()
        assert tuple(row) == ("sent", 2)
        assert get_db().execute("SELECT COUNT(*) FROM events").fetchone()[0] == 1


def test_disabled_alerts_create_audit_outbox_record_without_network(app, client, monkeypatch):
    login(client)
    path = create_tracking_path(client)
    monkeypatch.setattr(
        "telegram_alerts.requests.post",
        lambda *a, **kw: (_ for _ in ()).throw(AssertionError("must not send")),
    )
    assert client.get(path).status_code == 204
    with app.app_context():
        from app import get_db
        assert get_db().execute("SELECT COUNT(*) FROM events").fetchone()[0] == 1
        assert get_db().execute("SELECT COUNT(*) FROM telegram_outbox").fetchone()[0] == 0


def test_telegram_message_does_not_include_unnecessary_headers():
    message = build_telegram_message({
        "event_id": 5,
        "token_name": "Example Canary",
        "noise_classification": "Browser",
        "noise_reason": "Browser indicators matched.",
        "noise_confidence": 90,
        "occurred_at": "2026-12-22T00:00:00Z",
        "ip_address": "192.0.2.0",
        "user_agent": "SECRET-USER-AGENT",
        "referer": "https://private.example/path",
    })
    assert "Example Canary" in message
    assert "SECRET-USER-AGENT" not in message
    assert "private.example" not in message


def test_telegram_delivery_handles_non_success_and_timeout(monkeypatch):
    monkeypatch.setattr("telegram_alerts.requests.post", lambda *a, **kw: FakeResponse(429, {"ok": False}))
    ok, detail = deliver_telegram_message("bot", "chat", "test")
    assert ok is False
    assert "HTTP 429" in detail

    def timeout(*args, **kwargs):
        raise requests.Timeout()
    monkeypatch.setattr("telegram_alerts.requests.post", timeout)
    ok, detail = deliver_telegram_message("bot", "chat", "test")
    assert ok is False
    assert detail == "Telegram request timed out."


def test_test_notification_route_is_csrf_protected_and_does_not_expose_secrets(app, client, monkeypatch):
    login(client)
    response = client.post("/settings/telegram/test", data={})
    assert response.status_code == 400
    calls = []

    def fake_post(url, json, timeout, allow_redirects):
        calls.append((url, json))
        return FakeResponse()

    monkeypatch.setattr("telegram_alerts.requests.post", fake_post)
    token = csrf(client, "/settings")
    response = client.post("/settings/telegram/test", data={"csrf_token": token})
    assert response.status_code == 303
    assert len(calls) == 1
    assert "TrapTrace test notification" in calls[0][1]["text"]
    page = client.get("/settings")
    assert b"test-bot-token-do-not-display" not in page.data
