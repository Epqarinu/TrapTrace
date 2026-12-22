from __future__ import annotations

import hashlib
import re
import sqlite3
from urllib.parse import urlsplit

import pytest
from werkzeug.security import generate_password_hash

from app import create_app


@pytest.fixture()
def app(tmp_path):
    return create_app(
        {
            "TESTING": True,
            "SECRET_KEY": "test-only-secret-key-that-is-at-least-32-bytes-long",
            "ADMIN_PASSWORD_HASH": generate_password_hash("Correct-Horse-Battery-27!"),
            "SESSION_COOKIE_SECURE": False,
            "DATABASE": str(tmp_path / "tokens.sqlite3"),
            "TRUSTED_HOSTS": ["localhost", "127.0.0.1"],
            "SQLITE_BUSY_RETRIES": 2,
        }
    )


@pytest.fixture()
def client(app):
    return app.test_client()


def login(client):
    response = client.get("/login")
    csrf = re.search(rb'name="csrf_token" value="([^"]+)"', response.data).group(1).decode()
    response = client.post(
        "/login",
        data={"password": "Correct-Horse-Battery-27!", "csrf_token": csrf},
    )
    assert response.status_code == 302


def csrf_from_dashboard(client):
    response = client.get("/tokens")
    assert response.status_code == 200
    # The CSRF value is emitted in the create form.
    match = re.search(rb'name="csrf_token" value="([^"]+)"', response.data)
    assert match
    return match.group(1).decode()


def create_token(client, name="Test canary", token_type="document"):
    csrf = csrf_from_dashboard(client)
    post_response = client.post(
        "/tokens",
        data={"csrf_token": csrf, "name": name, "token_type": token_type},
    )
    assert post_response.status_code == 303
    response = client.get(post_response.headers["Location"])
    assert response.status_code == 200
    match = re.search(rb'id="created-token-url"[^>]*value="([^"]+)"', response.data)
    assert match, response.data.decode("utf-8", errors="replace")
    return match.group(1).decode(), response


def test_create_token_uses_prg_and_created_url_is_shown_only_once(client, app):
    login(client)
    csrf = csrf_from_dashboard(client)
    post_response = client.post(
        "/tokens",
        data={"csrf_token": csrf, "name": "PRG regression", "token_type": "url"},
    )
    assert post_response.status_code == 303
    assert post_response.headers["Location"].endswith("/tokens")

    first_get = client.get(post_response.headers["Location"])
    assert first_get.status_code == 200
    assert b"TOKEN CREATED" in first_get.data
    assert b"PRG regression" in first_get.data

    refreshed_get = client.get("/tokens")
    assert refreshed_get.status_code == 200
    assert b"TOKEN CREATED" not in refreshed_get.data

    with sqlite3.connect(app.config["DATABASE"]) as connection:
        assert connection.execute("SELECT COUNT(*) FROM tokens").fetchone()[0] == 1


def test_database_is_initialized_in_wal_mode(app):
    database = app.config["DATABASE"]
    connection = sqlite3.connect(database)
    try:
        mode = connection.execute("PRAGMA journal_mode").fetchone()[0]
        assert mode.lower() == "wal"
        tables = {row[0] for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        assert {"tokens", "events", "token_chain_heads"}.issubset(tables)
    finally:
        connection.close()


def test_tokens_page_requires_admin(client):
    response = client.get("/tokens")
    assert response.status_code == 302
    assert "/login" in response.headers["Location"]


def test_create_token_shows_link_once_and_stores_only_hash(client, app):
    login(client)
    token_url, response = create_token(client, "Finance Canary", "document")
    token = urlsplit(token_url).path.rsplit("/", 1)[-1]
    assert len(token) >= 40
    assert b"TOKEN CREATED" in response.data

    connection = sqlite3.connect(app.config["DATABASE"])
    try:
        row = connection.execute(
            "SELECT token_hash, token_prefix, name, token_type FROM tokens"
        ).fetchone()
        assert row is not None
        assert row[0] == hashlib.sha256(token.encode()).hexdigest()
        assert token not in row[0]
        assert row[1] == token[:8]
        assert row[2:] == ("Finance Canary", "document")
    finally:
        connection.close()


def test_tracking_endpoint_records_event_and_updates_last_seen(client, app):
    login(client)
    token_url, _ = create_token(client)
    path = urlsplit(token_url).path
    response = client.get(
        path,
        headers={
            "User-Agent": "TrapTrace-Test-Agent/1.0",
            "Referer": "https://example.test/report?secret=do-not-store#section",
        },
    )
    assert response.status_code == 204

    connection = sqlite3.connect(app.config["DATABASE"])
    try:
        event = connection.execute(
            "SELECT ip_address, user_agent, referer, http_method FROM events"
        ).fetchone()
        assert event is not None
        assert event[1] == "TrapTrace-Test-Agent/1.0"
        assert event[2] == "https://example.test/report"
        assert event[3] == "GET"
        assert "secret" not in event[2]
        last_seen = connection.execute("SELECT last_seen_at FROM tokens").fetchone()[0]
        assert last_seen
    finally:
        connection.close()


def test_unknown_and_malformed_tokens_return_404(client):
    assert client.get("/t/not-a-valid-token").status_code == 404
    assert client.get("/t/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA").status_code == 404


def test_deactivated_token_no_longer_records_visits(client, app):
    login(client)
    token_url, _ = create_token(client)
    token_path = urlsplit(token_url).path

    token_page = client.get("/tokens")
    csrf = re.search(rb'name="csrf_token" value="([^"]+)"', token_page.data).group(1).decode()
    token_id = 1
    toggle = client.post(f"/tokens/{token_id}/toggle", data={"csrf_token": csrf})
    assert toggle.status_code == 302

    tracking = client.get(token_path)
    assert tracking.status_code == 404
    connection = sqlite3.connect(app.config["DATABASE"])
    try:
        assert connection.execute("SELECT COUNT(*) FROM events").fetchone()[0] == 0
        assert connection.execute("SELECT is_active FROM tokens WHERE id=1").fetchone()[0] == 0
    finally:
        connection.close()


def test_token_toggle_requires_csrf(client):
    login(client)
    token_url, _ = create_token(client)
    csrf = csrf_from_dashboard(client)
    response = client.post("/tokens/1/toggle", data={"csrf_token": "wrong"})
    assert response.status_code == 400


def test_token_name_and_type_are_validated(client):
    login(client)
    csrf = csrf_from_dashboard(client)
    bad_name = client.post("/tokens", data={"csrf_token": csrf, "name": " ", "token_type": "url"})
    assert bad_name.status_code == 400
    bad_type = client.post("/tokens", data={"csrf_token": csrf, "name": "Canary", "token_type": "invalid"})
    assert bad_type.status_code == 400


def test_ip_is_masked_by_default(app):
    from app import _privacy_ip

    assert _privacy_ip("192.0.2.123", False) == "192.0.2.0"
    assert _privacy_ip("2001:db8:abcd:1234::1", False) == "2001:db8:abcd::"
    assert _privacy_ip("192.0.2.123", True) == "192.0.2.123"


def test_referer_query_and_fragment_are_removed():
    from app import _sanitize_referer

    assert _sanitize_referer("https://example.test/path?q=secret#frag") == "https://example.test/path"
    assert _sanitize_referer("javascript:alert(1)") == ""


def test_dashboard_counts_tokens_and_events(client):
    login(client)
    token_url, _ = create_token(client)
    client.get(urlsplit(token_url).path)
    response = client.get("/dashboard")
    assert b"1" in response.data
    assert b"RECORDED VISITS" in response.data
