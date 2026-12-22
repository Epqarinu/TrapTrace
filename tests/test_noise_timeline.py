from __future__ import annotations

import json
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
            "DATABASE": str(tmp_path / "noise-timeline.sqlite3"),
            "TRUSTED_HOSTS": ["localhost", "127.0.0.1"],
        }
    )


@pytest.fixture()
def client(app):
    return app.test_client()


def login(client):
    page = client.get("/login")
    csrf = re.search(rb'name="csrf_token" value="([^"]+)"', page.data).group(1).decode()
    response = client.post(
        "/login",
        data={"password": "Correct-Horse-Battery-27!", "csrf_token": csrf},
    )
    assert response.status_code == 302


def create_token(client):
    page = client.get("/tokens")
    csrf = re.search(rb'name="csrf_token" value="([^"]+)"', page.data).group(1).decode()
    response = client.post(
        "/tokens",
        data={"csrf_token": csrf, "name": "NoiseLens test", "token_type": "url"},
    )
    assert response.status_code == 303
    final_get = client.get(response.headers["Location"])
    value = re.search(rb'id="created-token-url"[^>]*value="([^"]+)"', final_get.data).group(1)
    return urlsplit(value.decode()).path


def test_tracking_event_persists_noise_analysis(client, app):
    login(client)
    path = create_token(client)
    response = client.get(path, headers={"User-Agent": "TelegramBot (like TwitterBot)"})
    assert response.status_code == 204

    with sqlite3.connect(app.config["DATABASE"]) as connection:
        row = connection.execute(
            "SELECT noise_classification, noise_reason, noise_confidence, noise_indicators_json FROM events"
        ).fetchone()
    assert row is not None
    assert row[0] == "Claimed Preview Bot (Unverified)"
    assert "claims to be a telegram" in row[1].lower()
    assert row[2] == 55
    assert "Telegram link preview" in json.loads(row[3])


def test_event_timeline_requires_admin(client):
    response = client.get("/events")
    assert response.status_code == 302
    assert "/login" in response.headers["Location"]


def test_event_timeline_shows_classifier_reason_and_confidence(client):
    login(client)
    path = create_token(client)
    client.get(path, headers={"User-Agent": "Slackbot-LinkExpanding 1.0"})

    response = client.get("/events")
    assert response.status_code == 200
    assert b"Event timeline" in response.data
    assert b"Claimed Preview Bot (Unverified)" in response.data
    assert b"Slack link preview" in response.data
    assert b"55%" in response.data


def test_event_timeline_can_filter_by_classification(client):
    login(client)
    path = create_token(client)
    client.get(path, headers={"User-Agent": "WhatsApp/2.24"})
    client.get(path, headers={"User-Agent": "curl/8.5.0"})

    preview_page = client.get("/events?classification=Claimed%20Preview%20Bot%20(Unverified)")
    assert preview_page.status_code == 200
    assert b"WhatsApp link preview" in preview_page.data
    assert b"User-Agent present but not matched" not in preview_page.data

    unknown_page = client.get("/events?classification=Unknown")
    assert unknown_page.status_code == 200
    assert b"User-Agent present but not matched" in unknown_page.data
    assert b"WhatsApp link preview" not in unknown_page.data


def test_old_feature_02_database_is_migrated_without_losing_events(tmp_path):
    database_path = tmp_path / "feature02-old.sqlite3"
    connection = sqlite3.connect(database_path)
    try:
        connection.execute("PRAGMA foreign_keys = ON")
        connection.executescript(
            """
            CREATE TABLE tokens (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                token_hash TEXT NOT NULL UNIQUE,
                token_prefix TEXT NOT NULL,
                name TEXT NOT NULL CHECK(length(name) BETWEEN 1 AND 80),
                token_type TEXT NOT NULL CHECK(token_type IN ('url', 'document', 'email', 'other')),
                created_at TEXT NOT NULL,
                is_active INTEGER NOT NULL DEFAULT 1 CHECK(is_active IN (0, 1)),
                last_seen_at TEXT
            );
            CREATE TABLE events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                token_id INTEGER NOT NULL,
                occurred_at TEXT NOT NULL,
                ip_address TEXT NOT NULL DEFAULT 'unknown',
                user_agent TEXT NOT NULL DEFAULT '',
                referer TEXT NOT NULL DEFAULT '',
                http_method TEXT NOT NULL,
                FOREIGN KEY(token_id) REFERENCES tokens(id) ON DELETE RESTRICT
            );
            INSERT INTO tokens (token_hash, token_prefix, name, token_type, created_at)
            VALUES ('bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb',
                    'legacy00', 'Legacy token', 'url', '2026-01-01T00:00:00Z');
            INSERT INTO events (token_id, occurred_at, ip_address, http_method)
            VALUES (1, '2026-01-01T00:00:01Z', '192.0.2.0', 'GET');
            """
        )
        connection.commit()
    finally:
        connection.close()

    create_app(
        {
            "TESTING": True,
            "SECRET_KEY": "test-only-secret-key-that-is-at-least-32-bytes-long",
            "ADMIN_PASSWORD_HASH": generate_password_hash("Correct-Horse-Battery-27!"),
            "DATABASE": str(database_path),
            "TRUSTED_HOSTS": ["localhost", "127.0.0.1"],
        }
    )

    with sqlite3.connect(database_path) as migrated:
        columns = {row[1] for row in migrated.execute("PRAGMA table_info(events)")}
        assert {
            "noise_classification",
            "noise_reason",
            "noise_confidence",
            "noise_indicators_json",
        }.issubset(columns)
        row = migrated.execute(
            "SELECT noise_classification, noise_reason, noise_confidence, noise_indicators_json "
            "FROM events WHERE id = 1"
        ).fetchone()
        assert row == (
            "Unknown",
            "This event predates NoiseLens.",
            0,
            "[]",
        )
        assert migrated.execute("SELECT COUNT(*) FROM events").fetchone()[0] == 1


def test_preview_claim_is_verified_only_with_provider_specific_peer_cidr(tmp_path):
    app = create_app(
        {
            "TESTING": True,
            "SECRET_KEY": "test-only-secret-key-that-is-at-least-32-bytes-long",
            "ADMIN_PASSWORD_HASH": generate_password_hash("Correct-Horse-Battery-27!"),
            "SESSION_COOKIE_SECURE": False,
            "DATABASE": str(tmp_path / "verified-preview.sqlite3"),
            "TRUSTED_HOSTS": ["localhost", "127.0.0.1"],
            "PREVIEW_BOT_TRUSTED_CIDRS": {"whatsapp": ["127.0.0.1/32"]},
        }
    )
    client = app.test_client()
    login(client)
    path = create_token(client)
    response = client.get(path, headers={"User-Agent": "WhatsApp/2.24.5 i"})
    assert response.status_code == 204
    with sqlite3.connect(app.config["DATABASE"]) as connection:
        row = connection.execute(
            "SELECT noise_classification, noise_confidence, noise_indicators_json FROM events"
        ).fetchone()
    assert row[0] == "Preview Bot"
    assert row[1] == 97
    assert "Source IP matched an operator-configured trusted CIDR for this provider" in json.loads(row[2])


def test_invalid_preview_provider_cidr_fails_app_startup(tmp_path):
    with pytest.raises(RuntimeError, match="Invalid preview bot CIDR configuration"):
        create_app(
            {
                "TESTING": True,
                "SECRET_KEY": "test-only-secret-key-that-is-at-least-32-bytes-long",
                "ADMIN_PASSWORD_HASH": generate_password_hash("Correct-Horse-Battery-27!"),
                "DATABASE": str(tmp_path / "invalid-preview-cidr.sqlite3"),
                "PREVIEW_BOT_TRUSTED_CIDRS": {"whatsapp": "not-a-cidr"},
            }
        )
