from __future__ import annotations

import json
import re
import sqlite3
import subprocess
from concurrent.futures import ThreadPoolExecutor
import sys
from pathlib import Path
from urllib.parse import urlsplit

import pytest
from werkzeug.security import generate_password_hash

from app import _verify_database_chain, create_app
from traceproof import (
    GENESIS_HASH,
    calculate_event_hash,
    create_checkpoint,
    create_report,
    verify_report,
)

TEST_KEY_HEX = "ab" * 32
TEST_KEY = bytes.fromhex(TEST_KEY_HEX)


@pytest.fixture()
def app(tmp_path):
    return create_app(
        {
            "TESTING": True,
            "SECRET_KEY": "test-only-secret-key-that-is-at-least-32-bytes-long",
            "ADMIN_PASSWORD_HASH": generate_password_hash("Correct-Horse-Battery-27!"),
            "SESSION_COOKIE_SECURE": False,
            "DATABASE": str(tmp_path / "traceproof.sqlite3"),
            "TRUSTED_HOSTS": ["localhost", "127.0.0.1"],
            "REPORT_HMAC_KEY": TEST_KEY_HEX,
            "REPORT_SIGNING_KEY_ID": "tests-v1",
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
    post = client.post(
        "/tokens",
        data={"csrf_token": csrf, "name": "TraceProof fixture", "token_type": "document"},
    )
    assert post.status_code == 303
    first_get = client.get(post.headers["Location"])
    match = re.search(rb'id="created-token-url"[^>]*value="([^"]+)"', first_get.data)
    assert match
    return urlsplit(match.group(1).decode()).path


def create_two_visits(client, app):
    login(client)
    path = create_token(client)
    client.get(path, headers={"User-Agent": "Mozilla/5.0 Chrome/120.0", "Accept": "text/html"})
    client.get(path, headers={"User-Agent": "TelegramBot (like TwitterBot)"})
    return path


def test_tracking_events_are_sealed_in_a_per_token_hash_chain(client, app):
    create_two_visits(client, app)
    with sqlite3.connect(app.config["DATABASE"]) as connection:
        connection.row_factory = sqlite3.Row
        rows = connection.execute(
            "SELECT id, token_id, sequence_number, previous_hash, event_hash "
            "FROM events ORDER BY sequence_number"
        ).fetchall()
        head = connection.execute(
            "SELECT last_sequence, last_hash FROM token_chain_heads WHERE token_id = 1"
        ).fetchone()

    assert [row["sequence_number"] for row in rows] == [1, 2]
    assert rows[0]["previous_hash"] == GENESIS_HASH
    assert rows[1]["previous_hash"] == rows[0]["event_hash"]
    assert head["last_sequence"] == 2
    assert head["last_hash"] == rows[1]["event_hash"]


def test_concurrent_tracking_requests_receive_unique_contiguous_sequences(client, app):
    login(client)
    path = create_token(client)

    def visit(index: int) -> int:
        with app.test_client() as separate_client:
            response = separate_client.get(
                path,
                headers={"User-Agent": f"Concurrent-Test-Agent/{index}"},
            )
            return response.status_code

    with ThreadPoolExecutor(max_workers=8) as executor:
        statuses = list(executor.map(visit, range(12)))

    assert statuses == [204] * 12
    with sqlite3.connect(app.config["DATABASE"]) as connection:
        sequences = [
            row[0] for row in connection.execute(
                "SELECT sequence_number FROM events ORDER BY sequence_number"
            ).fetchall()
        ]
    assert sequences == list(range(1, 13))


def test_database_chain_verification_passes_for_valid_events(client, app):
    create_two_visits(client, app)
    with app.app_context():
        from app import get_db
        status = _verify_database_chain(get_db(), 1)
    assert status["valid"] is True
    assert status["event_count"] == 2
    assert status["last_sequence"] == 2


def test_sealed_events_are_immutable_through_sqlite_triggers(client, app):
    create_two_visits(client, app)
    with sqlite3.connect(app.config["DATABASE"]) as connection:
        with pytest.raises(sqlite3.IntegrityError, match="immutable"):
            connection.execute("UPDATE events SET user_agent = 'tampered' WHERE id = 1")
        with pytest.raises(sqlite3.IntegrityError, match="cannot be deleted"):
            connection.execute("DELETE FROM events WHERE id = 1")


def test_hmac_report_and_checkpoint_export_and_verify_offline(client, app):
    create_two_visits(client, app)

    report_response = client.get("/integrity/1/report.json")
    checkpoint_response = client.get("/integrity/1/checkpoint.json")
    assert report_response.status_code == 200
    assert checkpoint_response.status_code == 200
    assert "attachment;" in report_response.headers["Content-Disposition"]

    report = report_response.get_json()
    checkpoint = checkpoint_response.get_json()
    assert report["signature"]["algorithm"] == "HMAC-SHA256"
    assert report["chain"]["event_count"] == 2
    assert verify_report(report, TEST_KEY) == []
    assert verify_report(report, TEST_KEY, checkpoint) == []


def test_report_detects_tampered_event_even_if_outer_report_is_resigned(client, app):
    create_two_visits(client, app)
    report = client.get("/integrity/1/report.json").get_json()
    report["events"][0]["user_agent"] = "attacker-modified-agent"

    # Simulate a party who can recompute the outer HMAC but not rebuild a valid
    # event chain anchored to the original checkpoint.
    from traceproof import calculate_hmac
    unsigned = {key: value for key, value in report.items() if key != "signature"}
    report["signature"]["value"] = calculate_hmac(unsigned, TEST_KEY)
    errors = verify_report(report, TEST_KEY)
    assert any("event_hash" in error or "previous_hash" in error for error in errors)


def test_wrong_key_rejects_report(client, app):
    create_two_visits(client, app)
    report = client.get("/integrity/1/report.json").get_json()
    errors = verify_report(report, bytes.fromhex("cd" * 32))
    assert any("HMAC verification failed" in error for error in errors)


def test_external_checkpoint_detects_report_rollback(client, app):
    create_two_visits(client, app)
    checkpoint = client.get("/integrity/1/checkpoint.json").get_json()
    report = client.get("/integrity/1/report.json").get_json()
    # The saved checkpoint is at sequence two. A correctly signed, older report
    # cannot satisfy it; test the verifier's rollback guard with a seq-3 checkpoint.
    later_checkpoint = create_checkpoint(
        token_id=1,
        sequence=3,
        head_hash="f" * 64,
        created_at_utc="2026-12-22T00:00:00Z",
        key_id="tests-v1",
        key=TEST_KEY,
    )
    errors = verify_report(report, TEST_KEY, later_checkpoint)
    assert any("predates the external checkpoint" in error for error in errors)
    assert checkpoint["sequence"] == 2


def test_integrity_page_is_admin_protected_and_lists_chain_status(client, app):
    assert client.get("/integrity").status_code == 302
    create_two_visits(client, app)
    response = client.get("/integrity")
    assert response.status_code == 200
    assert b"Per-token chain status" in response.data
    assert b"CHAIN VALID" in response.data
    assert b"Export signed report" in response.data


def test_export_requires_valid_dedicated_hmac_key(tmp_path):
    app = create_app(
        {
            "TESTING": True,
            "SECRET_KEY": "test-only-secret-key-that-is-at-least-32-bytes-long",
            "ADMIN_PASSWORD_HASH": generate_password_hash("Correct-Horse-Battery-27!"),
            "DATABASE": str(tmp_path / "no-key.sqlite3"),
            "TRUSTED_HOSTS": ["localhost", "127.0.0.1"],
            "REPORT_HMAC_KEY": "not-a-valid-hex-key",
        }
    )
    client = app.test_client()
    login(client)
    page = client.get("/tokens")
    csrf = re.search(rb'name="csrf_token" value="([^"]+)"', page.data).group(1).decode()
    post = client.post("/tokens", data={"csrf_token": csrf, "name": "No Key", "token_type": "url"})
    first = client.get(post.headers["Location"])
    token_url = re.search(rb'id="created-token-url"[^>]*value="([^"]+)"', first.data).group(1).decode()
    client.get(urlsplit(token_url).path)
    assert client.get("/integrity/1/report.json").status_code == 503


def test_offline_verify_cli_accepts_valid_report_and_external_checkpoint(tmp_path):
    event = {
        "event_id": 1,
        "token_id": 7,
        "sequence_number": 1,
        "occurred_at": "2026-12-22T00:00:01.000Z",
        "ip_address": "192.0.2.0",
        "user_agent": "Mozilla/5.0",
        "referer": "",
        "http_method": "GET",
        "noise_classification": "Browser",
        "noise_reason": "Browser indicators matched.",
        "noise_confidence": 85,
        "noise_indicators": ["Accept header"],
        "previous_hash": GENESIS_HASH,
    }
    event["event_hash"] = calculate_event_hash(event)
    token = {"id": 7, "name": "CLI test", "token_type": "url", "created_at": "2026-12-22T00:00:00Z"}
    report = create_report(
        token=token,
        events=[event],
        legacy_unsealed_count=0,
        generated_at_utc="2026-12-22T00:01:00Z",
        key_id="tests-v1",
        key=TEST_KEY,
    )
    checkpoint = report["checkpoint"]

    report_path = tmp_path / "report.json"
    checkpoint_path = tmp_path / "checkpoint.json"
    key_path = tmp_path / "report_hmac.key"
    report_path.write_text(json.dumps(report), encoding="utf-8")
    checkpoint_path.write_text(json.dumps(checkpoint), encoding="utf-8")
    key_path.write_text(TEST_KEY_HEX, encoding="utf-8")

    script = Path(__file__).resolve().parents[1] / "verify.py"
    result = subprocess.run(
        [sys.executable, str(script), str(report_path), "--key-file", str(key_path), "--checkpoint", str(checkpoint_path)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert result.stdout.startswith("VALID")
