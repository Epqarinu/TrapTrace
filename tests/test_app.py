from __future__ import annotations

import re

import pytest
from werkzeug.security import generate_password_hash

from app import LoginRateLimiter, create_app


@pytest.fixture()
def app(tmp_path):
    test_app = create_app(
        {
            "TESTING": True,
            "SECRET_KEY": "test-only-secret-key-that-is-at-least-32-bytes-long",
            "ADMIN_PASSWORD_HASH": generate_password_hash("Correct-Horse-Battery-27!"),
            "SESSION_COOKIE_SECURE": False,
            "LOGIN_MAX_ATTEMPTS": 3,
            "LOGIN_WINDOW_SECONDS": 300,
            "DATABASE": str(tmp_path / "traptrace-test.sqlite3"),
            "TRUSTED_HOSTS": ["localhost", "127.0.0.1"],
        }
    )
    yield test_app


@pytest.fixture()
def client(app):
    return app.test_client()


def get_csrf_token(client) -> str:
    response = client.get("/login")
    assert response.status_code == 200
    match = re.search(rb'name="csrf_token" value="([^"]+)"', response.data)
    assert match, "CSRF token input was not rendered"
    return match.group(1).decode("utf-8")


def login(client) -> None:
    csrf = get_csrf_token(client)
    response = client.post(
        "/login",
        data={"password": "Correct-Horse-Battery-27!", "csrf_token": csrf},
    )
    assert response.status_code == 302


def test_health_endpoint_is_public_and_minimal(client):
    response = client.get("/health")
    assert response.status_code == 200
    assert response.get_json() == {"status": "ok", "service": "TrapTrace"}


def test_dashboard_requires_authentication(client):
    response = client.get("/dashboard")
    assert response.status_code == 302
    assert "/login" in response.headers["Location"]


def test_login_rejects_missing_or_invalid_csrf(client):
    response = client.post("/login", data={"password": "Correct-Horse-Battery-27!"})
    assert response.status_code == 400
    csrf = get_csrf_token(client)
    response = client.post(
        "/login",
        data={"password": "Correct-Horse-Battery-27!", "csrf_token": "wrong-token"},
    )
    assert response.status_code == 400


def test_login_rejects_wrong_password(client):
    csrf = get_csrf_token(client)
    response = client.post(
        "/login",
        data={"password": "not-the-password", "csrf_token": csrf},
        follow_redirects=True,
    )
    assert response.status_code == 200
    assert b"Invalid credentials" in response.data
    assert b"Control room" not in response.data


def test_login_accepts_correct_password_and_opens_dashboard(client):
    csrf = get_csrf_token(client)
    response = client.post(
        "/login",
        data={"password": "Correct-Horse-Battery-27!", "csrf_token": csrf},
        follow_redirects=True,
    )
    assert response.status_code == 200
    assert b"Control room" in response.data
    assert b"Workspace overview" in response.data


def test_logout_requires_csrf_and_clears_session(client):
    login(client)
    with client.session_transaction() as session:
        csrf_after_login = session["csrf_token"]
    bad_logout = client.post("/logout", data={"csrf_token": "invalid"})
    assert bad_logout.status_code == 400
    good_logout = client.post("/logout", data={"csrf_token": csrf_after_login})
    assert good_logout.status_code == 302
    dashboard = client.get("/dashboard")
    assert dashboard.status_code == 302
    assert "/login" in dashboard.headers["Location"]


def test_security_headers_are_present(client):
    response = client.get("/login")
    assert response.headers["X-Content-Type-Options"] == "nosniff"
    assert response.headers["X-Frame-Options"] == "DENY"
    assert "frame-ancestors 'none'" in response.headers["Content-Security-Policy"]
    assert response.headers["Cache-Control"] == "no-store"


def test_login_rate_limit_returns_429(app, client):
    limiter = app.extensions["traptrace_login_limiter"]
    limiter.record_failure("127.0.0.1")
    limiter.record_failure("127.0.0.1")
    limiter.record_failure("127.0.0.1")
    csrf = get_csrf_token(client)
    response = client.post("/login", data={"password": "wrong", "csrf_token": csrf})
    assert response.status_code == 429


def test_app_refuses_missing_production_secrets():
    # Supplying test_config must isolate the app factory from both process
    # environment variables and any local .env file.
    with pytest.raises(RuntimeError, match="TRAPTRACE_SECRET_KEY"):
        create_app({"ADMIN_PASSWORD_HASH": generate_password_hash("anything")})


def test_app_refuses_default_placeholder_secret_key():
    with pytest.raises(RuntimeError, match="strong random TRAPTRACE_SECRET_KEY"):
        create_app(
            {
                "TESTING": True,
                "SECRET_KEY": "REPLACE_WITH_RANDOM_64_HEX_CHARACTERS",
                "ADMIN_PASSWORD_HASH": generate_password_hash("anything"),
            }
        )


@pytest.mark.parametrize("unsafe_secret", ["", "   ", "replace_with_random_64_hex_characters", "short"])
def test_app_refuses_empty_placeholder_or_weak_secret_key(unsafe_secret):
    with pytest.raises(RuntimeError, match="strong random TRAPTRACE_SECRET_KEY"):
        create_app(
            {
                "TESTING": True,
                "SECRET_KEY": unsafe_secret,
                "ADMIN_PASSWORD_HASH": generate_password_hash("anything"),
            }
        )


def test_test_config_does_not_load_local_dotenv(tmp_path, monkeypatch):
    (tmp_path / ".env").write_text(
        "TRAPTRACE_SECRET_KEY=this-secret-is-long-enough-for-tests-123456\n"
        "TRAPTRACE_ADMIN_PASSWORD_HASH=pbkdf2:sha256:600000$example$example\n",
        encoding="utf-8",
    )
    monkeypatch.chdir(tmp_path)
    with pytest.raises(RuntimeError, match="TRAPTRACE_SECRET_KEY"):
        create_app({"ADMIN_PASSWORD_HASH": generate_password_hash("anything")})


def test_login_rate_limiter_expires_old_attempts():
    limiter = LoginRateLimiter(max_attempts=2, window_seconds=10)
    limiter.record_failure("client-a", now=100.0)
    limiter.record_failure("client-a", now=105.0)
    assert limiter.is_limited("client-a", now=109.0) is True
    assert limiter.is_limited("client-a", now=116.0) is False


def test_login_rate_limiter_bounds_client_storage():
    limiter = LoginRateLimiter(max_attempts=2, window_seconds=10, max_clients=2)
    limiter.record_failure("client-a", now=1.0)
    limiter.record_failure("client-b", now=1.0)
    limiter.record_failure("client-c", now=1.0)
    assert len(limiter._attempts) == 2
    assert "client-a" not in limiter._attempts
