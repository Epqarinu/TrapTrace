"""TrapTrace MVP: secure admin access, tracking, classification, evidence, and alerts.

Feature 01: secure admin access.
Feature 02: SQLite WAL storage, token management, and tracking endpoint.
Feature 03: NoiseLens request classification and protected event timeline.
Feature 04: TraceProof SHA-256 chains, HMAC v1 and Ed25519 v2 reports/checkpoints.
Feature 05: Telegram outbox worker, notification settings, and compact SOC UI.
Feature 06: OpenTimestamps anchors for signed Ed25519 checkpoints.
Feature 07: NoiseLens provider-specific preview-source trust assessment.
"""

from __future__ import annotations

import hashlib
import hmac
import io
import ipaddress
import json
import os
import re
import secrets
import sqlite3
import threading
import time
import zipfile
from collections import OrderedDict, deque
from datetime import datetime, timezone
from functools import wraps
from pathlib import Path
from typing import Any, Callable
from urllib.parse import urlsplit, urlunsplit

from dotenv import load_dotenv
from flask import (
    Flask,
    Response,
    abort,
    flash,
    g,
    jsonify,
    redirect,
    render_template,
    request,
    send_file,
    session,
    url_for,
)
from werkzeug.security import check_password_hash
from waitress import serve

from telegram_alerts import build_telegram_message, deliver_telegram_message

from noiselens import classify_visit, normalize_trusted_preview_cidrs
from traceproof import (
    GENESIS_HASH,
    TraceProofError,
    calculate_event_hash,
    create_report,
    create_report_v2,
    ed25519_public_key_fingerprint,
    ed25519_public_key_pem,
    load_ed25519_private_key,
    load_ed25519_public_key,
)
from decoy_docx import build_decoy_docx, safe_docx_filename, transparent_pixel_png
from mitre_mapping import DOCX_BEACON_INDICATOR, FIRE_DRILL_INDICATOR, event_mitre_note, event_mitre_tags
from ots_integration import (
    MAX_CHECKPOINT_BYTES,
    MAX_PROOF_BYTES,
    OpenTimestampsError,
    resolve_ots_executable,
    stamp_checkpoint_file,
    upgrade_timestamp_file,
)


TOKEN_TYPES = {"url", "document", "email", "other"}
TOKEN_PATTERN = re.compile(r"^[A-Za-z0-9_-]{20,128}$")


class LoginRateLimiter:
    """Small process-local login limiter for a single app process."""

    def __init__(
        self,
        max_attempts: int = 5,
        window_seconds: int = 300,
        max_clients: int = 4096,
    ) -> None:
        self.max_attempts = max_attempts
        self.window_seconds = window_seconds
        self.max_clients = max_clients
        self._attempts: OrderedDict[str, deque[float]] = OrderedDict()
        self._lock = threading.Lock()

    def is_limited(self, key: str, now: float | None = None) -> bool:
        current = time.monotonic() if now is None else now
        cutoff = current - self.window_seconds
        with self._lock:
            attempts = self._attempts.get(key)
            if attempts is None:
                return False
            while attempts and attempts[0] <= cutoff:
                attempts.popleft()
            if not attempts:
                self._attempts.pop(key, None)
                return False
            self._attempts.move_to_end(key)
            return len(attempts) >= self.max_attempts

    def record_failure(self, key: str, now: float | None = None) -> None:
        current = time.monotonic() if now is None else now
        cutoff = current - self.window_seconds
        with self._lock:
            attempts = self._attempts.get(key)
            if attempts is None:
                if len(self._attempts) >= self.max_clients:
                    self._attempts.popitem(last=False)
                attempts = deque()
                self._attempts[key] = attempts
            else:
                self._attempts.move_to_end(key)
            while attempts and attempts[0] <= cutoff:
                attempts.popleft()
            attempts.append(current)

    def clear(self, key: str) -> None:
        with self._lock:
            self._attempts.pop(key, None)


class TrackingRateLimiter:
    """Bounded process-local sliding-window limiter for public tracking routes."""

    def __init__(
        self,
        max_requests: int = 60,
        window_seconds: int = 60,
        max_clients: int = 8192,
    ) -> None:
        self.max_requests = max(1, int(max_requests))
        self.window_seconds = max(1, int(window_seconds))
        self.max_clients = max(128, int(max_clients))
        self._requests: OrderedDict[str, deque[float]] = OrderedDict()
        self._lock = threading.Lock()

    def allow(self, key: str, now: float | None = None) -> tuple[bool, int]:
        current = time.monotonic() if now is None else now
        cutoff = current - self.window_seconds
        with self._lock:
            hits = self._requests.get(key)
            if hits is None:
                if len(self._requests) >= self.max_clients:
                    self._requests.popitem(last=False)
                hits = deque()
                self._requests[key] = hits
            else:
                self._requests.move_to_end(key)

            while hits and hits[0] <= cutoff:
                hits.popleft()

            if len(hits) >= self.max_requests:
                retry_after = max(1, int(self.window_seconds - (current - hits[0])))
                return False, retry_after

            hits.append(current)
            return True, 0


def _tracking_rate_limit_key(token: str, remote_addr: str | None) -> str:
    """Hash both values so raw client addresses are not retained by the limiter."""
    token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
    client_hash = hashlib.sha256((remote_addr or "unknown-client").encode("utf-8")).hexdigest()
    return hashlib.sha256(f"{token_hash}:{client_hash}".encode("ascii")).hexdigest()


def _env_bool(value: str | None, default: bool = False) -> bool:
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _sha256_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def _safe_header(value: str | None, max_length: int) -> str:
    """Remove control characters and bound an untrusted HTTP header value."""
    if not value:
        return ""
    cleaned = "".join(ch for ch in value if ch >= " " and ch != "\x7f")
    return cleaned[:max_length]


def _sanitize_referer(value: str | None) -> str:
    """Keep only the origin and path; discard credentials, query, and fragment."""
    raw = _safe_header(value, 2048)
    if not raw:
        return ""
    try:
        parsed = urlsplit(raw)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname:
            return ""
        host = parsed.hostname.encode("idna").decode("ascii")
        if ":" in host and not host.startswith("["):
            host = f"[{host}]"
        port = f":{parsed.port}" if parsed.port else ""
        return urlunsplit((parsed.scheme, host + port, parsed.path[:512], "", ""))[:768]
    except (ValueError, UnicodeError):
        return ""


def _privacy_ip(raw_ip: str | None, store_full_ip: bool) -> str:
    """Return a full IP only when explicitly enabled; otherwise mask it."""
    if not raw_ip:
        return "unknown"
    try:
        address = ipaddress.ip_address(raw_ip)
        if store_full_ip:
            return str(address)
        prefix = 24 if address.version == 4 else 48
        return str(ipaddress.ip_network(f"{address}/{prefix}", strict=False).network_address)
    except ValueError:
        return "unknown"


def _csrf_token() -> str:
    token = session.get("csrf_token")
    if not isinstance(token, str) or len(token) < 32:
        token = secrets.token_urlsafe(32)
        session["csrf_token"] = token
    return token


def _validate_csrf() -> None:
    supplied = request.form.get("csrf_token", "")
    expected = session.get("csrf_token", "")
    if not isinstance(supplied, str) or not isinstance(expected, str):
        abort(400, description="Invalid CSRF token.")
    if not supplied or not expected or not hmac.compare_digest(supplied, expected):
        abort(400, description="Invalid CSRF token.")


def admin_required(view: Callable[..., Any]) -> Callable[..., Any]:
    @wraps(view)
    def wrapped(*args: Any, **kwargs: Any) -> Any:
        if session.get("admin_authenticated") is not True:
            return redirect(url_for("login", next=request.path))
        return view(*args, **kwargs)

    return wrapped


def _connect_db(database_path: str, timeout: float, busy_timeout_ms: int) -> sqlite3.Connection:
    connection = sqlite3.connect(
        database_path,
        timeout=timeout,
        isolation_level=None,
        check_same_thread=False,
    )
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    connection.execute("PRAGMA synchronous = FULL")
    connection.execute(f"PRAGMA busy_timeout = {int(busy_timeout_ms)}")
    return connection


def _initialize_database(app: Flask) -> None:
    database_path = os.fspath(app.config["DATABASE"])
    if database_path != ":memory:":
        Path(database_path).parent.mkdir(parents=True, exist_ok=True)

    connection = _connect_db(
        database_path,
        float(app.config["SQLITE_TIMEOUT"]),
        int(app.config["SQLITE_BUSY_TIMEOUT_MS"]),
    )
    try:
        # WAL is persistent for this database file. Readers can continue while a
        # writer commits; SQLite still serializes writers, so writes use a short
        # BEGIN IMMEDIATE transaction.
        mode_row = connection.execute("PRAGMA journal_mode = WAL").fetchone()
        if not mode_row or str(mode_row[0]).lower() != "wal":
            raise RuntimeError("SQLite could not enable WAL journal mode.")
        connection.execute("PRAGMA synchronous = FULL")
        connection.executescript(
            """
            CREATE TABLE IF NOT EXISTS tokens (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                token_hash TEXT NOT NULL UNIQUE,
                token_prefix TEXT NOT NULL,
                name TEXT NOT NULL CHECK(length(name) BETWEEN 1 AND 80),
                token_type TEXT NOT NULL CHECK(token_type IN ('url', 'document', 'email', 'other')),
                created_at TEXT NOT NULL,
                is_active INTEGER NOT NULL DEFAULT 1 CHECK(is_active IN (0, 1)),
                last_seen_at TEXT
            );

            CREATE INDEX IF NOT EXISTS idx_tokens_created_at
                ON tokens(created_at DESC);
            CREATE INDEX IF NOT EXISTS idx_tokens_active
                ON tokens(is_active);

            CREATE TABLE IF NOT EXISTS events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                token_id INTEGER NOT NULL,
                occurred_at TEXT NOT NULL,
                ip_address TEXT NOT NULL DEFAULT 'unknown',
                user_agent TEXT NOT NULL DEFAULT '',
                referer TEXT NOT NULL DEFAULT '',
                http_method TEXT NOT NULL,
                FOREIGN KEY(token_id) REFERENCES tokens(id) ON DELETE RESTRICT
            );

            CREATE INDEX IF NOT EXISTS idx_events_token_time
                ON events(token_id, occurred_at DESC, id DESC);
            CREATE INDEX IF NOT EXISTS idx_events_occurred_at
                ON events(occurred_at DESC);
            """
        )
        # Additive migration keeps databases created by Feature 02 intact.
        # Existing events receive explicit Unknown defaults; they are not
        # retroactively classified because their original request headers
        # were not retained in full.
        existing_columns = {
            str(row["name"])
            for row in connection.execute("PRAGMA table_info(events)").fetchall()
        }
        new_columns = {
            "noise_classification": "TEXT NOT NULL DEFAULT 'Unknown'",
            "noise_reason": "TEXT NOT NULL DEFAULT 'This event predates NoiseLens.'",
            "noise_confidence": "INTEGER NOT NULL DEFAULT 0 CHECK(noise_confidence BETWEEN 0 AND 100)",
            "noise_indicators_json": "TEXT NOT NULL DEFAULT '[]'",
        }
        for column_name, column_definition in new_columns.items():
            if column_name not in existing_columns:
                connection.execute(
                    f"ALTER TABLE events ADD COLUMN {column_name} {column_definition}"
                )
        connection.execute(
            "CREATE INDEX IF NOT EXISTS idx_events_noise_classification "
            "ON events(noise_classification, occurred_at DESC, id DESC)"
        )
        # Feature 04: nullable integrity columns preserve old Feature 02/03 rows.
        # Only events captured after this migration are part of the verified chain.
        event_columns = {
            str(row["name"])
            for row in connection.execute("PRAGMA table_info(events)").fetchall()
        }
        integrity_columns = {
            "sequence_number": "INTEGER",
            "previous_hash": "TEXT",
            "event_hash": "TEXT",
        }
        for column_name, column_definition in integrity_columns.items():
            if column_name not in event_columns:
                connection.execute(
                    f"ALTER TABLE events ADD COLUMN {column_name} {column_definition}"
                )
        connection.executescript(
            """
            CREATE TABLE IF NOT EXISTS token_chain_heads (
                token_id INTEGER PRIMARY KEY,
                last_sequence INTEGER NOT NULL CHECK(last_sequence >= 0),
                last_hash TEXT NOT NULL CHECK(length(last_hash) = 64),
                updated_at TEXT NOT NULL,
                FOREIGN KEY(token_id) REFERENCES tokens(id) ON DELETE RESTRICT
            );

            CREATE UNIQUE INDEX IF NOT EXISTS idx_events_token_sequence
                ON events(token_id, sequence_number)
                WHERE sequence_number IS NOT NULL;

            CREATE TRIGGER IF NOT EXISTS protect_sealed_event_update
            BEFORE UPDATE ON events
            WHEN OLD.event_hash IS NOT NULL
            BEGIN
                SELECT RAISE(ABORT, 'TraceProof sealed events are immutable');
            END;

            CREATE TRIGGER IF NOT EXISTS protect_sealed_event_delete
            BEFORE DELETE ON events
            WHEN OLD.event_hash IS NOT NULL
            BEGIN
                SELECT RAISE(ABORT, 'TraceProof sealed events cannot be deleted');
            END;

            CREATE TABLE IF NOT EXISTS app_settings (
                setting_key TEXT PRIMARY KEY,
                setting_value TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS telegram_outbox (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                event_id INTEGER NOT NULL UNIQUE,
                token_id INTEGER NOT NULL,
                status TEXT NOT NULL,
                attempts INTEGER NOT NULL DEFAULT 0 CHECK(attempts >= 0),
                last_error TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL,
                sent_at TEXT,
                FOREIGN KEY(event_id) REFERENCES events(id) ON DELETE RESTRICT,
                FOREIGN KEY(token_id) REFERENCES tokens(id) ON DELETE RESTRICT
            );

            CREATE INDEX IF NOT EXISTS idx_telegram_outbox_status_created
                ON telegram_outbox(status, created_at DESC, id DESC);

            CREATE TABLE IF NOT EXISTS ots_anchors (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                token_id INTEGER NOT NULL,
                checkpoint_sequence INTEGER NOT NULL CHECK(checkpoint_sequence >= 0),
                checkpoint_head_hash TEXT NOT NULL CHECK(length(checkpoint_head_hash) = 64),
                checkpoint_sha256 TEXT NOT NULL CHECK(length(checkpoint_sha256) = 64),
                proof_sha256 TEXT NOT NULL CHECK(length(proof_sha256) = 64),
                checkpoint_filename TEXT NOT NULL,
                proof_filename TEXT NOT NULL,
                status TEXT NOT NULL CHECK(status IN (
                    'SUBMITTING', 'PENDING', 'BITCOIN_ATTESTATION_PRESENT', 'ERROR'
                )),
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                detail TEXT NOT NULL DEFAULT '',
                FOREIGN KEY(token_id) REFERENCES tokens(id) ON DELETE RESTRICT
            );

            CREATE INDEX IF NOT EXISTS idx_ots_anchors_token_created
                ON ots_anchors(token_id, created_at DESC, id DESC);
            CREATE INDEX IF NOT EXISTS idx_ots_anchors_checkpoint
                ON ots_anchors(token_id, checkpoint_sequence DESC, checkpoint_head_hash);

            CREATE UNIQUE INDEX IF NOT EXISTS idx_ots_anchors_unique_snapshot
                ON ots_anchors(token_id, checkpoint_sequence, checkpoint_head_hash);
            """
        )
        ots_columns = {
            str(row["name"])
            for row in connection.execute("PRAGMA table_info(ots_anchors)").fetchall()
        }
        if "proof_sha256" not in ots_columns:
            connection.execute(
                "ALTER TABLE ots_anchors ADD COLUMN proof_sha256 TEXT NOT NULL DEFAULT ''"
            )

        # Insert defaults only once; existing administrator choices survive updates.
        now = _utc_now()
        connection.execute(
            "INSERT OR IGNORE INTO app_settings (setting_key, setting_value, updated_at) VALUES (?, ?, ?)",
            ("telegram_enabled", "0", now),
        )
        connection.execute(
            "INSERT OR IGNORE INTO app_settings (setting_key, setting_value, updated_at) VALUES (?, ?, ?)",
            ("telegram_ignore_preview_bots", "1", now),
        )
    finally:
        connection.close()


def get_db() -> sqlite3.Connection:
    if "db" not in g:
        g.db = _connect_db(
            os.fspath(current_app_config("DATABASE")),
            float(current_app_config("SQLITE_TIMEOUT")),
            int(current_app_config("SQLITE_BUSY_TIMEOUT_MS")),
        )
    return g.db


def current_app_config(key: str) -> Any:
    # Importing current_app locally keeps the helper easy to use in tests.
    from flask import current_app

    return current_app.config[key]


def close_db(_error: BaseException | None = None) -> None:
    connection = g.pop("db", None)
    if connection is not None:
        connection.close()


def _write_transaction(
    connection: sqlite3.Connection,
    operation: Callable[[sqlite3.Connection], Any],
    retries: int = 3,
) -> Any:
    """Run one bounded, serialized write transaction."""
    for attempt in range(retries + 1):
        try:
            connection.execute("BEGIN IMMEDIATE")
            result = operation(connection)
            connection.commit()
            return result
        except sqlite3.OperationalError as exc:
            if connection.in_transaction:
                connection.rollback()
            message = str(exc).lower()
            if not ("locked" in message or "busy" in message) or attempt >= retries:
                raise
            time.sleep(0.05 * (2**attempt))
        except Exception:
            if connection.in_transaction:
                connection.rollback()
            raise
    raise sqlite3.OperationalError("Database remained busy after bounded retries.")


def _record_event_in_transaction(
    connection: sqlite3.Connection,
    app: Flask,
    *,
    token_id: int,
    occurred_at: str,
    ip_address: str,
    user_agent: str,
    referer: str,
    method: str,
    noise: dict[str, Any],
) -> int:
    """Insert one immutable event and advance its TraceProof head atomically.

    The caller must already be inside `_write_transaction` and must have
    resolved an active token. The same function is used for normal visits,
    DOCX image beacons, and the administrator's Fire Drill.
    """
    head = connection.execute(
        "SELECT last_sequence, last_hash FROM token_chain_heads WHERE token_id = ?",
        (token_id,),
    ).fetchone()
    sequence_number = int(head["last_sequence"]) + 1 if head else 1
    previous_hash = str(head["last_hash"]) if head else GENESIS_HASH
    indicators = noise.get("indicators", [])
    if not isinstance(indicators, list):
        indicators = []
    indicators_json = json.dumps(indicators, ensure_ascii=False, separators=(",", ":"))

    cursor = connection.execute(
        """INSERT INTO events
           (token_id, occurred_at, ip_address, user_agent, referer, http_method,
            noise_classification, noise_reason, noise_confidence,
            noise_indicators_json, sequence_number, previous_hash, event_hash)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL)""",
        (
            token_id, occurred_at, ip_address, user_agent, referer, method,
            str(noise.get("classification") or "Unknown"),
            str(noise.get("reason") or "No classification reason."),
            max(0, min(100, int(noise.get("confidence") or 0))),
            indicators_json, sequence_number, previous_hash,
        ),
    )
    event_id = int(cursor.lastrowid)
    event_for_hash = {
        "event_id": event_id,
        "token_id": token_id,
        "sequence_number": sequence_number,
        "occurred_at": occurred_at,
        "ip_address": ip_address,
        "user_agent": user_agent,
        "referer": referer,
        "http_method": method,
        "noise_classification": str(noise.get("classification") or "Unknown"),
        "noise_reason": str(noise.get("reason") or "No classification reason."),
        "noise_confidence": max(0, min(100, int(noise.get("confidence") or 0))),
        "noise_indicators": indicators,
        "previous_hash": previous_hash,
    }
    event_hash = calculate_event_hash(event_for_hash)
    connection.execute("UPDATE events SET event_hash = ? WHERE id = ?", (event_hash, event_id))
    connection.execute(
        """INSERT INTO token_chain_heads (token_id, last_sequence, last_hash, updated_at)
           VALUES (?, ?, ?, ?)
           ON CONFLICT(token_id) DO UPDATE SET
             last_sequence = excluded.last_sequence,
             last_hash = excluded.last_hash,
             updated_at = excluded.updated_at""",
        (token_id, sequence_number, event_hash, occurred_at),
    )
    connection.execute(
        "UPDATE tokens SET last_seen_at = ? WHERE id = ?",
        (occurred_at, token_id),
    )

    enabled = _get_app_setting(connection, "telegram_enabled", "0") == "1"
    ignore_preview = _get_app_setting(connection, "telegram_ignore_preview_bots", "1") == "1"
    has_credentials = bool(
        str(app.config.get("TELEGRAM_BOT_TOKEN") or "").strip()
        and str(app.config.get("TELEGRAM_CHAT_ID") or "").strip()
    )
    if enabled:
        if noise.get("classification") == "Preview Bot" and ignore_preview:
            notification_status = "suppressed"
            notification_error = "Preview bot notifications are suppressed by settings."
        elif not has_credentials:
            notification_status = "blocked"
            notification_error = "Telegram credentials are not configured."
        else:
            notification_status = "pending"
            notification_error = ""
        connection.execute(
            """INSERT INTO telegram_outbox
               (event_id, token_id, status, attempts, last_error, created_at)
               VALUES (?, ?, ?, 0, ?, ?)""",
            (event_id, token_id, notification_status, notification_error, occurred_at),
        )
    return event_id


def _event_indicators(raw_json: str) -> list[str]:
    try:
        value = json.loads(raw_json)
    except (TypeError, json.JSONDecodeError):
        return []
    if not isinstance(value, list):
        return []
    return [str(item)[:160] for item in value[:12] if isinstance(item, str)]


def _report_signing_key() -> bytes | None:
    """Read the dedicated 256-bit report key; never reuse Flask's session key."""
    raw = str(current_app_config("REPORT_HMAC_KEY") or "").strip()
    if not raw:
        return None
    try:
        key = bytes.fromhex(raw)
    except ValueError:
        raise TraceProofError("TRAPTRACE_REPORT_HMAC_KEY must be exactly 64 hexadecimal characters.")
    if len(key) != 32 or len(raw) != 64:
        raise TraceProofError("TRAPTRACE_REPORT_HMAC_KEY must decode to exactly 32 bytes.")
    return key


def _signing_key_id() -> str:
    value = str(current_app_config("REPORT_SIGNING_KEY_ID") or "local-v1").strip()
    if not value or len(value) > 64:
        return "local-v1"
    return value


def _resolve_project_path(raw_path: str) -> Path:
    path = Path(raw_path).expanduser()
    if not path.is_absolute():
        path = Path(current_app_config("PROJECT_ROOT")) / path
    return path.resolve()


def _ed25519_signer_config() -> dict[str, Any] | None:
    """Load the configured Ed25519 signing key and validate its public pair.

    Returning None means Ed25519 is not configured and the legacy HMAC signer
    may be used. A configured-but-invalid key is an error, never a silent
    fallback to HMAC.
    """
    private_raw = str(current_app_config("ED25519_PRIVATE_KEY_PATH") or "").strip()
    public_raw = str(current_app_config("ED25519_PUBLIC_KEY_PATH") or "").strip()
    if not private_raw:
        return None

    private_path = _resolve_project_path(private_raw)
    try:
        private_key = load_ed25519_private_key(private_path.read_bytes())
    except OSError as exc:
        raise TraceProofError(f"Cannot read configured Ed25519 private key: {exc}") from exc

    derived_public_key = private_key.public_key()
    derived_fingerprint = ed25519_public_key_fingerprint(derived_public_key)
    if public_raw:
        public_path = _resolve_project_path(public_raw)
        try:
            public_key_pem = public_path.read_bytes()
        except OSError as exc:
            raise TraceProofError(f"Cannot read configured Ed25519 public key: {exc}") from exc
        configured_public_key = load_ed25519_public_key(public_key_pem)
        configured_fingerprint = ed25519_public_key_fingerprint(configured_public_key)
        if not hmac.compare_digest(derived_fingerprint, configured_fingerprint):
            raise TraceProofError("Configured Ed25519 private and public keys do not match.")
    else:
        public_key_pem = ed25519_public_key_pem(derived_public_key)

    key_id = str(current_app_config("ED25519_KEY_ID") or "traptrace-ed25519-v2").strip()
    if not re.fullmatch(r"[A-Za-z0-9._-]{1,64}", key_id):
        raise TraceProofError(
            "TRAPTRACE_ED25519_KEY_ID must contain 1-64 letters, digits, dots, underscores, or hyphens."
        )
    return {
        "private_key": private_key,
        "public_key": derived_public_key,
        "public_key_pem": public_key_pem,
        "public_key_fingerprint": derived_fingerprint,
        "key_id": key_id,
    }


def _report_signing_is_configured() -> bool:
    """Return whether either the preferred Ed25519 or legacy HMAC signer exists."""
    if str(current_app_config("ED25519_PRIVATE_KEY_PATH") or "").strip():
        _ed25519_signer_config()
        return True
    return _report_signing_key() is not None


def _row_to_trace_event(row: sqlite3.Row) -> dict[str, Any]:
    return {
        "id": int(row["id"]),
        "token_id": int(row["token_id"]),
        "sequence_number": int(row["sequence_number"]),
        "occurred_at": str(row["occurred_at"]),
        "ip_address": str(row["ip_address"]),
        "user_agent": str(row["user_agent"]),
        "referer": str(row["referer"]),
        "http_method": str(row["http_method"]),
        "noise_classification": str(row["noise_classification"]),
        "noise_reason": str(row["noise_reason"]),
        "noise_confidence": int(row["noise_confidence"]),
        "noise_indicators_json": str(row["noise_indicators_json"]),
        "previous_hash": str(row["previous_hash"]),
        "event_hash": str(row["event_hash"]),
    }


def _verify_database_chain(connection: sqlite3.Connection, token_id: int) -> dict[str, Any]:
    """Recompute a token's chain and compare it with the persisted chain head."""
    rows = connection.execute(
        """SELECT id, token_id, sequence_number, occurred_at, ip_address, user_agent,
                  referer, http_method, noise_classification, noise_reason,
                  noise_confidence, noise_indicators_json, previous_hash, event_hash
           FROM events WHERE token_id = ? AND sequence_number IS NOT NULL
           ORDER BY sequence_number ASC""",
        (token_id,),
    ).fetchall()
    previous_hash = GENESIS_HASH
    errors: list[str] = []
    expected_sequence = 1
    for row in rows:
        event = _row_to_trace_event(row)
        if event["sequence_number"] != expected_sequence:
            errors.append(
                f"Expected sequence {expected_sequence}, found {event['sequence_number']}."
            )
        if event["previous_hash"] != previous_hash:
            errors.append(f"Previous hash mismatch at sequence {event['sequence_number']}.")
        try:
            calculated = calculate_event_hash({
                "event_id": event["id"],
                "token_id": event["token_id"],
                "sequence_number": event["sequence_number"],
                "occurred_at": event["occurred_at"],
                "ip_address": event["ip_address"],
                "user_agent": event["user_agent"],
                "referer": event["referer"],
                "http_method": event["http_method"],
                "noise_classification": event["noise_classification"],
                "noise_reason": event["noise_reason"],
                "noise_confidence": event["noise_confidence"],
                # The stored list is part of the canonical hash payload. Do not
                # truncate or normalize it during verification.
                "noise_indicators": json.loads(event["noise_indicators_json"]),
                "previous_hash": event["previous_hash"],
            })
        except (KeyError, TypeError, ValueError) as exc:
            errors.append(f"Could not hash sequence {event['sequence_number']}: {exc}")
            calculated = ""
        if not hmac.compare_digest(calculated, event["event_hash"]):
            errors.append(f"Event hash mismatch at sequence {event['sequence_number']}.")
        previous_hash = event["event_hash"]
        expected_sequence += 1

    head = connection.execute(
        "SELECT last_sequence, last_hash FROM token_chain_heads WHERE token_id = ?",
        (token_id,),
    ).fetchone()
    expected_last_sequence = len(rows)
    expected_last_hash = previous_hash if rows else GENESIS_HASH
    if head is None:
        if rows:
            errors.append("Chain head row is missing.")
        actual_sequence = 0
        actual_hash = GENESIS_HASH
    else:
        actual_sequence = int(head["last_sequence"])
        actual_hash = str(head["last_hash"])
        if actual_sequence != expected_last_sequence:
            errors.append("Stored chain-head sequence does not match the events.")
        if actual_hash != expected_last_hash:
            errors.append("Stored chain-head hash does not match the events.")

    legacy_count = int(connection.execute(
        "SELECT COUNT(*) FROM events WHERE token_id = ? AND sequence_number IS NULL",
        (token_id,),
    ).fetchone()[0])
    return {
        "valid": not errors,
        "errors": errors,
        "event_count": len(rows),
        "legacy_unsealed_count": legacy_count,
        "last_sequence": actual_sequence,
        "last_hash": actual_hash,
    }


def _json_download(payload: dict[str, Any], filename: str):
    response = jsonify(payload)
    response.headers["Content-Disposition"] = f'attachment; filename="{filename}"'
    response.headers["Content-Type"] = "application/json; charset=utf-8"
    return response


def _build_token_report(
    connection: sqlite3.Connection,
    token_id: int,
) -> tuple[sqlite3.Row, dict[str, Any]]:
    """Build a report only after checking the live database chain."""
    token_row = connection.execute(
        "SELECT id, name, token_type, created_at FROM tokens WHERE id = ?",
        (token_id,),
    ).fetchone()
    if token_row is None:
        abort(404)
    ed25519_signer = _ed25519_signer_config()
    hmac_key = None if ed25519_signer else _report_signing_key()
    if ed25519_signer is None and hmac_key is None:
        abort(503, description=(
            "Configure Ed25519 PEM keys (TRAPTRACE_ED25519_PRIVATE_KEY_PATH) "
            "or the legacy TRAPTRACE_REPORT_HMAC_KEY before exporting evidence."
        ))
    chain_status = _verify_database_chain(connection, token_id)
    if not chain_status["valid"]:
        abort(409, description="The database chain is invalid. Do not export trusted evidence.")
    rows = connection.execute(
        """SELECT id, token_id, sequence_number, occurred_at, ip_address, user_agent,
                  referer, http_method, noise_classification, noise_reason,
                  noise_confidence, noise_indicators_json, previous_hash, event_hash
           FROM events WHERE token_id = ? AND sequence_number IS NOT NULL
           ORDER BY sequence_number ASC""",
        (token_id,),
    ).fetchall()
    generated_at = _utc_now()
    if ed25519_signer is not None:
        report = create_report_v2(
            token=dict(token_row),
            events=[_row_to_trace_event(row) for row in rows],
            legacy_unsealed_count=chain_status["legacy_unsealed_count"],
            generated_at_utc=generated_at,
            key_id=ed25519_signer["key_id"],
            private_key=ed25519_signer["private_key"],
        )
    else:
        report = create_report(
            token=dict(token_row),
            events=[_row_to_trace_event(row) for row in rows],
            legacy_unsealed_count=chain_status["legacy_unsealed_count"],
            generated_at_utc=generated_at,
            key_id=_signing_key_id(),
            key=hmac_key,
        )
    return token_row, report


def _ots_artifact_path(app: Flask, filename: str) -> Path:
    """Resolve a stored OTS artifact using a basename-only database value."""
    if not isinstance(filename, str) or not filename or Path(filename).name != filename:
        raise OpenTimestampsError("Stored OpenTimestamps artifact filename is invalid.")
    directory = Path(app.config["OTS_DATA_DIR"]).resolve()
    candidate = (directory / filename).resolve()
    if candidate.parent != directory:
        raise OpenTimestampsError("Stored OpenTimestamps artifact path escaped its data directory.")
    return candidate


def _load_ots_anchor_artifacts(
    app: Flask,
    connection: sqlite3.Connection,
    token_id: int,
) -> tuple[dict[str, Any] | None, bytes | None, bytes | None]:
    """Load the newest usable anchor and its exact checkpoint/proof bytes."""
    row = connection.execute(
        """SELECT * FROM ots_anchors
           WHERE token_id = ? AND status IN ('PENDING', 'BITCOIN_ATTESTATION_PRESENT')
           ORDER BY id DESC LIMIT 1""",
        (token_id,),
    ).fetchone()
    if row is None:
        return None, None, None
    checkpoint_path = _ots_artifact_path(app, str(row["checkpoint_filename"]))
    proof_path = _ots_artifact_path(app, str(row["proof_filename"]))
    if not checkpoint_path.is_file() or not proof_path.is_file():
        return None, None, None
    if checkpoint_path.stat().st_size > MAX_CHECKPOINT_BYTES:
        raise OpenTimestampsError("Stored OTS checkpoint exceeds the 1 MiB safety limit.")
    if proof_path.stat().st_size > MAX_PROOF_BYTES:
        raise OpenTimestampsError("Stored OTS proof exceeds the 5 MiB safety limit.")
    checkpoint_bytes = checkpoint_path.read_bytes()
    proof_bytes = proof_path.read_bytes()
    if hashlib.sha256(checkpoint_bytes).hexdigest() != str(row["checkpoint_sha256"]):
        raise OpenTimestampsError("Stored OTS checkpoint bytes no longer match their recorded SHA-256 digest.")
    expected_proof_digest = str(row["proof_sha256"] or "")
    actual_proof_digest = hashlib.sha256(proof_bytes).hexdigest()
    if not expected_proof_digest or actual_proof_digest != expected_proof_digest:
        raise OpenTimestampsError("Stored OTS proof bytes no longer match their recorded SHA-256 digest.")
    return dict(row), checkpoint_bytes, proof_bytes


def _evidence_bundle(
    report: dict[str, Any],
    token_name: str,
    public_key_pem: bytes | None = None,
    ots_anchor: dict[str, Any] | None = None,
    ots_checkpoint_bytes: bytes | None = None,
    ots_proof_bytes: bytes | None = None,
) -> bytes:
    """Package a signed report and the verifier material needed for offline checks."""
    project_dir = Path(__file__).resolve().parent
    report_bytes = json.dumps(report, ensure_ascii=False, sort_keys=True, indent=2).encode("utf-8")
    checkpoint_bytes = json.dumps(
        report["checkpoint"], ensure_ascii=False, sort_keys=True, indent=2
    ).encode("utf-8")
    verifier_bytes = (project_dir / "verify.py").read_bytes()
    traceproof_bytes = (project_dir / "traceproof.py").read_bytes()
    created_at = _utc_now()
    is_ed25519 = report.get("report_version") == 2
    public_key_bytes = public_key_pem if is_ed25519 else None
    if is_ed25519 and not public_key_bytes:
        raise TraceProofError("Evidence Report v2 bundle requires the matching Ed25519 public key PEM.")

    public_key_digest = (
        f"public-key.pem: {hashlib.sha256(public_key_bytes).hexdigest()}\n"
        if public_key_bytes else ""
    )
    include_ots = bool(ots_anchor and ots_checkpoint_bytes and ots_proof_bytes)
    ots_checkpoint_name = "ots-checkpoint.json"
    ots_proof_name = "ots-checkpoint.json.ots"
    ots_metadata_bytes = b""
    ots_digest_lines = ""
    if include_ots:
        ots_metadata = {
            "protocol": "OpenTimestamps",
            "status": str(ots_anchor["status"]),
            "anchor_id": int(ots_anchor["id"]),
            "token_id": int(ots_anchor["token_id"]),
            "checkpoint_sequence": int(ots_anchor["checkpoint_sequence"]),
            "checkpoint_head_hash": str(ots_anchor["checkpoint_head_hash"]),
            "checkpoint_sha256": str(ots_anchor["checkpoint_sha256"]),
            "proof_sha256": str(ots_anchor["proof_sha256"]),
            "recorded_at_utc": str(ots_anchor["created_at"]),
            "proof_file": ots_proof_name,
            "target_file": ots_checkpoint_name,
            "meaning": (
                "The OTS proof commits to the exact checkpoint file included in this bundle. "
                "A Bitcoin block-header attestation, when present, still requires independent "
                "Bitcoin-header verification; it is not a claim that TrapTrace validated a node."
            ),
        }
        ots_metadata_bytes = json.dumps(
            ots_metadata, ensure_ascii=False, sort_keys=True, indent=2
        ).encode("utf-8")
        ots_digest_lines = (
            f"{ots_checkpoint_name}: {hashlib.sha256(ots_checkpoint_bytes).hexdigest()}\n"
            f"{ots_proof_name}: {hashlib.sha256(ots_proof_bytes).hexdigest()}\n"
            f"ots-anchor.json: {hashlib.sha256(ots_metadata_bytes).hexdigest()}\n"
        )
    report_description = (
        "Ed25519-signed Evidence Report v2; verify with the trusted public key."
        if is_ed25519 else "Legacy HMAC-SHA256 Evidence Report v1; verification requires the shared key."
    )
    verification_command = (
        "python verify.py evidence-report.json --public-key public-key.pem --checkpoint checkpoint.json"
        if is_ed25519 else
        "python verify.py evidence-report.json --key-file <external-hmac-key-file> --checkpoint checkpoint.json"
    )
    trust_note = (
        "The public key is included for convenience, but its fingerprint must be compared "
        "with a trusted fingerprint obtained through an independent channel. The private key is never included.\n"
        if is_ed25519 else
        "The HMAC key is intentionally NOT included. Obtain it through a separate trusted channel.\n"
    )
    signature_limit = (
        "Ed25519 permits verification with a public key, but the verifier must trust that "
        "public key or its fingerprint through an independent channel. The private key must "
        "remain protected on the signing server.\n"
        if is_ed25519 else
        "HMAC-SHA256 is a shared-secret MAC, not a public-key signature. Anyone with the key "
        "can verify and create valid MACs.\n"
    )

    ots_verification_steps = (
        "For the OpenTimestamps proof, run: ots info ots-checkpoint.json.ots; "
        "then ots upgrade ots-checkpoint.json.ots if pending; finally ots verify ots-checkpoint.json.ots.\n"
        "Use a trusted Bitcoin Core node for strongest independent block-header verification.\n"
        if include_ots else ""
    )

    custody = (
        "TRAPTRACE CHAIN OF CUSTODY\n"
        "=========================\n"
        f"Bundle generated (UTC): {created_at}\n"
        f"Token ID: {report['token']['id']}\n"
        f"Token name: {token_name}\n"
        f"Report version: {report['report_version']}\n"
        f"Hash algorithm: {report['chain']['algorithm']}\n"
        f"Signature algorithm: {report['signature']['algorithm']}\n"
        f"Signing key ID: {report['signature']['key_id']}\n"
        f"Event count: {report['chain']['event_count']}\n"
        f"First sequence: {report['chain']['first_sequence']}\n"
        f"Last sequence: {report['chain']['last_sequence']}\n"
        f"Chain head: {report['chain']['last_hash']}\n\n"
        "SHA-256 FILE DIGESTS\n"
        f"evidence-report.json: {hashlib.sha256(report_bytes).hexdigest()}\n"
        f"checkpoint.json: {hashlib.sha256(checkpoint_bytes).hexdigest()}\n"
        f"verify.py: {hashlib.sha256(verifier_bytes).hexdigest()}\n"
        f"traceproof.py: {hashlib.sha256(traceproof_bytes).hexdigest()}\n"
        f"{public_key_digest}"
        f"{ots_digest_lines}\n"
        "CONTENTS\n"
        f"- evidence-report.json: {report_description}\n"
        "- checkpoint.json: separately exportable signed chain checkpoint.\n"
        "- verify.py and traceproof.py: offline report verifier and its local helper.\n"
        "- public-key.pem: included only for v2 signature verification; fingerprint trust is external.\n"
        + ("- ots-checkpoint.json and ots-checkpoint.json.ots: exact checkpoint snapshot and OpenTimestamps proof.\n"
           "- ots-anchor.json: metadata linking the proof to its checkpoint sequence and head.\n"
           if include_ots else "- No OpenTimestamps proof was available when this bundle was exported.\n")
        + "- CHAIN_OF_CUSTODY.txt: package metadata and file digests.\n\n"
        "VERIFICATION\n"
        f"Run: {verification_command}\n"
        + ots_verification_steps
        + f"{trust_note}\n"
        "LIMITATIONS\n"
        f"{signature_limit}"
        "A checkpoint is an external trust anchor only when preserved away from the "
        "TrapTrace database host and protected independently. Signatures do not prove "
        "the truth of the event or the identity of the visitor.\n"
        + ("OpenTimestamps timestamps the exact checkpoint snapshot listed in ots-anchor.json. "
           "Pending attestations are not Bitcoin-confirmed timestamps. A Bitcoin block-header "
           "attestation must be independently checked against Bitcoin headers; the presence of "
           "an attestation in the .ots file alone is not that validation.\n"
           if include_ots else "OpenTimestamps proof was not included in this bundle.\n")
    )

    output = io.BytesIO()
    with zipfile.ZipFile(output, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as archive:
        archive.writestr("evidence-report.json", report_bytes)
        archive.writestr("checkpoint.json", checkpoint_bytes)
        archive.writestr("verify.py", verifier_bytes)
        archive.writestr("traceproof.py", traceproof_bytes)
        if public_key_bytes:
            archive.writestr("public-key.pem", public_key_bytes)
        if include_ots:
            archive.writestr(ots_checkpoint_name, ots_checkpoint_bytes)
            archive.writestr(ots_proof_name, ots_proof_bytes)
            archive.writestr("ots-anchor.json", ots_metadata_bytes)
        archive.writestr("CHAIN_OF_CUSTODY.txt", custody.encode("utf-8"))
    return output.getvalue()


def _validated_public_https_base(app: Flask) -> str:
    """Require a configured public HTTPS origin before making a remote DOCX."""
    base = str(app.config.get("PUBLIC_BASE_URL") or "").strip().rstrip("/")
    if not base:
        abort(
            503,
            description="Set TRAPTRACE_PUBLIC_BASE_URL to your public HTTPS origin before creating DOCX decoys.",
        )
    parsed = urlsplit(base)
    host = (parsed.hostname or "").lower()
    if parsed.scheme != "https" or not host or parsed.username or parsed.password or parsed.query or parsed.fragment:
        abort(503, description="DOCX decoys require a public HTTPS TRAPTRACE_PUBLIC_BASE_URL.")
    if host == "localhost" or host.endswith((".localhost", ".local", ".internal")):
        abort(503, description="The DOCX beacon host must be publicly reachable, not a local hostname.")
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        address = None
    if address is not None and not address.is_global:
        abort(503, description="The DOCX beacon host must be publicly reachable.")
    return base


def _event_filters(args: Any, connection: sqlite3.Connection) -> tuple[str, list[Any], str, str, int, int, list[sqlite3.Row], int, list[sqlite3.Row]]:
    """Build allow-listed filters and fetch one page of admin event rows."""
    classification = str(args.get("classification", "")).strip()
    allowed_classifications = {
        "Preview Bot",
        "Claimed Preview Bot (Unverified)",
        "Scanner",
        "Browser",
        "Unknown",
    }
    if classification not in allowed_classifications:
        classification = ""

    raw_token_id = str(args.get("token_id", "")).strip()
    token_id: int | None = None
    if raw_token_id:
        try:
            candidate = int(raw_token_id)
            if candidate > 0:
                token_id = candidate
        except ValueError:
            token_id = None

    page_text = str(args.get("page", "1")).strip()
    try:
        page = max(1, min(int(page_text), 1_000_000))
    except ValueError:
        page = 1
    per_page = 50

    clauses: list[str] = []
    parameters: list[Any] = []
    if classification:
        clauses.append("e.noise_classification = ?")
        parameters.append(classification)
    if token_id is not None:
        clauses.append("e.token_id = ?")
        parameters.append(token_id)

    where_sql = (" WHERE " + " AND ".join(clauses)) if clauses else ""
    total = int(
        connection.execute(
            "SELECT COUNT(*) FROM events AS e" + where_sql,
            parameters,
        ).fetchone()[0]
    )
    pages = max(1, (total + per_page - 1) // per_page)
    page = min(page, pages)
    offset = (page - 1) * per_page
    rows = connection.execute(
        """SELECT e.id, e.token_id, e.occurred_at, e.ip_address, e.user_agent,
                  e.referer, e.http_method, e.noise_classification, e.noise_reason,
                  e.noise_confidence, e.noise_indicators_json, t.name AS token_name,
                  t.token_type
           FROM events AS e
           JOIN tokens AS t ON t.id = e.token_id"""
        + where_sql
        + " ORDER BY e.occurred_at DESC, e.id DESC LIMIT ? OFFSET ?",
        [*parameters, per_page, offset],
    ).fetchall()
    tokens_for_filter = connection.execute(
        "SELECT id, name FROM tokens ORDER BY name COLLATE NOCASE, id"
    ).fetchall()
    return where_sql, parameters, classification, raw_token_id, page, pages, rows, total, tokens_for_filter


def _generate_token() -> str:
    # 32 bytes of randomness encoded as URL-safe base64 (~256 bits of entropy).
    return secrets.token_urlsafe(32)


def _create_token(connection: sqlite3.Connection, name: str, token_type: str) -> tuple[int, str]:
    for _ in range(3):
        plaintext_token = _generate_token()
        token_hash = _sha256_token(plaintext_token)
        token_prefix = plaintext_token[:8]
        try:
            token_id = _write_transaction(
                connection,
                lambda conn: _insert_token(conn, token_hash, token_prefix, name, token_type),
            )
            return int(token_id), plaintext_token
        except sqlite3.IntegrityError:
            # A token hash collision is extraordinarily unlikely; retry safely.
            continue
    raise RuntimeError("Could not allocate a unique tracking token.")


def _insert_token(
    connection: sqlite3.Connection,
    token_hash: str,
    token_prefix: str,
    name: str,
    token_type: str,
) -> int:
    cursor = connection.execute(
        """INSERT INTO tokens
           (token_hash, token_prefix, name, token_type, created_at, is_active)
           VALUES (?, ?, ?, ?, ?, 1)""",
        (token_hash, token_prefix, name, token_type, _utc_now()),
    )
    return int(cursor.lastrowid)


def _token_rows(connection: sqlite3.Connection) -> list[sqlite3.Row]:
    return connection.execute(
        """SELECT t.id, t.token_prefix, t.name, t.token_type, t.created_at,
                  t.is_active, t.last_seen_at, COUNT(e.id) AS event_count
           FROM tokens AS t
           LEFT JOIN events AS e ON e.token_id = t.id
           GROUP BY t.id
           ORDER BY t.created_at DESC, t.id DESC"""
    ).fetchall()


def _build_tracking_url(token: str) -> str:
    configured_base = str(current_app_config("PUBLIC_BASE_URL") or "").strip().rstrip("/")
    path = url_for("track_token", token=token)
    if configured_base:
        return configured_base + path
    # Flask 3.1 validates Host against TRUSTED_HOSTS. Do not use forwarded
    # headers here; a reverse proxy must be explicitly configured separately.
    return request.host_url.rstrip("/") + path


def _get_app_setting(connection: sqlite3.Connection, key: str, default: str = "") -> str:
    row = connection.execute(
        "SELECT setting_value FROM app_settings WHERE setting_key = ?", (key,)
    ).fetchone()
    return str(row["setting_value"]) if row else default


def _save_app_settings(connection: sqlite3.Connection, values: dict[str, str]) -> None:
    now = _utc_now()

    def write(conn: sqlite3.Connection) -> None:
        for key, value in values.items():
            conn.execute(
                """INSERT INTO app_settings (setting_key, setting_value, updated_at)
                   VALUES (?, ?, ?)
                   ON CONFLICT(setting_key) DO UPDATE SET
                     setting_value = excluded.setting_value,
                     updated_at = excluded.updated_at""",
                (key, value, now),
            )

    _write_transaction(connection, write)


def _telegram_outbox_summary(connection: sqlite3.Connection) -> dict[str, int]:
    rows = connection.execute(
        "SELECT status, COUNT(*) AS amount FROM telegram_outbox GROUP BY status"
    ).fetchall()
    summary = {"pending": 0, "sent": 0, "failed": 0, "suppressed": 0, "disabled": 0, "blocked": 0}
    for row in rows:
        summary[str(row["status"])] = int(row["amount"])
    return summary


def _deliver_outbox_event(
    connection: sqlite3.Connection,
    event_id: int,
    *,
    bot_token: str,
    chat_id: str,
    timeout: tuple[float, float],
) -> tuple[bool, str]:
    """Deliver one durable outbox item after its event transaction committed."""
    row = connection.execute(
        """SELECT o.id AS outbox_id, o.status, e.id AS event_id, e.occurred_at,
                  e.ip_address, e.noise_classification, e.noise_reason,
                  e.noise_confidence, e.noise_indicators_json,
                  t.name AS token_name
           FROM telegram_outbox o
           JOIN events e ON e.id = o.event_id
           JOIN tokens t ON t.id = o.token_id
           WHERE o.event_id = ?""",
        (event_id,),
    ).fetchone()
    if row is None:
        return False, "Outbox item was not found."
    if str(row["status"]) == "sent":
        return True, "Already delivered."
    if str(row["status"]) not in {"pending", "failed", "blocked"}:
        return False, "This notification is not eligible for delivery."
    if not bot_token or not chat_id:
        success, detail = False, "Telegram credentials are not configured."
    else:
        message = build_telegram_message(dict(row))
        success, detail = deliver_telegram_message(
            bot_token, chat_id, message, timeout=timeout
        )

    new_status = "sent" if success else ("blocked" if not bot_token or not chat_id else "failed")
    sent_at = _utc_now() if success else None

    def update(conn: sqlite3.Connection) -> None:
        conn.execute(
            """UPDATE telegram_outbox
               SET status = ?, attempts = attempts + 1, last_error = ?,
                   sent_at = COALESCE(?, sent_at)
               WHERE event_id = ?""",
            (new_status, "" if success else detail, sent_at, event_id),
        )

    _write_transaction(connection, update)
    return success, detail


def _notification_settings(connection: sqlite3.Connection, app: Flask) -> dict[str, Any]:
    token_configured = bool(str(app.config.get("TELEGRAM_BOT_TOKEN") or "").strip())
    chat_configured = bool(str(app.config.get("TELEGRAM_CHAT_ID") or "").strip())
    return {
        "telegram_enabled": _get_app_setting(connection, "telegram_enabled", "0") == "1",
        "ignore_preview_bots": _get_app_setting(connection, "telegram_ignore_preview_bots", "1") == "1",
        "telegram_configured": token_configured and chat_configured,
        "bot_token_configured": token_configured,
        "chat_id_configured": chat_configured,
        "outbox": _telegram_outbox_summary(connection),
        "recent_notifications": connection.execute(
            """SELECT o.id, o.event_id, o.status, o.attempts, o.last_error,
                      o.created_at, o.sent_at, t.name AS token_name,
                      e.noise_classification
               FROM telegram_outbox o
               JOIN tokens t ON t.id = o.token_id
               JOIN events e ON e.id = o.event_id
               ORDER BY o.id DESC LIMIT 12"""
        ).fetchall(),
    }


def process_pending_telegram_notifications(app: Flask, limit: int = 10) -> tuple[int, int]:
    """Process a bounded batch from the durable outbox; callable by worker/tests."""
    attempted = delivered = 0
    with app.app_context():
        connection = get_db()
        if _get_app_setting(connection, "telegram_enabled", "0") != "1":
            _write_transaction(
                connection,
                lambda conn: conn.execute(
                    "UPDATE telegram_outbox SET status='suppressed', last_error=? WHERE status='pending'",
                    ("Telegram alerts were disabled before delivery.",),
                ),
            )
            return 0, 0
        rows = connection.execute(
            "SELECT event_id FROM telegram_outbox WHERE status='pending' ORDER BY id ASC LIMIT ?",
            (max(1, min(int(limit), 50)),),
        ).fetchall()
        token = str(app.config.get("TELEGRAM_BOT_TOKEN") or "").strip()
        chat_id = str(app.config.get("TELEGRAM_CHAT_ID") or "").strip()
        for row in rows:
            attempted += 1
            try:
                success, _detail = _deliver_outbox_event(
                    connection,
                    int(row["event_id"]),
                    bot_token=token,
                    chat_id=chat_id,
                    timeout=tuple(app.config["TELEGRAM_TIMEOUT"]),
                )
                delivered += int(success)
            except sqlite3.Error:
                # Leave the queue item pending if SQLite could not persist the
                # delivery result. The event itself is already safely committed.
                break
    return attempted, delivered


def start_telegram_outbox_worker(app: Flask, poll_interval: float = 1.2) -> threading.Thread:
    """Start one daemon worker; tracking requests never perform network I/O."""
    stop_event = threading.Event()

    def worker_loop() -> None:
        while not stop_event.is_set():
            try:
                process_pending_telegram_notifications(app, limit=1)
            except Exception:
                # Avoid logging request URLs, bot credentials, or exception data.
                app.logger.warning("Telegram outbox worker iteration failed.")
            stop_event.wait(max(0.25, float(poll_interval)))

    thread = threading.Thread(
        target=worker_loop,
        name="traptrace-telegram-outbox",
        daemon=True,
    )
    thread.start()
    app.extensions["traptrace_telegram_worker"] = {"thread": thread, "stop_event": stop_event}
    return thread


def create_app(test_config: dict[str, Any] | None = None) -> Flask:
    """Application factory.

    Crucial test isolation: .env is loaded only for normal runtime creation.
    Supplying test_config never reads .env and starts from environment-free
    secret defaults, so a developer's local .env cannot make tests pass/fail.
    """
    if test_config is None:
        load_dotenv(override=False)
        env = os.environ
    else:
        env = {}

    app = Flask(__name__, instance_relative_config=True)
    default_database = (
        env.get("TRAPTRACE_DATABASE")
        or os.path.join(app.instance_path, "traptrace.sqlite3")
    )
    allowed_hosts = [
        item.strip()
        for item in env.get("TRAPTRACE_ALLOWED_HOSTS", "127.0.0.1,localhost").split(",")
        if item.strip()
    ]

    app.config.from_mapping(
        SECRET_KEY=env.get("TRAPTRACE_SECRET_KEY", ""),
        ADMIN_PASSWORD_HASH=env.get("TRAPTRACE_ADMIN_PASSWORD_HASH", ""),
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SECURE=_env_bool(env.get("TRAPTRACE_COOKIE_SECURE"), False),
        SESSION_COOKIE_SAMESITE="Lax",
        PERMANENT_SESSION_LIFETIME=1800,
        MAX_CONTENT_LENGTH=16 * 1024,
        LOGIN_MAX_ATTEMPTS=5,
        LOGIN_WINDOW_SECONDS=300,
        BIND_HOST=env.get("TRAPTRACE_BIND", "127.0.0.1"),
        PORT=int(env.get("TRAPTRACE_PORT", "5000")),
        DATABASE=default_database,
        SQLITE_TIMEOUT=2.0,
        SQLITE_BUSY_TIMEOUT_MS=2000,
        SQLITE_BUSY_RETRIES=3,
        STORE_FULL_IP=_env_bool(env.get("TRAPTRACE_STORE_FULL_IP"), False),
        PUBLIC_BASE_URL=env.get("TRAPTRACE_PUBLIC_BASE_URL", "").strip(),
        REPORT_HMAC_KEY=env.get("TRAPTRACE_REPORT_HMAC_KEY", "").strip(),
        REPORT_SIGNING_KEY_ID=env.get("TRAPTRACE_SIGNING_KEY_ID", "local-v1").strip(),
        ED25519_PRIVATE_KEY_PATH=env.get("TRAPTRACE_ED25519_PRIVATE_KEY_PATH", "").strip(),
        ED25519_PUBLIC_KEY_PATH=env.get("TRAPTRACE_ED25519_PUBLIC_KEY_PATH", "").strip(),
        ED25519_KEY_ID=env.get("TRAPTRACE_ED25519_KEY_ID", "traptrace-ed25519-v2").strip(),
        OTS_COMMAND=env.get("TRAPTRACE_OTS_COMMAND", "ots").strip(),
        OTS_TIMEOUT_SECONDS=int(env.get("TRAPTRACE_OTS_TIMEOUT_SECONDS", "90")),
        OTS_DATA_DIR=env.get("TRAPTRACE_OTS_DATA_DIR", os.path.join(app.instance_path, "opentimestamps")),
        PROJECT_ROOT=app.root_path,
        TELEGRAM_BOT_TOKEN=env.get("TRAPTRACE_TELEGRAM_BOT_TOKEN", "").strip(),
        TELEGRAM_CHAT_ID=env.get("TRAPTRACE_TELEGRAM_CHAT_ID", "").strip(),
        TELEGRAM_TIMEOUT=(2.0, 3.0),
        TRACKING_RATE_LIMIT_MAX=int(env.get("TRAPTRACE_TRACKING_RATE_LIMIT_MAX", "60")),
        TRACKING_RATE_LIMIT_WINDOW_SECONDS=int(env.get("TRAPTRACE_TRACKING_RATE_LIMIT_WINDOW_SECONDS", "60")),
        TRACKING_GLOBAL_RATE_LIMIT_MAX=int(env.get("TRAPTRACE_TRACKING_GLOBAL_RATE_LIMIT_MAX", "180")),
        TRACKING_RATE_LIMIT_MAX_KEYS=8192,
        TRUSTED_HOSTS=allowed_hosts,
        PREVIEW_BOT_TRUSTED_CIDRS={
            "whatsapp": env.get("TRAPTRACE_WHATSAPP_PREVIEW_CIDRS", ""),
            "telegram": env.get("TRAPTRACE_TELEGRAM_PREVIEW_CIDRS", ""),
            "slack": env.get("TRAPTRACE_SLACK_PREVIEW_CIDRS", ""),
            "facebook": env.get("TRAPTRACE_FACEBOOK_PREVIEW_CIDRS", ""),
            "x_twitter": env.get("TRAPTRACE_X_PREVIEW_CIDRS", ""),
            "linkedin": env.get("TRAPTRACE_LINKEDIN_PREVIEW_CIDRS", ""),
            "discord": env.get("TRAPTRACE_DISCORD_PREVIEW_CIDRS", ""),
            "skype": env.get("TRAPTRACE_SKYPE_PREVIEW_CIDRS", ""),
            "pinterest": env.get("TRAPTRACE_PINTEREST_PREVIEW_CIDRS", ""),
        },
    )

    if test_config:
        app.config.update(test_config)

    try:
        app.config["PREVIEW_BOT_TRUSTED_NETWORKS"] = normalize_trusted_preview_cidrs(
            app.config.get("PREVIEW_BOT_TRUSTED_CIDRS", {})
        )
    except ValueError as exc:
        raise RuntimeError(f"Invalid preview bot CIDR configuration: {exc}") from exc

    secret_key = app.config.get("SECRET_KEY")
    password_hash = app.config.get("ADMIN_PASSWORD_HASH")
    normalized_secret_key = secret_key.strip() if isinstance(secret_key, str) else ""
    if (
        not normalized_secret_key
        or normalized_secret_key.casefold().startswith("replace_with")
        or len(normalized_secret_key.encode("utf-8")) < 32
    ):
        raise RuntimeError(
            "Set a strong random TRAPTRACE_SECRET_KEY. Do not leave it blank, "
            "use a REPLACE_WITH placeholder, or use fewer than 32 bytes."
        )
    app.config["SECRET_KEY"] = normalized_secret_key
    if not isinstance(password_hash, str) or len(password_hash) < 20:
        raise RuntimeError(
            "TRAPTRACE_ADMIN_PASSWORD_HASH is missing. Generate a Werkzeug "
            "password hash and set it in your .env file."
        )

    public_base = str(app.config.get("PUBLIC_BASE_URL") or "").strip()
    if public_base:
        parsed_base = urlsplit(public_base)
        if parsed_base.scheme not in {"http", "https"} or not parsed_base.netloc:
            raise RuntimeError("TRAPTRACE_PUBLIC_BASE_URL must be an absolute HTTP(S) URL.")
        if parsed_base.username or parsed_base.password or parsed_base.query or parsed_base.fragment:
            raise RuntimeError("TRAPTRACE_PUBLIC_BASE_URL must not contain credentials, query, or fragment.")
        app.config["PUBLIC_BASE_URL"] = public_base.rstrip("/")

    Path(app.instance_path).mkdir(parents=True, exist_ok=True)
    Path(app.config["OTS_DATA_DIR"]).mkdir(parents=True, exist_ok=True)
    _initialize_database(app)

    limiter = LoginRateLimiter(
        max_attempts=int(app.config["LOGIN_MAX_ATTEMPTS"]),
        window_seconds=int(app.config["LOGIN_WINDOW_SECONDS"]),
    )
    app.extensions["traptrace_login_limiter"] = limiter
    tracking_limiter = TrackingRateLimiter(
        max_requests=int(app.config["TRACKING_RATE_LIMIT_MAX"]),
        window_seconds=int(app.config["TRACKING_RATE_LIMIT_WINDOW_SECONDS"]),
        max_clients=int(app.config["TRACKING_RATE_LIMIT_MAX_KEYS"]),
    )
    app.extensions["traptrace_tracking_limiter"] = tracking_limiter
    tracking_client_limiter = TrackingRateLimiter(
        max_requests=int(app.config["TRACKING_GLOBAL_RATE_LIMIT_MAX"]),
        window_seconds=int(app.config["TRACKING_RATE_LIMIT_WINDOW_SECONDS"]),
        max_clients=int(app.config["TRACKING_RATE_LIMIT_MAX_KEYS"]),
    )
    app.extensions["traptrace_tracking_client_limiter"] = tracking_client_limiter

    @app.teardown_appcontext
    def teardown_db(error: BaseException | None) -> None:
        close_db(error)

    @app.after_request
    def add_security_headers(response):
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
        response.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
        response.headers.setdefault(
            "Content-Security-Policy",
            "default-src 'self'; base-uri 'self'; form-action 'self'; "
            "frame-ancestors 'none'; object-src 'none'; img-src 'self' data:; "
            "style-src 'self'; script-src 'self'",
        )
        response.headers.setdefault("Cache-Control", "no-store")
        return response

    @app.get("/health")
    def health():
        return jsonify({"status": "ok", "service": "TrapTrace"}), 200

    @app.route("/login", methods=["GET", "POST"])
    def login():
        if session.get("admin_authenticated") is True:
            return redirect(url_for("dashboard"))

        error_message = None
        if request.method == "POST":
            _validate_csrf()
            remote_key = request.remote_addr or "unknown-client"
            if limiter.is_limited(remote_key):
                abort(429, description="Too many login attempts. Try again later.")

            submitted_password = request.form.get("password", "")
            if not isinstance(submitted_password, str) or len(submitted_password) > 1024:
                submitted_password = ""

            try:
                password_ok = check_password_hash(
                    app.config["ADMIN_PASSWORD_HASH"], submitted_password
                )
            except (ValueError, TypeError):
                password_ok = False

            if password_ok:
                limiter.clear(remote_key)
                session.clear()
                session["admin_authenticated"] = True
                session.permanent = True
                _csrf_token()
                return redirect(url_for("dashboard"))

            limiter.record_failure(remote_key)
            error_message = "Invalid credentials. Please try again."

        return render_template(
            "dashboard.html",
            page="login",
            csrf_token=_csrf_token(),
            error_message=error_message,
        )

    @app.post("/logout")
    @admin_required
    def logout():
        _validate_csrf()
        session.clear()
        flash("You have been signed out.", "success")
        return redirect(url_for("login"))

    @app.get("/")
    def index():
        if session.get("admin_authenticated") is True:
            return redirect(url_for("dashboard"))
        return redirect(url_for("login"))

    @app.get("/dashboard")
    @admin_required
    def dashboard():
        connection = get_db()
        stats = connection.execute(
            """SELECT
                 (SELECT COUNT(*) FROM tokens) AS total_tokens,
                 (SELECT COUNT(*) FROM tokens WHERE is_active = 1) AS active_tokens,
                 (SELECT COUNT(*) FROM events) AS total_events"""
        ).fetchone()
        return render_template(
            "dashboard.html",
            page="dashboard",
            csrf_token=_csrf_token(),
            stats=stats,
            telegram_settings=_notification_settings(connection, app),
        )

    @app.route("/tokens", methods=["GET", "POST"])
    @admin_required
    def tokens():
        connection = get_db()
        error_message = None

        if request.method == "POST":
            _validate_csrf()
            name = request.form.get("name", "").strip()
            token_type = request.form.get("token_type", "other").strip().lower()
            if not name or len(name) > 80:
                error_message = "Token name must contain between 1 and 80 characters."
            elif token_type not in TOKEN_TYPES:
                error_message = "Choose a valid token type."
            else:
                try:
                    _token_id, plaintext_token = _create_token(connection, name, token_type)
                    session["created_token_once"] = {
                        "url": _build_tracking_url(plaintext_token),
                        "name": name,
                    }
                    # Post/Redirect/Get prevents browser refresh from replaying the POST.
                    return redirect(url_for("tokens"), code=303)
                except sqlite3.OperationalError:
                    error_message = "The database is busy. Please retry the operation."
                    docx_nonce = secrets.token_urlsafe(24)
                    session["docx_nonce"] = docx_nonce
                    return (
                        render_template(
                            "tokens.html",
                            csrf_token=_csrf_token(),
                            tokens=_token_rows(connection),
                            docx_nonce=docx_nonce,
                            created_token_url=None,
                            created_token_name=None,
                            error_message=error_message,
                        ),
                        503,
                    )

        created_token = session.pop("created_token_once", None)
        if not isinstance(created_token, dict):
            created_token = {}
        created_token_url = created_token.get("url")
        created_token_name = created_token.get("name")
        rows = _token_rows(connection)
        # A one-use nonce prevents refreshing/replaying a DOCX download POST
        # from silently creating additional document tokens.
        docx_nonce = secrets.token_urlsafe(24)
        session["docx_nonce"] = docx_nonce
        return (
            render_template(
                "tokens.html",
                csrf_token=_csrf_token(),
                tokens=rows,
                docx_nonce=docx_nonce,
                created_token_url=created_token_url,
                created_token_name=created_token_name,
                error_message=error_message,
            ),
            400 if error_message else 200,
        )

    @app.post("/tokens/<int:token_id>/toggle")
    @admin_required
    def toggle_token(token_id: int):
        _validate_csrf()
        connection = get_db()

        def update_status(conn: sqlite3.Connection) -> bool:
            row = conn.execute(
                "SELECT is_active FROM tokens WHERE id = ?", (token_id,)
            ).fetchone()
            if row is None:
                return False
            new_status = 0 if int(row["is_active"]) else 1
            conn.execute("UPDATE tokens SET is_active = ? WHERE id = ?", (new_status, token_id))
            return True

        try:
            found = _write_transaction(
                connection,
                update_status,
                retries=int(app.config["SQLITE_BUSY_RETRIES"]),
            )
        except sqlite3.OperationalError:
            abort(503, description="The database is busy. Please retry.")
        if not found:
            abort(404)
        flash("Token status updated.", "success")
        return redirect(url_for("tokens"))

    @app.get("/events")
    @admin_required
    def events():
        connection = get_db()
        (
            _where_sql,
            _parameters,
            classification,
            raw_token_id,
            page,
            pages,
            raw_rows,
            total,
            token_options,
        ) = _event_filters(request.args, connection)
        rows = []
        for row in raw_rows:
            item = dict(row)
            item["noise_indicators"] = _event_indicators(item.pop("noise_indicators_json", "[]"))
            item["noise_classification_key"] = re.sub(
                r"[^a-z0-9]+", "-", str(item.get("noise_classification") or "unknown").lower()
            ).strip("-")
            item["mitre_tags"] = event_mitre_tags(item)
            item["mitre_note"] = event_mitre_note(item)
            rows.append(item)
        return render_template(
            "events.html",
            csrf_token=_csrf_token(),
            events=rows,
            total_events=total,
            classification_filter=classification,
            token_filter=raw_token_id if raw_token_id.isdigit() else "",
            token_options=token_options,
            page=page,
            pages=pages,
        )

    @app.route("/settings", methods=["GET", "POST"])
    @admin_required
    def settings():
        connection = get_db()
        if request.method == "POST":
            _validate_csrf()
            enabled = "1" if request.form.get("telegram_enabled") == "1" else "0"
            ignore_preview = "1" if request.form.get("ignore_preview_bots") == "1" else "0"
            credentials_configured = bool(
                str(app.config.get("TELEGRAM_BOT_TOKEN") or "").strip()
                and str(app.config.get("TELEGRAM_CHAT_ID") or "").strip()
            )
            if enabled == "1" and not credentials_configured:
                flash(
                    "Telegram cannot be enabled yet. Add TRAPTRACE_TELEGRAM_BOT_TOKEN "
                    "and TRAPTRACE_TELEGRAM_CHAT_ID to your local .env file first.",
                    "error",
                )
                _save_app_settings(
                    connection,
                    {"telegram_ignore_preview_bots": ignore_preview, "telegram_enabled": "0"},
                )
            else:
                _save_app_settings(
                    connection,
                    {"telegram_enabled": enabled, "telegram_ignore_preview_bots": ignore_preview},
                )
                flash("Settings saved.", "success")
            return redirect(url_for("settings"), code=303)

        settings_data = _notification_settings(connection, app)
        fire_drill_tokens = connection.execute(
            "SELECT id, name FROM tokens WHERE is_active = 1 ORDER BY name COLLATE NOCASE, id"
        ).fetchall()
        return render_template(
            "settings.html",
            csrf_token=_csrf_token(),
            settings_data=settings_data,
            fire_drill_tokens=fire_drill_tokens,
        )

    @app.post("/settings/telegram/retry")
    @admin_required
    def retry_telegram_notifications():
        _validate_csrf()
        connection = get_db()
        credentials = (
            str(app.config.get("TELEGRAM_BOT_TOKEN") or "").strip(),
            str(app.config.get("TELEGRAM_CHAT_ID") or "").strip(),
        )
        if _get_app_setting(connection, "telegram_enabled", "0") != "1":
            flash("Telegram alerts are disabled. Enable them before retrying notifications.", "error")
            return redirect(url_for("settings"), code=303)
        if not all(credentials):
            flash("Telegram credentials are not configured; no notifications were retried.", "error")
            return redirect(url_for("settings"), code=303)

        rows = connection.execute(
            "SELECT event_id FROM telegram_outbox WHERE status IN ('failed', 'blocked') ORDER BY id ASC LIMIT 25"
        ).fetchall()
        event_ids = [int(row["event_id"]) for row in rows]
        if event_ids:
            placeholders = ",".join("?" for _ in event_ids)
            _write_transaction(
                connection,
                lambda conn: conn.execute(
                    f"UPDATE telegram_outbox SET status='pending', last_error=? "
                    f"WHERE event_id IN ({placeholders}) AND status IN ('failed', 'blocked')",
                    ("Retry scheduled by administrator.", *event_ids),
                ),
            )
        flash(
            f"Queued {len(event_ids)} notification(s) for retry. The background worker sends them one at a time.",
            "success",
        )
        return redirect(url_for("settings"), code=303)

    @app.post("/settings/telegram/test")
    @admin_required
    def test_telegram_notification():
        _validate_csrf()
        bot_token = str(app.config.get("TELEGRAM_BOT_TOKEN") or "").strip()
        chat_id = str(app.config.get("TELEGRAM_CHAT_ID") or "").strip()
        if not bot_token or not chat_id:
            flash("Telegram credentials are not configured in .env.", "error")
            return redirect(url_for("settings"), code=303)
        success, detail = deliver_telegram_message(
            bot_token,
            chat_id,
            "TrapTrace test notification: Telegram delivery is configured.",
            timeout=tuple(app.config["TELEGRAM_TIMEOUT"]),
        )
        flash("Test notification delivered." if success else f"Test notification failed: {detail}", "success" if success else "error")
        return redirect(url_for("settings"), code=303)

    @app.get("/integrity")
    @admin_required
    def integrity():
        connection = get_db()
        token_rows = connection.execute(
            "SELECT id, name, token_type, created_at, is_active FROM tokens ORDER BY created_at DESC, id DESC"
        ).fetchall()
        integrity_tokens = []
        for token_row in token_rows:
            token_id = int(token_row["id"])
            result = _verify_database_chain(connection, token_id)
            anchor_rows = connection.execute(
                """SELECT id, checkpoint_sequence, checkpoint_head_hash, checkpoint_sha256,
                          status, created_at, updated_at, detail
                   FROM ots_anchors WHERE token_id = ? ORDER BY id DESC LIMIT 5""",
                (token_id,),
            ).fetchall()
            integrity_tokens.append({**dict(token_row), **result, "ots_anchors": [dict(row) for row in anchor_rows]})
        try:
            resolve_ots_executable(app.config.get("OTS_COMMAND", "ots"))
            ots_cli_ready = True
            ots_cli_error = None
        except OpenTimestampsError as exc:
            ots_cli_ready = False
            ots_cli_error = str(exc)
        key_error = None
        try:
            key_configured = _report_signing_is_configured()
        except TraceProofError as exc:
            key_configured = False
            key_error = str(exc)
        try:
            ed25519_configured = _ed25519_signer_config() is not None
        except TraceProofError:
            ed25519_configured = False
        return render_template(
            "integrity.html",
            csrf_token=_csrf_token(),
            integrity_tokens=integrity_tokens,
            signing_key_configured=key_configured,
            ed25519_configured=ed25519_configured,
            signing_key_error=key_error,
            ots_cli_ready=ots_cli_ready,
            ots_cli_error=ots_cli_error,
            telegram_configured=bool(
                str(app.config.get("TELEGRAM_BOT_TOKEN") or "").strip()
                and str(app.config.get("TELEGRAM_CHAT_ID") or "").strip()
            ),
        )

    @app.get("/integrity/<int:token_id>/report.json")
    @admin_required
    def export_integrity_report(token_id: int):
        connection = get_db()
        try:
            _token_row, report = _build_token_report(connection, token_id)
        except TraceProofError as exc:
            abort(503, description=str(exc))
        return _json_download(report, f"traptrace-token-{token_id}-evidence.json")

    @app.get("/integrity/<int:token_id>/checkpoint.json")
    @admin_required
    def export_integrity_checkpoint(token_id: int):
        connection = get_db()
        try:
            _token_row, report = _build_token_report(connection, token_id)
        except TraceProofError as exc:
            abort(503, description=str(exc))
        return _json_download(
            report["checkpoint"],
            f"traptrace-token-{token_id}-checkpoint.json",
        )

    @app.get("/integrity/<int:token_id>/evidence-bundle.zip")
    @admin_required
    def export_evidence_bundle(token_id: int):
        connection = get_db()
        try:
            token_row, report = _build_token_report(connection, token_id)
        except TraceProofError as exc:
            abort(503, description=str(exc))
        signer = _ed25519_signer_config() if report.get("report_version") == 2 else None
        public_key_pem = signer["public_key_pem"] if signer else None
        try:
            ots_anchor, ots_checkpoint_bytes, ots_proof_bytes = _load_ots_anchor_artifacts(
                app, connection, token_id
            )
            if ots_anchor and ots_checkpoint_bytes:
                anchored_checkpoint = json.loads(ots_checkpoint_bytes.decode("utf-8"))
                anchor_sequence = int(anchored_checkpoint.get("sequence", -1))
                anchor_head = str(anchored_checkpoint.get("head_hash", ""))
                if int(anchored_checkpoint.get("token_id", -1)) != token_id:
                    raise OpenTimestampsError("OTS checkpoint token ID does not match the requested Evidence Bundle.")
                if anchor_sequence == 0:
                    if anchor_head != GENESIS_HASH:
                        raise OpenTimestampsError("OTS genesis checkpoint has an unexpected chain head.")
                else:
                    matching_event = next(
                        (item for item in report.get("events", []) if int(item.get("sequence_number", -1)) == anchor_sequence),
                        None,
                    )
                    if not matching_event or str(matching_event.get("event_hash")) != anchor_head:
                        raise OpenTimestampsError("OTS checkpoint does not match an event in the current signed report.")
        except (OpenTimestampsError, ValueError, TypeError, json.JSONDecodeError) as exc:
            abort(409, description=f"Could not include the saved OpenTimestamps anchor: {exc}")
        bundle = _evidence_bundle(
            report,
            str(token_row["name"]),
            public_key_pem=public_key_pem,
            ots_anchor=ots_anchor,
            ots_checkpoint_bytes=ots_checkpoint_bytes,
            ots_proof_bytes=ots_proof_bytes,
        )
        return send_file(
            io.BytesIO(bundle),
            mimetype="application/zip",
            as_attachment=True,
            download_name=f"traptrace-token-{token_id}-evidence-bundle.zip",
            max_age=0,
        )

    @app.post("/integrity/<int:token_id>/ots/stamp")
    @admin_required
    def stamp_integrity_checkpoint_ots(token_id: int):
        _validate_csrf()
        connection = get_db()
        try:
            _token_row, report = _build_token_report(connection, token_id)
        except TraceProofError as exc:
            flash(str(exc), "error")
            return redirect(url_for("integrity"), code=303)

        if report.get("report_version") != 2 or report.get("checkpoint", {}).get("checkpoint_version") != 2:
            flash("OpenTimestamps anchoring requires an Ed25519-signed Evidence Report v2 checkpoint.", "error")
            return redirect(url_for("integrity"), code=303)

        checkpoint = report["checkpoint"]
        sequence = int(checkpoint.get("sequence", -1))
        head_hash = str(checkpoint.get("head_hash", ""))
        if sequence < 1 or not re.fullmatch(r"[0-9a-f]{64}", head_hash):
            flash("Create at least one sealed event before timestamping a checkpoint.", "error")
            return redirect(url_for("integrity"), code=303)

        existing = connection.execute(
            """SELECT id, status FROM ots_anchors
               WHERE token_id = ? AND checkpoint_sequence = ? AND checkpoint_head_hash = ?""",
            (token_id, sequence, head_hash),
        ).fetchone()
        if existing:
            flash(
                f"This exact chain checkpoint already has an OpenTimestamps record (anchor #{existing['id']}, {existing['status']}). Use Upgrade to check for a Bitcoin attestation.",
                "success" if existing["status"] != "ERROR" else "error",
            )
            return redirect(url_for("integrity"), code=303)

        checkpoint_bytes = (
            json.dumps(checkpoint, ensure_ascii=False, sort_keys=True, indent=2) + "\n"
        ).encode("utf-8")
        checkpoint_digest = hashlib.sha256(checkpoint_bytes).hexdigest()
        data_dir = Path(app.config["OTS_DATA_DIR"]).resolve()
        data_dir.mkdir(parents=True, exist_ok=True)
        artifact_id = secrets.token_hex(8)
        checkpoint_filename = f"token-{token_id}-seq-{sequence}-{artifact_id}.json"
        proof_filename = checkpoint_filename + ".ots"
        checkpoint_path = _ots_artifact_path(app, checkpoint_filename)
        proof_path = _ots_artifact_path(app, proof_filename)

        try:
            with checkpoint_path.open("xb") as handle:
                handle.write(checkpoint_bytes)
                handle.flush()
                os.fsync(handle.fileno())
            result = stamp_checkpoint_file(
                checkpoint_path,
                command=app.config.get("OTS_COMMAND", "ots"),
                timeout_seconds=int(app.config.get("OTS_TIMEOUT_SECONDS", 90)),
            )
            if Path(result["proof_path"]).resolve() != proof_path.resolve():
                raise OpenTimestampsError("OpenTimestamps generated a proof at an unexpected path.")
            now = _utc_now()
            _write_transaction(
                connection,
                lambda conn: conn.execute(
                    """INSERT INTO ots_anchors (
                           token_id, checkpoint_sequence, checkpoint_head_hash, checkpoint_sha256,
                           proof_sha256, checkpoint_filename, proof_filename, status, created_at, updated_at, detail
                       ) VALUES (?, ?, ?, ?, ?, ?, ?, 'PENDING', ?, ?, ?)""",
                    (
                        token_id, sequence, head_hash, checkpoint_digest,
                        hashlib.sha256(proof_path.read_bytes()).hexdigest(),
                        checkpoint_filename, proof_filename, now, now,
                        str(result.get("detail", ""))[:4000],
                    ),
                ),
            )
        except (OpenTimestampsError, OSError, sqlite3.Error, ValueError) as exc:
            for path in (proof_path, checkpoint_path):
                try:
                    path.unlink(missing_ok=True)
                except OSError:
                    pass
            flash(f"OpenTimestamps submission failed: {exc}", "error")
            return redirect(url_for("integrity"), code=303)

        flash(
            f"Checkpoint #{sequence} submitted to OpenTimestamps calendars. Status is PENDING until Bitcoin block attestation becomes available; no Bitcoin confirmation is claimed yet.",
            "success",
        )
        return redirect(url_for("integrity"), code=303)

    @app.post("/integrity/<int:token_id>/ots/<int:anchor_id>/upgrade")
    @admin_required
    def upgrade_integrity_ots_anchor(token_id: int, anchor_id: int):
        _validate_csrf()
        connection = get_db()
        row = connection.execute(
            "SELECT * FROM ots_anchors WHERE id = ? AND token_id = ?",
            (anchor_id, token_id),
        ).fetchone()
        if row is None:
            abort(404)
        if row["status"] == "ERROR":
            flash("This timestamp record is in an error state. Create a new checkpoint anchor instead.", "error")
            return redirect(url_for("integrity"), code=303)
        try:
            proof_path = _ots_artifact_path(app, str(row["proof_filename"]))
            result = upgrade_timestamp_file(
                proof_path,
                command=app.config.get("OTS_COMMAND", "ots"),
                timeout_seconds=int(app.config.get("OTS_TIMEOUT_SECONDS", 90)),
            )
            now = _utc_now()
            _write_transaction(
                connection,
                lambda conn: conn.execute(
                    "UPDATE ots_anchors SET status = ?, updated_at = ?, detail = ?, proof_sha256 = ? WHERE id = ?",
                    (
                        str(result["status"]), now, str(result.get("detail", ""))[:4000],
                        hashlib.sha256(proof_path.read_bytes()).hexdigest(), anchor_id,
                    ),
                ),
            )
        except (OpenTimestampsError, OSError, sqlite3.Error, ValueError) as exc:
            flash(f"OpenTimestamps upgrade failed: {exc}", "error")
            return redirect(url_for("integrity"), code=303)

        if result["status"] == "BITCOIN_ATTESTATION_PRESENT":
            flash(
                "A Bitcoin block-header attestation is now present in the .ots proof. Independently verify it against Bitcoin Core; TrapTrace has not validated the block header itself.",
                "success",
            )
        else:
            flash(
                "The proof remains PENDING. It was preserved and can be upgraded again later when calendar data is available.",
                "success",
            )
        return redirect(url_for("integrity"), code=303)

    @app.get("/integrity/<int:token_id>/ots/<int:anchor_id>/checkpoint.json")
    @admin_required
    def download_integrity_ots_checkpoint(token_id: int, anchor_id: int):
        row = get_db().execute(
            "SELECT checkpoint_filename, checkpoint_sha256 FROM ots_anchors WHERE id = ? AND token_id = ?",
            (anchor_id, token_id),
        ).fetchone()
        if row is None:
            abort(404)
        try:
            path = _ots_artifact_path(app, str(row["checkpoint_filename"]))
            if path.stat().st_size > MAX_CHECKPOINT_BYTES:
                abort(413, description="Stored OTS checkpoint exceeds the download safety limit.")
            data = path.read_bytes()
            if hashlib.sha256(data).hexdigest() != str(row["checkpoint_sha256"]):
                abort(409, description="Stored OTS checkpoint failed its SHA-256 integrity check.")
        except (OpenTimestampsError, OSError) as exc:
            abort(404, description=str(exc))
        return send_file(
            io.BytesIO(data), mimetype="application/json", as_attachment=True,
            download_name=f"traptrace-token-{token_id}-ots-checkpoint-{anchor_id}.json", max_age=0,
        )

    @app.get("/integrity/<int:token_id>/ots/<int:anchor_id>/proof.ots")
    @admin_required
    def download_integrity_ots_proof(token_id: int, anchor_id: int):
        row = get_db().execute(
            "SELECT proof_filename, proof_sha256 FROM ots_anchors WHERE id = ? AND token_id = ?",
            (anchor_id, token_id),
        ).fetchone()
        if row is None:
            abort(404)
        try:
            path = _ots_artifact_path(app, str(row["proof_filename"]))
            if path.stat().st_size > MAX_PROOF_BYTES:
                abort(413, description="Stored OTS proof exceeds the download safety limit.")
            data = path.read_bytes()
            if hashlib.sha256(data).hexdigest() != str(row["proof_sha256"]):
                abort(409, description="Stored OTS proof failed its SHA-256 integrity check.")
        except (OpenTimestampsError, OSError) as exc:
            abort(404, description=str(exc))
        return send_file(
            io.BytesIO(data), mimetype="application/octet-stream", as_attachment=True,
            download_name=f"traptrace-token-{token_id}-ots-anchor-{anchor_id}.ots", max_age=0,
        )

    @app.post("/integrity/<int:token_id>/checkpoint/telegram")
    @admin_required
    def anchor_checkpoint_telegram(token_id: int):
        _validate_csrf()
        bot_token = str(app.config.get("TELEGRAM_BOT_TOKEN") or "").strip()
        chat_id = str(app.config.get("TELEGRAM_CHAT_ID") or "").strip()
        if not bot_token or not chat_id:
            flash("Telegram credentials are not configured in .env.", "error")
            return redirect(url_for("integrity"), code=303)
        try:
            token_row, report = _build_token_report(get_db(), token_id)
        except TraceProofError as exc:
            flash(str(exc), "error")
            return redirect(url_for("integrity"), code=303)

        checkpoint_json = json.dumps(
            report["checkpoint"], ensure_ascii=False, sort_keys=True, separators=(",", ":")
        )
        signature_algorithm = report.get("signature", {}).get("algorithm", "unknown")
        signature_note = (
            "Ed25519 checkpoint: verify with the trusted public PEM and compare its fingerprint out of band."
            if signature_algorithm == "Ed25519"
            else "HMAC-SHA256 checkpoint: this is a shared-secret MAC, not a public-key signature."
        )
        message = (
            "TrapTrace | EXTERNAL CHECKPOINT ANCHOR\n"
            f"Token: #{token_id} · {str(token_row['name'])[:100]}\n"
            f"Sequence: {report['checkpoint']['sequence']}\n"
            f"Head: {report['checkpoint']['head_hash']}\n"
            f"Signature: {signature_algorithm} · Key ID: {report['checkpoint']['key_id']}\n"
            "Preserve this message outside the TrapTrace database host.\n"
            f"{signature_note}\n"
            "Signed checkpoint JSON:\n"
            f"{checkpoint_json}"
        )
        success, detail = deliver_telegram_message(
            bot_token,
            chat_id,
            message,
            timeout=tuple(app.config["TELEGRAM_TIMEOUT"]),
        )
        flash(
            "Signed checkpoint sent to Telegram. Preserve the message independently."
            if success else f"Checkpoint anchor failed: {detail}",
            "success" if success else "error",
        )
        return redirect(url_for("integrity"), code=303)

    def _check_tracking_limit(token_value: str):
        # Apply a client-wide ceiling as well as a tighter per-token ceiling.
        # The peer address is the socket address; forwarded headers are not
        # trusted here, avoiding trivial X-Forwarded-For spoofing.
        peer = request.remote_addr or "unknown-client"
        client_key = hashlib.sha256(peer.encode("utf-8")).hexdigest()
        client_allowed, client_retry = tracking_client_limiter.allow(client_key)
        if not client_allowed:
            response = jsonify({"error": "rate_limited", "message": "Tracking request rate limit exceeded."})
            response.status_code = 429
            response.headers["Retry-After"] = str(max(1, client_retry))
            response.headers["Cache-Control"] = "no-store"
            return response

        # Only a client that passes the client-wide ceiling may allocate or
        # refresh a per-token bucket. This prevents random-token floods from
        # evicting active token counters from the bounded LRU.
        token_key = _tracking_rate_limit_key(token_value, peer)
        token_allowed, token_retry = tracking_limiter.allow(token_key)
        if not token_allowed:
            response = jsonify({"error": "rate_limited", "message": "Tracking request rate limit exceeded."})
            response.status_code = 429
            response.headers["Retry-After"] = str(max(1, token_retry))
            response.headers["Cache-Control"] = "no-store"
            return response
        return None

    def _record_public_tracking_event(
        token_value: str,
        *,
        source_marker: str | None = None,
        required_token_type: str | None = None,
    ) -> int:
        if not TOKEN_PATTERN.fullmatch(token_value):
            return 0
        connection = get_db()
        occurred_at = _utc_now()
        ip_address = _privacy_ip(request.remote_addr, bool(app.config["STORE_FULL_IP"]))
        user_agent = _safe_header(request.headers.get("User-Agent"), 512)
        referer = _sanitize_referer(request.headers.get("Referer"))
        method = request.method[:10]
        noise = classify_visit(
            request.headers,
            method=method,
            source_ip=request.remote_addr,
            trusted_preview_cidrs=app.config.get("PREVIEW_BOT_TRUSTED_NETWORKS", {}),
        )
        if source_marker:
            noise["indicators"] = list(noise.get("indicators") or []) + [source_marker]

        def record_event(conn: sqlite3.Connection) -> int:
            token_row = conn.execute(
                "SELECT id, is_active, token_type FROM tokens WHERE token_hash = ?",
                (_sha256_token(token_value),),
            ).fetchone()
            if token_row is None or int(token_row["is_active"]) != 1:
                return 0
            if required_token_type and str(token_row["token_type"]) != required_token_type:
                return 0
            return _record_event_in_transaction(
                conn,
                app,
                token_id=int(token_row["id"]),
                occurred_at=occurred_at,
                ip_address=ip_address,
                user_agent=user_agent,
                referer=referer,
                method=method,
                noise=noise,
            )

        try:
            return int(
                _write_transaction(
                    connection,
                    record_event,
                    retries=int(app.config["SQLITE_BUSY_RETRIES"]),
                )
            )
        except sqlite3.OperationalError:
            raise

    @app.post("/tokens/<int:token_id>/decoy.docx")
    @admin_required
    def create_docx_decoy(token_id: int):
        _validate_csrf()
        expected_nonce = session.pop("docx_nonce", "")
        supplied_nonce = request.form.get("docx_nonce", "")
        if (
            not isinstance(expected_nonce, str)
            or not isinstance(supplied_nonce, str)
            or not expected_nonce
            or not hmac.compare_digest(expected_nonce, supplied_nonce)
        ):
            abort(409, description="This DOCX request has expired or was already used. Reload Tokens and try again.")
        if request.form.get("authorized_use") != "1":
            abort(400, description="Confirm that you are authorized to use this document canary.")
        parent = get_db().execute(
            "SELECT id, name, is_active FROM tokens WHERE id = ?",
            (token_id,),
        ).fetchone()
        if parent is None or int(parent["is_active"]) != 1:
            abort(404)
        base = _validated_public_https_base(app)

        # The original token secret is intentionally not recoverable from the
        # database. Create a new child document token and persist only its hash.
        decoy_token = _generate_token()
        suffix = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
        decoy_name = f"{str(parent['name'])[:48]} DOCX {suffix}"[:80]
        pixel_path = f"/t/{decoy_token}/pixel.png"
        docx_bytes = build_decoy_docx(base + pixel_path, f"{str(parent['name'])[:100]} — Operations Reference")
        try:
            _write_transaction(
                get_db(),
                lambda conn: _insert_token(
                    conn,
                    _sha256_token(decoy_token),
                    decoy_token[:8],
                    decoy_name,
                    "document",
                ),
                retries=int(app.config["SQLITE_BUSY_RETRIES"]),
            )
        except sqlite3.OperationalError:
            abort(503, description="The database is busy. Please retry the document generation.")

        flash(
            "DOCX decoy created as a new Document token. External image loading depends on the recipient's document security settings.",
            "success",
        )
        return send_file(
            io.BytesIO(docx_bytes),
            mimetype="application/vnd.openxmlformats-officedocument.wordprocessingml.document",
            as_attachment=True,
            download_name=safe_docx_filename(str(parent["name"]) + "-decoy"),
            max_age=0,
        )

    @app.route("/t/<token>/pixel.png", methods=["GET", "HEAD"])
    def track_docx_pixel(token: str):
        # This beacon is only for document tokens generated by TrapTrace.
        if not TOKEN_PATTERN.fullmatch(token):
            abort(404)
        limited_response = _check_tracking_limit(token)
        if limited_response is not None:
            return limited_response
        try:
            event_id = _record_public_tracking_event(
                token,
                source_marker=DOCX_BEACON_INDICATOR,
                required_token_type="document",
            )
        except sqlite3.OperationalError:
            response = jsonify({"error": "temporarily_unavailable"})
            response.status_code = 503
            response.headers["Retry-After"] = "2"
            return response
        if not event_id:
            abort(404)

        pixel = transparent_pixel_png()
        response = Response(b"" if request.method == "HEAD" else pixel, status=200, mimetype="image/png")
        response.headers["Content-Length"] = str(len(pixel))
        response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
        response.headers["Pragma"] = "no-cache"
        response.headers["Expires"] = "0"
        response.headers["X-Content-Type-Options"] = "nosniff"
        return response

    @app.route("/t/<token>", methods=["GET", "HEAD"])
    def track_token(token: str):
        # Rate-limit before opening SQLite, using only the actual peer address.
        if not TOKEN_PATTERN.fullmatch(token):
            abort(404)
        limited_response = _check_tracking_limit(token)
        if limited_response is not None:
            return limited_response
        try:
            event_id = _record_public_tracking_event(token)
        except sqlite3.OperationalError:
            response = jsonify({"error": "temporarily_unavailable"})
            response.status_code = 503
            response.headers["Retry-After"] = "2"
            return response
        if not event_id:
            abort(404)
        return ("", 204)

    @app.post("/settings/fire-drill")
    @admin_required
    def settings_fire_drill():
        _validate_csrf()
        connection = get_db()
        token_text = str(request.form.get("token_id", "")).strip()
        try:
            token_id = int(token_text)
        except ValueError:
            abort(400, description="Choose a valid token for the Fire Drill.")
        token_row = connection.execute(
            "SELECT id, is_active FROM tokens WHERE id = ?",
            (token_id,),
        ).fetchone()
        if token_row is None or int(token_row["is_active"]) != 1:
            flash("Choose an active token before running the Fire Drill.", "error")
            return redirect(url_for("settings"), code=303)
        if _get_app_setting(connection, "telegram_enabled", "0") != "1":
            flash("Enable Telegram alerts before running the end-to-end Fire Drill.", "error")
            return redirect(url_for("settings"), code=303)
        if not app.config.get("TELEGRAM_BOT_TOKEN") or not app.config.get("TELEGRAM_CHAT_ID"):
            flash("Telegram credentials are not configured in .env.", "error")
            return redirect(url_for("settings"), code=303)

        occurred_at = _utc_now()
        drill_noise = classify_visit({"User-Agent": "TrapTrace-Fire-Drill/1.1"}, method="GET")
        drill_noise["reason"] = (
            "Administrator-triggered synthetic Fire Drill event. This is not a real visitor. "
            "The event is used to validate TraceProof and the Telegram outbox."
        )
        drill_noise["indicators"] = list(drill_noise.get("indicators") or []) + [FIRE_DRILL_INDICATOR]
        try:
            event_id = _write_transaction(
                connection,
                lambda conn: _record_event_in_transaction(
                    conn,
                    app,
                    token_id=token_id,
                    occurred_at=occurred_at,
                    ip_address="127.0.0.0",
                    user_agent="TrapTrace-Fire-Drill/1.1",
                    referer="",
                    method="GET",
                    noise=drill_noise,
                ),
                retries=int(app.config["SQLITE_BUSY_RETRIES"]),
            )
        except sqlite3.OperationalError:
            abort(503, description="SQLite is busy. The Fire Drill event was not committed.")
        flash(
            f"Fire Drill event #{event_id} was sealed. Telegram delivery is queued; check Integrity and Settings.",
            "success",
        )
        return redirect(url_for("settings"), code=303)

    return app


def main() -> None:
    # create_app() loads .env for normal execution; tests pass test_config and
    # therefore never read the developer's .env file.
    app = create_app()
    host = app.config["BIND_HOST"]
    port = app.config["PORT"]
    if host not in {"127.0.0.1", "localhost", "::1"}:
        print(
            "WARNING: TrapTrace is binding to a non-loopback interface. "
            "Do not expose it publicly without HTTPS, a correctly configured "
            "reverse proxy, firewall rules, and a deployment security review."
        )
    print(f"TrapTrace is listening on http://{host}:{port}")
    print("Press Ctrl+C to stop.")
    if app.config.get("TELEGRAM_BOT_TOKEN") and app.config.get("TELEGRAM_CHAT_ID"):
        start_telegram_outbox_worker(app)
    serve(
        app,
        host=host,
        port=port,
        threads=8,
        connection_limit=100,
        channel_timeout=30,
        expose_tracebacks=False,
    )


if __name__ == "__main__":
    main()
