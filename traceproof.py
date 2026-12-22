"""TraceProof event hashing and versioned evidence signing.

Report v1 and checkpoint v1 use the original HMAC-SHA256 shared secret.
Report v2 and checkpoint v2 use Ed25519 asymmetric signatures. The event
hash-chain format remains unchanged so existing SQLite events stay compatible.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
from pathlib import Path
from typing import Any, Iterable

try:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import (
        Ed25519PrivateKey,
        Ed25519PublicKey,
    )
except ImportError:  # Preserve standard-library-only verification for legacy v1 reports.
    InvalidSignature = None  # type: ignore[assignment]
    serialization = None  # type: ignore[assignment]
    Ed25519PrivateKey = None  # type: ignore[assignment,misc]
    Ed25519PublicKey = None  # type: ignore[assignment,misc]

GENESIS_HASH = "0" * 64
HASH_ALGORITHM = "SHA-256"
SIGNATURE_ALGORITHM = "HMAC-SHA256"  # v1 compatibility
ED25519_SIGNATURE_ALGORITHM = "Ed25519"
REPORT_VERSION = 1
REPORT_VERSION_ED25519 = 2
CHECKPOINT_VERSION = 1
CHECKPOINT_VERSION_ED25519 = 2

EVENT_HASH_FIELDS = (
    "event_id",
    "token_id",
    "sequence_number",
    "occurred_at",
    "ip_address",
    "user_agent",
    "referer",
    "http_method",
    "noise_classification",
    "noise_reason",
    "noise_confidence",
    "noise_indicators",
    "previous_hash",
)


class TraceProofError(ValueError):
    """Raised when a TraceProof report, key, or checkpoint is invalid."""


def canonical_json_bytes(value: Any) -> bytes:
    """Serialize JSON deterministically for hashing and signing."""
    return json.dumps(
        value,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    ).encode("utf-8")


def normalize_event(record: Any) -> dict[str, Any]:
    """Convert a SQLite row/dict into the stable report event representation."""
    indicators = record.get("noise_indicators")
    if indicators is None:
        raw = record.get("noise_indicators_json", "[]")
        try:
            indicators = json.loads(raw) if isinstance(raw, str) else []
        except json.JSONDecodeError:
            indicators = []
    if not isinstance(indicators, list):
        indicators = []

    return {
        "event_id": int(record["id"] if "id" in record else record["event_id"]),
        "token_id": int(record["token_id"]),
        "sequence_number": int(record["sequence_number"]),
        "occurred_at": str(record["occurred_at"]),
        "ip_address": str(record["ip_address"]),
        "user_agent": str(record["user_agent"]),
        "referer": str(record["referer"]),
        "http_method": str(record["http_method"]),
        "noise_classification": str(record["noise_classification"]),
        "noise_reason": str(record["noise_reason"]),
        "noise_confidence": int(record["noise_confidence"]),
        "noise_indicators": [str(item) for item in indicators],
        "previous_hash": str(record["previous_hash"]),
        "event_hash": str(record["event_hash"]),
    }


def event_hash_payload(event: dict[str, Any]) -> dict[str, Any]:
    """Return precisely the fields covered by one event's SHA-256 hash."""
    return {field: event[field] for field in EVENT_HASH_FIELDS}


def calculate_event_hash(event: dict[str, Any]) -> str:
    return hashlib.sha256(canonical_json_bytes(event_hash_payload(event))).hexdigest()


def calculate_hmac(value: Any, key: bytes) -> str:
    if not isinstance(key, bytes) or len(key) < 32:
        raise TraceProofError("The HMAC key must contain at least 32 bytes.")
    return hmac.new(key, canonical_json_bytes(value), hashlib.sha256).hexdigest()


def _signature_payload(value: dict[str, Any]) -> dict[str, Any]:
    return {key: item for key, item in value.items() if key != "signature"}


def _validate_key_id(key_id: str) -> str:
    if not isinstance(key_id, str) or not re.fullmatch(r"[A-Za-z0-9._-]{1,64}", key_id):
        raise TraceProofError("Signing key ID must contain 1-64 letters, digits, dots, underscores, or hyphens.")
    return key_id


def load_ed25519_private_key(data: bytes) -> Ed25519PrivateKey:
    """Load an unencrypted PKCS#8 Ed25519 private key from PEM bytes."""
    if serialization is None or Ed25519PrivateKey is None:
        raise TraceProofError("The cryptography package is required for Ed25519 operations.")
    try:
        key = serialization.load_pem_private_key(data, password=None)
    except (TypeError, ValueError) as exc:
        raise TraceProofError(f"Cannot load Ed25519 private key PEM: {exc}") from exc
    if not isinstance(key, Ed25519PrivateKey):
        raise TraceProofError("The configured private key is not an Ed25519 key.")
    return key


def load_ed25519_public_key(data: bytes) -> Ed25519PublicKey:
    """Load an Ed25519 SubjectPublicKeyInfo public key from PEM bytes."""
    if serialization is None or Ed25519PublicKey is None:
        raise TraceProofError("The cryptography package is required for Ed25519 operations.")
    try:
        key = serialization.load_pem_public_key(data)
    except (TypeError, ValueError) as exc:
        raise TraceProofError(f"Cannot load Ed25519 public key PEM: {exc}") from exc
    if not isinstance(key, Ed25519PublicKey):
        raise TraceProofError("The configured public key is not an Ed25519 key.")
    return key


def ed25519_public_key_pem(public_key: Ed25519PublicKey) -> bytes:
    if serialization is None or Ed25519PublicKey is None or not isinstance(public_key, Ed25519PublicKey):
        raise TraceProofError("A cryptography Ed25519 public key is required.")
    return public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )


def ed25519_public_key_fingerprint(public_key: Ed25519PublicKey) -> str:
    """Return a stable SHA-256 fingerprint of DER SubjectPublicKeyInfo."""
    if serialization is None or Ed25519PublicKey is None or not isinstance(public_key, Ed25519PublicKey):
        raise TraceProofError("A cryptography Ed25519 public key is required.")
    der = public_key.public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return "sha256:" + hashlib.sha256(der).hexdigest()


def _ed25519_signature(value: Any, private_key: Ed25519PrivateKey) -> str:
    signature = private_key.sign(canonical_json_bytes(value))
    return base64.b64encode(signature).decode("ascii")


def _resolve_public_key(
    signature: dict[str, Any],
    public_key: Ed25519PublicKey | dict[str, Ed25519PublicKey] | bytes | None,
) -> Ed25519PublicKey | None:
    fingerprint = signature.get("public_key_fingerprint")
    if isinstance(public_key, dict):
        key = public_key.get(str(fingerprint))
    elif isinstance(public_key, bytes):
        key = load_ed25519_public_key(public_key)
    else:
        key = public_key
    if key is not None:
        if Ed25519PublicKey is None:
            raise TraceProofError("The cryptography package is required for Ed25519 verification.")
        if not isinstance(key, Ed25519PublicKey):
            raise TraceProofError("The supplied public key is not an Ed25519 public key.")
    return key


def _verify_ed25519_signature(
    value: Any,
    signature: dict[str, Any],
    public_key: Ed25519PublicKey,
    label: str,
) -> list[str]:
    errors: list[str] = []
    expected_fingerprint = ed25519_public_key_fingerprint(public_key)
    supplied_fingerprint = signature.get("public_key_fingerprint")
    if supplied_fingerprint != expected_fingerprint:
        errors.append(f"{label} public-key fingerprint does not match the supplied public key.")
    if signature.get("algorithm") != ED25519_SIGNATURE_ALGORITHM:
        errors.append(f"{label} signature algorithm is not Ed25519.")
    key_id = signature.get("key_id")
    if not isinstance(key_id, str) or not key_id or len(key_id) > 64:
        errors.append(f"{label} signing key ID is invalid.")
    supplied = signature.get("value")
    if not isinstance(supplied, str):
        errors.append(f"{label} Ed25519 signature value is malformed.")
        return errors
    try:
        raw_signature = base64.b64decode(supplied, validate=True)
        if len(raw_signature) != 64:
            raise ValueError("Ed25519 signatures must be exactly 64 bytes.")
        public_key.verify(raw_signature, canonical_json_bytes(value))
    except Exception as exc:
        invalid_signature = InvalidSignature is not None and isinstance(exc, InvalidSignature)
        if invalid_signature or isinstance(exc, (ValueError, TypeError)):
            errors.append(f"{label} Ed25519 signature verification failed: {exc or 'invalid signature'}.")
        else:
            raise
    return errors


def create_checkpoint(
    *,
    token_id: int,
    sequence: int,
    head_hash: str,
    created_at_utc: str,
    key_id: str,
    key: bytes,
) -> dict[str, Any]:
    """Create a legacy v1 HMAC checkpoint. Kept for backward compatibility."""
    body = {
        "checkpoint_type": "TrapTraceCheckpoint",
        "checkpoint_version": CHECKPOINT_VERSION,
        "token_id": int(token_id),
        "sequence": int(sequence),
        "head_hash": str(head_hash),
        "created_at_utc": str(created_at_utc),
        "key_id": str(key_id),
    }
    return {
        **body,
        "signature": {
            "algorithm": SIGNATURE_ALGORITHM,
            "key_id": str(key_id),
            "value": calculate_hmac(body, key),
        },
    }


def create_checkpoint_v2(
    *,
    token_id: int,
    sequence: int,
    head_hash: str,
    created_at_utc: str,
    key_id: str,
    private_key: Ed25519PrivateKey,
) -> dict[str, Any]:
    if Ed25519PrivateKey is None or not isinstance(private_key, Ed25519PrivateKey):
        raise TraceProofError("The cryptography package and an Ed25519 private key are required for v2 checkpoints.")
    key_id = _validate_key_id(key_id)
    public_key = private_key.public_key()
    body = {
        "checkpoint_type": "TrapTraceCheckpoint",
        "checkpoint_version": CHECKPOINT_VERSION_ED25519,
        "token_id": int(token_id),
        "sequence": int(sequence),
        "head_hash": str(head_hash),
        "created_at_utc": str(created_at_utc),
        "key_id": str(key_id),
    }
    signature_metadata = {
        "algorithm": ED25519_SIGNATURE_ALGORITHM,
        "key_id": str(key_id),
        "public_key_fingerprint": ed25519_public_key_fingerprint(public_key),
    }
    return {
        **body,
        "signature": {
            **signature_metadata,
            "value": _ed25519_signature(body, private_key),
        },
    }


def verify_checkpoint(checkpoint: Any, key: bytes) -> list[str]:
    """Verify legacy v1 HMAC checkpoints without changing the original API."""
    errors: list[str] = []
    if not isinstance(checkpoint, dict):
        return ["Checkpoint must be a JSON object."]
    required = {
        "checkpoint_type", "checkpoint_version", "token_id", "sequence", "head_hash",
        "created_at_utc", "key_id", "signature",
    }
    missing = sorted(required - checkpoint.keys())
    if missing:
        return ["Checkpoint is missing fields: " + ", ".join(missing)]
    if checkpoint.get("checkpoint_type") != "TrapTraceCheckpoint":
        errors.append("Checkpoint type is invalid.")
    if checkpoint.get("checkpoint_version") != CHECKPOINT_VERSION:
        errors.append("Unsupported checkpoint version.")
    if not isinstance(checkpoint.get("token_id"), int) or isinstance(checkpoint["token_id"], bool) or checkpoint["token_id"] <= 0:
        errors.append("Checkpoint token_id is invalid.")
    if not isinstance(checkpoint.get("sequence"), int) or isinstance(checkpoint["sequence"], bool) or checkpoint["sequence"] < 0:
        errors.append("Checkpoint sequence is invalid.")
    head_hash = checkpoint.get("head_hash")
    if not isinstance(head_hash, str) or len(head_hash) != 64:
        errors.append("Checkpoint head_hash is invalid.")
    signature = checkpoint.get("signature")
    if not isinstance(signature, dict):
        errors.append("Checkpoint signature is missing or malformed.")
        return errors
    if signature.get("algorithm") != SIGNATURE_ALGORITHM:
        errors.append("Unsupported checkpoint signature algorithm.")
    if signature.get("key_id") != checkpoint.get("key_id"):
        errors.append("Checkpoint signing key ID does not match.")
    supplied = signature.get("value")
    if not isinstance(supplied, str) or len(supplied) != 64:
        errors.append("Checkpoint signature value is malformed.")
    else:
        try:
            expected = calculate_hmac(_signature_payload(checkpoint), key)
        except TraceProofError as exc:
            errors.append(str(exc))
        else:
            if not hmac.compare_digest(expected, supplied):
                errors.append("Checkpoint HMAC verification failed.")
    return errors


def verify_checkpoint_v2(
    checkpoint: Any,
    public_key: Ed25519PublicKey | dict[str, Ed25519PublicKey] | bytes | None,
) -> list[str]:
    errors: list[str] = []
    if not isinstance(checkpoint, dict):
        return ["Checkpoint must be a JSON object."]
    required = {
        "checkpoint_type", "checkpoint_version", "token_id", "sequence", "head_hash",
        "created_at_utc", "key_id", "signature",
    }
    missing = sorted(required - checkpoint.keys())
    if missing:
        return ["Checkpoint is missing fields: " + ", ".join(missing)]
    if checkpoint.get("checkpoint_type") != "TrapTraceCheckpoint":
        errors.append("Checkpoint type is invalid.")
    if checkpoint.get("checkpoint_version") != CHECKPOINT_VERSION_ED25519:
        errors.append("Unsupported Ed25519 checkpoint version.")
    if not isinstance(checkpoint.get("token_id"), int) or isinstance(checkpoint.get("token_id"), bool) or checkpoint["token_id"] <= 0:
        errors.append("Checkpoint token_id is invalid.")
    if not isinstance(checkpoint.get("sequence"), int) or isinstance(checkpoint.get("sequence"), bool) or checkpoint["sequence"] < 0:
        errors.append("Checkpoint sequence is invalid.")
    head_hash = checkpoint.get("head_hash")
    if not isinstance(head_hash, str) or len(head_hash) != 64:
        errors.append("Checkpoint head_hash is invalid.")
    signature = checkpoint.get("signature")
    if not isinstance(signature, dict):
        errors.append("Checkpoint signature is missing or malformed.")
        return errors
    if signature.get("key_id") != checkpoint.get("key_id"):
        errors.append("Checkpoint signing key ID does not match.")
    try:
        resolved_key = _resolve_public_key(signature, public_key)
    except TraceProofError as exc:
        errors.append(str(exc))
        return errors
    if resolved_key is None:
        errors.append("An external Ed25519 public key is required to verify this checkpoint.")
        return errors
    errors.extend(_verify_ed25519_signature(
        _signature_payload(checkpoint), signature, resolved_key, "Checkpoint"
    ))
    return errors


def _report_body_and_chain_errors(report: dict[str, Any]) -> tuple[list[str], int | None, dict[str, Any], list[Any], str]:
    errors: list[str] = []
    required = {"report_type", "report_version", "generated_at_utc", "token", "chain", "events", "checkpoint", "signature"}
    missing = sorted(required - report.keys())
    if missing:
        return ["Report is missing fields: " + ", ".join(missing)], None, {}, [], GENESIS_HASH
    if report.get("report_type") != "TrapTraceEvidenceReport":
        errors.append("Report type is invalid.")

    token = report.get("token")
    chain = report.get("chain")
    events = report.get("events")
    if not isinstance(token, dict) or not isinstance(token.get("id"), int) or isinstance(token.get("id"), bool) or token["id"] <= 0:
        errors.append("Report token metadata is invalid.")
        token_id = None
    else:
        token_id = token["id"]
    if not isinstance(chain, dict):
        errors.append("Report chain metadata is invalid.")
        chain = {}
    if not isinstance(events, list):
        errors.append("Report events must be an array.")
        events = []

    previous_hash = GENESIS_HASH
    expected_sequence = 1
    last_hash = GENESIS_HASH
    for index, event in enumerate(events):
        if not isinstance(event, dict):
            errors.append(f"Event at index {index} is not an object.")
            continue
        missing_fields = [field for field in (*EVENT_HASH_FIELDS, "event_hash") if field not in event]
        if missing_fields:
            errors.append(f"Event at index {index} is missing: " + ", ".join(missing_fields))
            continue
        sequence_value = event.get("sequence_number")
        if not isinstance(sequence_value, int) or isinstance(sequence_value, bool) or sequence_value <= 0:
            errors.append(f"Event at index {index} has an invalid sequence_number.")
            continue
        if sequence_value != expected_sequence:
            errors.append(f"Event at index {index} has sequence {sequence_value}; expected {expected_sequence}.")
        if event.get("token_id") != token_id:
            errors.append(f"Event at index {index} belongs to a different token.")
        if event.get("previous_hash") != previous_hash:
            errors.append(f"Event at sequence {sequence_value} has an invalid previous_hash.")
        try:
            calculated = calculate_event_hash(event)
        except (KeyError, TypeError, ValueError) as exc:
            errors.append(f"Event at index {index} cannot be hashed: {exc}")
            calculated = ""
        supplied_hash = event.get("event_hash")
        if not isinstance(supplied_hash, str) or len(supplied_hash) != 64 or not hmac.compare_digest(calculated, supplied_hash):
            errors.append(f"Event at sequence {sequence_value} has an invalid event_hash.")
            supplied_hash = str(supplied_hash) if supplied_hash is not None else ""
        previous_hash = supplied_hash
        last_hash = previous_hash
        expected_sequence = sequence_value + 1

    count = len(events)
    last_sequence = count if count else 0
    if chain.get("algorithm") != HASH_ALGORITHM:
        errors.append("Unsupported event hash algorithm.")
    if chain.get("genesis_hash") != GENESIS_HASH:
        errors.append("Chain genesis hash does not match.")
    if chain.get("event_count") != count:
        errors.append("Chain event_count does not match the events array.")
    if chain.get("first_sequence") != (1 if count else None):
        errors.append("Chain first_sequence does not match the events array.")
    if chain.get("last_sequence") != last_sequence:
        errors.append("Chain last_sequence does not match the events array.")
    if chain.get("last_hash") != last_hash:
        errors.append("Chain last_hash does not match the calculated chain head.")
    return errors, token_id, chain, events, last_hash


def create_report(
    *,
    token: dict[str, Any],
    events: Iterable[dict[str, Any]],
    legacy_unsealed_count: int,
    generated_at_utc: str,
    key_id: str,
    key: bytes,
) -> dict[str, Any]:
    """Create a legacy v1 HMAC report. Preserved for old tests and exports."""
    normalized_events = [normalize_event(event) for event in events]
    if normalized_events:
        last_sequence = normalized_events[-1]["sequence_number"]
        head_hash = normalized_events[-1]["event_hash"]
        first_sequence = normalized_events[0]["sequence_number"]
    else:
        last_sequence = 0
        head_hash = GENESIS_HASH
        first_sequence = None

    token_data = {
        "id": int(token["id"]),
        "name": str(token["name"]),
        "type": str(token["token_type"]),
        "created_at": str(token["created_at"]),
    }
    checkpoint = create_checkpoint(
        token_id=token_data["id"], sequence=last_sequence, head_hash=head_hash,
        created_at_utc=generated_at_utc, key_id=key_id, key=key,
    )
    report: dict[str, Any] = {
        "report_type": "TrapTraceEvidenceReport",
        "report_version": REPORT_VERSION,
        "generated_at_utc": generated_at_utc,
        "token": token_data,
        "chain": {
            "algorithm": HASH_ALGORITHM,
            "genesis_hash": GENESIS_HASH,
            "first_sequence": first_sequence,
            "last_sequence": last_sequence,
            "last_hash": head_hash,
            "event_count": len(normalized_events),
            "legacy_unsealed_event_count": int(legacy_unsealed_count),
        },
        "events": normalized_events,
        "checkpoint": checkpoint,
    }
    report["signature"] = {
        "algorithm": SIGNATURE_ALGORITHM,
        "key_id": key_id,
        "value": calculate_hmac(report, key),
    }
    return report


def create_report_v2(
    *,
    token: dict[str, Any],
    events: Iterable[dict[str, Any]],
    legacy_unsealed_count: int,
    generated_at_utc: str,
    key_id: str,
    private_key: Ed25519PrivateKey,
) -> dict[str, Any]:
    """Create an Evidence Report v2 signed with Ed25519."""
    if Ed25519PrivateKey is None or not isinstance(private_key, Ed25519PrivateKey):
        raise TraceProofError("The cryptography package and an Ed25519 private key are required for Evidence Report v2.")
    key_id = _validate_key_id(key_id)
    normalized_events = [normalize_event(event) for event in events]
    if normalized_events:
        last_sequence = normalized_events[-1]["sequence_number"]
        head_hash = normalized_events[-1]["event_hash"]
        first_sequence = normalized_events[0]["sequence_number"]
    else:
        last_sequence = 0
        head_hash = GENESIS_HASH
        first_sequence = None

    token_data = {
        "id": int(token["id"]),
        "name": str(token["name"]),
        "type": str(token["token_type"]),
        "created_at": str(token["created_at"]),
    }
    checkpoint = create_checkpoint_v2(
        token_id=token_data["id"], sequence=last_sequence, head_hash=head_hash,
        created_at_utc=generated_at_utc, key_id=key_id, private_key=private_key,
    )
    report: dict[str, Any] = {
        "report_type": "TrapTraceEvidenceReport",
        "report_version": REPORT_VERSION_ED25519,
        "generated_at_utc": generated_at_utc,
        "token": token_data,
        "chain": {
            "algorithm": HASH_ALGORITHM,
            "genesis_hash": GENESIS_HASH,
            "first_sequence": first_sequence,
            "last_sequence": last_sequence,
            "last_hash": head_hash,
            "event_count": len(normalized_events),
            "legacy_unsealed_event_count": int(legacy_unsealed_count),
        },
        "events": normalized_events,
        "checkpoint": checkpoint,
    }
    public_key = private_key.public_key()
    report["signature"] = {
        "algorithm": ED25519_SIGNATURE_ALGORITHM,
        "key_id": str(key_id),
        "public_key_fingerprint": ed25519_public_key_fingerprint(public_key),
        "value": _ed25519_signature(report, private_key),
    }
    return report


def _verify_report_v1(
    report: Any,
    key: bytes | None,
    external_checkpoint: Any | None,
) -> list[str]:
    if not isinstance(report, dict):
        return ["Report must be a JSON object."]
    errors, token_id, chain, events, last_hash = _report_body_and_chain_errors(report)
    if report.get("report_version") != REPORT_VERSION:
        errors.append("Unsupported report version for HMAC verification.")

    signature = report.get("signature")
    if not isinstance(signature, dict):
        errors.append("Report signature is missing or malformed.")
    else:
        if signature.get("algorithm") != SIGNATURE_ALGORITHM:
            errors.append("Unsupported report signature algorithm.")
        supplied = signature.get("value")
        if not isinstance(supplied, str) or len(supplied) != 64:
            errors.append("Report signature value is malformed.")
        elif key is None:
            errors.append("A legacy HMAC key is required to verify Evidence Report v1.")
        else:
            try:
                expected = calculate_hmac(_signature_payload(report), key)
            except TraceProofError as exc:
                errors.append(str(exc))
            else:
                if not hmac.compare_digest(expected, supplied):
                    errors.append("Report HMAC verification failed.")

    checkpoint = report.get("checkpoint")
    if isinstance(signature, dict) and isinstance(checkpoint, dict):
        if signature.get("key_id") != checkpoint.get("key_id"):
            errors.append("Report and embedded checkpoint use different signing key IDs.")
    if key is None:
        errors.append("A legacy HMAC key is required to verify the embedded v1 checkpoint.")
    else:
        errors.extend("Embedded " + item for item in verify_checkpoint(checkpoint, key))
    if isinstance(checkpoint, dict):
        if checkpoint.get("token_id") != token_id:
            errors.append("Embedded checkpoint belongs to a different token.")
        if checkpoint.get("sequence") != len(events):
            errors.append("Embedded checkpoint sequence does not match the report.")
        if checkpoint.get("head_hash") != last_hash:
            errors.append("Embedded checkpoint hash does not match the report.")

    if external_checkpoint is not None:
        if key is None:
            errors.append("A legacy HMAC key is required to verify the external v1 checkpoint.")
        else:
            external_errors = verify_checkpoint(external_checkpoint, key)
            errors.extend("External " + item for item in external_errors)
            if not external_errors:
                if external_checkpoint.get("token_id") != token_id:
                    errors.append("External checkpoint belongs to a different token.")
                checkpoint_sequence = external_checkpoint.get("sequence")
                if isinstance(checkpoint_sequence, int):
                    if checkpoint_sequence > len(events):
                        errors.append("Report predates the external checkpoint; possible rollback detected.")
                    elif checkpoint_sequence == 0:
                        if external_checkpoint.get("head_hash") != GENESIS_HASH:
                            errors.append("External genesis checkpoint hash is invalid.")
                    elif 1 <= checkpoint_sequence <= len(events):
                        matching_event = events[checkpoint_sequence - 1]
                        if not isinstance(matching_event, dict) or matching_event.get("event_hash") != external_checkpoint.get("head_hash"):
                            errors.append("Report does not match the external checkpoint; rollback or chain rewrite detected.")
                    if isinstance(signature, dict) and external_checkpoint.get("key_id") != signature.get("key_id"):
                        errors.append("External checkpoint and report use different signing key IDs.")
    return errors


def _verify_report_v2(
    report: Any,
    external_checkpoint: Any | None,
    public_key: Ed25519PublicKey | dict[str, Ed25519PublicKey] | bytes | None,
    legacy_hmac_key: bytes | None,
) -> list[str]:
    if not isinstance(report, dict):
        return ["Report must be a JSON object."]
    errors, token_id, chain, events, last_hash = _report_body_and_chain_errors(report)
    if report.get("report_version") != REPORT_VERSION_ED25519:
        errors.append("Unsupported report version for Ed25519 verification.")

    signature = report.get("signature")
    resolved_key: Ed25519PublicKey | None = None
    if not isinstance(signature, dict):
        errors.append("Report signature is missing or malformed.")
    else:
        if signature.get("key_id") is None:
            errors.append("Report signing key ID is missing.")
        try:
            resolved_key = _resolve_public_key(signature, public_key)
        except TraceProofError as exc:
            errors.append(str(exc))
        if resolved_key is None:
            errors.append("An external Ed25519 public key is required to verify Evidence Report v2.")
        else:
            errors.extend(_verify_ed25519_signature(
                _signature_payload(report), signature, resolved_key, "Report"
            ))

    checkpoint = report.get("checkpoint")
    if isinstance(signature, dict) and isinstance(checkpoint, dict):
        checkpoint_signature = checkpoint.get("signature")
        if not isinstance(checkpoint_signature, dict):
            errors.append("Embedded checkpoint signature is missing or malformed.")
        else:
            if signature.get("key_id") != checkpoint_signature.get("key_id"):
                errors.append("Report and embedded checkpoint use different signing key IDs.")
            if signature.get("public_key_fingerprint") != checkpoint_signature.get("public_key_fingerprint"):
                errors.append("Report and embedded checkpoint use different public keys.")
    if resolved_key is not None:
        errors.extend("Embedded " + item for item in verify_checkpoint_v2(checkpoint, resolved_key))
    if isinstance(checkpoint, dict):
        if checkpoint.get("token_id") != token_id:
            errors.append("Embedded checkpoint belongs to a different token.")
        if checkpoint.get("sequence") != len(events):
            errors.append("Embedded checkpoint sequence does not match the report.")
        if checkpoint.get("head_hash") != last_hash:
            errors.append("Embedded checkpoint hash does not match the report.")

    if external_checkpoint is not None:
        external_signature = external_checkpoint.get("signature") if isinstance(external_checkpoint, dict) else None
        external_algorithm = external_signature.get("algorithm") if isinstance(external_signature, dict) else None
        if external_algorithm == ED25519_SIGNATURE_ALGORITHM:
            try:
                external_key = _resolve_public_key(
                    external_signature if isinstance(external_signature, dict) else {},
                    public_key,
                )
            except TraceProofError as exc:
                external_key = None
                errors.append(str(exc))
            if external_key is None:
                errors.append("A trusted Ed25519 public key matching the external checkpoint fingerprint is required.")
                external_errors = ["External Ed25519 public key is missing."]
            else:
                external_errors = verify_checkpoint_v2(external_checkpoint, external_key)
                errors.extend("External " + item for item in external_errors)
        elif external_algorithm == SIGNATURE_ALGORITHM:
            if legacy_hmac_key is None:
                errors.append("A legacy HMAC key is required to verify this external v1 checkpoint.")
                external_errors = ["Legacy HMAC key is missing."]
            else:
                external_errors = verify_checkpoint(external_checkpoint, legacy_hmac_key)
                errors.extend("External " + item for item in external_errors)
        else:
            external_errors = ["External checkpoint signature algorithm is unsupported."]
            errors.extend("External " + item for item in external_errors)
        if not external_errors:
            if external_checkpoint.get("token_id") != token_id:
                errors.append("External checkpoint belongs to a different token.")
            checkpoint_sequence = external_checkpoint.get("sequence")
            if isinstance(checkpoint_sequence, int):
                if checkpoint_sequence > len(events):
                    errors.append("Report predates the external checkpoint; possible rollback detected.")
                elif checkpoint_sequence == 0:
                    if external_checkpoint.get("head_hash") != GENESIS_HASH:
                        errors.append("External genesis checkpoint hash is invalid.")
                elif 1 <= checkpoint_sequence <= len(events):
                    matching_event = events[checkpoint_sequence - 1]
                    if not isinstance(matching_event, dict) or matching_event.get("event_hash") != external_checkpoint.get("head_hash"):
                        errors.append("Report does not match the external checkpoint; rollback or chain rewrite detected.")
            # A previously preserved checkpoint may legitimately use an older
            # key ID after key rotation. Its own signature and fingerprint are
            # verified against the matching trusted public key above.

    return errors


def verify_report(
    report: Any,
    key: bytes | None = None,
    external_checkpoint: Any | None = None,
    *,
    public_key: Ed25519PublicKey | dict[str, Ed25519PublicKey] | bytes | None = None,
) -> list[str]:
    """Automatically verify v1 HMAC or v2 Ed25519 reports.

    The positional ``key`` argument is retained for the legacy v1 API. For v2,
    provide a PEM-derived Ed25519 public key using ``public_key``. A dictionary
    keyed by SHA-256 public-key fingerprint supports public-key rotation.
    """
    if not isinstance(report, dict):
        return ["Report must be a JSON object."]
    version = report.get("report_version")
    if version == REPORT_VERSION:
        return _verify_report_v1(report, key, external_checkpoint)
    if version == REPORT_VERSION_ED25519:
        return _verify_report_v2(report, external_checkpoint, public_key, key)
    return [f"Unsupported report version: {version!r}."]
