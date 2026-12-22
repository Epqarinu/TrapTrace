#!/usr/bin/env python3
"""Offline verifier for TrapTrace Evidence Reports v1 (HMAC) and v2 (Ed25519).

The verifier does not import Flask, open the TrapTrace database, or make
network requests. For v1, provide the legacy shared HMAC key. For v2, provide
one or more trusted Ed25519 public PEM files using --public-key.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from traceproof import (
    REPORT_VERSION,
    REPORT_VERSION_ED25519,
    TraceProofError,
    ed25519_public_key_fingerprint,
    load_ed25519_public_key,
    verify_report,
)


def read_json(path: Path) -> Any:
    try:
        with path.open("r", encoding="utf-8") as handle:
            return json.load(handle)
    except OSError as exc:
        raise ValueError(f"Cannot read {path}: {exc}") from exc
    except json.JSONDecodeError as exc:
        raise ValueError(f"Invalid JSON in {path}: {exc}") from exc


def read_hmac_key(path: Path) -> bytes:
    try:
        raw = path.read_text(encoding="utf-8").strip()
    except OSError as exc:
        raise ValueError(f"Cannot read legacy HMAC key file {path}: {exc}") from exc
    if len(raw) != 64:
        raise ValueError("Legacy HMAC key file must contain exactly 64 hexadecimal characters (32 bytes).")
    try:
        key = bytes.fromhex(raw)
    except ValueError as exc:
        raise ValueError("Legacy HMAC key file contains non-hexadecimal characters.") from exc
    if len(key) != 32:
        raise ValueError("Legacy HMAC key must decode to exactly 32 bytes.")
    return key


def read_public_key(path: Path):
    try:
        pem = path.read_bytes()
    except OSError as exc:
        raise ValueError(f"Cannot read Ed25519 public key file {path}: {exc}") from exc
    try:
        return load_ed25519_public_key(pem)
    except TraceProofError as exc:
        raise ValueError(str(exc)) from exc


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Verify TrapTrace Evidence Report v1 (HMAC) or v2 (Ed25519) offline."
    )
    parser.add_argument("report", type=Path, help="Path to exported evidence-report.json")
    parser.add_argument(
        "--key-file",
        type=Path,
        help="Legacy v1 HMAC key file (64 hex characters); not used to verify v2 reports.",
    )
    parser.add_argument(
        "--public-key",
        type=Path,
        action="append",
        default=[],
        help="Trusted Ed25519 public PEM file for v2. Repeat to support key rotation.",
    )
    parser.add_argument(
        "--checkpoint",
        type=Path,
        help="Optional separately saved checkpoint JSON for rollback detection.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        report = read_json(args.report)
        checkpoint = read_json(args.checkpoint) if args.checkpoint else None
        if not isinstance(report, dict):
            raise ValueError("Evidence report must be a JSON object.")

        report_version = report.get("report_version")
        hmac_key = read_hmac_key(args.key_file) if args.key_file else None
        public_keys = {}
        for public_path in args.public_key:
            public_key = read_public_key(public_path)
            fingerprint = ed25519_public_key_fingerprint(public_key)
            public_keys[fingerprint] = public_key

        if report_version == REPORT_VERSION and hmac_key is None:
            raise ValueError("Evidence Report v1 requires --key-file with the legacy HMAC key.")
        if report_version == REPORT_VERSION_ED25519 and not public_keys:
            raise ValueError("Evidence Report v2 requires at least one --public-key PEM file.")

        errors = verify_report(
            report,
            hmac_key,
            checkpoint,
            public_key=public_keys or None,
        )
    except (ValueError, OSError, TypeError, TraceProofError) as exc:
        print("INVALID")
        print(f"- {exc}")
        return 1

    if errors:
        print("INVALID")
        for error in errors:
            print(f"- {error}")
        return 1

    token = report.get("token", {})
    chain = report.get("chain", {})
    signature = report.get("signature", {})
    print("VALID")
    print(f"Report version: {report_version}")
    print(f"Signature algorithm: {signature.get('algorithm', 'unknown')}")
    print(f"Signing key ID: {signature.get('key_id', 'unknown')}")
    if signature.get("public_key_fingerprint"):
        print(f"Public key fingerprint: {signature['public_key_fingerprint']}")
    print(f"Token ID: {token.get('id', 'unknown')}")
    print(f"Verified chained events: {chain.get('event_count', 0)}")
    print(f"Chain head: {chain.get('last_hash', 'unknown')}")
    if args.checkpoint:
        print(f"External checkpoint: verified ({args.checkpoint})")
    else:
        print("External checkpoint: not supplied; embedded checkpoint only")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
