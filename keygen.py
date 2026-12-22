#!/usr/bin/env python3
"""Generate a TrapTrace Ed25519 PEM key pair without overwriting existing keys."""

from __future__ import annotations

import argparse
import os
import re
import tempfile
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from traceproof import ed25519_public_key_fingerprint


def _atomic_write(path: Path, content: bytes, *, private: bool) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if private and os.name == "posix":
        os.chmod(path.parent, 0o700)
    descriptor, temporary_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    temporary_path = Path(temporary_name)
    try:
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
        if private and os.name == "posix":
            os.chmod(temporary_path, 0o600)
        os.replace(temporary_path, path)
        if private and os.name == "posix":
            os.chmod(path, 0o600)
    except Exception:
        try:
            temporary_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def generate_key_pair(
    private_path: Path,
    public_path: Path,
    *,
    force: bool = False,
) -> tuple[str, str]:
    if private_path.resolve() == public_path.resolve():
        raise ValueError("Private and public key paths must be different.")
    existing = [path for path in (private_path, public_path) if path.exists()]
    if existing and not force:
        names = ", ".join(str(path) for path in existing)
        raise FileExistsError(
            f"Refusing to overwrite existing key file(s): {names}. Use --force only when intentionally rotating keys."
        )

    private_key = Ed25519PrivateKey.generate()
    public_key = private_key.public_key()
    private_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    public_pem = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    _atomic_write(private_path, private_pem, private=True)
    _atomic_write(public_path, public_pem, private=False)
    fingerprint = ed25519_public_key_fingerprint(public_key)
    return fingerprint, private_key.__class__.__name__


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Generate a TrapTrace Ed25519 private/public PEM key pair."
    )
    parser.add_argument(
        "--private-key",
        type=Path,
        default=Path("instance/keys/traptrace-ed25519-private.pem"),
        help="Private key output path (default: instance/keys/traptrace-ed25519-private.pem)",
    )
    parser.add_argument(
        "--public-key",
        type=Path,
        default=Path("instance/keys/traptrace-ed25519-public.pem"),
        help="Public key output path (default: instance/keys/traptrace-ed25519-public.pem)",
    )
    parser.add_argument(
        "--key-id",
        default="traptrace-ed25519-v2",
        help="Stable identifier stored in report signatures (1-64 safe characters).",
    )
    parser.add_argument(
        "--force",
        action="store_true",
        help="Overwrite existing key files. Use only for deliberate key rotation.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if not re.fullmatch(r"[A-Za-z0-9._-]{1,64}", args.key_id):
        print("ERROR: --key-id must contain 1-64 letters, digits, dots, underscores, or hyphens.")
        return 2
    try:
        fingerprint, algorithm = generate_key_pair(
            args.private_key,
            args.public_key,
            force=args.force,
        )
    except (OSError, ValueError, FileExistsError) as exc:
        print(f"ERROR: {exc}")
        return 1

    print("Ed25519 key pair generated.")
    print(f"Key ID: {args.key_id}")
    print(f"Algorithm: {algorithm}")
    print(f"Private key: {args.private_key}")
    print(f"Public key: {args.public_key}")
    print(f"Public key fingerprint: {fingerprint}")
    print("Keep the private key outside Git and backups must be access-controlled.")
    print("Share the public key and its fingerprint through a trusted separate channel.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
