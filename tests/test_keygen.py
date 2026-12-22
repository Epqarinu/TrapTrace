from __future__ import annotations

from pathlib import Path
import os
import stat

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from keygen import generate_key_pair
from traceproof import (
    ed25519_public_key_fingerprint,
    load_ed25519_private_key,
    load_ed25519_public_key,
)


def test_keygen_writes_matching_pem_pair_with_fingerprint(tmp_path):
    private_path = tmp_path / "keys" / "private.pem"
    public_path = tmp_path / "keys" / "public.pem"

    fingerprint, algorithm_name = generate_key_pair(private_path, public_path)

    private_key = load_ed25519_private_key(private_path.read_bytes())
    public_key = load_ed25519_public_key(public_path.read_bytes())
    assert isinstance(private_key, Ed25519PrivateKey)
    private_derived_public = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    file_public_key = public_key.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    assert private_derived_public == file_public_key
    assert fingerprint == ed25519_public_key_fingerprint(public_key)
    assert algorithm_name == "Ed25519PrivateKey"
    if os.name == "posix":
        assert stat.S_IMODE(private_path.stat().st_mode) == 0o600
        assert stat.S_IMODE(private_path.parent.stat().st_mode) == 0o700


def test_keygen_refuses_to_overwrite_without_force(tmp_path):
    private_path = tmp_path / "private.pem"
    public_path = tmp_path / "public.pem"
    generate_key_pair(private_path, public_path)
    original_private = private_path.read_bytes()

    with pytest.raises(FileExistsError):
        generate_key_pair(private_path, public_path)

    assert private_path.read_bytes() == original_private


def test_keygen_force_rotates_pair(tmp_path):
    private_path = tmp_path / "private.pem"
    public_path = tmp_path / "public.pem"
    old_fingerprint, _ = generate_key_pair(private_path, public_path)
    new_fingerprint, _ = generate_key_pair(private_path, public_path, force=True)

    assert old_fingerprint != new_fingerprint
    assert load_ed25519_public_key(public_path.read_bytes())
