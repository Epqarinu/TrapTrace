"""OpenTimestamps integration for TrapTrace Phase 02.

This module deliberately uses the official ``ots`` command-line client rather
than implementing the OpenTimestamps protocol itself. Only a checkpoint file
is submitted; the OpenTimestamps client adds a random nonce before contacting
calendar servers.

A completed Bitcoin attestation in an .ots proof is not the same as a full
Bitcoin-header verification. Full verification requires checking the proof
against a Bitcoin Core node (see the project README).
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import sysconfig
import tempfile
from pathlib import Path
from typing import Any


MAX_PROOF_BYTES = 5 * 1024 * 1024
MAX_CHECKPOINT_BYTES = 1024 * 1024
MAX_COMMAND_OUTPUT = 12_000


class OpenTimestampsError(RuntimeError):
    """Raised for OpenTimestamps CLI and proof-file errors."""


def resolve_ots_executable(command: str | None = None) -> str:
    """Resolve the OTS executable without invoking a shell."""
    requested = (command or "ots").strip()
    if not requested:
        raise OpenTimestampsError("OpenTimestamps command is not configured.")

    candidate = Path(requested).expanduser()
    if candidate.is_absolute() or candidate.parent != Path("."):
        if candidate.is_file():
            return str(candidate.resolve())
        raise OpenTimestampsError(f"Configured OpenTimestamps executable does not exist: {requested}")

    resolved = shutil.which(requested)
    if not resolved:
        raise OpenTimestampsError(
            "OpenTimestamps CLI was not found. Install the pinned dependency with "
            "`python -m pip install -r requirements.txt`, then reopen the terminal."
        )
    return resolved


def _run_ots(
    arguments: list[str],
    *,
    command: str | None = None,
    timeout_seconds: int = 90,
    cwd: Path | None = None,
) -> subprocess.CompletedProcess[str]:
    if not isinstance(timeout_seconds, int) or not 5 <= timeout_seconds <= 300:
        raise OpenTimestampsError("OpenTimestamps timeout must be between 5 and 300 seconds.")
    executable = resolve_ots_executable(command)
    try:
        command_args, child_env = _prepare_ots_invocation(executable, arguments)
        completed = subprocess.run(
            command_args,
            cwd=str(cwd) if cwd else None,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout_seconds,
            check=False,
            shell=False,
            env=child_env,
        )
    except subprocess.TimeoutExpired as exc:
        raise OpenTimestampsError(
            f"OpenTimestamps command timed out after {timeout_seconds} seconds. "
            "The local checkpoint was preserved; retry when calendar servers are reachable."
        ) from exc
    except OSError as exc:
        raise OpenTimestampsError(f"Could not start OpenTimestamps CLI: {exc}") from exc
    return completed


def _is_windows() -> bool:
    return os.name == "nt"


def _find_windows_libcrypto_dll() -> Path | None:
    """Locate an OpenSSL libcrypto DLL compatible with the active interpreter.

    python-bitcoinlib uses ctypes.util.find_library() with legacy OpenSSL names.
    python-bitcoinlib releases used by TrapTrace expect a loadable OpenSSL
    libcrypto shared library. Prefer the active 64-bit interpreter's
    ``libcrypto-3-x64.dll`` when present, followed by compatible OpenSSL 3 names.
    A Windows cryptography wheel is normally statically linked and does not expose
    its private OpenSSL copy as a separately loadable DLL; its ``_rust.pyd`` must
    never be passed to ctypes. An administrator may set
    ``TRAPTRACE_OTS_OPENSSL_DLL`` to a trusted, ABI-compatible shared DLL.
    """
    configured = os.environ.get("TRAPTRACE_OTS_OPENSSL_DLL", "").strip()
    if configured:
        candidate = Path(configured).expanduser()
        if candidate.is_file():
            return candidate.resolve()
        raise OpenTimestampsError(
            "TRAPTRACE_OTS_OPENSSL_DLL is set but the file does not exist: "
            f"{configured}"
        )

    roots: list[Path] = []
    for value in (sys.base_prefix, sys.prefix, str(Path(sys.executable).parent)):
        try:
            base = Path(value).expanduser()
        except (TypeError, OSError):
            continue
        roots.extend((base / "DLLs", base))

    try:
        purelib_value = sysconfig.get_paths().get("purelib")
        if purelib_value:
            purelib = Path(purelib_value)
            roots.extend((
                purelib / "cryptography.libs",
                purelib / "cryptography" / "hazmat" / "bindings",
            ))
    except (KeyError, OSError, TypeError):
        pass

    unique_roots: list[Path] = []
    seen: set[str] = set()
    for root in roots:
        try:
            resolved = root.resolve()
        except OSError:
            continue
        key = os.path.normcase(str(resolved))
        if key not in seen and resolved.is_dir():
            seen.add(key)
            unique_roots.append(resolved)

    preferred_names = (
        "libcrypto-3-x64.dll",
        "libcrypto-3.dll",
        "libcrypto-1_1-x64.dll",
        "libcrypto-1_1.dll",
        "libeay32.dll",
    )
    for root in unique_roots:
        for name in preferred_names:
            candidate = root / name
            if candidate.is_file():
                return candidate.resolve()
        # Accept only the OpenSSL 3 / 1.1 ABI families used by this bootstrap.
        # Do not accidentally select a future major version such as OpenSSL 4.
        try:
            matches = sorted(root.glob("libcrypto-3*.dll"))
            matches.extend(sorted(root.glob("libcrypto-1_1*.dll")))
        except OSError:
            matches = []
        for candidate in matches:
            if candidate.is_file():
                return candidate.resolve()
    return None


_WINDOWS_OTS_BOOTSTRAP = r"""
import ctypes
import ctypes.util
import os
import sys

_libcrypto_path = os.environ.get("TRAPTRACE_OTS_OPENSSL_DLL", "")
if not _libcrypto_path or not os.path.isfile(_libcrypto_path):
    raise RuntimeError("TrapTrace could not locate the configured OpenSSL libcrypto DLL.")

_dll_directory_handle = None
if hasattr(os, "add_dll_directory"):
    _dll_directory_handle = os.add_dll_directory(os.path.dirname(_libcrypto_path))
_libcrypto_handle = ctypes.CDLL(_libcrypto_path)
_original_find_library = ctypes.util.find_library
def _traptrace_find_library(name):
    if name in {"ssl.35", "ssl", "libeay32", "libcrypto"}:
        return _libcrypto_path
    return _original_find_library(name)
ctypes.util.find_library = _traptrace_find_library

from otsclient.ots import main
sys.argv = ["ots", *sys.argv[1:]]
result = main()
if isinstance(result, int):
    raise SystemExit(result)
""".strip()


def _prepare_ots_invocation(
    executable: str,
    arguments: list[str],
) -> tuple[list[str], dict[str, str]]:
    """Build the child command and environment for the current platform.

    On Windows the `ots.exe` console launcher is replaced with its documented
    Python entry point (`otsclient.ots:main`) so a small bootstrap can patch
    ctypes.util.find_library *before* python-bitcoinlib is imported. This avoids
    sitecustomize ordering issues and does not modify installed packages.
    """
    child_env = os.environ.copy()
    if not _is_windows():
        return [executable, *arguments], child_env

    crypto_dll = _find_windows_libcrypto_dll()
    if crypto_dll is None:
        raise OpenTimestampsError(
            "OpenTimestamps on Windows needs an OpenSSL libcrypto DLL, but none "
            "was found. The active CPython installation may include "
            "DLLs\\libcrypto-3.dll. Install/repair the matching Python runtime, "
            "or set TRAPTRACE_OTS_OPENSSL_DLL to the full path of a compatible "
            "libcrypto DLL. Do not download an arbitrary DLL from an untrusted website."
        )

    child_env["TRAPTRACE_OTS_OPENSSL_DLL"] = str(crypto_dll)
    path_entries = [str(crypto_dll.parent)]
    for value in (sys.base_prefix, sys.prefix, str(Path(sys.executable).parent)):
        base_dir = Path(value)
        for directory in (base_dir / "DLLs", base_dir):
            if directory.is_dir():
                path_entries.append(str(directory))
    current_path = child_env.get("PATH", "")
    if current_path:
        path_entries.append(current_path)
    child_env["PATH"] = os.pathsep.join(path_entries)

    executable_name = Path(executable).stem.casefold()
    if executable_name == "ots":
        return [sys.executable, "-c", _WINDOWS_OTS_BOOTSTRAP, *arguments], child_env

    # A custom command is respected verbatim. Administrators using a custom
    # wrapper must make its own OpenSSL runtime available.
    return [executable, *arguments], child_env


def _combined_output(completed: subprocess.CompletedProcess[str]) -> str:
    text = "\n".join(part for part in (completed.stdout, completed.stderr) if part).strip()
    return text[-MAX_COMMAND_OUTPUT:]


def stamp_checkpoint_file(
    checkpoint_path: str | Path,
    *,
    command: str | None = None,
    timeout_seconds: int = 90,
) -> dict[str, Any]:
    """Submit an exact checkpoint file to the default OTS calendar set.

    The ``ots stamp`` command creates ``<checkpoint>.ots``. Calendar servers
    receive nonce-protected commitments, not the raw checkpoint bytes.
    """
    target = Path(checkpoint_path).expanduser().resolve()
    if not target.is_file():
        raise OpenTimestampsError("Checkpoint file does not exist.")
    if target.stat().st_size <= 0 or target.stat().st_size > MAX_CHECKPOINT_BYTES:
        raise OpenTimestampsError("The checkpoint file is empty or exceeds the 1 MiB safety limit.")
    proof_path = Path(str(target) + ".ots")
    if proof_path.exists():
        raise OpenTimestampsError("An OpenTimestamps proof already exists for this checkpoint file.")

    completed = _run_ots(
        ["stamp", str(target)],
        command=command,
        timeout_seconds=timeout_seconds,
        cwd=target.parent,
    )
    if completed.returncode != 0:
        try:
            proof_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise OpenTimestampsError(
            "OpenTimestamps could not obtain the required calendar attestations. "
            "No timestamp was recorded. Details: " + (_combined_output(completed) or f"exit code {completed.returncode}")
        )
    if not proof_path.is_file():
        raise OpenTimestampsError(
            "The OTS command returned success but did not create the expected .ots proof file."
        )
    proof_size = proof_path.stat().st_size
    if proof_size <= 0 or proof_size > MAX_PROOF_BYTES:
        try:
            proof_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise OpenTimestampsError("The generated OTS proof has an invalid or excessive size.")

    return {
        "proof_path": proof_path,
        "status": "PENDING",
        "detail": _combined_output(completed),
        "returncode": completed.returncode,
        "proof_size": proof_size,
    }


def upgrade_timestamp_file(
    proof_path: str | Path,
    *,
    command: str | None = None,
    timeout_seconds: int = 90,
) -> dict[str, Any]:
    """Attempt one non-blocking upgrade pass and safely preserve the proof.

    The upstream ``ots upgrade`` command writes a temporary .bak beside its
    input. Work on a private temporary copy so an interrupted/erroring upgrade
    can never destroy the stored proof. A return code of zero means the OTS
    client found a Bitcoin block-header attestation; TrapTrace still labels it
    as an attestation being present, not independently validated.
    """
    source = Path(proof_path).expanduser().resolve()
    if not source.is_file():
        raise OpenTimestampsError("The stored OTS proof file is missing.")
    if source.stat().st_size > MAX_PROOF_BYTES:
        raise OpenTimestampsError("The stored OTS proof exceeds the 5 MiB safety limit.")
    original = source.read_bytes()
    if not original or len(original) > MAX_PROOF_BYTES:
        raise OpenTimestampsError("The stored OTS proof has an invalid or excessive size.")

    with tempfile.TemporaryDirectory(prefix="traptrace-ots-upgrade-") as temp_name:
        work_dir = Path(temp_name)
        work_proof = work_dir / "checkpoint.json.ots"
        work_proof.write_bytes(original)
        completed = _run_ots(
            ["upgrade", str(work_proof)],
            command=command,
            timeout_seconds=timeout_seconds,
            cwd=work_dir,
        )
        if not work_proof.is_file():
            raise OpenTimestampsError("The OTS upgrade did not preserve a proof file.")
        upgraded = work_proof.read_bytes()
        if not upgraded or len(upgraded) > MAX_PROOF_BYTES:
            raise OpenTimestampsError("The upgraded OTS proof has an invalid or excessive size.")

    changed = upgraded != original
    if changed:
        temp_target = source.with_name(source.name + ".new")
        try:
            with temp_target.open("xb") as handle:
                handle.write(upgraded)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(temp_target, source)
        finally:
            try:
                temp_target.unlink(missing_ok=True)
            except OSError:
                pass

    output = _combined_output(completed)
    complete = (
        completed.returncode == 0
        and "timestamp complete" in output.casefold()
    )
    return {
        "proof_path": source,
        "status": "BITCOIN_ATTESTATION_PRESENT" if complete else "PENDING",
        "detail": output or ("No new Bitcoin attestation was available yet." if not complete else "Timestamp complete."),
        "returncode": completed.returncode,
        "changed": changed,
        "proof_size": source.stat().st_size,
    }


def proof_info(
    proof_path: str | Path,
    *,
    command: str | None = None,
    timeout_seconds: int = 20,
) -> str:
    """Return the local `ots info` tree for diagnostics; no network call is made."""
    source = Path(proof_path).expanduser().resolve()
    if not source.is_file():
        raise OpenTimestampsError("The stored OTS proof file is missing.")
    if source.stat().st_size > MAX_PROOF_BYTES:
        raise OpenTimestampsError("The stored OTS proof exceeds the 5 MiB safety limit.")
    completed = _run_ots(
        ["info", str(source)],
        command=command,
        timeout_seconds=timeout_seconds,
        cwd=source.parent,
    )
    if completed.returncode != 0:
        raise OpenTimestampsError(_combined_output(completed) or "Could not inspect OTS proof.")
    return _combined_output(completed)
