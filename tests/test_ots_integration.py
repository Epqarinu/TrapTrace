from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

import ots_integration
from ots_integration import OpenTimestampsError


def completed(returncode=0, stdout="", stderr=""):
    return subprocess.CompletedProcess(args=["ots"], returncode=returncode, stdout=stdout, stderr=stderr)


def cli_arguments(invocation: list[str]) -> list[str]:
    """Return arguments after the OTS entry point on both Unix and Windows.

    Unix:    [path/to/ots, "stamp", file]
    Windows: [sys.executable, "-c", bootstrap, "stamp", file]
    """
    if len(invocation) >= 3 and invocation[1] == "-c":
        return invocation[3:]
    return invocation[1:]


def test_cli_argument_helper_handles_unix_and_windows_bootstrap_forms():
    unix = ["/usr/bin/ots", "stamp", "checkpoint.json"]
    windows = ["C:/Python/python.exe", "-c", "bootstrap source", "stamp", "checkpoint.json"]
    assert cli_arguments(unix) == ["stamp", "checkpoint.json"]
    assert cli_arguments(windows) == ["stamp", "checkpoint.json"]


def test_resolve_ots_executable_uses_path_lookup(monkeypatch):
    monkeypatch.setattr(ots_integration.shutil, "which", lambda name: "/usr/bin/ots")
    assert ots_integration.resolve_ots_executable("ots") == "/usr/bin/ots"


def test_resolve_ots_executable_rejects_missing_command(monkeypatch):
    monkeypatch.setattr(ots_integration.shutil, "which", lambda name: None)
    with pytest.raises(OpenTimestampsError, match="was not found"):
        ots_integration.resolve_ots_executable("ots")


def test_run_ots_uses_argument_list_and_never_shell(monkeypatch, tmp_path):
    captured = {}
    monkeypatch.setattr(ots_integration, "resolve_ots_executable", lambda command=None: "/usr/bin/ots")
    monkeypatch.setattr(ots_integration, "_is_windows", lambda: False)

    def fake_run(args, **kwargs):
        captured["args"] = args
        captured["kwargs"] = kwargs
        return completed(stdout="ok")

    monkeypatch.setattr(ots_integration.subprocess, "run", fake_run)
    result = ots_integration._run_ots(["info", str(tmp_path / "proof.ots")], cwd=tmp_path)

    assert result.returncode == 0
    assert captured["args"][0] == "/usr/bin/ots"
    assert cli_arguments(captured["args"]) == ["info", str(tmp_path / "proof.ots")]
    assert captured["kwargs"]["shell"] is False
    assert captured["kwargs"]["cwd"] == str(tmp_path)
    assert captured["kwargs"]["timeout"] == 90


def test_run_ots_rejects_unsafe_timeout():
    with pytest.raises(OpenTimestampsError, match="between 5 and 300"):
        ots_integration._run_ots(["info", "x.ots"], timeout_seconds=301)


def test_stamp_checkpoint_creates_pending_proof(monkeypatch, tmp_path):
    checkpoint = tmp_path / "checkpoint.json"
    checkpoint.write_text('{"checkpoint_version":2}', encoding="utf-8")
    captured = {}
    monkeypatch.setattr(ots_integration, "resolve_ots_executable", lambda command=None: "/fake/ots")

    def fake_run(args, **kwargs):
        captured["args"] = args
        captured["kwargs"] = kwargs
        Path(str(checkpoint) + ".ots").write_bytes(b"OTS-PROOF")
        return completed(stdout="Submitting to calendars\nSuccess")

    monkeypatch.setattr(ots_integration.subprocess, "run", fake_run)
    result = ots_integration.stamp_checkpoint_file(checkpoint)

    assert result["status"] == "PENDING"
    assert result["proof_path"] == Path(str(checkpoint) + ".ots")
    assert result["proof_size"] == len(b"OTS-PROOF")
    assert cli_arguments(captured["args"])[0] == "stamp"
    assert captured["kwargs"]["shell"] is False


def test_stamp_checkpoint_rejects_existing_proof(tmp_path):
    checkpoint = tmp_path / "checkpoint.json"
    checkpoint.write_text("{}", encoding="utf-8")
    Path(str(checkpoint) + ".ots").write_bytes(b"existing")
    with pytest.raises(OpenTimestampsError, match="already exists"):
        ots_integration.stamp_checkpoint_file(checkpoint)


def test_stamp_checkpoint_rejects_nonzero_exit_and_cleans_invalid_proof(monkeypatch, tmp_path):
    checkpoint = tmp_path / "checkpoint.json"
    checkpoint.write_text("{}", encoding="utf-8")
    monkeypatch.setattr(ots_integration, "_run_ots", lambda *a, **k: completed(1, stderr="calendar unavailable"))
    with pytest.raises(OpenTimestampsError, match="calendar attestations"):
        ots_integration.stamp_checkpoint_file(checkpoint)


def test_stamp_checkpoint_rejects_empty_or_oversized_proof(monkeypatch, tmp_path):
    checkpoint = tmp_path / "checkpoint.json"
    checkpoint.write_text("{}", encoding="utf-8")
    monkeypatch.setattr(
        ots_integration,
        "_run_ots",
        lambda *a, **k: (Path(str(checkpoint) + ".ots").write_bytes(b""), completed())[1],
    )
    with pytest.raises(OpenTimestampsError, match="invalid or excessive size"):
        ots_integration.stamp_checkpoint_file(checkpoint)
    assert not Path(str(checkpoint) + ".ots").exists()


def test_upgrade_pending_preserves_updated_proof(monkeypatch, tmp_path):
    proof = tmp_path / "checkpoint.json.ots"
    proof.write_bytes(b"before")
    monkeypatch.setattr(ots_integration, "resolve_ots_executable", lambda command=None: "/fake/ots")

    def fake_run(args, **kwargs):
        arguments = cli_arguments(args)
        assert arguments[0] == "upgrade"
        working_proof = Path(arguments[1])
        working_proof.write_bytes(b"after-pending-upgrade")
        return completed(1, stdout="Upgrade attempted; timestamp not complete")

    monkeypatch.setattr(ots_integration.subprocess, "run", fake_run)
    result = ots_integration.upgrade_timestamp_file(proof)
    assert result["status"] == "PENDING"
    assert result["changed"] is True
    assert proof.read_bytes() == b"after-pending-upgrade"
    assert not Path(str(proof) + ".bak").exists()


def test_upgrade_complete_reports_attestation_present_not_verified(monkeypatch, tmp_path):
    proof = tmp_path / "checkpoint.json.ots"
    proof.write_bytes(b"proof")
    monkeypatch.setattr(ots_integration, "resolve_ots_executable", lambda command=None: "/fake/ots")
    monkeypatch.setattr(
        ots_integration,
        "subprocess",
        type("FakeSubprocess", (), {
            "run": staticmethod(lambda args, **kwargs: completed(0, stdout="Success! Timestamp complete")),
            "TimeoutExpired": subprocess.TimeoutExpired,
        }),
    )
    result = ots_integration.upgrade_timestamp_file(proof)
    assert result["status"] == "BITCOIN_ATTESTATION_PRESENT"
    assert "verified" not in result["status"].casefold()
    assert proof.read_bytes() == b"proof"


def test_upgrade_timeout_preserves_original_proof(monkeypatch, tmp_path):
    proof = tmp_path / "checkpoint.json.ots"
    proof.write_bytes(b"original-proof")
    monkeypatch.setattr(ots_integration, "resolve_ots_executable", lambda command=None: "/fake/ots")

    def fake_run(*args, **kwargs):
        raise subprocess.TimeoutExpired(cmd="ots upgrade", timeout=5)

    monkeypatch.setattr(ots_integration.subprocess, "run", fake_run)
    with pytest.raises(OpenTimestampsError, match="timed out"):
        ots_integration.upgrade_timestamp_file(proof, timeout_seconds=5)
    assert proof.read_bytes() == b"original-proof"


def test_proof_info_returns_local_cli_output(monkeypatch, tmp_path):
    proof = tmp_path / "checkpoint.ots"
    proof.write_bytes(b"proof")
    monkeypatch.setattr(ots_integration, "_run_ots", lambda *a, **k: completed(stdout="File sha256 hash: abc"))
    assert "File sha256 hash" in ots_integration.proof_info(proof)


def test_proof_info_rejects_nonzero_exit(monkeypatch, tmp_path):
    proof = tmp_path / "checkpoint.ots"
    proof.write_bytes(b"proof")
    monkeypatch.setattr(ots_integration, "_run_ots", lambda *a, **k: completed(2, stderr="bad proof"))
    with pytest.raises(OpenTimestampsError, match="bad proof"):
        ots_integration.proof_info(proof)


def test_stamp_checkpoint_cleans_partial_proof_after_calendar_error(monkeypatch, tmp_path):
    checkpoint = tmp_path / "checkpoint.json"
    checkpoint.write_text("{}", encoding="utf-8")

    def fake_run(*args, **kwargs):
        Path(str(checkpoint) + ".ots").write_bytes(b"partial")
        return completed(1, stderr="calendar unavailable")

    monkeypatch.setattr(ots_integration, "_run_ots", fake_run)
    with pytest.raises(OpenTimestampsError, match="calendar attestations"):
        ots_integration.stamp_checkpoint_file(checkpoint)
    assert not Path(str(checkpoint) + ".ots").exists()


def test_stamp_checkpoint_rejects_oversized_input_without_running_cli(monkeypatch, tmp_path):
    checkpoint = tmp_path / "large-checkpoint.json"
    checkpoint.write_bytes(b"x" * (ots_integration.MAX_CHECKPOINT_BYTES + 1))
    monkeypatch.setattr(
        ots_integration,
        "_run_ots",
        lambda *a, **k: pytest.fail("CLI must not run for an oversized checkpoint"),
    )
    with pytest.raises(OpenTimestampsError, match="1 MiB safety limit"):
        ots_integration.stamp_checkpoint_file(checkpoint)


def test_windows_libcrypto_discovery_prefers_active_python_dlls(monkeypatch, tmp_path):
    python_root = tmp_path / "Python315"
    dll_dir = python_root / "DLLs"
    dll_dir.mkdir(parents=True)
    expected = dll_dir / "libcrypto-3.dll"
    expected.write_bytes(b"test-dll-placeholder")

    monkeypatch.delenv("TRAPTRACE_OTS_OPENSSL_DLL", raising=False)
    monkeypatch.setenv("PATH", "")
    monkeypatch.setattr(ots_integration.sys, "base_prefix", str(python_root))
    monkeypatch.setattr(ots_integration.sys, "prefix", str(python_root / "venv"))
    monkeypatch.setattr(ots_integration.sys, "executable", str(python_root / "python.exe"))
    monkeypatch.setattr(ots_integration.sysconfig, "get_paths", lambda: {"purelib": str(tmp_path / "site-packages")})

    assert ots_integration._find_windows_libcrypto_dll() == expected.resolve()



def test_windows_libcrypto_discovery_prefers_libcrypto_3_x64(monkeypatch, tmp_path):
    python_root = tmp_path / "Python315"
    dll_dir = python_root / "DLLs"
    dll_dir.mkdir(parents=True)
    x64_dll = dll_dir / "libcrypto-3-x64.dll"
    generic_dll = dll_dir / "libcrypto-3.dll"
    x64_dll.write_bytes(b"x64-test-dll")
    generic_dll.write_bytes(b"generic-test-dll")

    monkeypatch.delenv("TRAPTRACE_OTS_OPENSSL_DLL", raising=False)
    monkeypatch.setenv("PATH", "")
    monkeypatch.setattr(ots_integration.sys, "base_prefix", str(python_root))
    monkeypatch.setattr(ots_integration.sys, "prefix", str(python_root / "venv"))
    monkeypatch.setattr(ots_integration.sys, "executable", str(python_root / "python.exe"))
    monkeypatch.setattr(ots_integration.sysconfig, "get_paths", lambda: {"purelib": str(tmp_path / "site-packages")})

    assert ots_integration._find_windows_libcrypto_dll() == x64_dll.resolve()


def test_windows_libcrypto_discovery_does_not_auto_select_openssl_4(monkeypatch, tmp_path):
    python_root = tmp_path / "Python315"
    dll_dir = python_root / "DLLs"
    dll_dir.mkdir(parents=True)
    (dll_dir / "libcrypto-4-x64.dll").write_bytes(b"future-major-test-dll")

    monkeypatch.delenv("TRAPTRACE_OTS_OPENSSL_DLL", raising=False)
    monkeypatch.setenv("PATH", "")
    monkeypatch.setattr(ots_integration.sys, "base_prefix", str(python_root))
    monkeypatch.setattr(ots_integration.sys, "prefix", str(python_root / "venv"))
    monkeypatch.setattr(ots_integration.sys, "executable", str(python_root / "python.exe"))
    monkeypatch.setattr(ots_integration.sysconfig, "get_paths", lambda: {"purelib": str(tmp_path / "site-packages")})

    assert ots_integration._find_windows_libcrypto_dll() is None


def test_windows_ots_invocation_bootstraps_python_bitcoinlib_before_import(monkeypatch, tmp_path):
    crypto_dir = tmp_path / "Python315" / "DLLs"
    crypto_dir.mkdir(parents=True)
    crypto_dll = crypto_dir / "libcrypto-3.dll"
    crypto_dll.write_bytes(b"test-dll-placeholder")
    monkeypatch.setattr(ots_integration, "_is_windows", lambda: True)
    monkeypatch.setattr(ots_integration, "_find_windows_libcrypto_dll", lambda: crypto_dll)
    monkeypatch.setenv("PATH", "existing-path")

    command, child_env = ots_integration._prepare_ots_invocation(
        "C:/venv/Scripts/ots.exe", ["stamp", "checkpoint.json"]
    )

    assert command[0] == ots_integration.sys.executable
    assert command[1] == "-c"
    assert "ctypes.util.find_library = _traptrace_find_library" in command[2]
    assert "from otsclient.ots import main" in command[2]
    assert command[3:] == ["stamp", "checkpoint.json"]
    assert child_env["TRAPTRACE_OTS_OPENSSL_DLL"] == str(crypto_dll)
    assert child_env["PATH"].startswith(str(crypto_dir))


def test_windows_ots_invocation_requires_libcrypto(monkeypatch):
    monkeypatch.setattr(ots_integration, "_is_windows", lambda: True)
    monkeypatch.setattr(ots_integration, "_find_windows_libcrypto_dll", lambda: None)
    with pytest.raises(OpenTimestampsError, match="libcrypto DLL"):
        ots_integration._prepare_ots_invocation("C:/venv/Scripts/ots.exe", ["info", "x.ots"])


def test_windows_custom_ots_command_is_not_rewritten(monkeypatch, tmp_path):
    crypto_dll = tmp_path / "libcrypto-3.dll"
    crypto_dll.write_bytes(b"test-dll-placeholder")
    monkeypatch.setattr(ots_integration, "_is_windows", lambda: True)
    monkeypatch.setattr(ots_integration, "_find_windows_libcrypto_dll", lambda: crypto_dll)
    command, child_env = ots_integration._prepare_ots_invocation(
        "C:/tools/custom-ots-wrapper.exe", ["info", "x.ots"]
    )
    assert command == ["C:/tools/custom-ots-wrapper.exe", "info", "x.ots"]
    assert child_env["TRAPTRACE_OTS_OPENSSL_DLL"] == str(crypto_dll)


def test_run_ots_passes_windows_bootstrap_to_child(monkeypatch, tmp_path):
    crypto_dll = tmp_path / "libcrypto-3.dll"
    crypto_dll.write_bytes(b"test-dll-placeholder")
    captured = {}
    monkeypatch.setattr(ots_integration, "_is_windows", lambda: True)
    monkeypatch.setattr(ots_integration, "_find_windows_libcrypto_dll", lambda: crypto_dll)
    monkeypatch.setattr(ots_integration, "resolve_ots_executable", lambda command=None: "C:/venv/Scripts/ots.exe")

    def fake_run(args, **kwargs):
        captured["args"] = args
        captured["kwargs"] = kwargs
        return completed(stdout="ok")

    monkeypatch.setattr(ots_integration.subprocess, "run", fake_run)
    result = ots_integration._run_ots(["info", "checkpoint.ots"])

    assert result.returncode == 0
    assert captured["args"][0] == ots_integration.sys.executable
    assert captured["kwargs"]["env"]["TRAPTRACE_OTS_OPENSSL_DLL"] == str(crypto_dll)
