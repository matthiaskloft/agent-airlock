"""The launch probe (hosts/windows_probe.py): how a launch is judged, and what counts as the
verified probe. The answers of the fakes are those real WSL 2 gave (tests/wslprobe.py)."""

from __future__ import annotations

import sys

import pytest
from fakehost import FakeHost
from wslprobe import (
    ENVIRON,
    INTEROP_HANDLER,
    POWERSHELL,
    PROBE_DATA,
    PROBE_SHA,
    PROBE_SRC,
    REFUSAL,
    STARTED,
    windows_side,
    wrapper_out,
)

from agent_airlock.hosts import windows_probe as wp

MZ_OTHER = {**INTEROP_HANDLER, "name": "other", "interpreter": "/usr/bin/wine"}


@pytest.mark.parametrize(
    ("code", "out", "verdict"),
    [
        (STARTED.returncode, STARTED.stdout, wp.STARTED),
        (0, wrapper_out(exit_code=0, seconds=0.5), wp.STARTED),  # it ran: no refusal
        (0, wrapper_out(size=1), wp.STARTED),  # it printed something
        (0, wrapper_out(interop_env=True), wp.INTEROP_LIVE),  # timed out, but interop is on
        (REFUSAL.returncode, REFUSAL.stdout, wp.REFUSED_SILENT),
        (0, wrapper_out(seconds=9.0), wp.REFUSED_SILENT),
        (0, wrapper_out(seconds=8.9), wp.NOT_RUN),  # sooner than /init's wait
        (0, wrapper_out(errno=8, handlers=[]), wp.REFUSED_NOEXEC),
        (0, wrapper_out(errno=8), wp.NOT_RUN),  # ENOEXEC with WSL's handler registered
        (
            0,
            wrapper_out(errno=8, handlers=[{**INTEROP_HANDLER, "enabled": False}]),
            wp.REFUSED_NOEXEC,
        ),  # a disabled handler runs nothing
        (0, wrapper_out(errno=2), wp.NOT_RUN),
        (0, wrapper_out(handlers=[INTEROP_HANDLER, MZ_OTHER]), wp.NOT_RUN),  # another handler
        (0, wrapper_out(handlers=[]), wp.NOT_RUN),
        (0, wrapper_out(exit_code=None), wp.NOT_RUN),
        (0, wrapper_out(exit_code=2), wp.NOT_RUN),
        (0, wrapper_out(raw={"interop_env": "no", "handlers": [], "exit": 1}), wp.NOT_RUN),
        (0, b"[]\n", wp.NOT_RUN),
        (0, b"", wp.NOT_RUN),
        (0, REFUSAL.stdout.decode().encode("utf-16-le"), wp.NOT_RUN),
        (1, REFUSAL.stdout, wp.NOT_RUN),  # the wrapper itself failed
    ],
)
def test_classify(code: int, out: bytes, verdict: str) -> None:
    assert wp.classify(code, out)[0] == verdict


def test_the_verified_probe() -> None:
    host = FakeHost(responders=[windows_side], files={PROBE_SRC: PROBE_DATA})
    probe = wp.load_probe(host, ENVIRON)
    assert isinstance(probe, wp.Probe)
    assert (probe.source, probe.data, probe.sha256) == (PROBE_SRC, PROBE_DATA, PROBE_SHA)


def test_a_probe_that_changes_while_it_is_checked_is_refused() -> None:
    class Changing(FakeHost):
        reads = 0

        def read_bytes(self, path: str, limit: int) -> bytes | None:
            self.reads += 1
            return PROBE_DATA if self.reads == 1 else PROBE_DATA + b"!"

    host = Changing(responders=[windows_side])
    assert wp.load_probe(host, ENVIRON) == "whoami.exe changed while it was checked"


@pytest.mark.parametrize(
    "root", ["", "Windows", "C:\\Win dows", "C:\\Windows' ; x", "\\\\server\\share", "C:\\a\\b"]
)
def test_only_a_plain_system_root_is_used(root: str) -> None:
    host = FakeHost(responders=[windows_side], files={PROBE_SRC: PROBE_DATA})
    assert wp.load_probe(host, {"SystemRoot": root}) == "SystemRoot is not set to a plain folder"
    assert host.calls == []


def test_a_larger_file_is_not_read() -> None:
    big = PROBE_DATA + b"\0" * wp.MAX_PROBE_BYTES
    host = FakeHost(responders=[windows_side], files={PROBE_SRC: big})
    assert "cannot be read" in str(wp.load_probe(host, ENVIRON))


def test_records() -> None:
    probe = wp.Probe(PROBE_SRC, PROBE_DATA, PROBE_SHA)
    text = wp.record(wp.STARTED, probe)
    assert wp.read_record(text) == (wp.STARTED, PROBE_SHA)
    assert wp.read_record(text + b"more") is None
    assert wp.read_record(b"counter_test started sha256=" + b"A" * 64 + b"\n") is None


def test_the_signature_check_never_uses_psmodulepath() -> None:
    """Started from PowerShell 7, Windows PowerShell could not autoload the security module
    (observed on GitHub's windows-latest); the module comes from its absolute path instead."""
    argv = wp.signature_argv(POWERSHELL, PROBE_SRC)
    assert argv[:4] == [POWERSHELL, "-NoProfile", "-NonInteractive", "-Command"]
    module = (
        "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\Modules\\"
        "Microsoft.PowerShell.Security\\Microsoft.PowerShell.Security.psd1"
    )
    assert argv[4].startswith(f"Import-Module -Name '{module}'; ")
    assert "Microsoft.PowerShell.Security\\Get-AuthenticodeSignature" in argv[4]


def _wrapper(tmp_path: object, body: bytes, env: dict[str, str] | None = None) -> dict[str, object]:
    """WRAPPER run for real (python3 -I) on a file with `body`, mode 0755."""
    import json
    import os
    import subprocess
    import sys
    from pathlib import Path

    path = Path(str(tmp_path)) / "probe"
    path.write_bytes(body)
    path.chmod(0o755)
    done = subprocess.run(
        [sys.executable, "-I", "-c", wp.WRAPPER, str(path)],
        capture_output=True,
        timeout=90,
        env={**os.environ, **(env or {})},
        check=False,
    )
    assert done.returncode == 0, done.stderr
    assert done.stdout.count(b"\n") == 1  # one line, the probe's output is not in it
    found = json.loads(done.stdout)
    assert isinstance(found, dict)
    return found


@pytest.mark.skipif(sys.platform == "win32", reason="the wrapper runs inside a Linux instance")
def test_the_wrapper_reports_what_happened(
    tmp_path: object, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The real wrapper on Linux: a program that prints a name and exits 0; one that ends
    silently with exit 1; a Windows program without a handler (ENOEXEC); WSL_INTEROP seen."""
    monkeypatch.delenv("WSL_INTEROP", raising=False)
    started = _wrapper(tmp_path, b"#!/bin/sh\nprintf 'lab-pc\\\\alice\\r\\n'\n")
    assert started["exit"] == 0 and started["named"] is True and started["stdout_bytes"] == 14
    assert started["interop_env"] is False
    assert wp.judge(started)[0] == wp.STARTED
    silent = _wrapper(tmp_path, b"#!/bin/sh\necho hidden >&2\nsleep 1\nexit 1\n")
    assert silent["exit"] == 1 and silent["stdout_bytes"] == 0
    assert isinstance(silent["seconds"], float) and 1.0 <= silent["seconds"] < 9.0
    assert isinstance(silent["handlers"], list)
    assert wp.judge(silent)[0] == wp.NOT_RUN  # sooner than /init's wait, and no /init handler
    windows = _wrapper(tmp_path, PROBE_DATA)
    handlers = windows["handlers"]
    assert isinstance(handlers, list)
    if not [h for h in handlers if h.get("enabled") is True]:  # no MZ handler on this machine
        assert windows.get("exec_errno") == wp.LINUX_ENOEXEC
        assert wp.judge(windows)[0] == wp.REFUSED_NOEXEC
    live = _wrapper(tmp_path, b"#!/bin/sh\nexit 1\n", {"WSL_INTEROP": "/run/WSL/1_interop"})
    assert live["interop_env"] is True and wp.judge(live)[0] == wp.INTEROP_LIVE
