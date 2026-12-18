"""The launch probe (hosts/windows_probe.py): how a launch is judged, and what counts as the
verified probe. The answers of the fakes are those real WSL 2 gave (tests/wslprobe.py)."""

from __future__ import annotations

import pytest
from fakehost import FakeHost
from wslprobe import (
    ENVIRON,
    POWERSHELL,
    PROBE_DATA,
    PROBE_SHA,
    PROBE_SRC,
    STARTED,
    VSOCK_ERROR,
    windows_side,
)

from agent_airlock.hosts import windows_probe as wp


@pytest.mark.parametrize(
    ("code", "out", "err", "verdict"),
    [
        (STARTED.returncode, STARTED.stdout, b"", wp.STARTED),
        (0, b"", b"", wp.STARTED),  # it ran: whatever it printed, that is not a refusal
        (VSOCK_ERROR.returncode, b"", VSOCK_ERROR.stderr, wp.REFUSED_VSOCK),
        (
            1,
            b"",
            b"<3>WSL (9 - ) ERROR: UtilAcceptVsock:300: accept4 failed 110\n",
            wp.REFUSED_VSOCK,
        ),
        (1, b"", b"ERROR: UtilAcceptVsock:281: accept4 failed 111\n", wp.NOT_RUN),
        (1, b"x", VSOCK_ERROR.stderr, wp.NOT_RUN),
        (2, b"", VSOCK_ERROR.stderr, wp.NOT_RUN),
        (1, b"", b"execvpe(/tmp/a) failed: Exec format error\n", wp.NOT_RUN),  # prose
        (1, b"", b"x\n" + VSOCK_ERROR.stderr, wp.NOT_RUN),  # only the record, nothing else
        (1, b"", VSOCK_ERROR.stderr.decode().encode("utf-16-le"), wp.NOT_RUN),
        (1, b"", b"execvpe(/tmp/a) failed: Permission denied\n", wp.NOT_RUN),
        (1, b"", b"", wp.NOT_RUN),
    ],
)
def test_classify(code: int, out: bytes, err: bytes, verdict: str) -> None:
    assert wp.classify(code, out, err)[0] == verdict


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
