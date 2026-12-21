"""The install dry run against the real host. Reads only; a guard refuses any changing command.

Run by the maintainer on a Windows host: `AIRLOCK_HOST_TESTS=1 uv run pytest -q -m host`.
"""

import os
import sys

import pytest

from agent_airlock.config import WindowsHost
from agent_airlock.hosts import linux_install, windows_install
from agent_airlock.hosts.command import RealHost
from agent_airlock.hosts.windows import CommandResult

pytestmark = pytest.mark.host

CHANGING = {"--import", "--terminate", "--unregister", "--shutdown", "useradd", "usermod"}
CHANGING |= {"apt-get", "tee", "rm", "dd", "systemctl", "loginctl", "chmod", "install", "venv"}
# Invented pin: the dry run does not need the wheel itself.
SETTINGS = linux_install.Settings(
    64 * 1024 * 1024, 1000, "agent_airlock-0.0.0-py3-none-any.whl", "ab" * 32, None, b"", b""
)


class ReadOnlyHost(RealHost):
    def run(
        self, argv: list[str], *, stdin: bytes | None = None, timeout: int = 60
    ) -> CommandResult:
        assert not CHANGING & set(argv), "the dry run tried a changing command"
        assert stdin is None
        return super().run(argv, stdin=stdin, timeout=timeout)


def test_install_dry_run_reads_the_real_host() -> None:
    if os.environ.get("AIRLOCK_HOST_TESTS") != "1":
        pytest.skip("set AIRLOCK_HOST_TESTS=1 to read the real host")
    if sys.platform != "win32":
        pytest.skip("the Windows host only")
    lines: list[str] = []
    code = windows_install.install(
        WindowsHost(),
        ReadOnlyHost(),
        lines.append,
        lambda _: pytest.fail("a dry run must not ask"),
        apply=False,
        image_file=None,
        instances_dir="C:\\airlock-host-test-not-created",
        settings=SETTINGS,
        image=None,
    )
    # Without a pinned image a host with missing instances is refused (1); otherwise a plan (0).
    assert code in (0, 1), lines
