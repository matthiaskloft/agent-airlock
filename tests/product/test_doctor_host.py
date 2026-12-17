"""The doctor against the real host. Reads state only. Run by the maintainer on a Windows host:
`AIRLOCK_HOST_TESTS=1 uv run pytest -q -m host`.
"""

import os
import sys

import pytest

from agent_airlock.config import WindowsHost
from agent_airlock.hosts.windows import CHECK_NAMES, doctor, real_runner

pytestmark = pytest.mark.host

ALLOWED_STATUS = {"ok", "missing", "wrong"}


def test_doctor_reads_the_real_host() -> None:
    if os.environ.get("AIRLOCK_HOST_TESTS") != "1":
        pytest.skip("set AIRLOCK_HOST_TESTS=1 to read the real host")
    if sys.platform != "win32":
        pytest.skip("the Windows host only")
    checks = doctor(WindowsHost(), real_runner)
    assert tuple(check.name for check in checks) == CHECK_NAMES
    assert {check.status for check in checks} <= ALLOWED_STATUS
