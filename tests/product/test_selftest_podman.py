"""The self-test's container and gate checks, run for real: rootless podman on Linux, no WSL.

The same functions run inside the runner instance on Windows, behind `wsl.exe -d ... --`; here
the prefix is empty. Needs podman and the test image (AIRLOCK_TEST_IMAGE); CI provides both.
"""

import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

import pytest
from conftest import missing

from agent_airlock import selftest
from agent_airlock.config import Config, ExportRules, RunSettings, WindowsHost
from agent_airlock.hosts.command import RealHost

pytestmark = pytest.mark.needs_podman

DEFAULT_IMAGE = "docker.io/library/busybox:stable"


@pytest.fixture(scope="module")
def image_digest() -> str:
    if shutil.which("podman") is None:
        missing("podman not found on PATH")
    image = os.environ.get("AIRLOCK_TEST_IMAGE") or DEFAULT_IMAGE
    done = subprocess.run(
        ["podman", "image", "inspect", "--format", "{{.Id}}", image],
        capture_output=True,
        check=False,
        timeout=60,
    )
    image_id = done.stdout.decode("utf-8", "replace").strip()
    if done.returncode != 0 or re.fullmatch("[0-9a-f]{64}", image_id) is None:
        missing(f"image {image} is not available locally (podman pull it first)")
    return "sha256:" + image_id


def config(image_digest: str) -> Config:
    return Config(
        name="example",
        export=ExportRules(
            max_lines=100, estimate_digits=4, n_base=10, count_base=1, count_mask_below=10
        ),
        runs_per_day=0,
        run=RunSettings(
            entry=("true",),
            steps=("run",),
            code=("analysis.R",),
            memory="256m",
            pids=64,
            cpus="1",
            time_limit=60,
            output_size="64m",
            output_entries=1000,
            log_size="64k",
        ),
        image_digests=(image_digest,),
        windows=WindowsHost(),
    )


def test_selftest_container_and_gate_checks_pass(image_digest: str) -> None:
    secret = selftest.invented_secret()
    results, planted = selftest.container_checks(
        config(image_digest), RealHost(), [], image_digest, secret
    )
    failures = [r for r in results if r.status != selftest.OK]
    assert failures == [], failures
    assert planted is not None and secret.encode("ascii") in planted
    # The gate through the real command line (the installed launcher, simulated in process).
    sys.path.insert(0, str(Path(__file__).parents[1]))
    from fakehost import FakeHost
    from kitlauncher import CONFIG_TEXT, DIGEST, Launcher, write_config

    with tempfile.TemporaryDirectory() as folder:
        path, cfg = write_config(Path(folder), CONFIG_TEXT.replace(DIGEST, image_digest))
        host = FakeHost(responders=[Launcher(path).responder])
        gate = selftest.gate_checks(cfg, host, image_digest, secret, planted)
    assert [r for r in gate if r.status != selftest.OK] == []


def test_selftest_code_of_a_commit_arrives(
    image_digest: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Real git, the kit's code folder and the runner's container command. The fixed folder and
    its place check exist only on a provisioned host (CI's `runner host` job runs those)."""
    monkeypatch.setattr(selftest.zone, "check_code_dir", lambda: None)
    monkeypatch.setattr(selftest.zone, "check_data_dir", lambda: None)
    parent, data = tmp_path / "code", tmp_path / "data"
    for folder in (parent, data):
        folder.mkdir(mode=0o700)
    result = selftest.code_check(
        config(image_digest), RealHost(), image_digest, str(parent), str(data)
    )
    assert result.status == selftest.OK, result


def test_selftest_network_check_fails_with_network(image_digest: str) -> None:
    """The network check must fail for a container that has a network: proof it can fail."""
    done = subprocess.run(
        [
            "podman",
            "run",
            "--rm",
            "--pull=never",
            image_digest,
            "sh",
            "-c",
            selftest.NETWORK_SCRIPT,
        ],
        capture_output=True,
        check=False,
        timeout=120,
    )
    assert done.returncode == 0, done.stderr
    status, reason = selftest.parse_network(done.stdout)
    assert status == selftest.FAILED, reason  # a network must be found, not merely judged


def test_selftest_privilege_check_fails_as_root(image_digest: str) -> None:
    done = subprocess.run(
        [
            "podman",
            "run",
            "--rm",
            "--pull=never",
            "--network=none",
            image_digest,
            "sh",
            "-c",
            selftest.PRIVILEGE_SCRIPT,
        ],
        capture_output=True,
        check=False,
        timeout=120,
    )
    assert done.returncode == 0, done.stderr
    status, reason = selftest.parse_privileges(done.stdout)
    assert status == selftest.FAILED, reason  # root's privileges must be found
