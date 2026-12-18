"""The runner command, run for real: the exact argv of `podman_argv` under rootless podman.

Each check looks from inside the container. Runs in CI (podman is not installed on every
machine); with AIRLOCK_REQUIRE=1 a missing podman or image is a failure, not a skip.
AIRLOCK_TEST_IMAGE names the image (default: a small public one); it is resolved to the local
image ID, which is what the runner passes (`sha256:<id>`).
"""

import dataclasses
import os
import re
import shutil
import socket
import subprocess
from collections.abc import Iterator
from pathlib import Path

import pytest
from conftest import missing

from agent_airlock.config import Config, ExportRules, RunSettings, WindowsHost
from agent_airlock.runner import RunPaths, podman_argv

pytestmark = pytest.mark.needs_podman

DEFAULT_IMAGE = "docker.io/library/busybox:stable"
DATA_TEXT = "invented data file"
CODE_TEXT = "invented code file"
OUT_HINT = (
    "the container user (65534) cannot write to /out as the exact command from podman_argv "
    "runs it. Under rootless podman the host user is root inside the container, so a folder "
    "that only the host user can write is not writable for --user=65534:65534. The runner "
    "needs one more flag (probably --userns=keep-id:uid=65534,gid=65534, podman 4.3 or later) "
    "or an output folder prepared for that user"
)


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


@dataclasses.dataclass
class Folders:
    code: Path
    data: Path
    out: Path


@pytest.fixture
def folders(tmp_path: Path) -> Iterator[Folders]:
    made = Folders(tmp_path / "code", tmp_path / "data", tmp_path / "out")
    for folder in (made.code, made.data, made.out):
        folder.mkdir()
        folder.chmod(0o755)
    (made.data / "sample.txt").write_text(DATA_TEXT + "\n", encoding="ascii")
    (made.code / "main.txt").write_text(CODE_TEXT + "\n", encoding="ascii")
    for file in (made.data / "sample.txt", made.code / "main.txt"):
        file.chmod(0o644)
    yield made
    # Files the container wrote belong to a mapped sub-uid; inside the user namespace the host
    # user is root and can remove them, so pytest's own cleanup of tmp_path cannot fail.
    subprocess.run(
        ["podman", "unshare", "rm", "-rf", str(made.out)],
        capture_output=True,
        check=False,
        timeout=60,
    )


def run_in_container(
    image_digest: str, folders: Folders, script: str
) -> subprocess.CompletedProcess[bytes]:
    """Run `sh -c <script>` with exactly the argv that podman_argv builds."""
    config = Config(
        name="example",
        export=ExportRules(
            max_lines=2000, estimate_digits=4, n_base=10, count_base=1, count_mask_below=10
        ),
        runs_per_day=0,
        run=RunSettings(entry=("sh", "-c", script), steps=("run",), memory="256m", pids=64),
        image_digests=(image_digest,),
        windows=WindowsHost(),
    )
    paths = RunPaths(
        code=folders.code.as_posix(), data=folders.data.as_posix(), out=folders.out.as_posix()
    )
    return subprocess.run(
        podman_argv(config, paths, image_digest), capture_output=True, check=False, timeout=180
    )


def text(done: subprocess.CompletedProcess[bytes]) -> str:
    return done.stdout.decode("utf-8", "replace")


def explain(done: subprocess.CompletedProcess[bytes]) -> str:
    return f"exit {done.returncode}: {done.stderr.decode('utf-8', 'replace')}"


def test_container_starts_with_the_exact_command(image_digest: str, folders: Folders) -> None:
    done = run_in_container(image_digest, folders, "echo started")
    assert done.returncode == 0 and text(done).strip() == "started", explain(done)


def test_write_to_out_succeeds_and_shows_on_the_host(image_digest: str, folders: Folders) -> None:
    done = run_in_container(image_digest, folders, "echo result > /out/result.txt")
    assert done.returncode == 0, OUT_HINT + ". " + explain(done)
    assert (folders.out / "result.txt").read_text(encoding="ascii").strip() == "result"


def test_code_data_and_root_are_not_writable(image_digest: str, folders: Folders) -> None:
    script = (
        "for p in /data /code /; do "
        'if touch "$p/probe" 2>/dev/null; then echo "writable $p"; else echo "refused $p"; fi; '
        "done; cat /proc/mounts"
    )
    done = run_in_container(image_digest, folders, script)
    assert done.returncode == 0, explain(done)
    lines = text(done).splitlines()
    for path in ("/data", "/code", "/"):
        assert f"refused {path}" in lines, f"a write to {path} worked or did not run"
    options = {}
    for line in lines:
        fields = line.split(" ")
        if len(fields) >= 4 and fields[1] in ("/data", "/code", "/", "/out"):
            options[fields[1]] = fields[3].split(",")
    for path in ("/data", "/code", "/"):
        assert "ro" in options[path], f"{path} is not mounted read-only"
    assert "rw" in options["/out"]
    assert not (folders.data / "probe").exists() and not (folders.code / "probe").exists()


def test_there_is_no_network(image_digest: str, folders: Folders) -> None:
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        listener.bind(("0.0.0.0", 0))
        listener.listen(5)
        port = listener.getsockname()[1]
        probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            probe.connect(("192.0.2.1", 9))  # no packet is sent; this only picks the host address
            host_address = probe.getsockname()[0]
        except OSError:
            host_address = ""
        finally:
            probe.close()
        script = (
            "tail -n +3 /proc/net/dev; echo ---; "
            "if command -v wget >/dev/null 2>&1; then "
            f"if wget -T 3 -q -O /dev/null http://{host_address or '192.0.2.1'}:{port}/; "
            "then echo connected; else echo refused; fi; else echo no_tool; fi"
        )
        done = run_in_container(image_digest, folders, script)
        assert done.returncode == 0, explain(done)
        interfaces_part, _, probe_part = text(done).partition("---")
        names = [line.split(":")[0].strip() for line in interfaces_part.splitlines() if line]
        assert names == ["lo"], f"network interfaces inside the container: {names}"
        assert probe_part.strip() != "no_tool", "the test image has no wget for the connect probe"
        assert probe_part.strip() == "refused"
        listener.setblocking(False)
        with pytest.raises(BlockingIOError):
            listener.accept()  # nothing reached the host listener
    finally:
        listener.close()


def test_process_is_not_root(image_digest: str, folders: Folders) -> None:
    done = run_in_container(image_digest, folders, "id -u; id -g")
    assert done.returncode == 0, explain(done)
    assert text(done).split() == ["65534", "65534"]


def test_data_and_code_are_readable(image_digest: str, folders: Folders) -> None:
    done = run_in_container(image_digest, folders, "cat /data/sample.txt /code/main.txt; pwd")
    assert done.returncode == 0, explain(done)
    assert text(done).splitlines() == [DATA_TEXT, CODE_TEXT, "/code"]


def test_no_capabilities_and_no_new_privileges(image_digest: str, folders: Folders) -> None:
    done = run_in_container(
        image_digest, folders, "grep -E '^(CapEff|NoNewPrivs):' /proc/self/status"
    )
    assert done.returncode == 0, explain(done)
    fields = dict(line.split(":", 1) for line in text(done).splitlines())
    assert set(fields) == {"CapEff", "NoNewPrivs"}, text(done)
    assert set(fields["CapEff"].strip()) == {"0"}, "the process has effective capabilities"
    assert fields["NoNewPrivs"].strip() == "1", "no_new_privs is not set"
