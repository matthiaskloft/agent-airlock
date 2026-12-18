"""The container run, for real: `runner.run_container` with rootless podman.

Each check looks from inside the container, or at the host after the run. Runs in CI (podman is
not installed on every machine); with AIRLOCK_REQUIRE=1 a missing podman, image or sudo is a
failure, not a skip. AIRLOCK_TEST_IMAGE names the image (default: a small public one); it is
resolved to the local image ID, which is what the runner passes (`sha256:<id>`).

The output folder is a tmpfs of OUT_SIZE mounted with sudo: the size cap comes from the host
(docs/formats.md, section 7), and this is how a host provides it.
"""

import dataclasses
import json
import os
import re
import secrets
import shutil
import socket
import subprocess
import time
from collections.abc import Iterator
from pathlib import Path

import pytest
from conftest import missing

from agent_airlock.config import Config, ExportRules, RunSettings, WindowsHost
from agent_airlock.runner import RunnerError, RunPaths, RunResult, run_container

pytestmark = pytest.mark.needs_podman

DEFAULT_IMAGE = "docker.io/library/busybox:stable"
DATA_TEXT = "invented data file"
CODE_TEXT = "invented code file"
OUT_SIZE = "2m"
OUT_BYTES = 2 * 1024 * 1024
SETTINGS = RunSettings(
    entry=("sh", "-c", "true"),
    steps=("run",),
    memory="256m",
    pids=64,
    cpus="0.5",
    time_limit=120,
    output_size=OUT_SIZE,
    log_size="64k",
)
OUT_HINT = (
    "the container user (65534) cannot write to /out as run_container runs it. Under rootless "
    "podman the host user is root inside the container, so a folder that only the host user "
    "can write is not writable for --user=65534:65534 without --userns=keep-id:uid=65534"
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


def sudo(*args: str) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(["sudo", "-n", *args], capture_output=True, check=False, timeout=60)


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
    options = f"size={OUT_SIZE},mode=0755,uid={os.getuid()},gid={os.getgid()},nosuid,nodev"
    mounted = sudo("mount", "-t", "tmpfs", "-o", options, "tmpfs", str(made.out))
    if mounted.returncode != 0:
        missing("cannot mount a tmpfs for the output folder (needs sudo without a password)")
    try:
        yield made
    finally:
        sudo("umount", str(made.out))


def config(script: str, **changes: object) -> Config:
    return Config(
        name="example",
        export=ExportRules(
            max_lines=2000, estimate_digits=4, n_base=10, count_base=1, count_mask_below=10
        ),
        runs_per_day=0,
        run=dataclasses.replace(SETTINGS, entry=("sh", "-c", script), **changes),
        image_digests=(),
        windows=WindowsHost(),
    )


def run_in_container(
    image_digest: str, folders: Folders, script: str, **changes: object
) -> RunResult:
    """Run `sh -c <script>` through run_container, the way the kit runs a project."""
    cfg = dataclasses.replace(config(script, **changes), image_digests=(image_digest,))
    paths = RunPaths(
        code=folders.code.as_posix(), data=folders.data.as_posix(), out=folders.out.as_posix()
    )
    return run_container(cfg, paths, image_digest)


def text(result: RunResult) -> str:
    return result.stdout.decode("utf-8", "replace")


def explain(result: RunResult) -> str:
    return f"{result.outcome}, exit {result.exit_code}: {result.stderr.decode('utf-8', 'replace')}"


def test_container_starts_and_its_stdout_is_captured(image_digest: str, folders: Folders) -> None:
    result = run_in_container(image_digest, folders, "echo started; echo note >&2")
    assert result.outcome == "finished" and text(result).strip() == "started", explain(result)
    assert result.stderr.strip() == b"note"


def test_write_to_out_succeeds_and_shows_on_the_host(image_digest: str, folders: Folders) -> None:
    result = run_in_container(image_digest, folders, "echo result > /out/result.txt")
    assert result.outcome == "finished", OUT_HINT + ". " + explain(result)
    assert (folders.out / "result.txt").read_text(encoding="ascii").strip() == "result"


def test_code_data_and_root_are_not_writable(image_digest: str, folders: Folders) -> None:
    script = (
        "for p in /data /code /; do "
        'if touch "$p/probe" 2>/dev/null; then echo "writable $p"; else echo "refused $p"; fi; '
        "done; cat /proc/mounts"
    )
    result = run_in_container(image_digest, folders, script)
    assert result.outcome == "finished", explain(result)
    lines = text(result).splitlines()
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
        result = run_in_container(image_digest, folders, script)
        assert result.outcome == "finished", explain(result)
        interfaces_part, _, probe_part = text(result).partition("---")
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
    result = run_in_container(image_digest, folders, "id -u; id -g")
    assert result.outcome == "finished", explain(result)
    assert text(result).split() == ["65534", "65534"]


def test_data_and_code_are_readable(image_digest: str, folders: Folders) -> None:
    result = run_in_container(image_digest, folders, "cat /data/sample.txt /code/main.txt; pwd")
    assert result.outcome == "finished", explain(result)
    assert text(result).splitlines() == [DATA_TEXT, CODE_TEXT, "/code"]


def test_no_capabilities_and_no_new_privileges(image_digest: str, folders: Folders) -> None:
    result = run_in_container(
        image_digest, folders, "grep -E '^(CapEff|NoNewPrivs):' /proc/self/status"
    )
    assert result.outcome == "finished", explain(result)
    fields = dict(line.split(":", 1) for line in text(result).splitlines())
    assert set(fields) == {"CapEff", "NoNewPrivs"}, text(result)
    assert set(fields["CapEff"].strip()) == {"0"}, "the process has effective capabilities"
    assert fields["NoNewPrivs"].strip() == "1", "no_new_privs is not set"


# --- limits ----------------------------------------------------------------------------------


def test_cgroup_limits_hold_inside_the_container(image_digest: str, folders: Folders) -> None:
    script = (
        "cd /sys/fs/cgroup && for f in memory.max memory.swap.max pids.max cpu.max; do "
        'echo "$f=$(cat $f)"; done'
    )
    result = run_in_container(image_digest, folders, script)
    assert result.outcome == "finished", explain(result)
    seen = dict(line.split("=", 1) for line in text(result).splitlines())
    assert seen == {
        "memory.max": str(256 * 1024 * 1024),
        "memory.swap.max": "0",
        "pids.max": "64",
        "cpu.max": "50000 100000",
    }, text(result)


def test_sleeping_container_is_killed_at_the_time_limit(
    image_digest: str, folders: Folders
) -> None:
    started = time.monotonic()
    result = run_in_container(
        image_digest,
        folders,
        "echo started; echo partial > /out/partial.txt; sleep 600",
        time_limit=3,
    )
    elapsed = time.monotonic() - started
    assert result.outcome == "timed_out", f"after {elapsed:.2f} s: " + explain(result)
    assert not result.backstop, "podman's --timeout did not stop the run; the kit's backstop did"
    assert elapsed < 3 + 25, f"the run took {elapsed:.0f} s"
    assert text(result).strip() == "started"
    exists = subprocess.run(
        ["podman", "container", "exists", result.name], capture_output=True, timeout=60
    )
    assert exists.returncode == 1, "the container still exists after the time limit"
    assert list(folders.out.iterdir()) == [], "a timed-out run left output behind"


def test_writing_past_the_output_cap_fails_inside(image_digest: str, folders: Folders) -> None:
    script = (
        "dd if=/dev/zero of=/out/big bs=1024 count=4096 2>/dev/null; echo rc=$?; "
        "echo small > /out/after.txt; echo after=$?"
    )
    result = run_in_container(image_digest, folders, script)
    assert result.outcome == "finished", explain(result)
    lines = text(result).splitlines()
    assert lines[0] != "rc=0", "writing 4 MiB to a 2 MiB output area succeeded"
    assert lines[1] != "after=0", "the output area was not full after the cap"
    assert (folders.out / "big").stat().st_size <= OUT_BYTES


def test_run_refused_when_out_is_not_capped(
    image_digest: str, folders: Folders, tmp_path: Path
) -> None:
    uncapped = tmp_path / "uncapped"
    uncapped.mkdir()
    cfg = dataclasses.replace(config("echo never > /out/never.txt"), image_digests=(image_digest,))
    paths = RunPaths(
        code=folders.code.as_posix(), data=folders.data.as_posix(), out=uncapped.as_posix()
    )
    with pytest.raises(RunnerError, match="output_area_too_large"):
        run_container(cfg, paths, image_digest)
    assert list(uncapped.iterdir()) == []


def test_pid_limit_holds(image_digest: str, folders: Folders) -> None:
    # The subshell starts background sleeps until a fork fails, printing a count after each.
    script = (
        "cat /sys/fs/cgroup/pids.max; "
        "( i=0; while [ $i -lt 100 ]; do sleep 20 & i=$((i+1)); echo $i; done ) 2>/dev/null; "
        "true"
    )
    result = run_in_container(image_digest, folders, script, pids=32)
    lines = text(result).split()
    assert lines and lines[0] == "32", explain(result)
    counts = [int(n) for n in lines[1:]]
    assert counts, explain(result)
    assert max(counts) < 32, f"{max(counts)} background processes started under a limit of 32"


def test_messages_are_capped(image_digest: str, folders: Folders) -> None:
    result = run_in_container(image_digest, folders, "yes x | head -c 200000", log_size="64k")
    assert result.outcome == "finished", explain(result)
    assert len(result.stdout) == 64 * 1024 and result.stdout_truncated


# --- nothing in the host's logs --------------------------------------------------------------


def journal_text(since: float) -> bytes:
    done = sudo("journalctl", "--no-pager", "-o", "cat", f"--since=@{int(since) - 1}")
    if done.returncode != 0:
        missing("cannot read the journal (needs sudo without a password)")
    return done.stdout


def podman_dirs() -> list[Path]:
    done = subprocess.run(
        ["podman", "info", "--format", "json"], capture_output=True, check=True, timeout=60
    )
    store = json.loads(done.stdout)["store"]
    dirs = [Path(store["graphRoot"]), Path(store["runRoot"])]
    runtime = os.environ.get("XDG_RUNTIME_DIR")
    if runtime:
        dirs.append(Path(runtime))
    return [d for d in dirs if d.is_dir()]


def files_with(marker: bytes) -> list[str]:
    found = []
    for top in podman_dirs():
        for root, _dirs, files in os.walk(top):
            for name in files:
                path = Path(root, name)
                try:
                    if path.is_symlink() or not path.is_file() or path.stat().st_size > 1 << 24:
                        continue
                    if marker in path.read_bytes():
                        found.append(str(path))
                except OSError:
                    continue  # a file of a mapped sub-uid, or gone meanwhile
    return found


def test_nothing_lands_in_a_host_log(image_digest: str, folders: Folders) -> None:
    marker = "airlock-marker-" + secrets.token_hex(8)
    control = "airlock-control-" + secrets.token_hex(8)
    since = time.time()

    # Controls: the default way, a log driver of podman's, does leave the text where the
    # search below looks. Without them the search could find nothing because it looks nowhere.
    journald = subprocess.run(
        ["podman", "run", "--rm", "--log-driver=journald", image_digest, "echo", control],
        capture_output=True,
        timeout=120,
    )
    assert journald.returncode == 0, journald.stderr.decode("utf-8", "replace")
    name = "airlock-control-" + secrets.token_hex(4)
    k8s = subprocess.run(
        ["podman", "run", "--name", name, "--log-driver=k8s-file", image_digest, "echo", control],
        capture_output=True,
        timeout=120,
    )
    try:
        assert k8s.returncode == 0, k8s.stderr.decode("utf-8", "replace")
        assert files_with(control.encode()), "the control's k8s-file log was not found"
    finally:
        subprocess.run(["podman", "rm", "--force", name], capture_output=True, timeout=60)

    result = run_in_container(image_digest, folders, f"echo {marker}; echo {marker} >&2")
    assert result.outcome == "finished", explain(result)
    assert marker.encode() in result.stdout and marker.encode() in result.stderr

    time.sleep(2)  # the journal is written asynchronously
    journal = journal_text(since)
    assert control.encode() in journal, "the control did not reach the journal"
    assert marker.encode() not in journal, "the run's output is in the host journal"
    assert files_with(marker.encode()) == [], "the run's output is in a file of podman's"


# --- a container that makes its own output folder hostile -------------------------------------

LONG_NAME = "d" * 200


@pytest.mark.parametrize(
    "script",
    [
        # No permissions on nested folders and on /out itself (the container user is the
        # folder's owner on the host, through the user mapping).
        "mkdir -p /out/a/b && echo x > /out/a/b/f && chmod 000 /out/a/b /out/a /out",
        # Folders nested far past the length of a path (1200 names of 200 characters).
        f"cd /out && i=0 && while [ $i -lt 1200 ]; do mkdir {LONG_NAME} && cd {LONG_NAME} "
        "|| exit 3; i=$((i+1)); done; echo x > f",
    ],
    ids=["no_permissions", "deep"],
)
def test_hostile_output_is_refused_removed_and_the_next_run_starts(
    image_digest: str, folders: Folders, script: str
) -> None:
    mode_before = folders.out.stat().st_mode
    result = run_in_container(image_digest, folders, script)
    assert result.outcome == "output_refused", explain(result)
    assert folders.out.stat().st_mode == mode_before
    assert list(folders.out.iterdir()) == []
    after = run_in_container(image_digest, folders, "echo next > /out/next.txt")
    assert after.outcome == "finished", explain(after)
