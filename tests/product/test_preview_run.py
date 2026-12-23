"""The shared part of preview, for real: an invented mini project, packed by git, run by
rootless podman through `execute.execute`, with stand-in data written by the kit.

Runs in CI like test_podman_runner.py, with the same image and a tmpfs as the output area.
"""

from __future__ import annotations

import dataclasses
import os
import shutil
import subprocess
from collections.abc import Iterator
from pathlib import Path

import pytest
from conftest import missing
from test_podman_runner import SETTINGS, config, image_digest, mount_tmpfs, sudo

from agent_airlock import code, execute, standin
from agent_airlock.config import Config

pytestmark = pytest.mark.needs_podman
__all__ = ["image_digest"]  # the fixture

EXPORT = b"table\trow\tcolumn\tkind\tvalue\ntab1\trow_a\tn\tn\t120\n"
# The same as `printf` reads it: tabs and line feeds written as escapes.
PRINTF = EXPORT.decode("ascii").encode("unicode_escape").decode("ascii")
GOOD = f"""\
echo read > /out/step.txt
grep -q invented /data/group/table.csv || exit 4
touch /data/probe 2>/dev/null && exit 5
printf '{PRINTF}' > /out/export.tsv
"""
BAD = "echo export > /out/step.txt; echo invented failure >&2; exit 3\n"
STALE = ("airlock-run-" + "c" * 16, "airlock-run-" + "d" * 16)


@dataclasses.dataclass
class Host:
    repo: Path
    work: Path
    data: Path
    out: Path

    def commit(self, script: str) -> str:
        (self.repo / "analysis.sh").write_bytes(script.encode())
        env = code.git_environment()
        for name in ("AUTHOR", "COMMITTER"):
            env[f"GIT_{name}_NAME"] = "tester"
            env[f"GIT_{name}_EMAIL"] = "tester@example.org"

        def git(*args: str) -> str:
            argv = [code.find_git(), "-C", str(self.repo), *args]
            done = subprocess.run(argv, capture_output=True, check=True, env=env)
            return done.stdout.decode().strip()

        git("add", "analysis.sh")
        git("commit", "-q", "-m", "invented")
        return git("rev-parse", "HEAD")


@pytest.fixture
def host(tmp_path: Path) -> Iterator[Host]:
    if shutil.which("git") is None:
        missing("git not found on PATH")
    made = Host(tmp_path / "repo", tmp_path / "work", tmp_path / "data", tmp_path / "out")
    for folder in (made.repo, made.work, made.out):
        folder.mkdir(mode=0o700)
    subprocess.run([code.find_git(), "init", "-q", str(made.repo)], check=True)
    standin_folder = tmp_path / "standin"
    (standin_folder / "group").mkdir(parents=True)
    (standin_folder / "group" / "table.csv").write_bytes(b"invented\n")
    standin.write(standin.pack(standin_folder), made.data)
    mount_tmpfs(made.out, "size=2m,nr_inodes=4096")
    try:
        yield made
    finally:
        for name in STALE:
            subprocess.run(["podman", "rm", "--force", "--ignore", name], check=False)
        sudo("umount", str(made.out))
        for current, _, _ in os.walk(made.data):
            os.chmod(current, 0o700)


def preview(host: Host, image: str, script: str) -> execute.Executed:
    commit = host.commit(script)
    settings: Config = dataclasses.replace(
        config("true"),
        run=dataclasses.replace(
            SETTINGS, entry=("sh", "analysis.sh"), code=("analysis.sh",), steps=("read", "export")
        ),
        image_digests=(image,),
    )
    return execute.execute(
        settings, code.pack(host.repo, commit), commit, host.data, image,
        code_dir=host.work, out=host.out,
    )  # fmt: skip


def left(host: Host) -> list[str]:
    containers = (
        subprocess.run(
            ["podman", "ps", "--all", "--quiet", "--filter", "name=^airlock-run-"],
            capture_output=True,
            check=True,
        )
        .stdout.decode()
        .split()
    )
    folders = [p.name for p in host.work.iterdir() if p.name != ".lock"]
    return [*containers, *folders, *(p.name for p in host.out.iterdir())]


def test_a_commit_runs_on_the_data_and_its_export_passes(image_digest: str, host: Host) -> None:
    done = preview(host, image_digest, GOOD)
    assert done.outcome == "finished", done.result.stderr
    assert done.export == EXPORT and [c.row for c in done.cells] == ["row_a"]
    assert left(host) == []


def test_a_failing_run_leaves_nothing(image_digest: str, host: Host) -> None:
    done = preview(host, image_digest, BAD)
    assert (done.outcome, done.step) == ("failed", "export")
    assert done.result.stderr == b"invented failure\n"
    assert left(host) == []


def test_containers_left_created_or_running_do_not_block(image_digest: str, host: Host) -> None:
    for name, start in zip(STALE, (["create"], ["run", "--detach"]), strict=True):
        argv = [
            "podman",
            *start,
            "--name",
            name,
            "--pull=never",
            "--network=none",
            image_digest,
            "sleep",
            "600",
        ]
        subprocess.run(argv, check=True, capture_output=True)
    (host.out / "export.tsv").write_bytes(b"left by a run that was stopped")
    assert len(left(host)) == 3
    assert preview(host, image_digest, GOOD).outcome == "finished"
    assert left(host) == []
