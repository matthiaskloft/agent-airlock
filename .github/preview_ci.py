"""CI only, on GitHub's disposable machines, after a real install or provision.

Builds an invented mini project in a new git repository and shows, with the owner's own commands:

1. a preview of a commit that fails says so, names the failed step, shows its messages and leaves
   nothing behind, and records nothing;
2. containers left in the states `Created` and running are removed by the next preview, which
   records the commit; nothing of it is left either;
3. `approve` refuses that preview's shape for another commit, and another shape for that commit;
4. on Linux: `preview` and `approve` take the project's file and the invented data from a commit
   of a repository that was never checked out.

Standard library only: on Linux the runner user runs this file, outside the checkout, with the
installed launcher; on Windows approve_ci.py imports it. Run it standalone as

    preview_ci.py <new folder> <image digest>
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import NoReturn

# Arguments of `airlock` after --config, and what is typed: the exit code and standard output.
Kit = Callable[[list[str], str], tuple[int, str]]
# A command on the runner host, as the runner user: the exit code and standard output.
Inside = Callable[[list[str]], tuple[int, str]]
# `approve`'s arguments for a shape hash, a binding hash and a commit.
Approve = Callable[[str, str, str], list[str]]

ON_HOST = "export XDG_RUNTIME_DIR=/run/user/$(id -u); cd /tmp; "
LEFT = (
    ON_HOST + "find /var/lib/airlock/code /var/lib/airlock/data -mindepth 1 ! -name .lock;"
    " find /srv/airlock/out -mindepth 1;"
    " podman ps --all --quiet --filter name=^airlock-run-"
)
STALE = ("airlock-run-" + "a" * 16, "airlock-run-" + "b" * 16)
LEDGER = "/var/lib/airlock/ledger.jsonl"

PROJECT = """\
[project]
name = "ci-preview"

[export]
max_lines = 100

[run]
entry = ["sh", "analysis.sh"]
steps = ["read", "export"]
code = ["analysis.sh", "result.tsv"]
memory = "256m"
pids = 64
cpus = "1"
time_limit = 120
log_size = "64k"
"""
GOOD = """\
echo read > /out/step.txt
test -s /data/group/table.csv || exit 4
echo export > /out/step.txt
cp /code/result.tsv /out/export.tsv
"""
BAD = """\
echo read > /out/step.txt
echo "invented failure" >&2
exit 3
"""


def fail(message: str) -> NoReturn:
    print(f"== FAILED: {message}")
    raise SystemExit(1)


@dataclass(frozen=True)
class Project:
    config: Path
    repo: Path
    standin: Path
    good: str  # the commit that is to be approved
    other: str  # a commit whose export has another shape
    bad: str  # a commit that fails


def _git(repo: Path, *args: str) -> str:
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull)
    for who in ("AUTHOR", "COMMITTER"):
        env[f"GIT_{who}_NAME"] = "ci"
        env[f"GIT_{who}_EMAIL"] = "ci@example.org"
    done = subprocess.run(["git", "-C", str(repo), *args], capture_output=True, check=True, env=env)
    return done.stdout.decode().strip()


def _commit(repo: Path, script: str, export: bytes) -> str:
    (repo / "analysis.sh").write_bytes(script.encode())
    (repo / "result.tsv").write_bytes(export)
    _git(repo, "add", "analysis.sh", "result.tsv")
    _git(repo, "commit", "-q", "--allow-empty", "-m", "invented")
    return _git(repo, "rev-parse", "HEAD")


def make_project(base: Path, export: bytes) -> Project:
    """A repository of three commits, a folder of invented data and the project's file, all in
    the new folder `base`. `export` is what the good commit writes."""
    repo, standin = base / "repo", base / "standin"
    repo.mkdir(parents=True)
    (standin / "group").mkdir(parents=True)
    (standin / "group" / "table.csv").write_bytes(b"id;value\n1;2\n")
    config = base / "airlock.toml"
    config.write_text(PROJECT, encoding="utf-8", newline="\n")
    _git(repo, "init", "-q")
    lines = export.split(b"\n")
    lines[1] = b"other_" + lines[1]  # another table name: another shape
    other = _commit(repo, GOOD, b"\n".join(lines))
    bad = _commit(repo, BAD, export)
    good = _commit(repo, GOOD, export)
    return Project(config, repo, standin, good, other, bad)


def fetched_commit(project: Project, base: Path) -> tuple[str, Path]:
    """A commit that holds the project's file and the invented data too, and a bare clone of
    the repository with it."""
    shutil.copy(project.config, project.repo / "airlock.toml")
    shutil.copytree(project.standin, project.repo / "invented")
    _git(project.repo, "add", "airlock.toml", "invented")
    _git(project.repo, "commit", "-q", "-m", "invented")
    bare = base / "fetched.git"
    _git(project.repo, "clone", "-q", "--bare", "--no-hardlinks", ".", str(bare))
    return _git(project.repo, "rev-parse", "HEAD"), bare


def _last(out: str, name: str) -> str:
    found = re.findall(rf"^{name} ([0-9a-f]{{64}})$", out, re.MULTILINE)
    if len(found) != 1:
        fail(f"the preview showed no {name} hash")
    return str(found[0])


def check(project: Project, kit: Kit, inside: Inside, approve: Approve, image: str) -> str:
    """The three points of the module's text. Returns the shape hash and the binding hash of the
    good commit, as one text `<shape> <binding>`; nothing is approved."""

    def preview(commit: str, typed: str = "yes\n") -> tuple[int, str]:
        return kit(
            ["preview", commit, "--standin", str(project.standin), "--repo", str(project.repo),
             "--by", "ci"],
            typed,
        )  # fmt: skip

    def nothing_left(after: str) -> None:
        code, out = inside(["/bin/sh", "-c", LEFT])
        if code != 0 or out.strip():
            fail(f"{after} left something behind: {out.strip()!r}")

    def ledger() -> str:
        return inside(["/bin/sh", "-c", f"sha256sum {LEDGER} 2>/dev/null || true"])[1]

    print("== preview 1. no yes, then a commit that fails: nothing is recorded or left")
    before = ledger()
    code, out = preview(project.good, "no\n")
    if code != 1 or "nothing was read or run" not in out:
        fail("a preview ran without a yes")
    code, out = preview(project.bad)
    wanted = ("preview: failed\n", "failed step: read\n", "  invented failure\n")
    if code != 1 or any(line not in out for line in wanted):
        fail("a failing preview did not show the outcome, the step and the messages")
    nothing_left("a failed preview")
    if ledger() != before:
        fail("a failed preview changed the ledger")

    print("== preview 2. containers left Created and running do not block the next preview")
    try:
        for name, start in zip(STALE, ("create", "run --detach"), strict=True):
            # No network, as the kit's own containers: the runner instance can set up none.
            options = f"--name {name} --pull=never --network=none"
            script = ON_HOST + f"podman {start} {options} {image} sleep 600"
            if inside(["/bin/sh", "-c", script])[0] != 0:
                fail("a container could not be left behind (no counter-test)")
        code, out = preview(project.other)
        if code != 0 or "recorded for commit " + project.other not in out:
            fail("the preview after leftover containers did not pass")
    finally:
        # A failure here must not leave them: every later start would refuse.
        inside(["/bin/sh", "-c", ON_HOST + "podman rm --force --ignore " + " ".join(STALE)])
    other_shape, other_bound = _last(out, "shape"), _last(out, "binding")
    nothing_left("a preview")
    code, out = preview(project.good)
    if code != 0 or "recorded for commit " + project.good not in out:
        fail("the preview did not pass")
    shape, bound = _last(out, "shape"), _last(out, "binding")
    if shape == other_shape:
        fail("the two commits gave one shape (no counter-test)")

    print("== preview 3. approve takes the recorded commit and shape only")
    before = ledger()
    for wrong in (
        approve(shape, bound, project.bad),
        approve(other_shape, other_bound, project.good),
    ):
        code, out = kit(wrong, "yes\n")
        if code != 1 or "refused: ledger: no_preview\n" not in out or ledger() != before:
            fail("approve accepted a commit and shape that no preview produced")
    return f"{shape} {bound}"


def _run(argv: Sequence[str], typed: str = "") -> tuple[int, str]:
    done = subprocess.run(list(argv), input=typed.encode(), capture_output=True, check=False)
    out = done.stdout.decode("utf-8", "replace")
    for line in (out + done.stderr.decode("utf-8", "replace")).splitlines()[-30:]:
        print(f"   | {line}")
    print(f"   exit {done.returncode}")
    return done.returncode, out


def main(argv: list[str]) -> int:
    """On a Linux runner host, as the runner user: with the installed launcher."""
    if len(argv) != 2 or sys.platform == "win32":
        print(__doc__, file=sys.stderr)
        return 2
    base, image = Path(argv[0]), argv[1]
    export = b"table\trow\tcolumn\tkind\tvalue\ntab1\trow_a\tn\tn\t120\n"
    project = make_project(base, export)

    def kit(args: list[str], typed: str) -> tuple[int, str]:
        print(f"== airlock {' '.join(args)}")
        return _run(["/usr/local/bin/airlock", "--config", str(project.config), *args], typed)

    def approve(shape: str, bound: str, commit: str) -> list[str]:
        return [
            "approve", f"/var/lib/airlock/shapes/{shape}.shape", "--binding-hash", bound,
            "--commit", commit, "--vault", "rehearsal", "--ledger", LEDGER, "--by", "ci",
        ]  # fmt: skip

    shape, bound = check(project, kit, _run, approve, image).split()
    code, out = kit(approve(shape, bound, project.good), "yes\n")
    # The answer follows the question on its line: the typed yes is not echoed into a pipe.
    said = r"^record this approval for vault rehearsal\? type yes: approval [0-9]+$"
    if code != 0 or not re.search(said, out, re.MULTILINE):
        fail("approve did not accept the recorded preview")
    print("== preview 4. everything from the commit of a repository never checked out")
    commit, bare = fetched_commit(project, base)
    source = ["--config-in-commit", "airlock.toml", "--repo", str(bare)]
    code, out = _run(
        ["/usr/local/bin/airlock", "preview", commit, "--standin-in-commit", "invented",
         *source, "--by", "ci"],
        "yes\n",
    )  # fmt: skip
    if code != 0 or "recorded for commit " + commit not in out:
        fail("a preview from the commit did not pass")
    shape, bound = _last(out, "shape"), _last(out, "binding")
    code, out = _run(["/usr/local/bin/airlock", *approve(shape, bound, commit), *source], "yes\n")
    if code != 0 or f"taken from commit {commit}:" not in out:
        fail("approve with the project file of the commit did not pass")
    if kit(["ledger-verify", LEDGER], "")[0] != 0:
        fail("the ledger does not verify")
    print("== preview: every refusal and every counter-test was shown")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
