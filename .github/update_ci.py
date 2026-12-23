"""CI only, on GitHub's disposable machines: `airlock update` for real. Never run this on a
person's machine: it removes the installed kit and the ledger.

After the job has installed the branch's kit and checked it, this takes that kit and the ledger
away by hand, installs the kit of an older commit of this repository with that commit's own
command, lets it record an approval, and updates to the branch's kit with the owner's command.
The ledger, the kept files and Podman's images must be byte for byte what they were, and doctor
and the self-test must find the new kit.

Usage: update_ci.py <project file> <checkout of the older commit> [options of the older
`install`]
"""

from __future__ import annotations

import contextlib
import hashlib
import os
import re
import subprocess
import sys
from collections.abc import Iterator
from pathlib import Path
from typing import NoReturn

from agent_airlock import owner, pins, selftest, zone
from agent_airlock.config import load_config, owner_config
from agent_airlock.hosts import linux
from agent_airlock.hosts.windows import wsl_exec

WINDOWS = sys.platform == "win32"
BRANCH = Path(__file__).resolve().parents[1]
COMMIT = "0123456789abcdef0123456789abcdef01234567"
EXPORT = "/tmp/update-ci-export.tsv"
INSIDE_PROJECT = "/tmp/update-ci-project.toml"


def fail(message: str) -> NoReturn:
    print(f"== FAILED: {message}")
    raise SystemExit(1)


def run(argv: list[str], typed: bytes = b"", cwd: Path | None = None) -> tuple[int, str]:
    print(f"== {' '.join(argv)[:200]}", flush=True)
    done = subprocess.run(argv, input=typed, capture_output=True, check=False, cwd=cwd)
    out = done.stdout.decode("utf-8", "replace").replace("\r\n", "\n")
    for line in (out + done.stderr.decode("utf-8", "replace")).splitlines()[-40:]:
        print(f"   | {line}")
    print(f"   exit {done.returncode}", flush=True)
    return done.returncode, out


def must(argv: list[str], typed: bytes = b"", cwd: Path | None = None) -> str:
    code, out = run(argv, typed, cwd)
    if code != 0:
        fail("a command that has to succeed did not")
    return out


class Machine:
    def __init__(self, project: Path, old: Path) -> None:
        self.project, self.old = project, old
        settings = owner.state().settings
        if settings is None:
            fail("the owner settings cannot be read")
        self.config = load_config(project, settings)
        hosts = owner_config(settings)
        if WINDOWS:
            windows = hosts.windows_host()
            self.user, self.instance = windows.runner_user, windows.runner_distribution
            self.typed = f"{windows.agent_distribution} {self.instance}"
        else:
            self.user = self.typed = hosts.linux_host().user

    # --- the runner host ---------------------------------------------------------------

    def root(self, *argv: str, typed: bytes = b"") -> str:
        prefix = list(wsl_exec(self.instance, "root")) if WINDOWS else ["sudo", "-n"]
        return must([*prefix, *argv], typed)

    def as_runner(self, *argv: str, typed: bytes = b"") -> tuple[int, str]:
        if WINDOWS:
            inside = wsl_exec(self.instance, self.user)
            uid = must([*inside, "id", "-u"]).strip()
            return run([*inside, "env", f"XDG_RUNTIME_DIR=/run/user/{uid}", *argv], typed)
        uid = must(["id", "-u", self.user]).strip()
        home = must(["getent", "passwd", self.user]).split(":")[5]
        env = ["env", "-i", "-C", "/", "PATH=/usr/local/bin:/usr/bin:/bin", f"HOME={home}",
               f"XDG_RUNTIME_DIR=/run/user/{uid}", "LANG=C.UTF-8"]  # fmt: skip
        return run(["sudo", "-n", "-H", "-u", self.user, "--", *env, *argv], typed)

    def put(self, path: str, data: bytes) -> None:
        """A file of the runner user's inside the runner host."""
        if self.as_runner("tee", path, typed=data)[0] != 0:
            fail(f"{path} could not be written")

    def recorded(self) -> set[str]:
        """Everything an update keeps: each file, folder and link of the ledger folder and of the
        output area with type, mode, owner, group and target, each file's hash, and the images of
        the runner user's store."""
        places = (zone.LEDGER_DIR, linux.OUTPUT_AREA)
        entries = self.root("find", *places, "-printf", "%y %m %u %g %p %l\\n")
        files = self.root("find", *places, "-type", "f", "-exec", "sha256sum", "{}", "+")
        code, images = self.as_runner("podman", "images", "--no-trunc", "--quiet")
        if code != 0 or not images.strip():
            fail("there is no image to keep")
        return {*entries.splitlines(), *files.splitlines(), *images.split()}

    def kept(self, before: set[str]) -> None:
        """Fail unless everything of `before` is as it was. The one thing an update may add is an
        empty folder of the runner user's that the older kit did not have."""
        after = self.recorded()
        made = {f"d 700 {self.user} {self.user} {path} " for path in linux.USER_DIRS}
        if before - after or (after - before) - made:
            print(f"   gone or changed: {sorted(before - after)}")
            print(f"   new: {sorted(after - before)}")
            fail("the ledger folder, the output area or the images are not what they were")

    # --- the owner's commands ------------------------------------------------------------

    def airlock(self, checkout: Path, *args: str, typed: str = "") -> tuple[int, str]:
        command = ["uv", "run", "--project", str(checkout), "airlock",
                   "--config", str(self.project), *args]  # fmt: skip
        return run(command, typed.encode(), cwd=checkout)

    def set_pin(self, wheel: Path) -> None:
        """What the administrator does by hand: the wheel and hash of the kit's entry."""
        if WINDOWS:
            from agent_airlock.hosts import windows_pins

            place = windows_pins.pins_path(pins.FILE_NAME)
        else:
            place = pins.LINUX_PATH
        text = Path(place).read_bytes().decode("utf-8").replace("\r\n", "\n")
        sha = hashlib.sha256(wheel.read_bytes()).hexdigest()
        new, count = re.subn(
            r'(\[kit\.[^\]]+\]\n)wheel = "[^"]*"\nsha256 = "[^"]*"',
            lambda m: f'{m[1]}wheel = "{wheel.name}"\nsha256 = "{sha}"',
            text,
        )
        if count != 1:
            fail("the pins file does not hold one kit entry")
        if WINDOWS:  # this session is elevated; writing in place keeps the access list
            Path(place).write_bytes(new.encode("utf-8"))
        else:
            self.root("tee", place, typed=new.encode("utf-8"))


def build(checkout: Path, out: Path) -> Path:
    must(["uv", "build", "--wheel", "--out-dir", str(out)], cwd=checkout)
    (wheel,) = out.glob("*.whl")
    return wheel


def remove_kit(m: Machine) -> None:
    """As docs/install-linux.md removes it, and the ledger with it: the older kit starts anew."""
    print("== remove the branch's kit and its ledger (disposable machine)")
    m.root("rm", "-rf", "--", linux.KIT_DIR, linux.CONFIG_DIR, linux.LAUNCHER, zone.LEDGER_DIR)
    if WINDOWS:
        m.root("rm", "-f", "--", linux.PINS_PATH)  # the copy: the older install writes its own


@contextlib.contextmanager
def loose_umask(m: Machine) -> Iterator[None]:
    """On Linux, root's commands through sudo run under umask 0002 meanwhile."""
    if WINDOWS:
        yield
        return
    place = "/etc/sudoers.d/zz-airlock-ci-umask"
    m.root("tee", place, typed=b"Defaults umask=0002, umask_override\n")
    m.root("chmod", "0440", place)
    if m.root("sh", "-c", "umask").strip() != "0002":
        fail("root's umask was not loosened")
    try:
        yield
    finally:
        m.root("rm", "-f", place)


def old_approval(m: Machine) -> None:
    """A kept shape and an approval, made by the older kit's own commands."""
    # A project file of that time: it had no list of code.
    text = re.sub(r"(?m)^code = .*\n", "", m.project.read_text(encoding="utf-8"))
    old_project = m.project.with_name("old-airlock.toml")
    old_project.write_bytes(text.encode("utf-8"))
    m.put(EXPORT, selftest.good_export(m.config.export))
    m.put(INSIDE_PROJECT, text.encode("utf-8"))

    def kit(*args: str, typed: str = "") -> str:
        if WINDOWS:  # the older checkout's command forwards into the instance
            command = ["uv", "run", "--project", str(m.old), "airlock",
                       "--config", str(old_project), *args]  # fmt: skip
            code, out = run(command, typed.encode(), cwd=m.old)
        else:
            code, out = m.as_runner(
                linux.LAUNCHER, "--config", INSIDE_PROJECT, *args, typed=typed.encode()
            )
        if code != 0:
            fail("the older kit's command did not succeed")
        return out

    out = kit("shape", EXPORT, *([] if WINDOWS else ["--keep"]))
    shape = re.search(r"^shape ([0-9a-f]{64})$", out, re.MULTILINE)
    bound = re.search(r"^binding ([0-9a-f]{64})$", out, re.MULTILINE)
    if shape is None or bound is None:
        fail("the older kit's shape showed no hashes")
    vault = ["--vault", "lab"] if "--vault" in kit("approve", "--help") else []
    name = shape[1] if WINDOWS else zone.shape_path(shape[1])
    place = [] if WINDOWS else ["--ledger", zone.LEDGER_PATH]
    kit("approve", name, "--binding-hash", bound[1], "--commit", COMMIT, *vault, *place,
        "--by", "ci", typed="yes\n")  # fmt: skip


def main(project: str, old_checkout: str, *install: str) -> int:
    m = Machine(Path(project).resolve(), Path(old_checkout).resolve())
    work = Path(os.environ["RUNNER_TEMP"])
    old_wheel = build(m.old, work / "old-dist")
    new_wheel = build(BRANCH, work / "new-dist")
    if old_wheel.name == new_wheel.name:
        fail("the two builds have one version")

    remove_kit(m)
    m.set_pin(old_wheel)
    setup = ["install" if WINDOWS else "provision", "--apply", "--wheel", str(old_wheel), *install]
    if m.airlock(m.old, *setup, typed=m.typed + "\n")[0] != 0:
        fail("the older kit could not be installed")
    old_approval(m)
    before = m.recorded()
    if not any("ledger.jsonl" in x for x in before) or not any(".shape" in x for x in before):
        fail("the older kit recorded no approval or kept no shape")
    data = f"d 700 {m.user} {m.user} {zone.DATA_DIR} "  # newer than the older kit
    if data in before:
        fail("the older install made the data folder already")

    m.set_pin(new_wheel)
    update = ["update", "--wheel", str(new_wheel)]
    if m.airlock(BRANCH, *update)[0] != 0:
        fail("the dry run of update did not succeed")
    if m.recorded() != before or old_wheel.name not in m.root("cat", linux.KIT_PIN_PATH):
        fail("the dry run changed something")
    versions = f"{linux.wheel_version(old_wheel.name)} {linux.wheel_version(new_wheel.name)}"
    if m.airlock(BRANCH, *update, "--apply", typed="yes\n")[0] != 1:
        fail("update went on without the two versions typed")
    with loose_umask(m):
        if m.airlock(BRANCH, *update, "--apply", typed=versions + "\n")[0] != 0:
            fail("update did not succeed")
    m.kept(before)
    if data not in m.recorded():
        fail("the update did not make the data folder")
    if new_wheel.name not in m.root("cat", linux.KIT_PIN_PATH):
        fail("the new kit is not recorded")
    left = m.root("find", linux.KIT_DIR, "-mindepth", "1", "-maxdepth", "1").split()
    if f"{linux.KIT_DIR}/venv" in left or len(left) != 2:
        fail("the old environment is still there")

    code, out = m.airlock(BRANCH, "doctor")
    if f"kit: installed version {linux.wheel_version(new_wheel.name)}" not in out:
        fail("doctor does not say the installed version")
    # On Windows the runner instance keeps WSL's shares and doctor says so (exit 1).
    if ", as pinned" not in out or (not WINDOWS and code != 0):
        fail("doctor does not find the new kit")
    if not re.search(r"(?m)^ok +(runner_)?install_files_owned$", out):  # the data folder, too
        fail("doctor does not find the kit's files and folders as they should be")
    image = m.config.image_digests[0]
    if WINDOWS:
        code = m.airlock(BRANCH, "selftest", "--image", image)[0]
    else:  # as the runner user, through the launcher the update wrote
        code = m.as_runner(linux.LAUNCHER, "selftest", "--image", image)[0]
    if code != 0:
        fail("the self-test of the updated kit did not pass")
    print("== update: the older kit's ledger, shapes and images are unchanged")
    return 0


if __name__ == "__main__":
    if os.environ.get("GITHUB_ACTIONS") != "true":
        raise SystemExit("for GitHub's disposable machines only")
    raise SystemExit(main(*sys.argv[1:]))
