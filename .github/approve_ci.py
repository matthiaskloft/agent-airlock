"""CI only, on GitHub's disposable Windows machine, after a real `airlock install --apply`.

Shows, with the owner's own commands on Windows (`airlock ...`, which forwards into the runner
instance) and invented data:

1. `shape` keeps a shape under its hash, `approve` asks and records it in the fixed ledger only
   after a typed `yes`, and `check` accepts the export once a run is recorded there;
2. a ledger, an output path or a shape path chosen by the caller is refused, and nothing appears;
3. an ordinary account in the runner instance can neither read nor write the ledger or a shape,
   and the agent user's instance does not hold the folder at all;
4. counter-tests: once that account can write (the folder opened to all, the ledger replaced by
   its own, the ledger opened to all) the kit refuses to use the ledger;
5. the set-uid cleanup: only podman's two programs are left; with a set-uid program put back the
   ordinary account becomes root, and doctor finds that program.

Usage: approve_ci.py <config.toml>
"""

from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path, PurePosixPath
from typing import NoReturn

from agent_airlock import selftest, zone
from agent_airlock.config import Config, load_config
from agent_airlock.hosts.windows import wsl_exec

COMMIT = "0123456789abcdef0123456789abcdef01234567"
ORDINARY = "ordinary"
EXPORT = "/tmp/airlock-ci-export.tsv"
CHOSEN = "/tmp/airlock-ci-chosen"
KIT_PYTHON = "/opt/airlock/venv/bin/python"
# There is no `run` command yet: the run is recorded with the kit's own library, as the self-test
# does. Arguments: ledger, export, commit, image, approval.
RECORD_RUN = """\
import sys
from pathlib import Path
from agent_airlock import binding
from agent_airlock.config import load_config
binding.record_run(
    Path(sys.argv[1]), load_config(Path('/etc/airlock/airlock.toml')),
    Path(sys.argv[2]).read_bytes(), file='export.tsv', commit=sys.argv[3],
    image=sys.argv[4], approval=int(sys.argv[5]), by='ci')
"""


def fail(message: str) -> NoReturn:
    print(f"== FAILED: {message}")
    raise SystemExit(1)


def run(argv: list[str], typed: bytes = b"") -> tuple[int, str]:
    done = subprocess.run(argv, input=typed, capture_output=True, check=False)
    out = done.stdout.decode("utf-8", "replace").replace("\r\n", "\n")
    for line in (out + done.stderr.decode("utf-8", "replace")).splitlines()[-30:]:
        print(f"   | {line}")
    print(f"   exit {done.returncode}")
    return done.returncode, out


class Machine:
    def __init__(self, path: str, config: Config) -> None:
        self.path = path
        self.config = config
        self.runner = config.windows.runner_distribution
        self.user = config.windows.runner_user
        self.approve_args: list[str] = []

    def kit(self, *args: str, typed: str = "") -> tuple[int, str]:
        """The owner's command on Windows, with what the owner types."""
        print(f"== airlock {' '.join(args)}" + (f"   (typed {typed!r})" if typed else ""))
        command = [sys.executable, "-m", "agent_airlock.cli", "--config", self.path, *args]
        return run(command, typed.encode())

    def inside(self, user: str, *argv: str, typed: bytes = b"") -> tuple[int, str]:
        print(f"== as {user} in {self.runner}: {' '.join(argv)[:150]}")
        return run([*wsl_exec(self.runner, user), *argv], typed)

    def root(self, *argv: str) -> str:
        code, out = self.inside("root", *argv)
        if code != 0:
            fail("a step of root's in the runner instance failed")
        return out

    def ledger(self) -> str | None:
        """The ledger's hash, or None while there is none."""
        code, out = self.inside("root", "sha256sum", zone.LEDGER_PATH)
        return out.split(" ", 1)[0] if code == 0 else None

    def write_as_ordinary(self, path: str) -> bool:
        return self.inside(ORDINARY, "/bin/sh", "-c", f"echo x >> {path}")[0] == 0

    def refused(self, reason: str) -> None:
        """The three commands that use the ledger, each refused for that very reason."""
        before = self.ledger()
        for args in (["ledger-verify"], ["check", EXPORT], self.approve_args):
            code, out = self.kit(*args, typed="yes\n")
            if code != 1 or f"refused: {zone.LEDGER_DIR}: {reason}: " not in out:
                fail(f"{args[0]} was not refused with {reason}")
        if self.ledger() != before:
            fail("the ledger changed")


def workflow(m: Machine) -> None:
    print("== 1. shape, approve with a typed yes, a recorded run, check")
    good = selftest.good_export(m.config.export)
    if m.inside(m.user, "tee", EXPORT, typed=good)[0] != 0:
        fail("the export could not be written")
    if m.ledger() is not None:
        fail("there is a ledger before the first approval")
    code, out = m.kit("shape", EXPORT)
    shape = re.search(r"^shape ([0-9a-f]{64})$", out, re.MULTILINE)
    bound = re.search(r"^binding ([0-9a-f]{64})$", out, re.MULTILINE)
    if code != 0 or shape is None or bound is None:
        fail("shape showed no hashes")
    m.approve_args = [
        "approve", shape[1], "--binding-hash", bound[1], "--commit", COMMIT, "--by", "ci",
    ]  # fmt: skip
    for typed in ("no\n", "", "y\n"):
        code, out = m.kit(*m.approve_args, typed=typed)
        if code != 1 or "not approved: nothing was written" not in out or m.ledger() is not None:
            fail(f"approve went through without a yes ({typed!r})")
    code, out = m.kit(*m.approve_args, typed="yes\n")
    number = re.search(r"approval ([0-9]+)$", out, re.MULTILINE)
    if code != 0 or number is None or m.ledger() is None:
        fail("the typed yes recorded no approval in the fixed ledger")
    code, out = m.kit("check", EXPORT)
    if code != 1 or "refused: binding: " not in out:
        fail("check accepted an export that no run produced")
    code, _ = m.inside(
        m.user, KIT_PYTHON, "-I", "-c", RECORD_RUN, zone.LEDGER_PATH, EXPORT, COMMIT,
        m.config.image_digests[0], number[1],
    )  # fmt: skip
    if code != 0:
        fail("the run could not be recorded")
    code, out = m.kit("check", EXPORT, "--shape", shape[1])
    if code != 0 or f"matches approval {number[1]} " not in out:
        fail("check did not accept the approved export")
    code, out = m.kit("ledger-verify")
    if code != 0 or "2 entries; head " not in out:
        fail("the fixed ledger does not hold the approval and the run")
    m.root(
        "/usr/bin/stat", "-c", "%U %G %a %n", zone.LEDGER_DIR, zone.SHAPES_DIR,
        zone.LEDGER_PATH, zone.shape_path(shape[1]),
    )  # fmt: skip


def chosen_paths(m: Machine) -> None:
    print("== 2. a ledger, an output or a shape path of the caller's")
    before = m.ledger()
    for args in (
        [*m.approve_args, "--ledger", CHOSEN],
        ["check", EXPORT, "--ledger", CHOSEN],
        ["ledger-verify", CHOSEN],
        ["shape", EXPORT, "--out", CHOSEN],
        ["shape", "--", f"--out={CHOSEN}"],
        ["approve", CHOSEN, *m.approve_args[2:]],
    ):
        if m.kit(*args, typed="yes\n")[0] != 2:
            fail("a path chosen by the caller was not refused")
    if m.inside("root", "test", "-e", CHOSEN)[0] != 1 or m.ledger() != before:
        fail("something was written")


def ordinary(m: Machine) -> None:
    print("== 3. an ordinary account in the runner instance, and the agent user in its own")
    folder, ledger = zone.LEDGER_DIR, zone.LEDGER_PATH
    m.root("useradd", "--create-home", "--user-group", "--shell", "/bin/sh", ORDINARY)
    for path in (ledger, zone.shape_path(m.approve_args[1]), f"{folder}/new"):
        if m.write_as_ordinary(path):
            fail(f"an ordinary account wrote {path}")
    if m.inside(ORDINARY, "cat", ledger)[0] == 0:
        fail("an ordinary account read the ledger")
    win = m.config.windows
    print(f"== as {win.agent_user} in {win.agent_distribution}: is there a ledger folder")
    agent = wsl_exec(win.agent_distribution, win.agent_user)
    # A command that cannot start gives 1 too: the same question about a folder that is there.
    if run([*agent, "test", "-e", str(PurePosixPath(folder).parent)])[0] != 0:
        fail("the agent instance does not answer")
    if run([*agent, "test", "-e", folder])[0] != 1:
        fail("the agent instance has the ledger folder")

    print("== 4a. counter-test: the folder is opened to all")
    m.root("cp", "-p", ledger, "/root/ledger.kept")
    m.root("chmod", "0777", folder)
    if not m.write_as_ordinary(f"{folder}/planted"):
        fail("the ordinary account could not write (no counter-test)")
    m.refused("own_folder_open_to_others")
    m.root("rm", f"{folder}/planted")
    print("== 4b. counter-test: the ledger is replaced by the ordinary account's own")
    if m.inside(ORDINARY, "/bin/sh", "-c", f"rm -f {ledger} && echo x > {ledger}")[0] != 0:
        fail("the ordinary account could not replace the ledger (no counter-test)")
    m.root("chmod", "0700", folder)
    m.refused("file_is_not_yours")
    m.root("cp", "-p", "--remove-destination", "/root/ledger.kept", ledger)
    print("== 4c. the ledger is opened to all (its folder still keeps the account out)")
    m.root("chmod", "0666", ledger)
    m.refused("file_open_to_others")
    m.root("chmod", "0600", ledger)
    print("== put back: the same ledger is accepted again")
    code, out = m.kit("ledger-verify")
    if code != 0 or "2 entries; head " not in out:
        fail("the ledger is not accepted after it was put back")


def doctor(m: Machine) -> str:
    """The status of the runner's set-uid check in the owner's doctor."""
    _, out = m.kit("doctor")
    found = re.search(r"^(\w+) +runner_no_route_to_root$", out, re.MULTILINE)
    return "" if found is None else found[1]


def cleanup(m: Machine) -> None:
    print("== 5. the set-uid cleanup")
    left = m.root(
        "/usr/bin/find", "/", "-xdev", "-type", "f", "-perm", "/6000", "-uid", "-1000",
        "-printf", "%m %p\\n",
    )  # fmt: skip
    if sorted(left.split()) != ["/usr/bin/newgidmap", "/usr/bin/newuidmap", "4755", "4755"]:
        fail("other set-uid or set-gid programs are left, or podman's two are not as expected")
    probe = "/usr/local/bin/airlock-ci-id"
    m.root("install", "-m", "0755", "/usr/bin/id", probe)
    if m.inside(ORDINARY, probe, "-u")[1].strip() == "0":
        fail("a plain copy of id gave root")
    if doctor(m) != "ok":
        fail("doctor does not find the cleaned instance ok")
    print("== counter-test: with the set-uid bit the account is root, and doctor finds it")
    m.root("chmod", "4755", probe)
    if m.inside(ORDINARY, probe, "-u")[1].strip() != "0":
        fail("the set-uid program did not raise the ordinary account (no counter-test)")
    if doctor(m) != "wrong":
        fail("doctor did not find the set-uid program")
    m.root("rm", probe)
    # --force: a session manager WSL may have started for the account does not stop this.
    m.root("userdel", "--force", "--remove", ORDINARY)
    if doctor(m) != "ok":
        fail("doctor is not ok after the program was removed")


def main(argv: list[str]) -> int:
    if len(argv) != 1 or sys.platform != "win32":
        print(__doc__, file=sys.stderr)
        return 2
    m = Machine(argv[0], load_config(Path(argv[0])))
    workflow(m)
    chosen_paths(m)
    ordinary(m)
    cleanup(m)
    # The instance as installed again, for the steps that follow.
    m.root(
        "rm", "-f", zone.LEDGER_PATH, zone.shape_path(m.approve_args[1]), EXPORT,
        "/root/ledger.kept",
    )  # fmt: skip
    print("== approve and cleanup: every refusal and every counter-test was shown")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
