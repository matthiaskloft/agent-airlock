"""CI only, on GitHub's disposable Windows machine, after a real `airlock install --apply`.

Shows, with the owner's own commands on Windows (`airlock ...`, which forwards into the runner
instance) and invented data:

0. `preview` of an invented mini project (preview_ci.py): a failure leaves nothing, leftover
   containers do not block, and `approve` takes the recorded commit and shape only;
1. `shape` keeps a shape under its hash, `approve` asks and records it in the fixed ledger only
   after a typed `yes`, and `check` accepts the export once a run is recorded there; a start with
   another vault label and a second start on the used approval are refused and write nothing;
2. a ledger, an output path or a shape path chosen by the caller is refused, and nothing appears;
3. an ordinary account in the runner instance can neither read nor write the ledger or a shape,
   and the agent user's instance does not hold the folder at all;
4. counter-tests: once that account can write (the folder opened to all, the ledger replaced by
   its own, the ledger opened to all) the kit refuses to use the ledger;
5. the set-uid cleanup: only podman's two programs are left; with a set-uid program put back the
   ordinary account becomes root, and doctor finds that program;
6. owner and project settings: the ordinary account and the runner user cannot change the owner's
   settings in the runner instance (counter-test: with the file opened to all they can, and the
   gate refuses it); a project file naming another instance or loosening a rule stops `approve`;
   an approval no longer counts after a change of the project's file or of the owner's, which
   the owner makes with `airlock settings` and which is recorded in the ledger.

Usage: approve_ci.py <config.toml> <owner draft>
"""

from __future__ import annotations

import hashlib
import re
import subprocess
import sys
from pathlib import Path, PurePosixPath
from typing import NoReturn

import preview_ci

from agent_airlock import cli, owner, selftest, zone
from agent_airlock.config import Config, load_config
from agent_airlock.hosts import linux
from agent_airlock.hosts.windows import wsl_exec

ORDINARY = "ordinary"
EXPORT = "/tmp/airlock-ci-export.tsv"
CHOSEN = "/tmp/airlock-ci-chosen"
KIT_PYTHON = "/opt/airlock/venv/bin/python"
VAULT = "rehearsal"
OTHER_VAULT = "other"
# The ledger's lines after the previews and the first run: two previews, approval, start, run.
FIRST_RUN = "5 entries; head "
# There is no `run` command yet: the run is recorded with the kit's own library, as the self-test
# does. Arguments: ledger, export, commit, image, approval, the project's file as kept there, the
# vault label. A refused start prints its code and nothing else.
RECORD_RUN = """\
import sys
from pathlib import Path
from agent_airlock import binding, ledger, owner
from agent_airlock.config import load_config
path, export = Path(sys.argv[1]), Path(sys.argv[2])
config = load_config(Path(sys.argv[6]), owner.state().settings)
try:
    start = binding.start_run(
        path, config, commit=sys.argv[3], image=sys.argv[4], vault=sys.argv[7],
        approval=int(sys.argv[5]), by='ci')
except (binding.BindingError, ledger.LedgerError) as err:
    print(f'refused: start: {err}')
    raise SystemExit(1)
binding.record_run(path, config, export.read_bytes(), file='export.tsv', start=start.seq, by='ci')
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

    def project(self) -> str:
        """Where the launcher keeps this project's file in the runner instance."""
        return zone.project_path(hashlib.sha256(Path(self.path).read_bytes()).hexdigest())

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


def previews(m: Machine, project: preview_ci.Project) -> tuple[str, str]:
    """The preview checks, through the launcher. The good commit's shape and binding hash."""
    print("== 0. preview: run, record, clean up, and what approve accepts")

    def approve(shape: str, bound: str, commit: str) -> list[str]:
        return [
            "approve", shape, "--binding-hash", bound, "--commit", commit, "--vault", VAULT,
            "--by", "ci",
        ]  # fmt: skip

    image = m.config.image_digests[0]
    shown = preview_ci.check(
        project, lambda args, typed: m.kit(*args, typed=typed),
        lambda argv: m.inside(m.user, *argv), approve, image,
    )  # fmt: skip
    shape, bound = shown.split()
    m.approve_args = approve(shape, bound, project.good)
    return shape, bound


def workflow(m: Machine, project: preview_ci.Project) -> None:
    shape_hash, bound_hash = previews(m, project)
    print("== 1. shape, approve with a typed yes, a recorded run, check")
    good = selftest.good_export(m.config.export)
    if m.inside(m.user, "tee", EXPORT, typed=good)[0] != 0:
        fail("the export could not be written")
    before = m.ledger()
    code, out = m.kit("shape", EXPORT)
    shape = re.search(r"^shape ([0-9a-f]{64})$", out, re.MULTILINE)
    bound = re.search(r"^binding ([0-9a-f]{64})$", out, re.MULTILINE)
    if code != 0 or shape is None or bound is None:
        fail("shape showed no hashes")
    if (shape[1], bound[1]) != (shape_hash, bound_hash):
        fail("shape and preview show different hashes for the same export")
    for typed in ("no\n", "", "y\n"):
        code, out = m.kit(*m.approve_args, typed=typed)
        if code != 1 or "not approved: nothing was written" not in out or m.ledger() != before:
            fail(f"approve went through without a yes ({typed!r})")
    code, out = m.kit(*m.approve_args, typed="yes\n")
    number = re.search(r"approval ([0-9]+)$", out, re.MULTILINE)
    if code != 0 or number is None or m.ledger() == before:
        fail("the typed yes recorded no approval in the fixed ledger")
    code, out = m.kit("check", EXPORT)
    if code != 1 or "refused: binding: " not in out:
        fail("check accepted an export that no run produced")

    def start_run(vault: str) -> tuple[int, str]:
        return m.inside(
            m.user, KIT_PYTHON, "-I", "-c", RECORD_RUN, zone.LEDGER_PATH, EXPORT, project.good,
            m.config.image_digests[0], number[1], m.project(), vault,
        )  # fmt: skip

    def start_refused(vault: str, reason: str) -> None:
        before = m.ledger()
        code, out = start_run(vault)
        if code != 1 or f"refused: start: {reason}\n" not in out or m.ledger() != before:
            fail(f"a start was not refused with {reason}")

    print("== counter-test: the approval is for one vault")
    start_refused(OTHER_VAULT, "vault_differs")
    if start_run(VAULT)[0] != 0:
        fail("the run could not be recorded")
    print("== counter-test: the approval is used up")
    start_refused(VAULT, "approval_used")
    code, out = m.kit("check", EXPORT, "--shape", shape[1])
    if code != 0 or f"matches approval {number[1]} " not in out or f"vault {VAULT})" not in out:
        fail("check did not accept the approved export")
    code, out = m.kit("ledger-verify")
    if code != 0 or FIRST_RUN not in out:
        fail("the fixed ledger does not hold the previews, the approval, the start and the run")
    m.root(
        "/usr/bin/stat", "-c", "%U %G %a %n", zone.LEDGER_DIR, zone.SHAPES_DIR,
        zone.LEDGER_PATH, zone.shape_path(shape[1]), zone.PROJECTS_DIR, m.project(),
        zone.APPROVED_DIR, zone.approved_path(bound[1]),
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
    if code != 0 or FIRST_RUN not in out:
        fail("the ledger is not accepted after it was put back")


def doctor(m: Machine, name: str = "runner_no_route_to_root") -> str:
    """The status of one check in the owner's doctor."""
    _, out = m.kit("doctor")
    found = re.search(rf"^(\w+) +{name}$", out, re.MULTILINE)
    return "" if found is None else found[1]


def settings(m: Machine, draft: Path) -> None:
    print("== 6a. the owner's settings in the runner instance, and who can change them")
    place = owner.LINUX_PATH
    folder = str(PurePosixPath(place).parent)
    start = draft.read_bytes()
    for user in (ORDINARY, m.user):
        for script in (
            f"echo '# x' >> {place}", f"echo x > {folder}/beside", f"rm -f {place}",
            f"mv -f {place} {folder}/away",
        ):  # fmt: skip
            if m.inside(user, "/bin/sh", "-c", script)[0] == 0:
                fail(f"{user} could change the owner settings: {script}")
        if m.inside(user, "cat", place)[0] != 0:
            fail("the owner settings cannot be read")
    m.root("cp", "-p", place, "/root/owner.kept")
    print("== counter-test: opened to all, the ordinary account does change it; the gate refuses")
    m.root("chmod", "0666", place)
    if m.inside(ORDINARY, "/bin/sh", "-c", f"echo '# x' >> {place}")[0] != 0:
        fail("the ordinary account could not write (no counter-test)")
    before = m.ledger()
    for args in (["ledger-verify"], ["check", EXPORT], m.approve_args):
        code, out = m.kit(*args, typed="yes\n")
        if code != 1 or "refused: owner settings: others_can_write: " not in out:
            fail(f"{args[0]} used owner settings that others can write")
    m.root("cp", "-p", "--remove-destination", "/root/owner.kept", place)
    m.root("rm", "/root/owner.kept")
    if m.kit("check", EXPORT)[0] != 0 or m.ledger() != before:
        fail("the approved export is not accepted after the file was put back")

    print("== 6b. a project file that names another instance or an owner's rule")
    win, project = m.config.windows, Path(m.path)
    good = project.read_bytes()
    for extra in (
        f'\n[hosts.windows]\nrunner_distribution = "{win.agent_distribution}"\n'
        f'runner_user = "{win.agent_user}"\n',
        "\n[limits]\nruns_per_day = 0\n",
        "\n[maximum]\nmax_lines = 100000\n",
    ):
        project.write_bytes(good + extra.encode())
        if m.kit(*m.approve_args, typed="yes\n")[0] != 2:
            fail("approve accepted a project file with an owner's setting")
    project.write_bytes(good.replace(b"pids = 64", b"pids = 65"))
    if m.kit(*m.approve_args, typed="yes\n")[0] != 2:
        fail("approve accepted a value above the owner's maximum")
    print("== the gate itself refuses such a file, whatever a sender checked")
    kit = [*wsl_exec(m.runner, m.user), linux.LAUNCHER, "project-keep"]
    if run(kit, good + b'\n[hosts.linux]\nuser = "x"\n')[0] != 2:
        fail("the kit in the runner instance kept a project file with an owner's setting")
    agent = wsl_exec(win.agent_distribution, "root")
    if run([*agent, "test", "-e", zone.LEDGER_DIR])[0] != 1:
        fail("something was made in the agent instance")
    if m.ledger() != before:
        fail("the ledger changed")

    print("== 6c. an approval ends with a change of the project's part, then of the owner's")
    project.write_bytes(good.replace(b"pids = 64", b"pids = 63"))
    code, out = m.kit("check", EXPORT)
    if code != 1 or "refused: binding: run_differs" not in out:
        fail("check accepted the export under a changed project file")
    _, out = m.kit("shape", EXPORT)
    bound = re.search(r"^binding ([0-9a-f]{64})$", out, re.MULTILINE)
    if bound is None:
        fail("shape showed no binding hash")
    again = [*m.approve_args[:2], "--binding-hash", bound[1], *m.approve_args[4:]]
    code, out = m.kit(*again, typed="no\n")
    if code != 1 or "changes since approval 3 " not in out or "  + pids 63\n" not in out:
        fail("approve did not mark the change")
    project.write_bytes(good)

    new = draft.with_name("new-owner-draft.toml")

    def apply(data: bytes, typed: str, *more: str) -> tuple[int, str]:
        new.write_bytes(data)
        return m.kit("settings", "--from", str(new), "--by", "ci", *more, typed=typed)

    changed = start.replace(b"runs_per_day = 2", b"runs_per_day = 1")
    if changed == start:
        fail("the draft has no runs_per_day = 2")
    tied = start.replace(b"output_entries = 1000", b"output_entries = 2000")
    code, out = apply(tied, "owner.toml\n", "--apply")
    if code != 1 or "run.output_entries: the installation was made from it" not in out:
        fail("a setting the installation was made from could be changed")
    code, out = apply(changed, "")
    if code != 0 or "limits.runs_per_day: 2 -> 1" not in out:
        fail("the dry run did not show the change")
    if apply(changed, "yes\n", "--apply")[0] != 1 or m.kit("check", EXPORT)[0] != 0:
        fail("a wrong confirmation changed something")
    if m.ledger() != before:
        fail("the ledger changed without a confirmation")
    print("== a change that stops: first after the ledger says begun, then after the runner's copy")
    hashes = [hashlib.sha256(x).hexdigest() for x in (changed, start)]
    begun = [*wsl_exec(m.runner, m.user), linux.LAUNCHER, "settings-record", "--by", "ci"]
    begun += ["--sha256", hashes[0], "--size", str(len(changed)), "--previous", hashes[1]]
    code, _ = run(begun)
    if code != 0 or '"state":"begun"' not in m.root("tail", "-n", "1", zone.LEDGER_PATH):
        fail("the change was not begun in the ledger")
    if m.kit("check", EXPORT)[0] != 0:
        fail("the old settings are not in force after a change that was only begun")
    if doctor(m, cli.CHANGE_NAME) != "wrong":
        fail("doctor does not name the change left open")
    if run([*wsl_exec(m.runner, "root"), "dd", f"of={place}", "status=none"], changed)[0] != 0:
        fail("the runner's copy could not be written")
    if "refused: binding: limits_differs" not in m.kit("check", EXPORT)[1]:
        fail("the gate does not use the runner's copy")
    if doctor(m, "runner_owner_settings_are_installed") != "wrong":
        fail("doctor does not name the two different files")
    print("== the same command finishes it")
    if apply(changed, "owner.toml\n", "--apply")[0] != 0:
        fail("the owner could not change the settings")
    m.root("/usr/bin/stat", "-c", "%U %G %a %n", folder, place)
    last = m.root("tail", "-n", "1", zone.LEDGER_PATH)
    if '"state":"done"' not in last or hashlib.sha256(changed).hexdigest() not in last:
        fail("the change is not in the ledger")
    code, out = m.kit("check", EXPORT)
    if code != 1 or "refused: binding: limits_differs" not in out:
        fail("check accepted the export under changed owner settings")
    if doctor(m, "runner_owner_settings_are_installed") != "ok":
        fail("doctor finds two different owner settings")
    if doctor(m, cli.CHANGE_NAME) != "ok":
        fail("doctor finds a change that is still open")
    if m.write_as_ordinary(place):
        fail("the ordinary account can write the replaced file")
    if apply(start, "owner.toml\n", "--apply")[0] != 0:
        fail("the owner could not change the settings back")
    print("== this machine's file is gone: the same command writes it again")
    Path(owner.state().path).unlink()
    code, out = apply(start, "owner.toml\n", "--apply")
    if code != 0 or "this machine has no such file" not in out or owner.state().data != start:
        fail("the owner's file was not written again")
    if m.write_as_ordinary(place) or doctor(m, "runner_owner_settings_are_installed") != "ok":
        fail("the two copies are not as they were")
    code, out = m.kit("ledger-verify")
    if code != 0 or "9 entries; head " not in out:
        fail("the ledger does not hold both changes")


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
    if len(argv) != 2 or sys.platform != "win32":
        print(__doc__, file=sys.stderr)
        return 2
    now = owner.state().settings
    if now is None:
        fail("there are no owner settings")
    # The mini project of the previews; its file takes the place of the given one here.
    export = selftest.good_export(load_config(Path(argv[0]), now).export)
    project = preview_ci.make_project(Path(argv[0]).with_name("preview-project"), export)
    m = Machine(str(project.config), load_config(project.config, now))
    workflow(m, project)
    chosen_paths(m)
    ordinary(m)
    settings(m, Path(argv[1]))
    cleanup(m)
    # The instance as installed again, for the steps that follow.
    m.root("/usr/bin/find", zone.LEDGER_DIR, "-type", "f", "-delete")
    m.root("rm", "-f", EXPORT, "/root/ledger.kept")
    print("== approve, cleanup and settings: every refusal and every counter-test was shown")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
