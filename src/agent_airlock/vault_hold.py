"""The two parts of a vault's opening that run in the runner instance (docs/formats.md,
sections 13.4 to 13.6):

- the holder (`airlock vault-hold <label>`, root): holds the vault lock from the first check to
  the end, mounts read-only, checks, and on a word or at the end of its input ends the run
  containers, unmounts and checks that nothing still has the disk;
- the use (`airlock vault-try-inside <label>`, the runner user): under the run lock checks the
  mount and the marker again and runs the fixed script in a container.

The holder reads commands from its input, one line each (`mount <letter>`, `release`), and
answers with fixed lines: `ready`, `mounted`, `released`, `error <code>`, `not-released <code>`.
"""

from __future__ import annotations

import contextlib
import glob
import importlib
import os
import re
import secrets
import signal
import stat
import subprocess
import time
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from agent_airlock import ledger, runner, vault, zone
from agent_airlock.config import Config, Vault
from agent_airlock.files import ReadError, read_limited
from agent_airlock.hosts import linux
from agent_airlock.hosts.windows import FIXED_PATH, drive_letter

_MOUNT_COMMAND = re.compile(r"mount ([D-Z])")
_STOPPED = ("exited", "created", "configured", "stopped")
COMMAND_TIMEOUT = 60
UNMOUNT_TRIES = 10
# What the holder waits for the launcher's next word beyond the owner's longest run.
MARGIN_SECONDS = 15 * 60
MAX_MARKER = 4096


class HoldError(Exception):
    """A refusal; its text is a code of vault.REFUSALS."""


@dataclass(frozen=True)
class RunnerUser:
    name: str
    uid: int
    gid: int
    home: str


def _end_session(proc: subprocess.Popen[bytes]) -> None:
    killpg = getattr(os, "killpg", None)
    if killpg is not None:
        with contextlib.suppress(OSError):
            killpg(proc.pid, getattr(signal, "SIGKILL", 9))
    proc.kill()
    with contextlib.suppress(subprocess.TimeoutExpired, OSError, ValueError):
        proc.communicate(timeout=10)


class System:
    """What the holder and the use read and run. Tests put a fake in its place."""

    def run(self, argv: list[str]) -> tuple[int, bytes]:
        """Run a command with the kit's own search path, in a session of its own: a signal to
        the terminal's group does not stop an unmount, and a command that is given up, for its
        time or an interruption, goes with everything it started there."""
        try:
            proc = subprocess.Popen(
                argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL, start_new_session=True,
                env={**os.environ, "PATH": FIXED_PATH},
            )  # fmt: skip
        except OSError:
            return 127, b""
        try:
            out, _ = proc.communicate(timeout=COMMAND_TIMEOUT)
        except BaseException as err:
            _end_session(proc)
            if isinstance(err, subprocess.TimeoutExpired):
                return 127, b""
            raise
        return proc.returncode, out

    @contextlib.contextmanager
    def signals_held(self) -> Iterator[None]:
        """SIGINT, SIGTERM and SIGHUP wait until the end of this block."""
        if not hasattr(signal, "pthread_sigmask"):
            yield
            return
        held = {signal.SIGINT, signal.SIGTERM, signal.SIGHUP}  # type: ignore[attr-defined,unused-ignore]
        before = signal.pthread_sigmask(signal.SIG_BLOCK, held)  # type: ignore[attr-defined,unused-ignore]
        try:
            yield
        finally:
            signal.pthread_sigmask(signal.SIG_SETMASK, before)  # type: ignore[attr-defined,unused-ignore]

    def user(self, name: str) -> RunnerUser:
        pwd: Any = importlib.import_module("pwd")
        try:
            entry = pwd.getpwnam(name)
        except KeyError:
            raise HoldError("settings") from None
        return RunnerUser(name, entry.pw_uid, entry.pw_gid, entry.pw_dir)

    def tables(self) -> list[list[vault.Mount]] | None:
        """The mount tables of every process and thread; one that reads like another is kept
        once. None if one that is there cannot be read."""
        found: list[list[vault.Mount]] = []
        done: set[str] = set()
        for task in glob.glob("/proc/[0-9]*/task/[0-9]*"):
            try:
                text = Path(f"{task}/mountinfo").read_bytes().decode("utf-8", "replace")
            except (FileNotFoundError, ProcessLookupError):
                continue  # gone
            except OSError:
                try:
                    os.readlink(f"{task}/ns/mnt")
                except (FileNotFoundError, ProcessLookupError):
                    continue  # gone, or a zombie
                except OSError:
                    return None  # there, and not to be read
                return None
            if not text or text in done:
                continue  # a root with nothing mounted below it, or a table already kept
            done.add(text)
            table = vault.parse_table(text)
            if table is None:
                return None
            found.append(table)
        return found or None

    def output_left(self) -> bool | None:
        """Whether the output area holds anything. None if that cannot be told."""
        try:
            with os.scandir(linux.OUTPUT_AREA) as entries:
                return next(entries, None) is not None
        except OSError:
            return None

    def own_table(self) -> list[vault.Mount]:
        text = Path("/proc/self/mountinfo").read_bytes().decode("utf-8", "replace")
        return vault.parse_table(text) or []

    def swaps(self) -> str:
        return Path("/proc/swaps").read_text(encoding="ascii", errors="replace")

    def read(self, path: str, limit: int) -> bytes:
        return read_limited(Path(path), limit)

    def is_folder(self, path: str) -> bool:
        """A real folder: not a link."""
        try:
            return stat.S_ISDIR(os.lstat(path).st_mode)
        except OSError:
            return False

    def open_run(self) -> bool:
        """Whether the ledger holds a run that no line has ended. Raises HoldError."""
        path = Path(zone.LEDGER_PATH)
        if not path.exists():
            return False
        try:
            return ledger.open_run(ledger.verify(path)) is not None
        except (ledger.LedgerError, OSError):
            raise HoldError("ledger_unreadable") from None

    @contextlib.contextmanager
    def lock(self, path: str, code: str, owner: RunnerUser | None = None) -> Iterator[None]:
        """An exclusive flock on a file, not waited for. Raises HoldError(code) if it is held or
        cannot be opened without following a link. Without `owner` it is root's own lock, its
        folder made if missing. With `owner` it is that user's file in a folder of theirs that
        is there already: root makes no folder, and leaves the file theirs, or their next run
        could not open it."""
        fcntl: Any = importlib.import_module("fcntl")
        folder = os.path.dirname(path)
        try:
            if owner is None:
                os.makedirs(folder, mode=0o700, exist_ok=True)
            else:
                info = os.lstat(folder)
                if not stat.S_ISDIR(info.st_mode) or info.st_uid != owner.uid:
                    raise HoldError(code)
            flags = os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
            fd = os.open(path, flags | getattr(os, "O_CLOEXEC", 0), 0o600)
        except OSError:
            raise HoldError(code) from None
        try:
            try:
                found = os.fstat(fd)
                if not stat.S_ISREG(found.st_mode) or found.st_nlink != 1:
                    raise HoldError(code)
                if owner is not None:
                    os.fchown(fd, owner.uid, owner.gid)  # type: ignore[attr-defined,unused-ignore]
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError:
                raise HoldError(code) from None
            yield
        finally:
            os.close(fd)

    def sleep(self, seconds: float) -> None:
        time.sleep(seconds)


def run_lock_path(user: RunnerUser) -> str:
    """The run lock of section 7, found from the runner user's uid and never from a variable of
    the caller."""
    return f"/run/user/{user.uid}/{runner.RUN_LOCK_NAME}"


def mount_command(user: RunnerUser, letter: str) -> list[str]:
    options = f"ro,nosuid,nodev,noexec,uid={user.uid},gid={user.gid},umask=077"
    return ["mount", "-t", "drvfs", "-o", options, f"{letter}:", vault.MOUNT]


class Holder:
    def __init__(self, system: System, found: Vault, user: RunnerUser) -> None:
        self.system = system
        self.vault = found
        self.user = user
        self.unsure = False  # a mount command was given up or failed: it may still take effect

    def _podman(self, *args: str) -> tuple[int, bytes]:
        """Podman is rootless and the runner user's: asked as that user, with its runtime
        folder, in a clean environment."""
        user = self.user
        return self.system.run(
            [
                "runuser", "-u", user.name, "--", "env", "-i", "-C", "/", f"PATH={FIXED_PATH}",
                f"HOME={user.home}", f"XDG_RUNTIME_DIR=/run/user/{user.uid}", "podman", *args,
            ]
        )  # fmt: skip

    def _containers(self) -> list[tuple[str, str]] | None:
        """(id, state) of every run container, or None if Podman does not answer."""
        code, out = self._podman(
            "ps", "--all", "--filter", "name=^airlock-run-", "--format", "{{.ID}} {{.State}}"
        )
        if code != 0:
            return None
        rows = [line.split(" ", 1) for line in out.decode("ascii", "replace").splitlines()]
        return [(row[0], row[-1].strip().lower()) for row in rows if row[0]]

    def _remove(self, ids: list[str]) -> bool:
        """Remove these containers and confirm that no run container is left."""
        if ids:
            self._podman("rm", "--force", "--time=0", "--ignore", *ids)
        return self._containers() == []

    def ready(self) -> None:
        """Step 2 of section 13.5, after the lock. Raises HoldError."""
        system = self.system
        if not vault.swap_off(system.swaps()):
            raise HoldError("swap_on")
        if not vault.parent_shared(system.own_table()):
            raise HoldError("parent_not_shared")
        with system.lock(run_lock_path(self.user), "run_present", self.user):
            if system.open_run():
                raise HoldError("run_open")
            left = system.output_left()
            if left is None:
                raise HoldError("output_unreadable")
            if left:  # stopping the instance, which closing may need, empties the area
                raise HoldError("output_unreleased")
            containers = self._containers()
            if containers is None:
                raise HoldError("podman_unavailable")
            if any(state not in _STOPPED for _, state in containers):
                raise HoldError("run_present")
            if containers and not self._remove([ident for ident, _ in containers]):
                raise HoldError("container_left")
        tables = system.tables()
        if tables is None:
            raise HoldError("tables_unreadable")
        if vault.place_taken(tables):
            raise HoldError("place_busy")
        if vault.any_drive(tables):
            raise HoldError("drive_mounted")

    def mount(self, letter: str) -> None:
        """Step 9 of section 13.5. Raises HoldError; what was mounted is left for release."""
        self.unsure = True
        with self.system.signals_held():
            code, _ = self.system.run(mount_command(self.user, letter))
        self.unsure = code != 0
        if code != 0:
            raise HoldError("mount_failed")
        tables = self.system.tables()
        if tables is None:
            raise HoldError("tables_unreadable")
        problem = vault.mount_problem(tables, letter)
        if problem is not None:
            raise HoldError(problem)
        check_contents(self.system, self.vault)

    def _end_containers(self) -> str | None:
        """List and remove the run containers: None, or the code of what failed."""
        containers = self._containers()
        if containers is None:
            return "podman_unavailable"
        return None if self._remove([ident for ident, _ in containers]) else "container_left"

    def release(self) -> str | None:
        """Step 1 of section 13.6. None once no process's mount table names a drive, else the
        code of what failed. Each try ends the run containers first, and unmounts also when
        that failed."""
        # After a mount command that did not succeed, one look is not enough.
        wanted, clean = 2 if self.unsure else 1, 0
        failed = None
        for attempt in range(UNMOUNT_TRIES):
            if attempt:
                self.system.sleep(1.0)
            failed = self._end_containers()
            tables = self.system.tables()
            if tables is not None and not vault.place_taken(tables) and not vault.any_drive(tables):
                clean += 1
                if clean >= wanted:
                    return failed
                continue
            clean = 0
            # Also when the tables cannot be read. An unmount reports success while a container
            # still has the disk: the tables are what counts, not this exit code.
            self.system.run(["umount", vault.MOUNT])
        tables = self.system.tables()
        if tables is None:
            return "tables_unreadable"
        if vault.place_taken(tables) or vault.any_drive(tables):
            return failed or "still_mounted"
        return failed


def check_contents(system: System, found: Vault) -> None:
    """The marker, byte for byte, and the folder that becomes /data, on the mount itself.
    Raises HoldError."""
    try:
        data = system.read(f"{vault.MOUNT}/{vault.MARKER_NAME}", MAX_MARKER)
    except ReadError as err:
        raise HoldError("marker_missing" if str(err) == "absent" else "marker_differs") from None
    if data != vault.marker(found.label, found.id, found.simulated):
        # The right vault, but the disk and the settings disagree on whether it is invented data.
        other = vault.marker(found.label, found.id, not found.simulated)
        raise HoldError("simulated_differs" if data == other else "marker_differs")
    path = vault.MOUNT
    for part in found.folder.split("/") if found.folder else ():
        path += "/" + part
        if not system.is_folder(path):
            raise HoldError("folder_missing")


def serve(
    system: System,
    found: Vault,
    user: RunnerUser,
    wait: float,
    read: Callable[[float], str | None],
    say: Callable[[str], None],
    closing: Callable[[], None] = lambda: None,
) -> int:
    """The holder. `closing` is called first thing when the closing begins: from then on no
    signal may cut it short. `read(seconds)` gives the next line of its input, or None at its
    end or after that long. 0: the vault was mounted and released; 1 otherwise."""
    holder = Holder(system, found, user)
    status = 1
    try:
        with system.lock(vault.LOCK_PATH, "vault_in_use"):
            holder.ready()
            entered = False
            try:
                say("ready")
                line = read(wait)
                asked = _MOUNT_COMMAND.fullmatch(line) if line is not None else None
                if asked is None:
                    if line not in (None, "release"):
                        say("error bad_command")
                    return status
                entered = True
                holder.mount(asked.group(1))
                say("mounted")
                line = read(wait)
                if line not in (None, "release"):
                    say("error bad_command")
                elif line == "release":
                    status = 0
            except HoldError as err:
                say(f"error {err}")
            except KeyboardInterrupt:
                say("error interrupted")
            finally:
                try:
                    closing()
                except KeyboardInterrupt:  # one that came just before: now ignored, so go on
                    closing()
                # Also after an interruption, a signal and a refusal. Without a mount of this
                # holder there is nothing of its own to take away.
                if entered:
                    failed = holder.release()
                    say("released" if failed is None else f"not-released {failed}")
                    status = status if failed is None else 1
                else:
                    say("released")
    except HoldError as err:
        say(f"error {err}")
    except KeyboardInterrupt:  # before anything was mounted
        say("error interrupted")
    return status


# --- the use ----------------------------------------------------------------------------------

# Counts the entries at the top of /data, reads one byte of the first ordinary file into
# nothing, and tries to create a file. It prints three lines and no name of anything.
TRY_SCRIPT = (
    "n=$(find /data -mindepth 1 -maxdepth 1 -exec printf . \\; 2>/dev/null | wc -c); "
    "f=$(find /data -type f -print 2>/dev/null | head -n 1); "
    'if [ -n "$f" ] && head -c 1 "$f" >/dev/null 2>&1; then echo read yes; '
    "else echo read no; fi; "
    "if (: >/data/.airlock-try) 2>/dev/null; then echo write can; else echo write cannot; fi; "
    'echo entries "$((n))"'
)
TRY_SECONDS = 120
_TRY_OUTPUT = re.compile(rb"read (yes|no)\nwrite (can|cannot)\nentries ([0-9]{1,9})\n", re.ASCII)
TRY_LINES = re.compile(
    r"marker: yes|container (?:can read|cannot write): (?:yes|no)"
    r"|entries at the top of /data: [0-9]{1,9}"
)


def data_path(found: Vault) -> str:
    return f"{vault.MOUNT}/{found.folder}" if found.folder else vault.MOUNT


def verify(system: System, found: Vault) -> None:
    """The mount and the marker, right before a container starts. Raises HoldError."""
    tables = system.tables()
    if tables is None:
        raise HoldError("tables_unreadable")
    here = [m for m in system.own_table() if m.point == vault.MOUNT]
    if len(here) != 1:
        raise HoldError("mount_failed")
    letter = drive_letter(here[0].super_options)
    if letter is None:
        raise HoldError("drive_served_otherwise")
    problem = vault.mount_problem(tables, letter)
    if problem is not None:
        raise HoldError(problem)
    check_contents(system, found)


def try_argv(config: Config, found: Vault, image: str, name: str) -> list[str]:
    """The container of `vault try`, closed as a run's container is, with /data alone."""
    path = data_path(found)
    if ":" in path or "," in path:
        raise HoldError("folder_missing")
    run = config.run
    return [
        "podman", "run", "--rm", f"--name={name}", "--log-driver=passthrough", "--network=none",
        "--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges",
        "--userns=keep-id:uid=65534,gid=65534", "--user=65534:65534", f"--memory={run.memory}",
        f"--memory-swap={run.memory}", f"--pids-limit={run.pids}", f"--cpus={run.cpus}",
        f"--timeout={TRY_SECONDS}", "--env=HOME=/tmp", "--http-proxy=false", "--pull=never",
        f"--volume={path}:/data:ro", "--entrypoint=sh", image, "-c", TRY_SCRIPT,
    ]  # fmt: skip


def use(
    system: System,
    config: Config,
    found: Vault,
    say: Callable[[str], None],
    supervise: Callable[..., runner.RunResult] = runner.supervise,
) -> int:
    """`vault try` inside the runner instance, under the run lock. Prints only lines of
    TRY_LINES or `error <code>`: no output and no message of the container, which could name a
    file. 0 only with three times yes."""
    podman = ("podman",)
    try:
        with runner.run_lock():
            runner.check_no_run(podman)
            verify(system, found)
            image = next(
                (
                    digest
                    for digest in sorted(config.image_digests)
                    if system.run(["podman", "image", "exists", digest])[0] == 0
                ),
                None,
            )
            if image is None:
                say("error image_missing")
                return 1
            name = f"airlock-run-{secrets.token_hex(8)}"
            done = supervise(try_argv(config, found, image, name), podman, name, TRY_SECONDS, 4096)
    except HoldError as err:
        say(f"error {err}")
        return 1
    except runner.RunnerError:
        say("error container_failed")
        return 1
    output = _TRY_OUTPUT.fullmatch(done.stdout)
    if done.outcome != "finished" or output is None:
        say("error container_failed")
        return 1
    read, write, entries = (part.decode("ascii") for part in output.groups())
    say("marker: yes")
    say(f"container can read: {read}")
    say(f"container cannot write: {'yes' if write == 'cannot' else 'no'}")
    say(f"entries at the top of /data: {entries}")
    return 0 if read == "yes" and write == "cannot" else 1
