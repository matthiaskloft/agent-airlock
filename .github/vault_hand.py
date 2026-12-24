"""A measurement by hand for the vault on Windows, run by the owner on their own computer.

The probes on GitHub's machine could not measure an ordinary window of an account under User
Account Control. This does, with a ready-made practice disk of invented files (made and checked
by the vault-hand workflow) and a WSL instance of its own, made here and removed here. It only
ever attaches its own copy of that disk, read-only. It formats and encrypts nothing. The kit is
not used and need not be installed.

Start it from an ordinary PowerShell window, never from an administrator's:

    uv run --no-project python .github/vault_hand.py                      (shows the plan only)
    uv run --no-project python .github/vault_hand.py --apply --image UBUNTU --disk PRACTICE
    uv run --no-project python .github/vault_hand.py --clean              (after a broken run)

Not shown by it: the kit's own helper, holder and password prompt; that an ordinary caller reads
a volume which BitLocker unlocked in the administrator's window (inferred); the real runner
instance and its settings; the kit's full container command; log-off, sleep and restart.
"""

from __future__ import annotations

import argparse
import contextlib
import ctypes
import hashlib
import os
import secrets
import shutil
import subprocess
import sys
import threading
import time
from collections.abc import Callable, Sequence
from pathlib import Path

DISTRO = "airlock-hand-test"
USER = "airlockhand"
FOLDER = "airlock-hand-test"  # new, in the account's own folder
IMAGE_URL = (
    "https://cloud-images.ubuntu.com/wsl/releases/noble/20240423/"
    "ubuntu-noble-wsl-amd64-wsl.rootfs.tar.gz"
)
IMAGE_SHA256 = "8251e27ffff381a4af5f41dcb94d867de3e0d9774a9241908ab34555d99315ea"
# The practice disk: the workflow run that made it, and its SHA-256 from that run's log.
DISK_RUN = "https://github.com/matthiaskloft/agent-airlock/actions/runs/51481857781"
DISK_SHA256 = "abf6fd4446425e4d31fb65bf1f76b2df3e756aa961af5cf4b85f1fd8d51a895d"
CONTAINER_IMAGE = "localhost/airlock-hand"
PACKAGES = "podman uidmap dbus-user-session"  # what the kit installs, as far as a container needs
PARENT = "/srv/airlock-vault"
MOUNT = PARENT + "/disk"
UNIT = "airlock-vault.service"
INVENTED = "invented data of the airlock hand test"  # vault_hand_disk.ps1 writes the same line
HELPER = Path(__file__).with_name("vault_hand.ps1")
ROOT = Path(__file__).resolve().parent.parent
# Written first into the new folder. Cleaning touches nothing in a folder without it.
MARKER = "made-by-vault-hand"
# Every file this run makes in the folder. Cleaning removes these names.
MADE = ("practice.vhdx", "stop")
WSL_CONF = (
    "[boot]\nsystemd=true\n\n[automount]\nenabled=false\n\n"
    "[interop]\nenabled=false\nappendWindowsPath=false\n"
)
# Each process's mount table, every line behind the name of its mount namespace.
TABLES = (
    "for p in /proc/[0-9]*; do n=$(readlink $p/ns/mnt 2>/dev/null); "
    'while IFS= read -r line; do echo "$n|$line"; done 2>/dev/null <$p/mountinfo; '
    "done | sort -u"
)
# What runs in the administrator's window: the instance needs a moment to boot.
ELEVATED = "sleep 15; XDG_RUNTIME_DIR=/run/user/$(id -u) podman ps"
LETTERS = ("V", "W", "X", "Y", "T", "R")
STEPS = (
    "pipe", "other_account", "modules", "declare", "attach", "disk_number",
    "disk_not_read_only", "volume", "label_or_size", "letter", "wait",
)  # fmt: skip
# All the administrator's window may say. Anything else ends the test.
SAYABLE = {
    "attached": ("1",),
    "read_only": ("True", "False"),
    "letter": LETTERS,
    "ready": ("1",),
    "done": ("1",),
    "error": STEPS,
}
CLOSED = "closing the administrator's window by its X detaches the disk"
MOUNTED = (
    "ordinary window: mount works",
    "ordinary window: read-only in every mount table that shows it",
    "ordinary window: container reads the disk",
    "ordinary window: container cannot write",
    "ordinary window: every mount namespace shows the disk",
    "ordinary window: the command's mount namespace differs from that of process 1",
)
UNMOUNTED = (
    "ordinary window: unmount works",
    "ordinary window: no mount table names the disk afterwards",
)
LEFT_BEHIND = "ordinary window: the mount left behind can be unmounted"
PODMAN_ELEVATED = "Podman ran in an administrator's window"
ANSWERS = "ordinary window: a command answers after an administrator's window started WSL"


class StopError(Exception):
    """A fixed code. Nothing from Windows or WSL is printed, which could name a path."""


def say(name: str, good: bool | None) -> None:
    word = "not measured" if good is None else ("yes" if good else "no")
    print(f"{name} = {word}", flush=True)


def ask(step: str, text: str) -> str:
    """`step` names the question for the rehearsal; a person reads the text."""
    print(f"\n>> {text}", flush=True)
    return input(">> then press Enter (or type what is asked): ").strip().lower()


def is_elevated() -> bool:
    return bool(ctypes.windll.shell32.IsUserAnAdmin())


def decode(data: bytes) -> str:
    """wsl.exe prints its own messages in UTF-16, everything inside an instance in UTF-8."""
    if data[1:2] == b"\x00":
        return data.decode("utf-16-le", "replace").strip("\ufeff").strip()
    return data.decode("utf-8", "replace").strip()


def read_pipe(data: bytes) -> dict[str, str]:
    """The window's `key=value` lines. An unfinished last line is left out."""
    found: dict[str, str] = {}
    for line in data.split(b"\n")[:-1]:
        key, _, value = line.decode("utf-8", "replace").partition("=")
        if value not in SAYABLE.get(key, ()):
            raise StopError("pipe_said_something_else")
        found[key] = value
    return found


def mounted_at(table: str, place: str) -> list[tuple[str, str, str]]:
    """(namespace, device number, options of this mount) of each mount at `place`."""
    found = []
    for line in table.splitlines():
        space, _, rest = line.partition("|")
        field = rest.split(" ")
        if len(field) > 5 and field[4] == place:
            found.append((space, field[2], field[5]))
    return found


def holding(table: str, device: str) -> set[str]:
    """The namespaces whose table still names the device, at any path."""
    found = set()
    for line in table.splitlines():
        space, _, rest = line.partition("|")
        field = rest.split(" ")
        if len(field) > 2 and field[2] == device:
            found.add(space)
    return found


def namespaces(table: str) -> set[str]:
    return {line.partition("|")[0] for line in table.splitlines() if "|" in line}


def read_only(found: Sequence[tuple[str, str, str]]) -> bool:
    return len(found) > 0 and all("ro" in options.split(",") for _, _, options in found)


def container_argv(uid: str) -> list[str]:
    """The flags of runner.podman_argv that decide whether /data is readable and writable."""
    script = (
        "echo RAN; cat /data/invented.txt; if touch /data/wrote 2>/dev/null; then echo WROTE; fi"
    )
    return [
        *as_user(uid), "podman", "run", "--rm", "--network=none", "--read-only", "--cap-drop=ALL",
        "--security-opt=no-new-privileges", "--userns=keep-id:uid=65534,gid=65534",
        "--user=65534:65534", "--pull=never", f"--volume={MOUNT}/data:/data:ro",
        CONTAINER_IMAGE, "sh", "-c", script,
    ]  # fmt: skip


def inside(user: str, *command: str) -> list[str]:
    return ["wsl.exe", "--distribution", DISTRO, "--user", user, "--exec", *command]


def as_user(uid: str) -> list[str]:
    return inside(USER, "env", f"XDG_RUNTIME_DIR=/run/user/{uid}")


def unit_text(uid: str) -> str:
    return (
        "[Unit]\nDescription=shared parent of the vault mount\n"
        f"Before=user@{uid}.service\n\n[Service]\nType=oneshot\nRemainAfterExit=yes\n"
        f"ExecStartPre=/usr/bin/mkdir -p {MOUNT}\n"
        f"ExecStart=/usr/bin/mount --bind {PARENT} {PARENT}\n"
        f"ExecStart=/usr/bin/mount --make-shared {PARENT}\n\n"
        "[Install]\nWantedBy=multi-user.target\n"
    )


Runner = Callable[..., "tuple[int | None, str]"]


def run(argv: Sequence[str], timeout: int = 120, stdin: bytes | Path | None = None):
    """(exit code, output); the code is None if no answer came in time."""
    try:
        if isinstance(stdin, Path):
            with stdin.open("rb") as handle:
                done = subprocess.run(
                    argv, stdin=handle, capture_output=True, timeout=timeout, check=False
                )
        else:
            done = subprocess.run(
                argv, input=stdin or b"", capture_output=True, timeout=timeout, check=False
            )
    except subprocess.TimeoutExpired:
        return None, ""
    return done.returncode, decode(done.stdout or done.stderr)


def need(code_and_output: tuple[int | None, str], code: str) -> str:
    if code_and_output[0] != 0:
        raise StopError(code)
    return code_and_output[1]


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def check_file(path: Path, expected: str, code: str) -> None:
    if not path.is_file() or sha256(path) != expected:
        raise StopError(code)


def checkout_facts(runner: Runner) -> list[str]:
    """What the owner compares before the administrator prompt. Refuses a changed checkout."""
    git = ["git", "-C", str(ROOT)]
    code, changes = runner([*git, "status", "--porcelain"])
    if code != 0:
        raise StopError("git_does_not_answer")
    if changes:
        raise StopError("checkout_has_changes")
    commit = need(runner([*git, "rev-parse", "HEAD"]), "git_does_not_answer")
    return [
        f"commit = {commit}",
        f"SHA-256 of vault_hand.py = {sha256(Path(__file__))}",
        f"SHA-256 of vault_hand.ps1 = {sha256(HELPER)}",
    ]


def instance_exists(runner: Runner) -> bool:
    if runner(["wsl.exe", "--version"])[0] != 0:
        raise StopError("wsl_missing_install_it_yourself")
    code, said = runner(["wsl.exe", "--list", "--quiet"])
    if code is None:
        raise StopError("wsl_does_not_answer")
    return code == 0 and DISTRO.lower() in said.lower().split()


def refuse_existing(folder: Path, runner: Runner) -> None:
    if folder.exists():
        raise StopError("test_folder_exists_already_see_clean")
    if instance_exists(runner):
        raise StopError("test_instance_exists_already")


def opens_alone(path: Path) -> bool:
    """Whether the disk file can be opened for this caller only: then it is not attached."""
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.CreateFileW.restype = ctypes.c_void_p
    handle = kernel.CreateFileW(str(path), 0x80000000, 0, None, 3, 0, None)
    if handle is None or handle == ctypes.c_void_p(-1).value:
        return False
    kernel.CloseHandle(ctypes.c_void_p(handle))
    return True


def hold_for_reading(path: Path) -> int:
    """A handle that lets others read the file and nothing else, until this program ends. What
    was hashed is then what the administrator's window runs."""
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.CreateFileW.restype = ctypes.c_void_p
    handle = kernel.CreateFileW(str(path), 0x80000000, 1, None, 3, 0, None)
    if handle is None or handle == ctypes.c_void_p(-1).value:
        raise StopError("the_helper_script_is_open_for_writing_elsewhere")
    return handle


def wait_for(look: Callable[[], object], seconds: float) -> bool:
    end = time.monotonic() + seconds
    while True:
        if look():
            return True
        if time.monotonic() > end:
            return False
        time.sleep(0.5)


def system_folder() -> Path:
    """Asked of Windows, not of the environment."""
    buffer = ctypes.create_unicode_buffer(260)
    if not ctypes.WinDLL("kernel32").GetSystemDirectoryW(buffer, 260):
        raise StopError("no_system_folder")
    return Path(buffer.value)


class Pipe:
    """Where the administrator's window speaks. This end only reads."""

    def __init__(self) -> None:
        self.name = "airlock-hand-" + secrets.token_hex(16)
        self.data = bytearray()
        self.connected = threading.Event()
        kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel.CreateNamedPipeW.restype = ctypes.c_void_p
        # Inbound, the first of this name, no client from another computer.
        self.handle = kernel.CreateNamedPipeW(
            rf"\\.\pipe\{self.name}", 0x00080001, 0x8, 1, 0, 4096, 0, None
        )
        if self.handle is None or self.handle == ctypes.c_void_p(-1).value:
            raise StopError("no_pipe")
        self.reader = threading.Thread(target=self.read, args=(kernel,), daemon=True)
        self.reader.start()

    def read(self, kernel: ctypes.WinDLL) -> None:
        pointer = ctypes.c_void_p(self.handle)
        # False with 535 means the client was there already.
        if kernel.ConnectNamedPipe(pointer, None) or ctypes.get_last_error() == 535:
            self.connected.set()
        buffer = ctypes.create_string_buffer(4096)
        count = ctypes.c_uint32()
        while kernel.ReadFile(pointer, buffer, 4096, ctypes.byref(count), None) and count.value:
            self.connected.set()
            self.data += buffer.raw[: count.value]
        kernel.CloseHandle(pointer)

    def facts(self) -> dict[str, str]:
        return read_pipe(bytes(self.data))


class Window:
    """The administrator's window: one start of vault_hand.ps1. It is given no path."""

    def __init__(self) -> None:
        self.pipe = Pipe()
        argv = subprocess.list2cmdline(helper_argv(self.pipe.name))
        started = ctypes.windll.shell32.ShellExecuteW(
            None, "runas", str(powershell()), argv, None, 1
        )
        if started <= 32:
            raise StopError("administrator_prompt_refused")
        if not wait_for(self.pipe.connected.is_set, 60):
            raise StopError(
                "window_did_not_connect_look_at_the_administrator_window_it_shows_why_and_stays"
            )

    def wait(self, key: str, seconds: float = 120) -> str:
        wait_for(lambda: {key, "error"} & set(self.pipe.facts()), seconds)
        found = self.pipe.facts()
        if "error" in found:
            raise StopError("administrator_window_stopped_at_" + found["error"])
        if key not in found:
            raise StopError("administrator_window_is_silent")
        return found[key]


def helper_argv(pipe: str) -> list[str]:
    """What PowerShell is given: the script, who started it and where to speak. No path of ours."""
    system = system_folder()
    sid = need(run([str(system / "whoami.exe"), "/user", "/fo", "csv", "/nh"]), "no_account_id")
    return [
        "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(HELPER),
        "-Sid", sid.rsplit(",", 1)[-1].strip('"'), "-Launcher", str(os.getpid()),
        "-Pipe", pipe,
    ]  # fmt: skip


def powershell() -> Path:
    return system_folder() / "WindowsPowerShell" / "v1.0" / "powershell.exe"


def make_instance(folder: Path, image: Path) -> str:
    """The throwaway instance. Returns the uid of its user."""
    target = str(folder / "instance")
    need(
        run(["wsl.exe", "--import", DISTRO, target, str(image), "--version", "2"], timeout=900),
        "import_failed",
    )
    need(run(inside("root", "tee", "/etc/wsl.conf"), stdin=WSL_CONF.encode()), "setup_failed")
    need(run(["wsl.exe", "--terminate", DISTRO]), "setup_failed")
    useradd = ("/usr/sbin/useradd", "--create-home", "--user-group", "--shell", "/bin/sh", USER)
    need(run(inside("root", *useradd), timeout=300), "setup_failed")
    uid = need(run(inside(USER, "id", "-u")), "setup_failed")
    apt = f"apt-get update && apt-get install -y --no-install-recommends {PACKAGES}"
    ask(
        "podman",
        "The test instance needs Podman, which is a download from Ubuntu. Open a second ordinary "
        f'PowerShell window and run\n\n   wsl.exe -d {DISTRO} -u root -- sh -c "{apt}"\n\n'
        "and wait until it has finished",
    )
    need(run([*as_user(uid), "podman", "--version"]), "podman_not_installed")
    need(run(inside("root", "loginctl", "enable-linger", USER)), "linger_failed")
    unit = unit_text(uid).encode("ascii")
    need(run(inside("root", "tee", f"/etc/systemd/system/{UNIT}"), stdin=unit), "setup_failed")
    need(run(inside("root", "systemctl", "enable", UNIT)), "setup_failed")
    boot(uid)
    need(
        run([*as_user(uid), "podman", "import", "-", CONTAINER_IMAGE], timeout=900, stdin=image),
        "container_image_failed",
    )
    return uid


def boot(uid: str) -> None:
    """Start the instance afresh."""
    run(["wsl.exe", "--terminate", DISTRO])
    time.sleep(3)
    active = inside("root", "systemctl", "is-active", UNIT)
    ready = inside("root", "test", "-d", f"/run/user/{uid}")
    if not wait_for(lambda: run(active)[1] == "active" and run(ready)[0] == 0, 90):
        raise StopError("instance_did_not_start")


def look() -> str | None:
    """Every mount table, or None if the look itself failed."""
    code, table = run(inside("root", "sh", "-c", TABLES))
    return table if code == 0 and table else None


def mount_command(uid: str, letter: str) -> list[str]:
    options = f"ro,nosuid,nodev,noexec,uid={uid},gid={uid},umask=077"
    return inside("root", "mount", "-t", "drvfs", "-o", options, letter + ":", MOUNT)


def mount_round(uid: str, letter: str) -> str | None:
    """Mount as the holder would and judge it. Each answer is printed as soon as it is there.
    Returns the device number while mounted."""
    open_answers = list(MOUNTED)
    works, only_read, reads, writes_not, everywhere, differs = MOUNTED

    def answer(name: str, good: bool | None) -> None:
        open_answers.remove(name)
        say(name, good)

    device = None
    before = look()
    if before is not None and not mounted_at(before, MOUNT):
        code = run(mount_command(uid, letter))[0]
        table = look()
        if code is not None and table is not None:
            found = mounted_at(table, MOUNT)
            mounted = code == 0 and len(found) > 0
            answer(works, mounted)
            if mounted:
                device = found[0][1]
                answer(only_read, read_only(found))
                code, said = run(container_argv(uid), timeout=300)
                if code == 0 and "RAN" in said:
                    read = INVENTED in said
                    answer(reads, read)
                    answer(writes_not, "WROTE" not in said if read else None)
                table = look()
                if table is not None:
                    answer(everywhere, namespaces(table) <= holding(table, device))
                mine = run(inside("root", "readlink", "/proc/self/ns/mnt"))
                first = run(inside("root", "readlink", "/proc/1/ns/mnt"))
                if mine[0] == 0 and first[0] == 0:
                    answer(differs, mine[1] != first[1])
    for name in list(open_answers):
        answer(name, None)
    return device


def unmount() -> bool | None:
    code = run(inside("root", "umount", MOUNT))[0]
    return None if code is None else code == 0


def gone(device: str) -> bool | None:
    """Whether no mount table names the disk any more."""
    table = look()
    return None if table is None else not holding(table, device)


def closing(window: Window, disk: Path) -> None:
    """The counter-checks: attached right before, and the window ended without a word."""
    attached = not opens_alone(disk) and "error" not in window.pipe.facts()
    ask("close", "Now close the administrator's window with its X")
    ended = wait_for(lambda: not window.pipe.reader.is_alive(), 30)
    quiet = not {"done", "error"} & set(window.pipe.facts())
    good = wait_for(lambda: opens_alone(disk), 30) if attached and ended and quiet else None
    say(CLOSED, good)


def measure(folder: Path, uid: str) -> None:
    disk = folder / "practice.vhdx"
    ask("uac", "Windows will ask for administrator rights. Allow it, and leave the new window open")
    window = Window()
    window.wait("ready")
    say("the disk reports read-only", window.wait("read_only") == "True")
    say("the practice disk is attached, with the expected label and size", True)
    letter = window.wait("letter")

    boot(uid)
    if run([*as_user(uid), "podman", "ps", "--all"], timeout=300)[0] != 0:
        raise StopError("podman_does_not_run")
    device = mount_round(uid, letter)
    say(UNMOUNTED[0], unmount() if device else None)
    say(UNMOUNTED[1], gone(device) if device else None)

    # Mounted again, so that the closed window leaves a mount behind.
    before = look()
    found = []
    if before is not None and not mounted_at(before, MOUNT):
        run(mount_command(uid, letter))
        table = look()
        found = mounted_at(table, MOUNT) if table is not None else []
    closing(window, disk)
    cleared = None
    if found:
        worked, none_left = unmount(), gone(found[0][1])
        cleared = None if worked is None or none_left is None else worked and none_left
    say(LEFT_BEHIND, cleared)


def running() -> bool | None:
    code, said = run(["wsl.exe", "--list", "--running", "--quiet"])
    if code is None:
        return None
    return code == 0 and DISTRO.lower() in said.lower().split()


def elevated_round() -> None:
    """Last and optional: afterwards WSL needs one --shutdown."""
    started = f"wsl.exe -d {DISTRO} -u {USER} --exec sh -c '{ELEVATED}'; $LASTEXITCODE"
    answer = ask(
        "stop",
        "Optional last part (type skip to leave it out). It shows what happens when an "
        "administrator's window has started WSL. It ends everything that runs in EVERY WSL "
        "distribution, so save that first. Then run in an ordinary window\n\n   wsl.exe "
        "--shutdown",
    )
    if answer == "skip" or running() is not False:
        say(PODMAN_ELEVATED, None)
        say(ANSWERS, None)
        return
    number = ask(
        "admin",
        "Open a second PowerShell window as administrator and run\n\n   "
        f"{started}\n\nType here the last number it prints",
    )
    ran = number == "0"
    say(PODMAN_ELEVATED, True if ran else None)
    good = None
    if ran and running():
        code, said = run(inside("root", "true"), timeout=30)
        if code == 0:
            good = True
        elif code is None or "WSAETIMEDOUT" in said:
            good = False
    say(ANSWERS, good)
    print("\nRun wsl.exe --shutdown once more when the test has ended.", flush=True)


def clean(folder: Path, runner: Runner = run) -> bool:
    """Remove what a run made. True if nothing of it is left."""
    if not folder.exists():
        return True
    if not (folder / MARKER).exists():
        return False
    (folder / "stop").write_text("stop", encoding="ascii")  # the window lets the disk go
    disk = folder / "practice.vhdx"
    if disk.exists() and not wait_for(lambda: opens_alone(disk), 20):
        return False
    # The instance is this test's only if its disk lies in the test folder.
    if (folder / "instance" / "ext4.vhdx").exists():
        runner(["wsl.exe", "--unregister", DISTRO], timeout=300)
    for name in MADE:
        with contextlib.suppress(OSError):
            (folder / name).unlink(missing_ok=True)
    with contextlib.suppress(OSError):
        (folder / "instance").rmdir()  # only if empty
    # The marker goes last, and stays while anything else does, so that --clean can come again.
    if [path.name for path in folder.glob("*")] == [MARKER]:
        with contextlib.suppress(OSError):
            (folder / MARKER).unlink()
            folder.rmdir()
    return not folder.exists()


PLAN = """THE VAULT HAND TEST. This is the plan only. Nothing was changed.

BEFORE YOU START
 1. Detach (eject) every disk file that holds real data, and keep it detached for the whole test.
 2. Quit all agent programs (Claude, Codex, Copilot, Cursor and others).
 3. Use an ordinary PowerShell window, not one "as administrator".
 4. Use exactly the commit the reviewer names, with nothing changed in the folder.
 5. Save your work in every WSL window you have.

WHAT IT MAKES, and removes again at the end
 A folder {folder} in your user folder. In it a small WSL system named {distro}, and a copy
 of the practice disk, which holds only invented files. No password, no encryption.

YOU DOWNLOAD TWO FILES
 The Ubuntu image: {image}
   its SHA-256 is {image_sha}
 The practice disk: the artifact "practice-disk" of the run {disk_run}
   unzip it; the file inside has the SHA-256 {disk_sha}

WHAT YOU WILL SEE
 A commit number and two long numbers: compare them with the ones the reviewer gave you.
 A request to install Podman into the test system with one command, in a second window.
 ONE question of Windows for administrator rights, then a second window. Leave it open until
 you are asked to close it with its X.
 An optional last part: you stop WSL, and open an administrator's PowerShell yourself (a second
 question of Windows). It needs one more "wsl.exe --shutdown" afterwards.
 It takes about half an hour.

WHAT TO SEND BACK
 Every line with " = " in it. They hold no file names and no user names.

IF IT BREAKS OFF
 1. Close the administrator's window, if one is open.
 2. Run the same command with --clean instead of --apply.
 3. If that says not everything is removed:
      wsl.exe --unregister {distro}
      restart the computer
      delete the folder {folder} in your user folder
"""


def plan() -> str:
    return PLAN.format(
        folder=FOLDER,
        distro=DISTRO,
        image=IMAGE_URL,
        image_sha=IMAGE_SHA256,
        disk_run=DISK_RUN or "(not set yet)",
        disk_sha=DISK_SHA256 or "(not set yet)",
    )


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description="vault hand test")
    parser.add_argument("--apply", action="store_true")
    parser.add_argument("--clean", action="store_true")
    parser.add_argument("--image", type=Path)
    parser.add_argument("--disk", type=Path)
    options = parser.parse_args(argv)
    if not (options.apply or options.clean):
        print(plan())
        return 0
    folder = Path.home() / FOLDER
    try:
        if sys.platform != "win32":
            raise StopError("windows_only")
        if is_elevated():
            raise StopError("start_from_an_ordinary_window")
        if options.clean:
            say("everything the test made is removed", clean(folder))
            return 0
        if options.image is None or options.disk is None:
            raise StopError("image_and_disk_arguments_missing")
        if not DISK_SHA256:
            raise StopError("practice_disk_hash_not_set")
        check_file(options.image, IMAGE_SHA256, "image_is_not_the_pinned_one")
        check_file(options.disk, DISK_SHA256, "disk_is_not_the_practice_disk")
        hold_for_reading(HELPER)
        facts = checkout_facts(run)
        refuse_existing(folder, run)
        print("\n".join(facts))
        ask("compare", "Compare these three with the values the reviewer gave you. Ctrl-C if not")
    except (StopError, KeyboardInterrupt) as stop:
        print(f"stopped = {stop or 'interrupted'}")
        return 1
    except Exception as error:  # its message could name a path
        print(f"stopped = unexpected_{type(error).__name__}")
        return 1
    code = 0
    try:
        folder.mkdir()
        (folder / MARKER).write_text(MARKER, encoding="ascii")
        disk = folder / "practice.vhdx"
        shutil.copyfile(options.disk, disk)
        check_file(disk, DISK_SHA256, "copy_of_the_disk_differs")
        uid = make_instance(folder, options.image.resolve())
        measure(folder, uid)
        # Everything else is measured; the disk copy is not needed any more.
        (folder / "stop").write_text("stop", encoding="ascii")
        with contextlib.suppress(OSError):
            disk.unlink()
        elevated_round()
    except KeyboardInterrupt:
        print("stopped = interrupted")
        code = 1
    except StopError as stop:
        print(f"stopped = {stop}")
        code = 1
    except Exception as error:  # its message could name a path
        print(f"stopped = unexpected_{type(error).__name__}")
        code = 1
    finally:
        try:
            removed = clean(folder)
        except Exception:
            removed = False
        say("everything the test made is removed", removed)
        if not removed:
            print("See IF IT BREAKS OFF in the plan.")
    return code


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
