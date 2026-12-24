"""A measurement by hand for the vault on Windows, run by the owner on their own computer.

The probes on GitHub's machine could not measure an ordinary window of an account under User
Account Control. This does, with a practice disk of invented files and a WSL instance of its own,
both made here and removed here. It touches no other disk, instance or setting and lists no
folder. The kit is not used and need not be installed.

Start it from an ordinary window, never from an administrator's:

    uv run --no-project python .github/vault_hand.py                      (shows the plan only)
    uv run --no-project python .github/vault_hand.py --apply --image FILE
    uv run --no-project python .github/vault_hand.py --clean              (after a broken run)

It prints questions for you, and results as `name = yes`, `no` or `not measured`.

Not shown by it: the kit's own helper, holder and password prompt, the real runner instance and
its settings, the kit's full container command, log-off, sleep and restart.
"""

from __future__ import annotations

import argparse
import contextlib
import ctypes
import hashlib
import os
import secrets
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
CONTAINER_IMAGE = "localhost/airlock-hand"
PACKAGES = "podman uidmap dbus-user-session"  # what the kit installs, as far as a container needs
PARENT = "/srv/airlock-vault"
MOUNT = PARENT + "/disk"
UNIT = "airlock-vault.service"
INVENTED = "invented data of the airlock hand test"  # vault_hand.ps1 writes the same line
HELPER = Path(__file__).with_name("vault_hand.ps1")
# Written first into the new folder. Cleaning touches nothing in a folder without it.
MARKER = "made-by-vault-hand"
# Every file this run or the elevated window makes in the folder. Cleaning removes these names.
MADE = ("vault.vhdx", "request", "stop")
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


class StopError(Exception):
    """A fixed code. Nothing from Windows or WSL is printed, which could name a path."""


def say(name: str, good: bool | None) -> None:
    word = "not measured" if good is None else ("yes" if good else "no")
    print(f"{name} = {word}", flush=True)


def ask(text: str) -> str:
    print(f"\n>> {text}", flush=True)
    return input(">> then press Enter (or type skip): ").strip().lower()


def decode(data: bytes) -> str:
    """wsl.exe prints its own messages in UTF-16, everything inside an instance in UTF-8."""
    if data[1:2] == b"\x00":
        return data.decode("utf-16-le", "replace").strip("\ufeff").strip()
    return data.decode("utf-8", "replace").strip()


def read_log(text: str) -> dict[str, str]:
    """The helper's `key=value` lines; an unfinished last line is left out."""
    found: dict[str, str] = {}
    for line in text.split("\n")[:-1]:
        key, separator, value = line.partition("=")
        if separator:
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


def read_only(found: Sequence[tuple[str, str, str]]) -> bool:
    return len(found) > 0 and all("ro" in options.split(",") for _, _, options in found)


def container_argv(uid: str) -> list[str]:
    """The flags of runner.podman_argv that decide whether /data is readable and writable."""
    script = 'cat /data/invented.txt; if touch /data/wrote 2>/dev/null; then echo "WROTE"; fi'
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


def instance_exists(runner: Runner) -> bool:
    if runner(["wsl.exe", "--status"])[0] != 0:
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


def wait_for(look: Callable[[], object], seconds: float) -> bool:
    end = time.monotonic() + seconds
    while True:
        if look():
            return True
        if time.monotonic() > end:
            return False
        time.sleep(1)


class Pipe:
    """What an elevated window says, as `key=value` lines. It only reads."""

    def __init__(self) -> None:
        self.name = "airlock-hand-" + secrets.token_hex(16)
        self.data = bytearray()
        kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel.CreateNamedPipeW.restype = ctypes.c_void_p
        # Inbound, the first of this name, no client from another computer.
        handle = kernel.CreateNamedPipeW(
            rf"\\.\pipe\{self.name}", 0x00080001, 0x8, 1, 0, 4096, 0, None
        )
        if handle is None or handle == ctypes.c_void_p(-1).value:
            raise StopError("no_pipe")
        self.reader = threading.Thread(target=self.read, args=(kernel, handle), daemon=True)
        self.reader.start()

    def read(self, kernel: ctypes.WinDLL, handle: int) -> None:
        pointer = ctypes.c_void_p(handle)
        kernel.ConnectNamedPipe(pointer, None)  # also fine if the client is there already
        buffer = ctypes.create_string_buffer(4096)
        count = ctypes.c_uint32()
        while kernel.ReadFile(pointer, buffer, 4096, ctypes.byref(count), None) and count.value:
            self.data += buffer.raw[: count.value]
        kernel.CloseHandle(pointer)

    def facts(self) -> dict[str, str]:
        return read_log(bytes(self.data).decode("utf-8", "replace"))


class Window:
    """The elevated window: one start of vault_hand.ps1. It is given a mode, never a path."""

    def __init__(self, folder: Path, mode: str) -> None:
        self.folder = folder
        self.pipe = Pipe()
        sid = need(run(["whoami.exe", "/user", "/fo", "csv", "/nh"]), "no_account_id")
        argv = [
            "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(HELPER), "-Mode", mode,
            "-Sid", sid.rsplit(",", 1)[-1].strip('"'), "-Launcher", str(os.getpid()),
            "-Pipe", self.pipe.name,
        ]  # fmt: skip
        shell = Path(os.environ["SYSTEMROOT"]) / "System32/WindowsPowerShell/v1.0/powershell.exe"
        started = ctypes.windll.shell32.ShellExecuteW(
            None, "runas", str(shell), subprocess.list2cmdline(argv), None, 1
        )
        if started <= 32:
            raise StopError("administrator_prompt_refused")

    def facts(self) -> dict[str, str]:
        return self.pipe.facts()

    def wait(self, key: str, seconds: float = 420) -> str:
        wait_for(lambda: {key, "error"} & set(self.facts()), seconds)
        found = self.facts()
        if key not in found:
            raise StopError("elevated_window_" + found.get("error", "silent"))
        return found[key]

    def request(self, name: str) -> None:
        (self.folder / name).write_text(name, encoding="ascii")


def check_image(image: Path) -> None:
    if not image.is_file() or sha256(image) != IMAGE_SHA256:
        raise StopError("image_missing_or_not_the_pinned_one")


def make_instance(folder: Path, image: Path) -> str:
    """The throwaway instance. Returns the uid of its user."""
    target = str(folder / "instance")
    need(
        run(["wsl.exe", "--import", DISTRO, target, str(image), "--version", "2"], timeout=900),
        "import_failed",
    )
    need(run(inside("root", "tee", "/etc/wsl.conf"), stdin=WSL_CONF.encode()), "setup_failed")
    need(run(["wsl.exe", "--terminate", DISTRO]), "setup_failed")
    useradd = ("useradd", "--create-home", "--user-group", "--shell", "/bin/sh", USER)
    need(run(inside("root", *useradd), timeout=300), "setup_failed")
    uid = need(run(inside(USER, "id", "-u")), "setup_failed")
    apt = f"apt-get update && apt-get install -y --no-install-recommends {PACKAGES}"
    ask(
        "The test instance needs Podman, which is a download from Ubuntu. In a second ordinary "
        f'window run\n\n   wsl.exe -d {DISTRO} -u root -- sh -c "{apt}"\n\nand wait for it'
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
    """Start the instance afresh, so that Podman has not run in it."""
    run(["wsl.exe", "--terminate", DISTRO])
    time.sleep(3)
    active = inside("root", "systemctl", "is-active", UNIT)
    ready = inside("root", "test", "-d", f"/run/user/{uid}")
    if not wait_for(lambda: run(active)[1] == "active" and run(ready)[0] == 0, 90):
        raise StopError("instance_did_not_start")


def round_of(name: str, uid: str, letter: str, keep: bool = False) -> str | None:
    """Mount as the holder would, look at the tables, read in a container, unmount and prove it."""
    options = f"ro,nosuid,nodev,noexec,uid={uid},gid={uid},umask=077"
    mount = inside("root", "mount", "-t", "drvfs", "-o", options, letter + ":", MOUNT)
    code = run(mount)[0]
    found = mounted_at(run(inside("root", "sh", "-c", TABLES))[1], MOUNT)
    worked = code == 0 and len(found) > 0
    say(f"{name}: ordinary caller's mount works", worked)
    if not worked:
        return None
    say(f"{name}: read-only in every mount table that shows it", read_only(found))
    code, said = run(container_argv(uid), timeout=300)
    say(f"{name}: container reads the disk", code == 0 and INVENTED in said)
    say(f"{name}: container cannot write", code == 0 and "WROTE" not in said)
    table = run(inside("root", "sh", "-c", TABLES))[1]
    device = found[0][1]
    seen = holding(table, device)
    namespace = ("readlink", "/proc/self/ns/mnt")
    for label, argv in (
        ("the mounting command", inside("root", *namespace)),
        ("the instance's first process", inside("root", "readlink", "/proc/1/ns/mnt")),
        ("Podman", [*as_user(uid), "podman", "unshare", *namespace]),
    ):
        code, space = run(argv)
        say(f"{name}: shown in the table of {label}", space in seen if code == 0 else None)
    if not keep:
        unmount(name, device)
    return device


def unmount(name: str, device: str) -> None:
    code = run(inside("root", "umount", MOUNT))[0]
    look, table = run(inside("root", "sh", "-c", TABLES))
    proof = not holding(table, device) if look == 0 else None
    say(f"{name}: unmount works", code == 0)
    say(f"{name}: no mount table names the disk afterwards", proof)


def shutdown_by_owner() -> bool:
    answer = ask(
        "Next WSL's virtual machine must be stopped. It ends everything that runs in EVERY WSL "
        "distribution, so save that first. Then run in an ordinary window\n\n   wsl.exe "
        "--shutdown"
    )
    return answer != "skip"


def measure(folder: Path, uid: str) -> None:
    disk = folder / "vault.vhdx"
    fresh = shutdown_by_owner()
    say("WSL was started afresh by an ordinary window", fresh or None)
    boot(uid)
    ask("Windows will ask for administrator rights. Allow it, and leave the new window open")
    window = Window(folder, "run")
    letter = window.wait("letter")
    window.wait("ready")
    say("elevated window: disk made, attached read-only and unlocked", True)

    round_of("Podman not yet run", uid, letter)
    boot(uid)
    run([*as_user(uid), "podman", "ps", "--all"], timeout=300)
    round_of("Podman ran before", uid, letter)

    if shutdown_by_owner():
        window.request("request")
        window.wait("started")
        answers = run(inside("root", "true"), timeout=30)[0] == 0
        say("after an administrator's window started WSL: ordinary command answers", answers)
        if answers:
            round_of("WSL started elevated", uid, letter)
    else:
        say("after an administrator's window started WSL: ordinary command answers", None)

    device = None
    if run(inside("root", "true"), timeout=30)[0] == 0:
        device = round_of("before closing the window", uid, letter, keep=True)
    ask("Now close the administrator's window with its X")
    gone = wait_for(lambda: opens_alone(disk), 30)
    say("closing the window by its X detaches the disk", gone and "done" not in window.facts())
    if device is None:
        say("the mount left behind can be unmounted", None)
    else:
        unmount("after the window was closed", device)
    if gone:
        ask("A second administrator prompt follows, to see whether the disk is locked")
        check = Window(folder, "check")
        say("the disk is locked when attached again", check.wait("locked") == "Locked")
        check.wait("done", 60)
    else:
        say("the disk is locked when attached again", None)


def clean(folder: Path, runner: Runner = run) -> bool:
    """Remove what a run made. True if nothing of it is left."""
    if not folder.exists():
        return True
    if not (folder / MARKER).exists():
        return False
    (folder / "stop").write_text("stop", encoding="ascii")
    disk = folder / "vault.vhdx"
    if disk.exists() and not wait_for(lambda: opens_alone(disk), 30):
        ask("The practice disk is still attached. Allow the administrator prompt that follows")
        Window(folder, "clean").wait("done", 120)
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


PLAN = f"""This would, with --apply:
  make a new folder {FOLDER} in your user folder, and in it
  a WSL instance {DISTRO} from the Ubuntu image you downloaded (--image), and
  a practice disk (BitLocker, invented files, a password made for the test and never shown).
It asks you to install Podman into that instance (a download), to run wsl.exe --shutdown twice
(which ends what runs in every distribution), to allow two administrator prompts and to close
one window. At the end it removes the folder, the instance and the disk. About 30 minutes.

The image is {IMAGE_URL}
SHA-256 {IMAGE_SHA256}
Nothing was changed."""


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description="vault hand test")
    parser.add_argument("--apply", action="store_true")
    parser.add_argument("--clean", action="store_true")
    parser.add_argument("--image", type=Path)
    options = parser.parse_args(argv)
    if not (options.apply or options.clean):
        print(PLAN)
        return 0
    folder = Path.home() / FOLDER
    try:
        if sys.platform != "win32":
            raise StopError("windows_only")
        if ctypes.windll.shell32.IsUserAnAdmin():
            raise StopError("start_from_an_ordinary_window")
        if options.clean:
            say("everything the test made is removed", clean(folder))
            return 0
        if options.image is None:
            raise StopError("image_argument_missing")
        check_image(options.image)
        refuse_existing(folder, run)
    except StopError as stop:
        print(f"stopped = {stop}")
        return 1
    except Exception as error:  # its message could name a path
        print(f"stopped = unexpected_{type(error).__name__}")
        return 1
    code = 0
    try:
        folder.mkdir()
        (folder / MARKER).write_text(MARKER, encoding="ascii")
        uid = make_instance(folder, options.image.resolve())
        measure(folder, uid)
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
            print("Run the script again with --clean. If WSL does not answer, --shutdown first.")
    return code


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
