"""CI only: runs vault_hand.py once, whole, on GitHub's disposable machine, so that an owner's
computer is not its first run. It imports the script and changes nothing in it but what needs a
person: it replaces the refusal of an administrator's window, answers the questions and kills the
administrator's window where a person would use its X.

The machine is elevated, so no answer about an ordinary window means anything here: each is
printed as `not measured`. Lines starting with `debug` are the commands and what they gave.

Usage: vault_hand_rehearsal.py <ubuntu image> <practice disk>
"""

from __future__ import annotations

import contextlib
import ctypes
import faulthandler
import importlib.util
import os
import shutil
import signal
import subprocess
import sys
import threading
from collections.abc import Callable, Sequence
from pathlib import Path

KILLED = "killing the administrator's window detaches the disk"
# Facts that may be either way: a `no` is not a failure of the script.
FACTS = (
    "ordinary window: every mount namespace shows the disk",
    "ordinary window: the command's mount namespace differs from that of process 1",
    "ordinary window: the mount left behind can be unmounted",
)


class Watchdog:
    """A time limit for the step that is running, so that a hang ends the run at once and says
    where. The next step replaces it."""

    def __init__(self, stop: Callable[[], object] = lambda: os._exit(3)) -> None:
        self.stop = stop
        self.timer: threading.Timer | None = None

    def step(self, name: str, seconds: float) -> None:
        self.done()
        self.timer = threading.Timer(seconds, self.fire, (name, seconds))
        self.timer.daemon = True
        self.timer.start()

    def done(self) -> None:
        if self.timer is not None:
            self.timer.cancel()

    def fire(self, name: str, seconds: float) -> None:
        print(f"stopped = no end of the step '{name}' after {seconds} s", flush=True)
        with contextlib.suppress(Exception):  # where each thread stands
            faulthandler.dump_traceback(file=sys.__stdout__)
        self.stop()


def limit_for(vh, argv: Sequence[str]) -> tuple[str, int]:
    """The name of a command's step and the seconds it may take: a minute, more for the few
    that have been seen to take longer."""
    words = list(argv)
    if "--import" in words:
        return "import the instance", 240
    if any("apt-get" in word for word in words):
        return "install Podman", 300
    if "podman" in words and "import" in words:
        return "import the container image", 240
    if "podman" in words and "run" in words:
        return "run the container", 240
    if vh.ELEVATED in words:
        return "Podman in the administrator's place", 90
    return "command " + " ".join(words[-3:])[:80], 60


def load():
    path = Path(__file__).with_name("vault_hand.py")
    spec = importlib.util.spec_from_file_location("vault_hand", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules["vault_hand"] = module
    spec.loader.exec_module(module)
    return module


def printed(vh, name: str, good: bool | None) -> tuple[str, bool | None]:
    """The line as the rehearsal may show it."""
    if name == vh.CLOSED:
        return KILLED, good
    return name, None if name.startswith("ordinary window") else good


def failures(raw: dict[str, bool | None]) -> list[str]:
    return [
        name for name, good in raw.items() if good is None or (good is False and name not in FACTS)
    ]


def pipe_that_knows_its_client(vh):
    """vh.Pipe, which also notes the process at its other end. It asks before it starts to read:
    on this handle a question waits behind a pending read, which would hang the rehearsal."""

    class Pipe(vh.Pipe):
        client = 0

        def read(self, kernel) -> None:
            handle = ctypes.c_void_p(self.handle)
            kernel.ConnectNamedPipe(handle, None)  # the reader below finds it connected
            client = ctypes.c_uint32()
            if kernel.GetNamedPipeClientProcessId(handle, ctypes.byref(client)):
                self.client = client.value
            super().read(kernel)

    return Pipe


def normal_end(vh, disk: Path) -> bool:
    """The way the owner's run does not reach when its window is closed by the X: the stop
    file, after which the window takes its letter away and closes its handle."""
    folder = Path.home() / vh.FOLDER
    folder.mkdir()
    try:
        copy = folder / "practice.vhdx"
        shutil.copyfile(disk, copy)
        window = vh.Window()
        window.wait("ready")
        attached = not vh.opens_alone(copy)
        (folder / "stop").write_text("stop", encoding="ascii")
        window.wait("done", 60)
        return attached and vh.wait_for(lambda: vh.opens_alone(copy), 30)
    finally:
        shutil.rmtree(folder, ignore_errors=True)


def rehearse(vh, image: Path, disk: Path) -> int:
    raw: dict[str, bool | None] = {}
    windows: list[object] = []
    watch = Watchdog()
    real_say, real_run, real_window, real_clean = vh.say, vh.run, vh.Window, vh.clean

    def say(name: str, good: bool | None) -> None:
        raw[name] = good
        real_say(*printed(vh, name, good))
        watch.step(f"after the answer '{name}'", 90)

    def run(argv: Sequence[str], timeout: int = 120, stdin=None):
        label, limit = limit_for(vh, argv)
        watch.step(label, limit + 30)  # the command's own limit acts first
        code, said = real_run(argv, min(timeout, limit), stdin)
        if "sh" not in argv or vh.TABLES not in argv:
            print(f"debug {list(argv)[:8]} exit {code} {said[:300]!r}", flush=True)
        watch.step(f"after {label}", 90)
        return code, said

    def clean(folder: Path, runner=None) -> bool:
        return real_clean(folder, run)

    def why() -> None:
        """The window's console cannot be read here, so the script is started again with its
        output captured, to show the reason it gives."""
        watch.step("start the window's script again to see why", 90)
        pipe = vh.Pipe()
        argv = [str(vh.powershell()), *vh.helper_argv(pipe.name)]
        try:
            done = subprocess.run(
                argv, stdin=subprocess.DEVNULL, capture_output=True, timeout=60, check=False
            )
            said = vh.decode(done.stdout) + " | " + vh.decode(done.stderr)
        except subprocess.TimeoutExpired as late:
            said = "still running after 60 s " + vh.decode(late.stdout or b"")
        print(f"debug window again {said[:1500]!r} pipe {bytes(pipe.data)!r}", flush=True)

    class Window(real_window):
        def __init__(self) -> None:
            watch.step("start the administrator's window", 90)
            try:
                super().__init__()
            except vh.StopError:
                why()
                raise
            windows.append(self)

        def wait(self, key: str, seconds: float = 120) -> str:
            watch.step(f"wait for the window to say '{key}'", 75)
            try:
                return super().wait(key, min(seconds, 60))
            except vh.StopError:
                why()
                raise

    def ask(step: str, text: str) -> str:
        print(f"\n>> [{step}] {text}", flush=True)
        watch.step(f"question '{step}'", 90)
        if step == "podman":
            apt = f"apt-get update && apt-get install -y --no-install-recommends {vh.PACKAGES}"
            run(["wsl.exe", "-d", vh.DISTRO, "-u", "root", "--", "sh", "-c", apt], 900)
        elif step == "close":
            client = windows[-1].pipe.client
            if not client:  # 0 would not be the window
                raise OSError("no process at the pipe")
            print(f"killing the window's process {client} instead of the X", flush=True)
            os.kill(client, signal.SIGTERM)
        elif step == "stop":
            run(["wsl.exe", "--shutdown"])
        elif step == "admin":
            return str(run(vh.inside(vh.USER, "sh", "-c", vh.ELEVATED), 300)[0])
        return ""

    vh.say, vh.run, vh.Window, vh.ask, vh.clean = say, run, Window, ask, clean
    vh.Pipe = pipe_that_knows_its_client(vh)
    vh.is_elevated = lambda: False
    vh.DISK_SHA256 = vh.sha256(disk)
    print(vh.plan())
    code = vh.main(["--apply", "--image", str(image), "--disk", str(disk)])
    # A second look: the cleaning left nothing, and saying so again does no harm.
    code = code or vh.main(["--clean"])
    try:
        say("the window ends by itself and lets the disk go", normal_end(vh, disk))
    except Exception as stop:  # a rehearsal shows whatever it was
        print(f"stopped = {stop!r}", flush=True)
        code = 1
    watch.done()
    wrong = failures(raw)
    print(
        f"== the script ended with {code}; {len(raw)} lines; own steps that did not work: {wrong}"
    )
    return 1 if code or wrong or len(raw) < 16 else 0


def main(argv: list[str]) -> int:
    if os.environ.get("GITHUB_ACTIONS") != "true":
        print("only on GitHub's disposable machine")
        return 2
    subprocess.run(["wsl.exe", "--version"], check=False)
    return rehearse(load(), Path(argv[0]), Path(argv[1]))


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
