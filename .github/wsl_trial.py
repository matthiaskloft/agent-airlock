"""Trial on a disposable GitHub Windows machine: can it run WSL 2, and how does wsl.exe behave?

Run only by the `wsl-trial` workflow (never on a person's machine). It imports one small pinned
image, runs commands through the kit's own `RealHost` (argument lists, no shell on Windows) and
prints what it sees. It answers the questions the kit's docs list as untested:

- does `--exec` pass arguments unchanged (and does `--` hand them to a shell)?
- what exit code does wsl.exe give when the command after `--exec` cannot start?
- does `wsl.exe --import` create a missing target folder?
- is /proc/sys/fs/binfmt_misc visible with interop off, and what does it hold?

Usage: python .github/wsl_trial.py <image.tar.gz> <folder that does not exist yet>
"""

from __future__ import annotations

import sys
from pathlib import Path

from agent_airlock.hosts.command import RealHost
from agent_airlock.hosts.windows import _decode_wsl
from agent_airlock.hosts.windows_install import parse_wsl_version

NAME = "airlock-trial"
HOST = RealHost()


def show(label: str, argv: list[str], stdin: bytes | None = None, timeout: int = 120) -> int:
    done = HOST.run(argv, stdin=stdin, timeout=timeout)
    out = done.stdout.decode("utf-8", "replace")
    if argv[0] == "wsl.exe" and argv[1].startswith("--") and argv[1] != "--exec":
        out = _decode_wsl(done.stdout) or out  # wsl.exe's own messages are UTF-16
    print(f"== {label}")
    print(f"   argv: {argv}")
    print(f"   exit: {done.returncode}")
    for line in out.splitlines()[:40]:
        print(f"   out | {line}")
    err = done.stderr.decode("utf-8", "replace")
    for line in err.splitlines()[:10]:
        print(f"   err | {line}")
    return done.returncode


def inside(user: str, *command: str) -> list[str]:
    return ["wsl.exe", "-d", NAME, "-u", user, "--exec", *command]


def main() -> int:
    image, folder = sys.argv[1], sys.argv[2]
    version = HOST.run(["wsl.exe", "--version"])
    print(
        f"== wsl --version: exit {version.returncode}, parsed {parse_wsl_version(version.stdout)}"
    )
    show("wsl --status", ["wsl.exe", "--status"])
    # Learned on the first run (WSL 3.0.5): with the parent folder missing, --import fails with
    # Wsl/ERROR_PATH_NOT_FOUND and exit 4294967295. Try three cases in turn and say which works.
    target = Path(folder)
    importing = ["wsl.exe", "--import", NAME, folder, image, "--version", "2"]
    code = 1
    for case, prepare in (
        ("parent and target missing", lambda: None),
        ("parent exists, target missing", lambda: target.parent.mkdir(parents=True)),
        ("target exists and is empty", lambda: target.mkdir()),
    ):
        prepare()
        code = show(f"import, {case}", importing, timeout=600)
        print(f"RESULT: import with {case}: exit {code}, target exists after: {target.exists()}")
        if code == 0:
            break
    if code != 0:
        print("RESULT: import failed in every case; WSL 2 is not usable here")
        return 1
    show("list verbose", ["wsl.exe", "--list", "--verbose"])

    show("exec echo", inside("root", "/bin/echo", "exec-works"))
    show("exec exit 7", inside("root", "/bin/sh", "-c", "exit 7"))
    show("exec missing program", inside("root", "/no/such/program"))
    show("exec missing program by name", inside("root", "no-such-program-xyz"))

    args = ["a b", "$HOME", '"quoted"', "back\\slash", "tab\there", "semi;colon", "*", "%PATH%"]
    code = show("exec printf round trip", inside("root", "/usr/bin/printf", "%s\\n", *args))
    done = HOST.run(inside("root", "/usr/bin/printf", "%s\\n", *args))
    lines = done.stdout.decode("utf-8", "replace").splitlines()
    print(f"RESULT: --exec arguments unchanged: {lines == args} (got {lines})")
    dash = HOST.run(["wsl.exe", "-d", NAME, "-u", "root", "--", "/usr/bin/printf", "%s\\n", *args])
    dash_lines = dash.stdout.decode("utf-8", "replace").splitlines()
    print(f"RESULT: -- arguments unchanged: {dash_lines == args} (got {dash_lines})")

    conf = (
        b"[automount]\nenabled = false\nmountFsTab = false\n\n"
        b"[interop]\nenabled = false\nappendWindowsPath = false\n"
    )
    show(
        "write wsl.conf through stdin", inside("root", "/usr/bin/tee", "/etc/wsl.conf"), stdin=conf
    )
    show("terminate", ["wsl.exe", "--terminate", NAME])
    show("ls /mnt", inside("root", "/bin/ls", "-A", "/mnt"))
    show("cat /proc/mounts", inside("root", "/bin/cat", "/proc/mounts"))
    show("ls binfmt_misc", inside("root", "/bin/ls", "-A", "/proc/sys/fs/binfmt_misc"))
    show("binfmt status", inside("root", "/bin/cat", "/proc/sys/fs/binfmt_misc/status"))
    show("binfmt WSLInterop", inside("root", "/bin/cat", "/proc/sys/fs/binfmt_misc/WSLInterop"))
    show("cmd.exe by name, interop off", inside("root", "cmd.exe", "/c", "exit", "0"))
    # The decisive question: with interop off in wsl.conf, can a Windows program still start?
    # Copy whoami.exe in through stdin (no drive is mounted), make it executable and run it.
    exe = Path(r"C:\Windows\System32\whoami.exe").read_bytes()
    show("copy whoami.exe in", inside("root", "/bin/dd", "of=/tmp/w.exe", "status=none"), stdin=exe)
    show("chmod whoami.exe", inside("root", "/bin/chmod", "0755", "/tmp/w.exe"))
    done = HOST.run(inside("root", "/tmp/w.exe"))
    print(f"== run whoami.exe, interop off: exit {done.returncode}")
    print(f"   out | {done.stdout[:200]!r}")
    print(f"   err | {done.stderr[:300]!r}")
    started = done.returncode == 0 and b"\\" in done.stdout
    print(f"RESULT: a Windows program starts with interop off: {started}")
    show("missing command as non-root (no such user)", inside("nobody", "/no/such/program"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
