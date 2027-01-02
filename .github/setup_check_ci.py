"""Run `airlock_setup.py --check` on GitHub's disposable Windows machine and judge the answer.

The program is copied into an empty folder and started there, as a person would. It must end with
a result for every line and leave the machine as it was. What this cannot show: Windows 11 (the
placeholder wsl.exe, "Administrator protection"), an account that is asked by Windows before it
uses administrator's rights, another language, a proxy.
"""

import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
LINE = re.compile(r"\[(ok|missing|not supported|could not be checked|please close)\] ([^:]+): ")


def command(*argv: str) -> tuple[int, bytes]:
    done = subprocess.run(argv, capture_output=True, timeout=120, check=False)
    return done.returncode, done.stdout


def wsl() -> Path:
    return Path(os.environ["PROGRAMFILES"]) / "WSL" / "wsl.exe"


def snapshot() -> dict[str, object]:
    return {
        "Linux systems in the registry": command(
            "reg", "query", r"HKCU\Software\Microsoft\Windows\CurrentVersion\Lxss", "/s"
        ),
        "rules for administrator's rights": command(
            "reg", "query", r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"
        ),
        "WSL is there": wsl().exists(),
        "the kit's folder": Path(os.environ["LOCALAPPDATA"], "agent-airlock").exists(),
        "the checkout": command("git", "-C", str(ROOT), "status", "--porcelain", "--ignored"),
    }


def main() -> int:
    installed = wsl().exists()
    print("WSL in Program Files:", installed)
    if installed:
        # For the record: what WSL answers to the list, with or without a Linux system.
        code, out = command(str(wsl()), "--list", "--quiet")
        print("wsl --list --quiet: exit", code, "output", out[:400])
    with tempfile.TemporaryDirectory() as folder:
        shutil.copy(ROOT / "tools" / "airlock_setup.py", folder)
        before = snapshot()
        done = subprocess.run(
            [sys.executable, "-I", "airlock_setup.py", "--check"],
            cwd=folder,
            capture_output=True,
            timeout=300,
            check=False,
        )
        after = snapshot()
        left = sorted(os.listdir(folder))
    said = done.stdout.decode("ascii", "replace")
    print(said)
    print("exit", done.returncode, done.stderr.decode("ascii", "replace"))
    found = {m.group(2): m.group(1) for m in map(LINE.match, said.splitlines()) if m}
    wrong = [f"changed: {name}" for name in before if before[name] != after[name]]
    if left != ["airlock_setup.py"]:
        wrong.append(f"left beside the file: {left}")
    if done.returncode not in (0, 1, 2) or done.stderr:
        wrong.append("did not end normally")
    if len(found) != 11:
        wrong.append(f"{len(found)} results instead of 11")
    if "The check itself failed." in said:
        wrong.append("a check failed")
    expected = {
        "Windows": "ok",
        "User folder": "ok",
        "WSL": "ok" if installed else "missing",
        "Linux systems": "ok",
        "GitHub": "ok",
        "The maker of the Linux image": "ok",
        "The archive of the test image": "ok",
        "Ubuntu's packages": "ok",
        "Agent programs": "ok",
    }
    wrong += [
        f"{name}: {found.get(name)} instead of {status}"
        for name, status in expected.items()
        if found.get(name) != status
    ]
    # Free space and the rights of GitHub's account are its own; any answer but none will do.
    wrong += [
        f"{name}: not answered"
        for name in ("Free space", "Administrator's rights")
        if found.get(name) in (None, "could not be checked")
    ]
    for line in wrong:
        print("WRONG:", line)
    return 1 if wrong else 0


if __name__ == "__main__":
    raise SystemExit(main())
