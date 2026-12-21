"""CI only: the pins file on GitHub's disposable Windows machine, with its counter-tests. Never
run on a person's machine: it makes a local account and writes in the program-data folder.

Usage:
  pins_ci.py windows <config.toml> <pins draft> <instances folder>

It runs the owner's commands (`airlock pins`, and `airlock install` as a dry run, whose first
line says whether the pins file was trusted) and, between them, does what an account that is
not the administrator's would do. That account is a local one made here, a member of Users only;
the script acts as it by logging it on and taking its identity for single file operations.

Shown, in order:
  1. no pins file: install is refused (missing);
  2. a folder and file made the ordinary way, at the right place with valid content: refused;
  3. `airlock pins --apply` creates the file; install trusts it; the ordinary account is
     refused when it tries to append to it, replace it or create a file beside it;
  4. counter-tests, each from a freshly created file: once the ordinary account may modify the
     file, it does write it, and install refuses; the same for the folder (it replaces the
     file); and for a file that the account owns.
It ends with a freshly created, trusted file in place, for the install that follows.
"""

from __future__ import annotations

import ctypes
import os
import secrets
import shutil
import subprocess
import sys
from collections.abc import Callable
from pathlib import Path

from agent_airlock import pins
from agent_airlock.hosts import windows_pins

ACCOUNT = "airlock-ordinary"
TRUSTED = "could only have been written by the administrator"
MARK = b"\n# written by the ordinary account\n"


def fail(message: str) -> None:
    print(f"== FAILED: {message}")
    raise SystemExit(1)


def airlock(*args: str, typed: str = "") -> tuple[int, str]:
    done = subprocess.run(
        [sys.executable, "-m", "agent_airlock.cli", *args],
        input=typed.encode(),
        capture_output=True,
        check=False,
    )
    out = done.stdout.decode("utf-8", "replace")
    for line in out.splitlines()[:40]:
        print(f"   | {line}")
    for line in done.stderr.decode("utf-8", "replace").splitlines()[-10:]:
        print(f"   ! {line}")
    print(f"   exit {done.returncode}")
    return done.returncode, out


class Gate:
    """`airlock install` as a dry run: its first line is the kit's verdict on the pins file."""

    def __init__(self, config: str, instances: str) -> None:
        self.argv = ("--config", config, "install", "--instances-dir", instances)

    def expect(self, *codes: str) -> None:
        """Without codes: the file must be trusted. With codes: install must be refused with
        one of them, and exit 1."""
        print(f"== airlock install (dry run); expected: {' or '.join(codes) or 'trusted'}")
        code, out = airlock(*self.argv)
        first = out.splitlines()[0] if out else ""
        if not codes:
            if not (first.startswith("pins: ") and TRUSTED in first):
                fail("the pins file was not trusted")
            return
        if code != 1 or not any(first.startswith(f"refused: pins: {c}: ") for c in codes):
            fail(f"install was not refused with {codes}")


class Ordinary:
    """A local account that is a member of Users only, and single actions done as it."""

    def __init__(self) -> None:
        # A random password for an account that lives as long as this job; never printed.
        # 14 characters: net.exe asks a question for a longer one, and nobody is there to answer.
        password = "Aa1!" + secrets.token_hex(5)
        made = subprocess.run(
            ["net.exe", "user", ACCOUNT, password, "/add", "/y"], capture_output=True, check=False
        )
        if made.returncode != 0:
            said = (made.stdout + made.stderr).decode("utf-8", "replace").replace(password, "***")
            fail(f"the account could not be made (net.exe exit {made.returncode}): {said.strip()}")
        self.advapi = ctypes.WinDLL("advapi32", use_last_error=True)  # type: ignore[attr-defined,unused-ignore]
        self.advapi.LogonUserW.argtypes = (
            ctypes.c_wchar_p, ctypes.c_wchar_p, ctypes.c_wchar_p, ctypes.c_uint32,
            ctypes.c_uint32, ctypes.POINTER(ctypes.c_void_p),
        )  # fmt: skip
        self.advapi.ImpersonateLoggedOnUser.argtypes = (ctypes.c_void_p,)
        self.token = ctypes.c_void_p()
        # Interactive, then network, then batch: whichever logon this machine grants the account.
        for kind in (2, 3, 4):
            if self.advapi.LogonUserW(ACCOUNT, ".", password, kind, 0, ctypes.byref(self.token)):
                print(f"== the ordinary account {ACCOUNT} is logged on (logon type {kind})")
                return
            print(f"   logon type {kind}: error {ctypes.get_last_error()}")  # type: ignore[attr-defined,unused-ignore]
        fail("the ordinary account could not be logged on")

    def attempt(self, what: str, action: Callable[[], object]) -> bool:
        """Do `action` as the ordinary account. True if it went through, False if Windows
        refused it for lack of permission. Anything else fails the job."""
        if not self.advapi.ImpersonateLoggedOnUser(self.token):
            fail("the ordinary account's identity could not be taken")
        try:
            action()
            done = True
        except PermissionError:
            done = False
        finally:
            if not self.advapi.RevertToSelf():
                os._exit(3)  # never go on with the wrong identity
        print(f"   as {ACCOUNT}: {what}: {'done' if done else 'refused by Windows'}")
        return done

    def remove(self) -> None:
        subprocess.run(["net.exe", "user", ACCOUNT, "/delete"], capture_output=True, check=False)


def append(path: Path) -> Callable[[], object]:
    def action() -> None:
        with open(path, "ab") as stream:
            stream.write(MARK)

    return action


def replace(path: Path) -> Callable[[], object]:
    def action() -> None:
        os.remove(path)
        with open(path, "xb") as stream:
            stream.write(MARK)

    return action


def create(path: Path) -> Callable[[], object]:
    def action() -> None:
        with open(path, "xb") as stream:
            stream.write(MARK)

    return action


def show(path: Path) -> None:
    sec = windows_pins.security_of(str(path))
    entries = sec.aces or ()
    listed = " ".join(f"({a.kind};{a.flags:#x};{a.mask:#x};{a.sid})" for a in entries)
    print(f"   {path}: owner {sec.owner}; access list {listed}")


def icacls(*args: str) -> None:
    done = subprocess.run(["icacls.exe", *args], capture_output=True, check=False)
    print(f"   icacls {' '.join(args)}: exit {done.returncode}")
    if done.returncode != 0:
        fail("icacls failed")


def windows(config: str, draft: str, instances: str) -> int:
    folder = Path(windows_pins.pins_folder())
    file = folder / pins.FILE_NAME
    data = Path(draft).read_bytes()
    gate = Gate(config, instances)
    if folder.exists():
        fail(f"{folder} exists before the test")

    def fresh() -> None:
        """Remove whatever is there (as administrator) and create the file as the owner does."""
        if folder.exists():
            shutil.rmtree(folder)
        print("== airlock pins --apply (the owner's command, typed confirmation pins.toml)")
        code, _ = airlock("pins", "--from", draft, "--apply", typed="pins.toml\n")
        if code != 0 or file.read_bytes() != data:
            fail("the pins file was not created")
        show(folder)
        show(file)
        gate.expect()

    print("== 1. no pins file")
    gate.expect("missing")
    ordinary = Ordinary()

    print("== 2. a folder and file made the ordinary way, at the right place, valid content")
    folder.mkdir()
    file.write_bytes(data)
    show(folder)
    show(file)
    if not ordinary.attempt("create a file in that folder", create(folder / "beside.toml")):
        fail("the ordinary account could not write in an ordinary folder (no counter-test)")
    gate.expect("folder_others_can_write", "folder_owner_is_not_administrators")

    print("== 3. the file as `airlock pins` creates it")
    shutil.rmtree(folder)
    print("== airlock pins (dry run): nothing is created")
    code, _ = airlock("pins", "--from", draft)
    if code != 0 or folder.exists():
        fail("the dry run changed something")
    print("== airlock pins --apply with a wrong confirmation: nothing is created")
    code, _ = airlock("pins", "--from", draft, "--apply", typed="yes\n")
    if code != 1 or folder.exists():
        fail("a wrong confirmation created something")
    fresh()
    print("== again: kept; with another draft: refused, not overwritten")
    code, _ = airlock("pins", "--from", draft, "--apply", typed="pins.toml\n")
    if code != 0:
        fail("the file in place was not kept")
    other = Path(draft).with_name("other-draft.toml")
    other.write_bytes(data + b"\n")
    code, _ = airlock("pins", "--from", str(other), "--apply", typed="pins.toml\n")
    if code != 1 or file.read_bytes() != data:
        fail("another draft was not refused")
    ordinary.attempt("read the file", lambda: file.read_bytes()) or fail("it cannot be read")
    for what, action in (
        ("append to the file", append(file)),
        ("replace the file", replace(file)),
        ("create a file beside it", create(folder / "beside.toml")),
    ):
        if ordinary.attempt(what, action):
            fail(f"the ordinary account could {what}")
    if file.read_bytes() != data:
        fail("the file changed")
    gate.expect()

    print("== 4a. counter-test: the ordinary account may modify the file")
    icacls(str(file), "/grant", f"{ACCOUNT}:(M)")
    show(file)
    if not ordinary.attempt("append to the file", append(file)) or file.read_bytes() == data:
        fail("the ordinary account could not write the file (no counter-test)")
    gate.expect("others_can_write")

    print("== 4b. counter-test: the ordinary account has full access to the folder")
    fresh()
    icacls(str(folder), "/grant", f"{ACCOUNT}:(F)")
    show(folder)
    if not ordinary.attempt("replace the file", replace(file)) or file.read_bytes() != MARK:
        fail("the ordinary account could not replace the file (no counter-test)")
    gate.expect("folder_others_can_write")

    print("== 4c. counter-test: the ordinary account owns the file (its access list unchanged)")
    fresh()
    icacls(str(file), "/setowner", ACCOUNT)
    show(file)
    gate.expect("owner_is_not_administrators")

    print("== 5. a freshly created file for the install that follows")
    fresh()
    ordinary.remove()
    print("== pins: every refusal and every counter-test was shown")
    return 0


def main(argv: list[str]) -> int:
    if len(argv) == 4 and argv[0] == "windows" and sys.platform == "win32":
        return windows(argv[1], argv[2], argv[3])
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
