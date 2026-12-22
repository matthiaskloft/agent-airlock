"""CI only: the owner's two files (pins.toml, owner.toml) on GitHub's disposable Windows machine,
with their counter-tests. Never run on a person's machine: it makes a local account and writes in
the program-data folder.

Usage:
  pins_ci.py windows <owner draft> <pins draft> <instances folder>

It runs the owner's commands (`airlock pins`, `airlock settings`, and `airlock install` as a dry
run, whose first line says whether both files were trusted) and, between them, does what an
account that is not the administrator's would do. That account is a local one made here, a member
of Users only; the script acts as it by logging it on and taking its identity for single file
operations.

Shown, in order:
  1. no file, then no pins file: install is refused (missing);
  2. a folder and files made the ordinary way, at the right place with valid content: refused;
  3. `airlock settings --apply` and `airlock pins --apply` create the files; install trusts them;
     the ordinary account is refused when it tries to append to one, replace it or create a file
     beside it; `airlock settings --apply` replaces owner.toml, which stays the administrator's;
  4. counter-tests, for each file, from freshly created ones: once the ordinary account may
     modify the file, it does write it, and install refuses; the same for the folder (it
     replaces the file); and for a file that the account owns.
It ends with freshly created, trusted files in place, for the install that follows.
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

from agent_airlock import owner, pins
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
    """`airlock install` as a dry run: its first line is the kit's verdict on the two files."""

    def __init__(self, instances: str) -> None:
        self.argv = ("install", "--instances-dir", instances)

    def expect(self, *codes: str, of: str = "owner settings") -> None:
        """Without codes: both files must be trusted. With codes: install must be refused for
        the file `of` with one of them, and exit 1. (The owner settings are read first.)"""
        print(f"== airlock install (dry run); expected: {' or '.join(codes) or 'trusted'}")
        code, out = airlock(*self.argv)
        first = out.splitlines()[0] if out else ""
        if not codes:
            if not (first.startswith("pins: ") and TRUSTED in first):
                fail("the owner's files were not trusted")
            return
        if code != 1 or not any(first.startswith(f"refused: {of}: {c}: ") for c in codes):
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


def windows(owner_draft: str, draft: str, instances: str) -> int:
    folder = Path(windows_pins.pins_folder())
    file = folder / pins.FILE_NAME
    data = Path(draft).read_bytes()
    settings_file, settings = folder / owner.FILE_NAME, Path(owner_draft).read_bytes()
    gate = Gate(instances)
    make = ("settings", "--from", owner_draft, "--by", "ci")
    if folder.exists():
        fail(f"{folder} exists before the test")

    def fresh() -> None:
        """Remove whatever is there (as administrator) and create the files as the owner does."""
        if folder.exists():
            shutil.rmtree(folder)
        print("== airlock settings --apply (the owner's command, typed confirmation owner.toml)")
        code, _ = airlock(*make, "--apply", typed="owner.toml\n")
        if code != 0 or settings_file.read_bytes() != settings:
            fail("the owner settings were not created")
        print("== airlock pins --apply (the owner's command, typed confirmation pins.toml)")
        code, _ = airlock("pins", "--from", draft, "--apply", typed="pins.toml\n")
        if code != 0 or file.read_bytes() != data:
            fail("the pins file was not created")
        show(folder)
        show(file)
        show(settings_file)
        gate.expect()

    print("== 1. no file; then the owner settings alone")
    gate.expect("missing")
    print("== airlock settings (dry run), then with a wrong confirmation: nothing is created")
    if airlock(*make)[0] != 0 or folder.exists():
        fail("the dry run changed something")
    if airlock(*make, "--apply", typed="yes\n")[0] != 1 or folder.exists():
        fail("a wrong confirmation created something")
    if airlock(*make, "--apply", typed="owner.toml\n")[0] != 0:
        fail("the owner settings were not created")
    gate.expect("missing", of="pins")
    shutil.rmtree(folder)
    ordinary = Ordinary()

    print("== 2. a folder and file made the ordinary way, at the right place, valid content")
    folder.mkdir()
    file.write_bytes(data)
    settings_file.write_bytes(settings)
    show(folder)
    show(file)
    if not ordinary.attempt("create a file in that folder", create(folder / "beside.toml")):
        fail("the ordinary account could not write in an ordinary folder (no counter-test)")
    gate.expect("folder_others_can_write", "folder_owner_is_not_administrators")

    print("== 3. the files as the owner's commands create them")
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

    def tries(path: Path, content: bytes) -> None:
        ordinary.attempt("read it", lambda: path.read_bytes()) or fail("it cannot be read")
        for what, action in (
            (f"append to {path.name}", append(path)),
            (f"replace {path.name}", replace(path)),
            (f"create a file beside {path.name}", create(folder / "beside.toml")),
        ):
            if ordinary.attempt(what, action):
                fail(f"the ordinary account could {what}")
        if path.read_bytes() != content:
            fail(f"{path.name} changed")

    tries(file, data)
    tries(settings_file, settings)
    gate.expect()
    print("== the owner changes the settings: replaced, and still the administrator's alone")
    changed = settings.replace(b"runs_per_day = 2", b"runs_per_day = 3")
    new_draft = Path(owner_draft).with_name("changed-owner-draft.toml")
    new_draft.write_bytes(changed)
    change = ("settings", "--from", str(new_draft), "--by", "ci")
    code, out = airlock(*change)
    if code != 0 or "limits.runs_per_day: 2 -> 3" not in out or changed == settings:
        fail("the dry run did not show the change")
    if airlock(*change, "--apply", typed="yes\n")[0] != 1 or settings_file.read_bytes() != settings:
        fail("a wrong confirmation changed the settings")
    if airlock(*change, "--apply", typed="owner.toml\n")[0] != 0:
        fail("the settings were not changed")
    show(settings_file)
    tries(settings_file, changed)
    if sorted(p.name for p in folder.iterdir()) != ["owner.toml", "pins.toml"]:
        fail("something else is left in the folder")
    gate.expect()

    for path, of in ((file, "pins"), (settings_file, "owner settings")):
        print(f"== 4a. counter-test: the ordinary account may modify {path.name}")
        fresh()
        before = path.read_bytes()
        icacls(str(path), "/grant", f"{ACCOUNT}:(M)")
        show(path)
        if not ordinary.attempt("append to the file", append(path)) or path.read_bytes() == before:
            fail("the ordinary account could not write the file (no counter-test)")
        gate.expect("others_can_write", of=of)

    print("== 4b. counter-test: the ordinary account has full access to the folder")
    fresh()
    icacls(str(folder), "/grant", f"{ACCOUNT}:(F)")
    show(folder)
    if not ordinary.attempt("replace the file", replace(file)) or file.read_bytes() != MARK:
        fail("the ordinary account could not replace the file (no counter-test)")
    gate.expect("folder_others_can_write")

    for path, of in ((file, "pins"), (settings_file, "owner settings")):
        print(f"== 4c. counter-test: the ordinary account owns {path.name}, access list unchanged")
        fresh()
        icacls(str(path), "/setowner", ACCOUNT)
        show(path)
        gate.expect("owner_is_not_administrators", of=of)

    print("== 5. freshly created files for the install that follows")
    fresh()
    ordinary.remove()
    print("== owner's files: every refusal and every counter-test was shown")
    return 0


def main(argv: list[str]) -> int:
    if len(argv) == 4 and argv[0] == "windows" and sys.platform == "win32":
        return windows(argv[1], argv[2], argv[3])
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
