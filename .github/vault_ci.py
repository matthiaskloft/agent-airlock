"""CI only, on GitHub's disposable machine: the built parts of the vault against a real host.

A practice disk with invented files and no encryption is made, attached read-only, and mounted by
the kit's own holder inside the runner instance, as the launcher will start it. Checked: what the
kit's disk-file check says while attached and after; `vault try`'s container and one without `:ro`
read and cannot write; doctor's one exception is `ok` while the holder holds and gone after; the
holder closes on `release`, at a signal and when the launcher's side is killed; a holder that is
killed itself leaves a drive that doctor names, and ending the instance frees it.

Usage: vault_ci.py <project's airlock.toml> <owner draft>
"""

from __future__ import annotations

import os
import queue
import shutil
import subprocess
import sys
import threading
import time
from pathlib import Path

from agent_airlock import owner, vault
from agent_airlock.config import load_config
from agent_airlock.hosts import linux, windows_disk

LABEL = "practice"
INSIDE = (
    "from agent_airlock import vault_inside; raise SystemExit(vault_inside.{}('" + LABEL + "'))"
)
ID = "0123456789abcdef0123456789abcdef"
FILES = ("one.csv", "two.csv")
PYTHON = f"{linux.VENV}/bin/python"
# What a process of the instance's root sees: is any drive mounted, by any table?
TABLES = (
    "from agent_airlock import vault, vault_hold; t = vault_hold.System().tables(); "
    "print('unreadable' if t is None else "
    "'mounted' if vault.any_drive(t) or vault.place_taken(t) else 'free')"
)


def fail(message: str) -> None:
    raise SystemExit(f"== FAILED: {message}")


def say(message: str) -> None:
    print(message, flush=True)


def run(argv: list[str], typed: str = "", timeout: int = 300) -> tuple[int, str]:
    done = subprocess.run(
        argv, input=typed.encode(), capture_output=True, check=False, timeout=timeout
    )
    out = (done.stdout + done.stderr).decode("utf-8", "replace").replace("\r\n", "\n")
    say(
        "\n".join(f"   | {line}" for line in out.splitlines()[-40:])
        + f"\n   exit {done.returncode}"
    )
    return done.returncode, out


def powershell(script: str) -> str:
    code, out = run(
        ["powershell.exe", "-NoProfile", "-Command", f"$ErrorActionPreference = 'Stop'; {script}"]
    )
    if code != 0:
        fail(f"PowerShell: {script}")
    return out.strip()


class Instance:
    def __init__(self, name: str, user: str) -> None:
        self.name, self.user = name, user
        self.uid = ""

    def argv(self, user: str, *argv: str) -> list[str]:
        return ["wsl.exe", "-d", self.name, "-u", user, "--exec", *argv]

    def state(self) -> str:
        say("== what the mount tables of the runner instance show")
        code, out = run(self.argv("root", PYTHON, "-I", "-c", TABLES))
        return out.strip() if code == 0 else "?"

    def holders(self) -> bool:
        return run(self.argv("root", "pgrep", "-f", f"^{PYTHON} .*vault_inside"))[0] == 0


class Holder:
    """The holder as the launcher will run it: its words on the input, its lines read back."""

    def __init__(self, instance: Instance) -> None:
        self.proc = subprocess.Popen(
            instance.argv("root", PYTHON, "-I", "-c", INSIDE.format("hold")),
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
        )  # fmt: skip
        self.lines: queue.Queue[str] = queue.Queue()
        threading.Thread(target=self._read, daemon=True).start()

    def _read(self) -> None:
        assert self.proc.stdout is not None
        for line in self.proc.stdout:
            self.lines.put(line.decode("utf-8", "replace").strip())

    def expect(self, wanted: str) -> None:
        try:
            line = self.lines.get(timeout=90)
        except queue.Empty:
            fail(f"the holder said nothing; expected {wanted!r}")
        say(f"   holder: {line}")
        if line != wanted:
            while not self.lines.empty():
                say(f"   holder: {self.lines.get()}")
            fail(f"the holder said {line!r}, expected {wanted!r}")

    def word(self, text: str) -> None:
        assert self.proc.stdin is not None
        self.proc.stdin.write(f"{text}\n".encode("ascii"))
        self.proc.stdin.flush()

    def ended(self, status: int) -> None:
        code = self.proc.wait(timeout=60)
        if code != status:
            fail(f"the holder ended with {code}, expected {status}")


class Machine:
    def __init__(self, project: Path, draft: Path) -> None:
        self.project, self.draft = project, draft
        settings = owner.state().settings
        assert settings is not None
        config = load_config(project, settings)
        assert config.windows is not None
        self.instance = Instance(config.windows.runner_distribution, config.windows.runner_user)
        self.image_digests = sorted(config.image_digests)
        self.work = draft.parent / "vault-practice"
        self.disk = self.work / "practice.vhdx"
        self.wslconfig = Path(os.environ["USERPROFILE"]) / ".wslconfig"
        self.holder: Holder | None = None
        self.added = False  # the practice vault may be in the owner's settings

    def kit(self, *args: str, typed: str = "") -> tuple[int, str]:
        say(f"== airlock {' '.join(args)}")
        command = [sys.executable, "-m", "agent_airlock.cli", "--config", str(self.project)]
        return run([*command, *args], typed)

    def settings(self, data: bytes) -> tuple[int, str]:
        new = self.work / "owner-draft.toml"
        new.write_bytes(data)
        return self.kit(
            "settings", "--from", str(new), "--by", "ci", "--apply", typed="owner.toml\n"
        )

    def doctor(self, open_checks: str, vault_open: bool) -> None:
        say(f"== doctor; open: {open_checks}")
        code, out = run(
            [
                sys.executable, str(Path(__file__).with_name("runner_ci.py")), "expect",
                open_checks, "windows-doctor", "--", sys.executable, "-m", "agent_airlock.cli",
                "--config", str(self.project), "doctor",
            ]
        )  # fmt: skip
        if code != 0:
            fail("doctor did not answer as expected")
        if ("vault open" in out) != vault_open:
            fail(f"doctor {'does not say' if vault_open else 'still says'} `vault open`")

    # --- the practice disk -------------------------------------------------------------------

    def make_disk(self) -> None:
        say("== a practice disk: invented files, no encryption")
        self.work.mkdir(parents=True, exist_ok=True)
        letter = next(x for x in "VWTUR" if not Path(f"{x}:\\").exists())
        commands = (
            f'create vdisk file="{self.disk}" maximum=256 type=expandable\nattach vdisk\n'
            "convert gpt\ncreate partition primary\nformat fs=ntfs label=PRACTICE quick\n"
            f"assign letter={letter}\nexit\n"
        )
        if run(["diskpart.exe"], commands)[0] != 0:
            fail("diskpart")
        top = Path(f"{letter}:\\")
        (top / vault.MARKER_NAME).write_bytes(vault.marker(LABEL, ID, True))
        (top / "data").mkdir()
        for name in FILES:
            (top / "data" / name).write_bytes(b"invented,values\n1,2\n")
        powershell(f"Dismount-DiskImage -ImagePath '{self.disk}' | Out-Null")

    def attach(self) -> str:
        say("== attach it read-only")
        out = powershell(
            f"Mount-DiskImage -ImagePath '{self.disk}' -Access ReadOnly | Out-Null; "
            f"$d = Get-DiskImage -ImagePath '{self.disk}' | Get-Disk; "
            "$p = Get-Partition -DiskNumber $d.Number | Where-Object Type -eq 'Basic'; "
            "if (-not [int][char]$p.DriveLetter) { Add-PartitionAccessPath -DiskNumber $d.Number "
            "-PartitionNumber $p.PartitionNumber -AssignDriveLetter; "
            "$p = Get-Partition -DiskNumber $d.Number -PartitionNumber $p.PartitionNumber }; "
            '"letter $($p.DriveLetter) readonly $($d.IsReadOnly)"'
        )
        words = out.splitlines()[-1].split()
        if words[3] != "True":
            fail("the disk is not read-only")
        return words[1]

    def detach(self) -> None:
        powershell(f"Dismount-DiskImage -ImagePath '{self.disk}' | Out-Null")

    # --- the checks ---------------------------------------------------------------------------

    def open(self, letter: str) -> Holder:
        self.holder = Holder(self.instance)
        self.holder.expect("ready")
        self.holder.word(f"mount {letter}")
        self.holder.expect("mounted")
        say("== the mount as the instance records it")
        run(self.instance.argv("root", "grep", vault.MOUNT, "/proc/self/mountinfo"))
        return self.holder

    def container(self) -> None:
        say("== vault try: the kit's own container")
        venv = self.instance
        runtime = f"XDG_RUNTIME_DIR=/run/user/{venv.uid}"
        status, out = run(
            venv.argv(venv.user, "env", runtime, PYTHON, "-I", "-c", INSIDE.format("try_inside"))
        )
        for line in ("marker: yes", "container can read: yes", "container cannot write: yes"):
            if line not in out.splitlines():
                fail(f"vault try did not say {line!r}")
        if status != 0:
            fail("vault try did not end with 0")
        say("== a container given the folder without :ro, so that the mount alone refuses")
        script = f"cat /data/{FILES[0]} && ! touch /data/{FILES[0]} && ! touch /data/new"
        if run(
            venv.argv(
                venv.user, "env", runtime, "podman", "run", "--rm", "--network=none",
                "--pull=never", f"--volume={vault.MOUNT}/data:/data", "--entrypoint=sh",
                self.image_digests[0], "-c", script,
            )
        )[0] != 0:  # fmt: skip
            fail("the container could not read, or could write")

    def freed(self, what: str) -> None:
        for _ in range(30):
            if not self.instance.holders() and self.instance.state() == "free":
                say(f"== after {what}: no holder, no drive in any mount table")
                return
            time.sleep(2)
        fail(f"after {what} the drive is still mounted or a holder runs")

    def checks(self) -> None:
        start = self.draft.read_bytes()
        table = (
            f'\n[vault.{LABEL}]\nfile = \'{self.disk}\'\nid = "{ID}"\nfolder = "data"\n'
            "simulated = true\n"
        ).encode()
        self.make_disk()
        self.added = True
        if self.settings(start + table)[0] != 0:
            fail("the vault could not be added to the owner's settings")

        letter = self.attach()
        error = windows_disk.open_error(str(self.disk))
        say(f"== opening the attached disk file alone: Windows error {error}")
        if error not in windows_disk.IN_USE:
            fail("an attached disk file is not told by the error the kit expects")
        code, out = self.settings(start)
        if code != 1 or "refused: vault_attached" not in out:
            fail("the vault could be taken out of the settings while attached")

        say("== 1. closed by its input")
        holder = self.open(letter)
        self.doctor("runner_no_shared_mounts,vaults_closed", vault_open=True)
        self.container()
        holder.word("release")
        holder.expect("released")
        holder.ended(0)
        self.freed("release")
        self.doctor("runner_no_shared_mounts,vaults_closed", vault_open=False)

        say("== 2. closed at a signal")
        holder = self.open(letter)
        if run(self.instance.argv("root", "pkill", "-TERM", "-f", f"^{PYTHON} .*vault_inside"))[0]:
            fail("no holder to signal")
        holder.expect("error interrupted")
        holder.expect("released")
        holder.ended(1)
        self.freed("SIGTERM")

        say("== 3. the launcher's side is killed")
        holder = self.open(letter)
        holder.proc.kill()
        holder.proc.wait(timeout=60)
        self.freed("the kill of wsl.exe")

        say("== 4. the holder itself is killed: the mount stays and doctor names it")
        holder = self.open(letter)
        if run(self.instance.argv("root", "pkill", "-KILL", "-f", f"^{PYTHON} .*vault_inside"))[0]:
            fail("no holder to kill")
        holder.proc.wait(timeout=60)
        if self.instance.state() != "mounted":
            fail("the mount of a killed holder is expected to stay")
        self.doctor(
            "runner_no_shared_mounts,runner_drives_not_mounted,vaults_closed", vault_open=False
        )
        if run(["wsl.exe", "--terminate", self.instance.name])[0] != 0:
            fail("the instance could not be ended")
        self.freed("ending the instance")

        self.detach()
        error = windows_disk.open_error(str(self.disk))
        say(f"== opening the detached disk file alone: Windows error {error}")
        if error != 0:
            fail("the disk file is not free")
        if self.settings(start)[0] != 0:
            fail("the vault could not be taken out of the settings")
        self.added = False
        say("== vault check: done")

    def main(self) -> None:
        if self.wslconfig.exists():
            fail("there is a .wslconfig already")
        try:
            self.wslconfig.write_text("[wsl2]\nswap=0\n", encoding="ascii")
            run(["wsl.exe", "--shutdown"])
            uid = run(self.instance.argv(self.instance.user, "id", "-u"))[1].strip()
            self.instance.uid = uid
            if self.kit("clear")[0] != 0:
                fail("the output area could not be cleared")
            self.checks()
        finally:
            if self.holder is not None and self.holder.proc.poll() is None:
                self.holder.proc.kill()
            run(["wsl.exe", "--shutdown"])
            if self.disk.exists():
                run(["powershell.exe", "-NoProfile", "-Command",
                     f"Dismount-DiskImage -ImagePath '{self.disk}' | Out-Null"])  # fmt: skip
            try:
                # After a failure too, and with the disk detached: the step below installs an
                # older kit, which refuses settings with a vault table.
                if self.added and self.settings(self.draft.read_bytes())[0] != 0:
                    say("== the owner's settings could not be put back")
            finally:
                shutil.rmtree(self.work, ignore_errors=True)
                self.wslconfig.unlink(missing_ok=True)
                run(["wsl.exe", "--shutdown"])


if __name__ == "__main__":
    if os.environ.get("GITHUB_ACTIONS") != "true":
        raise SystemExit("only on GitHub's disposable machine: it formats a disk")
    Machine(Path(sys.argv[1]).resolve(), Path(sys.argv[2]).resolve()).main()
