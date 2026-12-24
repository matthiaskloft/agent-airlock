"""CI only: the second probe for the vault on Windows. Never run on a person's machine: it makes
and removes a disk, ends processes and restarts WSL.

It measures on real WSL, with invented files, what the first probe (vault_probe.py) left open:

1. a disk attached read-only: unlock, status, letter, WSL mount, lock, detach; the same after a
   read-write session that was cut off;
2. a disk attached through the virtual-disk API without a permanent lifetime: whether Windows
   detaches it when the helper is killed (also while WSL has a file open) or its window closed;
3. a caller that is not elevated: its mount, what Podman and the mount tables show;
4. whether a command in the instance sees the end of its input when its wsl.exe is killed, and
   who may terminate the instance;
5. unlock by volume path, a letter on a read-only disk, the drive's line in the mount table;
6. whether a caller can tell an attached disk file by opening it for itself alone.

Not covered: log-off, sleep, the elevation prompt, a restart, the password prompt.

Lines starting with RESULT are the outcome. `yes`/`no` answers a question; `info` is a fact. A
`no` is a result, not a failure: exit 1 only if a part could not be measured at all.

Usage: vault_probe2.py <config.toml> <folder for the disk, not existing yet>
"""

from __future__ import annotations

import base64
import contextlib
import ctypes
import dataclasses
import hashlib
import json
import os
import secrets
import subprocess
import sys
import threading
import time
import traceback
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any

from agent_airlock import owner, runner
from agent_airlock.config import Config, load_config
from agent_airlock.hosts.command import RealHost
from agent_airlock.hosts.windows import wsl_exec

HOST = RealHost()
LETTER = "V"
PARENT = "/srv/airlock-vault"
MOUNT = PARENT + "/disk"
# Not /tmp, which is emptied when the instance starts.
WORK = "/var/tmp/airlock-vault-probe"
HELPER = Path(__file__).with_name("vault_probe2_helper.ps1")
UNIT = "airlock-vault.service"
# Every Windows share in every process's mount table, each line behind its mount namespace.
TABLES = (
    "for p in /proc/[0-9]*; do n=$(readlink $p/ns/mnt 2>/dev/null); "
    "grep -E ' - (9p|drvfs|virtiofs) ' $p/mountinfo 2>/dev/null | "
    'while IFS= read -r line; do echo "$n|$line"; done; done | sort -u'
)


class Tally:
    """The answers. Asked twice, one `no` stays a `no`."""

    def __init__(self) -> None:
        self.answers: dict[str, bool] = {}
        self.broken: list[str] = []

    def answer(self, name: str, good: object, detail: object) -> None:
        self.answers[name] = bool(good) and self.answers.get(name, True)
        print(f"RESULT {'yes' if good else 'no '} {name}: {detail}", flush=True)

    def info(self, name: str, detail: object) -> None:
        print(f"RESULT info {name}: {detail}", flush=True)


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


def drive_lines(tables: str, letter: str) -> list[str]:
    """The lines of TABLES whose source or options name the drive `letter`."""
    drive = letter + ":"
    found = []
    for line in tables.splitlines():
        after = line.partition(" - ")[2].split(" ")
        if len(after) < 3:
            continue
        source, options = after[1], after[2]
        if source.startswith(drive) or f"path={drive}" in options:
            found.append(line)
    return found


def namespaces(lines: Sequence[str]) -> list[str]:
    return sorted({line.partition("|")[0] for line in lines})


def powershell(script: str, timeout: int = 180, secret: str = "") -> tuple[int, str]:
    """Exit code and stdout, or stderr after a failure. Encoded: no quoting on the way."""
    script = "$ProgressPreference = 'SilentlyContinue'\n" + script
    encoded = base64.b64encode(script.encode("utf-16-le")).decode("ascii")
    shell = ["powershell.exe", "-NoProfile", "-NonInteractive", "-OutputFormat", "Text"]
    done = subprocess.run(
        [*shell, "-EncodedCommand", encoded],
        env=powershell_env(secret),
        capture_output=True,
        timeout=timeout,
        check=False,
    )
    kept = done.stdout if done.returncode == 0 else done.stdout + done.stderr
    return done.returncode, kept.decode("utf-8", "replace").strip()


def powershell_env(secret: str) -> dict[str, str]:
    # Started below PowerShell 7, Windows PowerShell inherits its module path and then finds the
    # wrong modules (BitLocker's among them).
    env = {k: v for k, v in os.environ.items() if k.upper() != "PSMODULEPATH"}
    env["VAULT_PROBE_SECRET"] = secret
    return env


def quoted(text: object) -> str:
    return "'" + str(text).replace("'", "''") + "'"


def drive_present() -> bool:
    try:
        return Path(f"{LETTER}:\\").exists()
    except OSError:  # a locked BitLocker drive is there, and refuses the look
        return True


def wait_for(look: Callable[[], object], seconds: float = 20.0) -> bool:
    end = time.monotonic() + seconds
    while True:
        if look():
            return True
        if time.monotonic() > end:
            return False
        time.sleep(0.5)


def exclusive_open(path: str) -> int:
    """0 if the file can be opened for this caller alone, else Windows' error number."""
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.CreateFileW.restype = ctypes.c_void_p
    handle = kernel.CreateFileW(path, 0x80000000, 0, None, 3, 0, None)
    if handle is None or handle == ctypes.c_void_p(-1).value:
        return ctypes.get_last_error()
    kernel.CloseHandle(ctypes.c_void_p(handle))
    return 0


def eof_test(prefix: Sequence[str], kill: bool) -> dict[str, object]:
    """Start a command in the instance that waits for the end of its input; then kill its
    wsl.exe, or (the counter-check) close the input, and see what the command saw."""

    def inside(*command: str) -> int:
        return subprocess.run([*prefix, *command], capture_output=True, check=False).returncode

    inside("rm", "-f", "/var/tmp/probe-eof", "/var/tmp/probe-pid")
    script = "echo $$ >/var/tmp/probe-pid; cat >/dev/null; echo end >/var/tmp/probe-eof"
    proc = subprocess.Popen(
        [*prefix, "sh", "-c", script],
        stdin=subprocess.PIPE,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    started = wait_for(lambda: inside("test", "-s", "/var/tmp/probe-pid") == 0)
    before = inside("test", "-e", "/var/tmp/probe-eof") == 0
    if kill:
        proc.kill()
    elif proc.stdin is not None:
        proc.stdin.close()
    time.sleep(10)
    ended = inside("test", "-e", "/var/tmp/probe-eof") == 0
    alive = inside("sh", "-c", 'kill -0 "$(cat /var/tmp/probe-pid)"') == 0
    proc.kill()
    proc.wait()
    return {"started": started, "eof_before": before, "eof": ended, "alive": alive}


# The child that is not elevated.


def child(job_file: str) -> int:
    """Run the jobs of a file and write what each gave next to it."""
    jobs = json.loads(Path(job_file).read_text(encoding="utf-8"))
    out: list[object] = []
    for job in jobs:
        try:
            if "run" in job:
                limit = job.get("timeout", 180)
                done = subprocess.run(job["run"], capture_output=True, timeout=limit, check=False)
                out.append([done.returncode, decode(done.stdout + done.stderr)])
            elif "open" in job:
                out.append(exclusive_open(job["open"]))
            elif "eof" in job:
                out.append(eof_test(job["eof"], job["kill"]))
            else:
                elevated = bool(ctypes.windll.shell32.IsUserAnAdmin())
                who = subprocess.run(["whoami.exe", "/groups"], capture_output=True, check=False)
                text = who.stdout.decode("utf-8", "replace")
                out.append([elevated, "S-1-16-8192" in text])
        except Exception as error:  # a probe reports, whatever happens
            out.append(f"failed: {error!r}")
    Path(job_file + ".out").write_text(json.dumps(out), encoding="utf-8")
    return 0


class _SidAndAttributes(ctypes.Structure):
    _fields_ = [("sid", ctypes.c_void_p), ("attributes", ctypes.c_uint32)]


class _StartupInfo(ctypes.Structure):
    _fields_ = [
        ("cb", ctypes.c_uint32),
        ("reserved", ctypes.c_wchar_p),
        ("desktop", ctypes.c_wchar_p),
        ("title", ctypes.c_wchar_p),
        ("numbers", ctypes.c_uint32 * 8),
        ("show", ctypes.c_uint16),
        ("reserved_size", ctypes.c_uint16),
        ("reserved_data", ctypes.c_void_p),
        ("standard", ctypes.c_void_p * 3),
    ]


class _ProcessInformation(ctypes.Structure):
    _fields_ = [
        ("process", ctypes.c_void_p),
        ("thread", ctypes.c_void_p),
        ("process_id", ctypes.c_uint32),
        ("thread_id", ctypes.c_uint32),
    ]


def run_unelevated(command_line: str, adjust: bool, timeout: int = 600) -> None:
    """Run a command under this account with the administrators' group for refusals only and at
    medium integrity: what an ordinary window of an administrator has. Raises OSError."""
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    advapi = ctypes.WinDLL("advapi32", use_last_error=True)
    kernel.GetCurrentProcess.restype = ctypes.c_void_p
    pointer = ctypes.c_void_p

    def check(good: int, what: str) -> None:
        if not good:
            raise OSError(f"{what} failed with error {ctypes.get_last_error()}")

    token, low = pointer(), pointer()
    check(
        advapi.OpenProcessToken(pointer(kernel.GetCurrentProcess()), 0xF01FF, ctypes.byref(token)),
        "OpenProcessToken",
    )
    check(
        advapi.CreateRestrictedToken(
            token,
            4,
            0,
            None,
            0,
            None,
            0,
            None,
            ctypes.byref(low),  # LUA_TOKEN
        ),
        "CreateRestrictedToken",
    )
    sid = pointer()
    check(advapi.ConvertStringSidToSidW("S-1-16-8192", ctypes.byref(sid)), "ConvertStringSid")
    label = _SidAndAttributes(sid, 0x20)  # SE_GROUP_INTEGRITY
    size = ctypes.sizeof(label) + advapi.GetLengthSid(sid)
    check(
        advapi.SetTokenInformation(low, 25, ctypes.byref(label), size),
        "SetTokenInformation(integrity)",
    )
    if adjust:
        # An administrator's default access list names the group this token may no longer use.
        user = ctypes.create_string_buffer(256)
        got = ctypes.c_uint32()
        check(
            advapi.GetTokenInformation(token, 1, user, len(user), ctypes.byref(got)),
            "GetTokenInformation(user)",
        )
        user_sid = pointer(_SidAndAttributes.from_buffer(user).sid)
        text = ctypes.c_wchar_p()
        check(advapi.ConvertSidToStringSidW(user_sid, ctypes.byref(text)), "ConvertSidToString")
        descriptor = pointer()
        check(
            advapi.ConvertStringSecurityDescriptorToSecurityDescriptorW(
                f"D:(A;;GA;;;{text.value})(A;;GA;;;SY)", 1, ctypes.byref(descriptor), None
            ),
            "ConvertStringSecurityDescriptor",
        )
        present, defaulted, dacl = ctypes.c_int(), ctypes.c_int(), pointer()
        check(
            advapi.GetSecurityDescriptorDacl(
                descriptor, ctypes.byref(present), ctypes.byref(dacl), ctypes.byref(defaulted)
            ),
            "GetSecurityDescriptorDacl",
        )
        check(
            advapi.SetTokenInformation(low, 6, ctypes.byref(dacl), ctypes.sizeof(dacl)),
            "SetTokenInformation(default list)",
        )
        owner_sid = pointer(user_sid.value)
        check(
            advapi.SetTokenInformation(low, 4, ctypes.byref(owner_sid), ctypes.sizeof(owner_sid)),
            "SetTokenInformation(owner)",
        )
    startup = _StartupInfo()
    startup.cb = ctypes.sizeof(startup)
    process = _ProcessInformation()
    line = ctypes.create_unicode_buffer(command_line)
    check(
        advapi.CreateProcessAsUserW(
            low,
            None,
            line,
            None,
            None,
            False,
            0x08000000,
            None,
            None,  # no window
            ctypes.byref(startup),
            ctypes.byref(process),
        ),
        "CreateProcessAsUser",
    )
    waited = kernel.WaitForSingleObject(pointer(process.process), timeout * 1000)
    if waited != 0:
        kernel.TerminateProcess(pointer(process.process), 1)
    status = ctypes.c_uint32()
    kernel.GetExitCodeProcess(pointer(process.process), ctypes.byref(status))
    kernel.CloseHandle(pointer(process.process))
    kernel.CloseHandle(pointer(process.thread))
    check(waited == 0, "waiting for the child")
    if status.value != 0:
        raise OSError(f"the child ended with code {status.value:#x}")


class Helper:
    """One start of the helper script."""

    def __init__(self, disk: Disk, name: str, *switches: str, window: bool = False) -> None:
        self.log = disk.folder / f"{name}.log"
        self.stop_file = disk.folder / f"{name}.stop"
        for path in (self.log, self.stop_file):
            path.unlink(missing_ok=True)
        argv = [
            "powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(HELPER),
            "-Image", str(disk.file), "-Log", str(self.log), "-Stop", str(self.stop_file),
            "-Letter", LETTER, *switches,
        ]  # fmt: skip
        flags = 0x10 if window else 0  # CREATE_NEW_CONSOLE
        self.proc = subprocess.Popen(argv, env=powershell_env(disk.password), creationflags=flags)

    def facts(self) -> dict[str, str]:
        try:
            return read_log(self.log.read_text(encoding="utf-8", errors="replace"))
        except OSError:
            return {}

    def ready(self) -> bool:
        wait_for(lambda: "ready" in self.facts() or self.proc.poll() is not None, 90)
        return "ready" in self.facts()

    def stop(self) -> dict[str, str]:
        self.stop_file.write_text("stop", encoding="ascii")
        with contextlib.suppress(subprocess.TimeoutExpired):
            self.proc.wait(timeout=90)
        self.kill()
        return self.facts()

    def kill(self) -> None:
        self.proc.kill()
        self.proc.wait()


class Disk:
    """A disk file made for this probe, with BitLocker."""

    def __init__(self, folder: Path) -> None:
        self.folder = folder
        self.file = folder / "vault.vhdx"
        self.password = secrets.token_hex(16)  # of this disk only, which holds invented files
        self.vault_id = secrets.token_hex(16)
        self.big = secrets.token_bytes(1024 * 1024) * 8

    def diskpart(self, *lines: str) -> str:
        text = "\r\n".join((*lines, "exit", "")).encode("ascii")
        done = subprocess.run(["diskpart.exe"], input=text, capture_output=True, check=False)
        return done.stdout.decode("utf-8", "replace")

    def attached(self) -> bool:
        code, said = powershell(f"(Get-DiskImage -ImagePath {quoted(self.file)}).Attached")
        if code != 0:
            raise RuntimeError(f"Get-DiskImage: {said}")
        return said == "True"

    def detach(self) -> None:
        powershell(f"Dismount-DiskImage -ImagePath {quoted(self.file)} | Out-Null")
        wait_for(lambda: not drive_present())

    def unlock(self) -> tuple[int, str]:
        return powershell(
            "$p = ConvertTo-SecureString $env:VAULT_PROBE_SECRET -AsPlainText -Force; "
            f"Unlock-BitLocker -MountPoint '{LETTER}:' -Password $p -ErrorAction Stop | Out-Null",
            secret=self.password,
        )

    def create(self) -> None:
        said = self.diskpart(
            f'create vdisk file="{self.file}" maximum=256 type=expandable',
            "attach vdisk",
            "convert gpt",
            "create partition primary",
            "format fs=ntfs label=CIVAULT quick",
            f"assign letter={LETTER}",
        )
        if not drive_present():
            raise RuntimeError(f"the disk could not be made: {said}")
        code, said = powershell(
            "$ErrorActionPreference = 'Stop'; "
            "$p = ConvertTo-SecureString $env:VAULT_PROBE_SECRET -AsPlainText -Force; "
            f"Enable-BitLocker -MountPoint '{LETTER}:' -EncryptionMethod XtsAes256 "
            "-UsedSpaceOnly -PasswordProtector -Password $p | Out-Null",
            secret=self.password,
        )
        done = code == 0 and wait_for(
            lambda: (
                powershell(
                    f"(Get-BitLockerVolume -MountPoint '{LETTER}:').VolumeStatus.ToString()"
                )[1]
                == "FullyEncrypted"
            ),
            90,
        )
        if not done:
            raise RuntimeError(f"BitLocker not usable (exit {code}): {said[:600]}")
        root = Path(f"{LETTER}:\\")
        (root / "vault.id").write_text(self.vault_id + "\n", encoding="ascii")
        (root / "data").mkdir()
        (root / "data" / "big.bin").write_bytes(self.big)
        self.detach()


class Probe:
    def __init__(self, config: Config, disk: Disk, tally: Tally) -> None:
        self.config = config
        self.disk = disk
        self.tally = tally
        win = config.windows
        assert win is not None
        self.runner = win.runner_distribution
        self.root = wsl_exec(self.runner, "root")
        plain = wsl_exec(self.runner, win.runner_user)
        self.uid = self.out(plain, "id", "-u")
        self.gid = self.out(plain, "id", "-g")
        self.user = (*plain, "env", f"XDG_RUNTIME_DIR=/run/user/{self.uid}")
        self.image = config.image_digests[0]
        self.jobs = 0
        self.adjust = True

    def run(self, prefix: Sequence[str], *command: str, timeout: int = 90) -> tuple[int, str]:
        done = HOST.run([*prefix, *command], timeout=timeout)
        return done.returncode, decode(done.stdout + done.stderr)

    def out(self, prefix: Sequence[str], *command: str) -> str:
        return decode(HOST.run([*prefix, *command]).stdout)

    def unelevated(self, *jobs: dict[str, Any]) -> list[Any]:
        self.jobs += 1
        job_file = self.disk.folder / f"job{self.jobs}.json"
        job_file.write_text(json.dumps(jobs), encoding="utf-8")
        line = subprocess.list2cmdline([sys.executable, __file__, "--child", str(job_file)])
        try:
            run_unelevated(line, self.adjust)
            return json.loads(Path(f"{job_file}.out").read_text(encoding="utf-8"))
        except (OSError, ValueError) as error:  # each job then reports it
            return [f"failed: {error}"] * len(jobs)

    # Steps.

    def mount_command(self) -> list[str]:
        options = f"ro,nosuid,nodev,noexec,uid={self.uid},gid={self.gid},umask=077"
        return [*self.root, "mount", "-t", "drvfs", "-o", options, f"{LETTER}:", MOUNT]

    def mount(self) -> tuple[int, str]:
        self.run(self.root, "mkdir", "-p", MOUNT)
        return self.run((), *self.mount_command())

    def unmount(self) -> None:
        self.run(self.root, "umount", MOUNT)

    def tables(self) -> list[str]:
        return drive_lines(self.out(self.root, "sh", "-c", TABLES), LETTER)

    def container_command(self) -> list[str]:
        script = "sha256sum /data/big.bin; touch /data/container-wrote; echo touch=$?"
        run = dataclasses.replace(self.config.run, entry=("sh", "-c", script))
        paths = runner.RunPaths(code=f"{WORK}/code", data=f"{MOUNT}/data", out=f"{WORK}/out")
        config = dataclasses.replace(self.config, run=run)
        name = "airlock-run-" + secrets.token_hex(8)
        return [*self.user, *runner.podman_argv(config, paths, self.image, name)]

    def reads(self, code: int, said: str) -> bool:
        return code == 0 and hashlib.sha256(self.disk.big).hexdigest() in said

    def share_parent_at_boot(self) -> None:
        """The design's unit: the parent shared before the user's manager, so before Podman."""
        unit = (
            "[Unit]\nDescription=shared parent of the vault mount\n"
            f"Before=user@{self.uid}.service\n\n[Service]\nType=oneshot\nRemainAfterExit=yes\n"
            f"ExecStartPre=/usr/bin/mkdir -p {MOUNT}\n"
            f"ExecStart=/usr/bin/mount --bind {PARENT} {PARENT}\n"
            f"ExecStart=/usr/bin/mount --make-shared {PARENT}\n\n"
            "[Install]\nWantedBy=multi-user.target\n"
        )
        HOST.run([*self.root, "tee", f"/etc/systemd/system/{UNIT}"], stdin=unit.encode("ascii"))
        self.run(self.root, "systemctl", "enable", UNIT)
        self.run(self.user, "mkdir", "-p", f"{WORK}/code", f"{WORK}/out")
        self.restart_instance()

    def restart_instance(self) -> None:
        HOST.run(["wsl.exe", "--terminate", self.runner], timeout=60)
        time.sleep(2)

    def wait_boot(self) -> str:
        wait_for(lambda: self.out(self.root, "systemctl", "is-active", UNIT) == "active", 60)
        wait_for(lambda: self.run(self.user, "test", "-d", f"/run/user/{self.uid}")[0] == 0, 60)
        return self.out(self.root, "systemctl", "is-active", UNIT)

    def running(self) -> bool:
        done = HOST.run(["wsl.exe", "--list", "--running", "--quiet"], timeout=60)
        return self.runner in decode(done.stdout).split()

    def cleanup(self) -> None:
        with contextlib.suppress(Exception):
            self.unmount()
        with contextlib.suppress(Exception):
            self.disk.detach()

    # 1, 5, 6

    def check_read_only(self) -> None:
        t = self.tally
        closed = exclusive_open(str(self.disk.file))
        low_closed = self.unelevated({"open": str(self.disk.file)})[0]
        t.answer(
            "detached_file_opens_alone",
            closed == 0 and low_closed == 0,
            f"error numbers: elevated {closed}, not elevated {low_closed}",
        )
        helper = Helper(self.disk, "readonly")
        ready = helper.ready()
        facts = helper.facts()
        t.info("helper_facts", facts)
        t.answer("helper_opens_read_only", ready, facts.get("error", "ready"))
        if not ready:
            helper.kill()
            return
        t.answer(
            "disk_reports_read_only", facts.get("disk_read_only") == "True", facts["disk_read_only"]
        )
        t.answer(
            "unlock_by_volume_path",
            facts.get("unlock_by_volume") == "True",
            facts.get("unlock_by_volume_error", "no letter needed"),
        )
        t.answer(
            "letter_on_read_only_disk",
            facts.get("letter_volume", "").strip() == facts.get("volume"),
            f"{facts.get('letter_by')}; at attach {facts.get('letter_at_attach')}",
        )
        t.answer(
            "status_encrypted_and_protected",
            facts.get("volume_status") == "FullyEncrypted" and facts.get("protection") == "On",
            f"{facts.get('volume_status')}, {facts.get('protection')}, "
            f"auto unlock {facts.get('auto_unlock')}",
        )
        try:
            Path(f"{LETTER}:\\windows-wrote").write_text("x", encoding="ascii")
            wrote = "written"
        except OSError as error:
            wrote = f"refused: {error}"
        t.answer("windows_cannot_write", wrote != "written", wrote)
        busy = exclusive_open(str(self.disk.file))
        low_busy = self.unelevated({"open": str(self.disk.file)})[0]
        t.answer(
            "attached_file_does_not_open_alone",
            busy != 0 and low_busy != 0,
            f"error numbers: elevated {busy}, not elevated {low_busy}",
        )
        self.wait_boot()
        code, said = self.mount()
        lines = self.tables()
        t.answer("wsl_mounts_read_only_disk", code == 0 and lines, f"exit {code} {said}")
        t.info("mount_table_line", lines)
        code, said = self.run((), *self.container_command(), timeout=150)
        t.answer(
            "container_reads_and_cannot_write",
            self.reads(code, said) and "touch=1" in said,
            f"exit {code} {said[-200:]}",
        )
        self.unmount()
        left = self.tables()
        t.answer("unmount_leaves_no_table", not left, left)
        facts = helper.stop()
        t.answer("lock_without_force", facts.get("lock_unforced") == "ok", facts)
        t.answer(
            "detached_after_handle_closed",
            facts.get("attached_after_close") == "False" and not drive_present(),
            facts.get("attached_after_close"),
        )

    def check_cut_off(self) -> None:
        t = self.tally
        self.disk.diskpart(f'select vdisk file="{self.disk.file}"', "attach vdisk")
        wait_for(drive_present)
        code, said = self.disk.unlock()
        written: list[int] = []

        def write() -> None:
            with contextlib.suppress(OSError), Path(f"{LETTER}:\\data\\junk.bin").open("wb") as f:
                for _ in range(4000):
                    f.write(self.disk.big[: 1 << 16])
                    f.flush()
                    written.append(1)
                    time.sleep(0.005)

        writer = threading.Thread(target=write)
        writer.start()
        time.sleep(2)
        self.disk.detach()
        writer.join(timeout=60)
        t.info("cut_off", f"unlock exit {code} {said}; blocks written before: {len(written)}")
        helper = Helper(self.disk, "after-cut")
        ready = helper.ready()
        facts = helper.facts()
        good = False
        detail = facts.get("error", "")
        if ready:
            self.wait_boot()
            self.mount()
            code, said = self.run(self.user, "sha256sum", f"{MOUNT}/data/big.bin")
            good = self.reads(code, said)
            _, dirty = self.run((), "fsutil.exe", "dirty", "query", f"{LETTER}:")
            detail = f"hash exit {code}, agrees {good}; {dirty}"
            self.unmount()
            helper.stop()
        helper.kill()
        t.answer("opens_read_only_after_cut_off", good, detail)

    # 2

    def check_handle(self) -> None:
        t = self.tally
        # The counter-check: with a permanent lifetime a killed helper leaves the disk attached.
        helper = Helper(self.disk, "permanent", "-Permanent")
        ready = helper.ready()
        helper.kill()
        time.sleep(5)
        attached = self.disk.attached()
        t.answer("permanent_attachment_survives_kill", ready and attached, f"attached {attached}")
        self.disk.detach()

        helper = Helper(self.disk, "killed")
        ready = helper.ready()
        attached_before = self.disk.attached()
        helper.kill()
        gone = wait_for(lambda: not self.disk.attached())
        t.answer(
            "killed_helper_detaches",
            ready and attached_before and gone,
            f"attached before {attached_before}, detached {gone}, drive {drive_present()}",
        )
        self.disk.detach()

        again = Helper(self.disk, "again")
        ready = again.ready()
        state = again.facts().get("locked_before")
        t.answer("locked_when_attached_again", ready and state == "Locked", state)
        again.stop()

        helper = Helper(self.disk, "busy")
        ready = helper.ready()
        self.wait_boot()
        code, said = self.mount()
        holding = subprocess.Popen(
            [*self.root, "sh", "-c", f"exec 3<{MOUNT}/data/big.bin; echo open; sleep 120"],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
        )
        assert holding.stdout is not None
        line = holding.stdout.readline()
        helper.kill()
        gone = wait_for(lambda: not self.disk.attached())
        t.answer(
            "killed_helper_detaches_with_wsl_file_open",
            ready and code == 0 and line.strip() == b"open" and gone,
            f"mount exit {code} {said}; detached {gone}, drive {drive_present()}",
        )
        code, said = self.run(self.root, "head", "-c", "64", f"{MOUNT}/vault.id")
        t.info("mount_after_the_disk_went", f"read exit {code} {said}; tables {self.tables()}")
        holding.kill()
        holding.wait()
        self.cleanup()

        helper = Helper(self.disk, "window", window=True)
        ready = helper.ready()
        window = int(helper.facts().get("window", "0"))
        user32 = ctypes.WinDLL("user32", use_last_error=True)
        posted = bool(window) and user32.PostMessageW(ctypes.c_void_p(window), 0x10, 0, 0)
        ended = wait_for(lambda: helper.proc.poll() is not None)
        gone = wait_for(lambda: not self.disk.attached())
        t.answer(
            "closed_window_detaches",
            ready and posted and ended and gone,
            f"window {window}, posted {bool(posted)}, process ended {ended}, detached {gone}",
        )
        helper.kill()
        self.disk.detach()

    # 3

    def check_unelevated(self) -> None:
        t = self.tally
        elevated, medium = self.unelevated({"who": True})[0]
        t.answer(
            "child_is_not_elevated",
            not elevated and medium,
            f"IsUserAnAdmin {elevated}, medium integrity {medium}",
        )
        if elevated:
            return
        helper = Helper(self.disk, "unelevated")
        if not helper.ready():
            t.info("unelevated", helper.facts())
            helper.kill()
            return
        try:
            ns = [*self.root, "readlink", "/proc/self/ns/mnt"]
            look = [*self.root, "sh", "-c", TABLES]
            podman = [*self.user, "podman", "ps", "--all"]
            for first in ("elevated", "unelevated"):
                self.restart_instance()
                if first == "elevated":
                    self.wait_boot()
                    self.run((), *podman, timeout=150)
                else:
                    self.unelevated({"run": [*self.root, "true"]})
                    time.sleep(10)
                    self.unelevated({"run": podman})
                mounted, low_ns, low_read, low_tables = self.unelevated(
                    {"run": self.mount_command()},
                    {"run": ns},
                    {"run": self.container_command()},
                    {"run": look},
                )
                code, said = self.run((), *self.container_command(), timeout=150)
                high_lines = self.tables()
                low_lines = drive_lines(low_tables[1], LETTER)
                t.answer(
                    f"unelevated_mount_works_{first}_first",
                    mounted[0] == 0,
                    mounted,
                )
                t.answer(
                    f"unelevated_container_reads_{first}_first",
                    self.reads(*low_read),
                    low_read[1][-200:],
                )
                t.answer(
                    f"elevated_container_reads_{first}_first", self.reads(code, said), said[-200:]
                )
                t.info(
                    f"namespaces_{first}_first",
                    f"elevated command {self.out(self.root, 'readlink', '/proc/self/ns/mnt')}, "
                    f"not elevated {low_ns[1]}, pid 1 "
                    f"{self.out(self.root, 'readlink', '/proc/1/ns/mnt')}",
                )
                t.info(
                    f"tables_{first}_first",
                    f"drive seen by an elevated look in {namespaces(high_lines)}, "
                    f"by a look that is not in {namespaces(low_lines)}",
                )
                self.unelevated({"run": [*self.root, "umount", MOUNT]})
                left = self.tables()
                t.answer(
                    f"unelevated_unmount_leaves_none_{first}_first",
                    not left and mounted[0] == 0,
                    left,
                )
        finally:
            helper.stop()
            helper.kill()

    # 4

    def check_input_and_terminate(self) -> None:
        t = self.tally
        for kind in ("elevated", "unelevated"):
            for kill in (True, False):
                if kind == "elevated":
                    got = eof_test(self.root, kill)
                else:
                    got = self.unelevated({"eof": self.root, "kill": kill})[0]
                how = "killed" if kill else "closed"
                if not isinstance(got, dict):
                    t.info(f"end_of_input_{how}_{kind}", got)
                    continue
                good = got["started"] and not got["eof_before"] and got["eof"]
                t.answer(f"end_of_input_{how}_{kind}", good, got)
        terminate = ["wsl.exe", "--terminate", self.runner]
        self.run(self.root, "true")
        before = self.running()
        said = self.unelevated({"run": terminate})[0]
        t.answer(
            "unelevated_terminates_instance_started_elevated",
            before and not self.running(),
            said,
        )
        self.restart_instance()
        self.unelevated({"run": [*self.root, "true"]})
        before = self.running()
        done = HOST.run(terminate, timeout=60)
        t.answer(
            "elevated_terminates_instance_started_unelevated",
            before and not self.running(),
            f"running before {before}, exit {done.returncode}",
        )

    # 5: the other way WSL can serve a drive

    def check_virtiofs(self) -> None:
        settings = Path.home() / ".wslconfig"
        if settings.exists():
            self.tally.info("virtiofs", ".wslconfig exists; not touched")
            return
        helper = Helper(self.disk, "virtiofs")
        try:
            if not helper.ready():
                self.tally.info("virtiofs", helper.facts())
                return
            settings.write_text("[wsl2]\nvirtiofs=true\n", encoding="ascii", newline="\r\n")
            HOST.run(["wsl.exe", "--shutdown"], timeout=120)
            self.wait_boot()
            code, said = self.mount()
            shares = self.out(self.root, "sh", "-c", TABLES).splitlines()
            here = [line for line in shares if f" {MOUNT} " in line]
            self.tally.info("virtiofs_asked_for", f"mount exit {code} {said}; line {here}")
            self.unmount()
        finally:
            settings.unlink(missing_ok=True)
            HOST.run(["wsl.exe", "--shutdown"], timeout=120)
            helper.stop()
            helper.kill()

    # The second run: only what the first one left open.

    def check_lock(self) -> None:
        """When does a lock without force work on a disk attached read-only?"""
        t = self.tally
        variants = (
            ("read_only_nothing_mounted", ()),
            ("read_only_after_mount_and_unmount", ("mount", "unmount")),
            ("read_only_after_mount_unmount_and_terminate", ("mount", "unmount", "terminate")),
            ("read_write_counter_check", ()),
        )
        for name, steps in variants:
            switches = ("-ReadWrite",) if name.startswith("read_write") else ()
            helper = Helper(self.disk, name, *switches)
            if not helper.ready():
                t.info(f"lock_{name}", helper.facts())
                helper.kill()
                continue
            for step in steps:
                if step == "mount":
                    self.wait_boot()
                    t.info(f"mount_{name}", self.mount())
                elif step == "unmount":
                    self.unmount()
                else:
                    self.restart_instance()
            facts = helper.stop()
            t.answer(
                f"lock_without_force_{name}",
                facts.get("lock_unforced") == "ok",
                f"{facts.get('lock_unforced')}; forced {facts.get('lock_forced', 'not needed')}; "
                f"at the end {facts.get('lock_status_at_end')}",
            )
            helper.kill()
            self.cleanup()

    def check_podman_first(self) -> None:
        """Podman's own namespace exists before the disk is mounted: the unit's purpose."""
        t = self.tally
        helper = Helper(self.disk, "podman-first")
        if not helper.ready():
            t.info("podman_first", helper.facts())
            helper.kill()
            return
        self.restart_instance()
        self.wait_boot()
        self.run(self.user, "podman", "ps", "--all", timeout=150)
        code, said = self.mount()
        lines = self.tables()
        t.info("tables_podman_first", lines)
        read_only = all(" ro," in line for line in lines)
        t.answer(
            "read_only_in_every_table",
            lines and read_only,
            f"mount exit {code} {said}; in {namespaces(lines)}",
        )
        code, said = self.run((), *self.container_command(), timeout=150)
        t.answer("container_reads_podman_first", self.reads(code, said), said[-300:])
        self.unmount()
        left = self.tables()
        t.answer("unmount_reaches_every_table", not left, left)
        helper.stop()
        helper.kill()

    def check_unelevated_start(self) -> None:
        """Which kind of non-elevated token can run a command in the instance at all, when the
        virtual machine is started by it and when an elevated caller started it."""
        t = self.tally
        true = {"run": [*self.root, "true"], "timeout": 60}
        working = None
        for adjust in (False, True):
            self.adjust = adjust
            for first in ("unelevated", "elevated"):
                HOST.run(["wsl.exe", "--shutdown"], timeout=120)
                time.sleep(5)
                if first == "elevated":
                    self.wait_boot()
                got = self.unelevated(true)[0]
                good = isinstance(got, list) and got[0] == 0
                t.answer(f"unelevated_runs_a_command_{first}_first_adjusted_{adjust}", good, got)
                if good and working is None:
                    working = adjust
        if working is None:
            t.info("unelevated", "no token of this kind runs a command here: not measurable")
            return
        self.adjust = working
        for kill in (True, False):
            got = self.unelevated({"eof": self.root, "kill": kill})[0]
            how = "killed" if kill else "closed"
            if isinstance(got, dict):
                good = got["started"] and not got["eof_before"] and got["eof"]
                t.answer(f"end_of_input_{how}_unelevated", good, got)
            else:
                t.info(f"end_of_input_{how}_unelevated", got)
        self.check_unelevated()


def main(argv: list[str]) -> int:
    if argv[:1] == ["--child"]:
        return child(argv[1])
    settings = owner.state().settings
    if settings is None:
        print("== the owner's settings are not installed")
        return 1
    config = load_config(Path(argv[0]), settings)
    folder = Path(argv[1])
    folder.mkdir(parents=True)
    tally = Tally()
    disk = Disk(folder)
    probe = Probe(config, disk, tally)
    disk.create()
    probe.share_parent_at_boot()
    parts = (
        probe.check_lock,
        probe.check_cut_off,
        probe.check_podman_first,
        probe.check_unelevated_start,
    )
    for part in parts:
        print(f"== {part.__name__}", flush=True)
        try:
            part()
        except Exception:  # one part that breaks must not take the others with it
            traceback.print_exc()
            tally.broken.append(part.__name__)
        probe.cleanup()
    yes = sum(tally.answers.values())
    print(f"== {yes} of {len(tally.answers)} answers are yes; not measured: {tally.broken}")
    return 1 if tally.broken else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
