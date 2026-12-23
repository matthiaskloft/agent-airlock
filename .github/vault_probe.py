"""CI only: can an encrypted disk of Windows be the data folder of one run? Never run on a
person's machine: it makes and removes a disk, and restarts WSL.

Before a vault command is written, this measures on real WSL, with invented files:

1. mount    root in the runner instance mounts one Windows drive read-only while automatic
            mounting is off; the runner user and a container of the kit read it, nobody writes;
2. agent    the mount does not show in the agent instance's mounts, nor its files at that path;
3. detach   after the unmount nothing keeps the disk busy and Windows detaches it; with
            BitLocker it is locked when it is attached again;
4. swap     whether WSL has swap (a file on an unencrypted disk) and whether it can be off;
5. stops    a killed `wsl.exe`, a terminated instance and `wsl --shutdown` in a run: what is
            left behind, and whether the disk can still be detached.

Not covered: sleep and log-off (a CI machine cannot do either), a WSL that was started without
administrator rights, and channels other than mounts.

Lines starting with RESULT are the outcome. `yes`/`no` answers a question; `info` is a fact.
Exit 1 if a question the design depends on (NEEDED) is `no` or was not answered.

Usage: vault_probe.py <config.toml> <folder for the disk, not existing yet>
"""

from __future__ import annotations

import base64
import contextlib
import dataclasses
import hashlib
import os
import secrets
import subprocess
import sys
import time
from collections.abc import Sequence
from pathlib import Path

from agent_airlock import owner, runner
from agent_airlock.config import Config, load_config
from agent_airlock.hosts.command import RealHost
from agent_airlock.hosts.windows import wsl_exec

HOST = RealHost()
LETTER = "V"
LABEL = "CIVAULT"
PARENT = "/srv/airlock-vault"
MOUNT = PARENT + "/disk"
WORK = "/tmp/airlock-vault-probe"
BIG_BYTES = 32 * 1024 * 1024
WSLCONFIG = Path.home() / ".wslconfig"

# The questions the design depends on.
NEEDED = (
    "mount_works",
    "mount_is_read_only",
    "runner_user_reads",
    "container_reads",
    "container_cannot_write",
    "agent_sees_no_mount",
    "unmount_leaves_nothing",
    "disk_free_after_unmount",
    "disk_detaches",
    "swap_can_be_off",
    "no_mount_after_terminate",
    "disk_free_after_terminate",
    "no_mount_after_shutdown",
    "disk_free_after_shutdown",
)


class Results:
    def __init__(self) -> None:
        self.answers: dict[str, bool] = {}

    def answer(self, name: str, good: bool, detail: str) -> None:
        # Asked more than once (once per kind of disk): one `no` stays a `no`.
        self.answers[name] = good and self.answers.get(name, True)
        print(f"RESULT {'yes' if good else 'no '} {name}: {detail}", flush=True)

    def info(self, name: str, detail: str) -> None:
        print(f"RESULT info {name}: {detail}", flush=True)

    def open(self) -> list[str]:
        """The needed questions that were answered `no` or not at all."""
        return [n for n in NEEDED if not self.answers.get(n, False)]


def mounts_at(mountinfo: str, path: str) -> list[str]:
    """The lines of /proc/<pid>/mountinfo whose mount point is `path` or below it."""
    found = []
    for line in mountinfo.splitlines():
        fields = line.split(" ")
        if len(fields) > 5 and (fields[4] == path or fields[4].startswith(path + "/")):
            found.append(line)
    return found


def windows_mounts(mountinfo: str) -> list[str]:
    """The lines of mounts whose file system type is one WSL uses for Windows drives."""
    found = []
    for line in mountinfo.splitlines():
        after = line.partition(" - ")[2].split(" ")
        if after[0] in ("9p", "drvfs", "virtiofs"):
            found.append(line)
    return found


def new_lines(before: Sequence[str], after: Sequence[str]) -> list[str]:
    """Mounts in `after` that were not there before, compared without the mount IDs."""

    def key(line: str) -> str:
        return line.split(" ", 2)[-1]

    known = {key(line) for line in before}
    return [line for line in after if key(line) not in known]


def swap_in_use(swaps: str) -> bool:
    """Whether /proc/swaps names a swap area under its heading."""
    return len([line for line in swaps.splitlines() if line.strip()]) > 1


def powershell(script: str, timeout: int = 180, secret: str = "") -> tuple[int, str]:
    """Exit code and stdout, or stderr after a failure. Encoded: no quoting on the way."""
    script = "$ProgressPreference = 'SilentlyContinue'\n" + script
    encoded = base64.b64encode(script.encode("utf-16-le")).decode("ascii")
    # Started below PowerShell 7, Windows PowerShell inherits its module path and then finds the
    # wrong modules (BitLocker's among them).
    env = {k: v for k, v in os.environ.items() if k.upper() != "PSMODULEPATH"}
    env["VAULT_PROBE_SECRET"] = secret  # not in the script, whose lines error messages quote
    shell = ["powershell.exe", "-NoProfile", "-NonInteractive", "-OutputFormat", "Text"]
    done = subprocess.run(
        [*shell, "-EncodedCommand", encoded],
        env=env,
        capture_output=True,
        timeout=timeout,
        check=False,
    )
    kept = done.stdout if done.returncode == 0 else done.stdout + done.stderr
    return done.returncode, kept.decode("utf-8", "replace").strip()


def diskpart(*lines: str) -> tuple[int, str]:
    text = "\r\n".join((*lines, "exit", "")).encode("ascii")
    done = subprocess.run(["diskpart.exe"], input=text, capture_output=True, check=False)
    return done.returncode, done.stdout.decode("utf-8", "replace")


# Asks Windows for the volume alone, as a lock without force does: refused while any program,
# WSL's file server included, has a file of it open.
FREE = r"""
Add-Type -Namespace K -Name N -MemberDefinition @'
[DllImport("kernel32.dll", SetLastError=true, CharSet=CharSet.Unicode)] public static extern
Microsoft.Win32.SafeHandles.SafeFileHandle CreateFileW(string n, uint a, uint s, IntPtr p,
uint d, uint f, IntPtr t);
[DllImport("kernel32.dll", SetLastError=true)] public static extern bool DeviceIoControl(
Microsoft.Win32.SafeHandles.SafeFileHandle h, uint c, IntPtr i, uint il, IntPtr o, uint ol,
out uint r, IntPtr v);
'@
$h = [K.N]::CreateFileW('\\.\LETTER:', 3221225472, 3, [IntPtr]::Zero, 3, 0, [IntPtr]::Zero)
if ($h.IsInvalid) { 'not opened'; exit 3 }
$r = [uint32]0
$ok = [K.N]::DeviceIoControl($h, 0x90018, [IntPtr]::Zero, 0, [IntPtr]::Zero, 0, [ref]$r,
  [IntPtr]::Zero)
$e = [Runtime.InteropServices.Marshal]::GetLastWin32Error()
$h.Close()
if ($ok) { 'free' } else { "busy (error $e)" }
""".replace("LETTER", LETTER)


def volume_free(tries: int = 10) -> tuple[bool, str]:
    """Whether nothing has the volume open; how many tries (about 1 s apart) it took."""
    said = ""
    for attempt in range(1, tries + 1):
        _, said = powershell(FREE)
        if said == "free":
            return True, f"free at try {attempt} of {tries}"
        if attempt < tries:
            time.sleep(1)
    return False, f"{said} at each of {tries} tries"


def drive_present() -> bool:
    return Path(f"{LETTER}:\\").exists()


class Disk:
    """A disk file made for this probe, with BitLocker if this Windows can."""

    def __init__(self, folder: Path, results: Results) -> None:
        self.file = folder / "vault.vhdx"
        self.results = results
        self.password = secrets.token_hex(16)  # of this disk only, which holds invented files
        self.encrypted = False
        self.vault_id = secrets.token_hex(16)
        self.big = secrets.token_bytes(1024 * 1024) * (BIG_BYTES // (1024 * 1024))

    def _unlock_script(self) -> str:
        return (
            f"$p = ConvertTo-SecureString $env:VAULT_PROBE_SECRET -AsPlainText -Force; "
            f"Unlock-BitLocker -MountPoint '{LETTER}:' -Password $p -ErrorAction Stop | Out-Null"
        )

    def create(self) -> None:
        code, said = diskpart(
            f'create vdisk file="{self.file}" maximum=512 type=expandable',
            "attach vdisk",
            "convert gpt",
            "create partition primary",
            f"format fs=ntfs label={LABEL} quick",
            f"assign letter={LETTER}",
        )
        if not drive_present():
            print(said)
            raise SystemExit(f"== the disk could not be made (diskpart exit {code})")
        self._encrypt()
        root = Path(f"{LETTER}:\\")
        (root / "vault.id").write_text(self.vault_id + "\n", encoding="ascii")
        (root / "data").mkdir()
        (root / "data" / "big.bin").write_bytes(self.big)
        self.results.info("disk", f"NTFS on a disk file, BitLocker {self.encrypted}")

    def _encrypt(self) -> None:
        code, said = powershell(
            "$ErrorActionPreference = 'Stop'; "
            f"$p = ConvertTo-SecureString $env:VAULT_PROBE_SECRET -AsPlainText -Force; "
            f"Enable-BitLocker -MountPoint '{LETTER}:' -EncryptionMethod XtsAes256 "
            "-UsedSpaceOnly -PasswordProtector -Password $p | Out-Null; "
            f"(Get-BitLockerVolume -MountPoint '{LETTER}:').ProtectionStatus",
            secret=self.password,
        )
        for _ in range(60):
            if code != 0:
                break
            _, state = powershell(
                f"(Get-BitLockerVolume -MountPoint '{LETTER}:').VolumeStatus.ToString()"
            )
            if state == "FullyEncrypted":
                self.encrypted = True
                return
            time.sleep(1)
        self.results.info("bitlocker", f"not usable here (exit {code}): {said[:600]}")

    def attach(self) -> bool:
        diskpart(f'select vdisk file="{self.file}"', "attach vdisk")
        for _ in range(20):
            _, letters = powershell(
                f"(Get-Partition | Where-Object DriveLetter -eq '{LETTER}').DriveLetter"
            )
            if letters == LETTER:
                break
            time.sleep(1)
        if self.encrypted:
            _, state = powershell(
                f"(Get-BitLockerVolume -MountPoint '{LETTER}:').LockStatus.ToString()"
            )
            self.results.answer(
                "locked_when_attached_again", state == "Locked", f"LockStatus {state}"
            )
            code, said = powershell(self._unlock_script(), secret=self.password)
            if code != 0:
                print(said)
        return drive_present()

    def detach(self) -> bool:
        diskpart(f'select vdisk file="{self.file}"', "detach vdisk")
        for _ in range(10):
            if not drive_present():
                return True
            time.sleep(1)
        return False


class Probe:
    def __init__(self, config: Config, disk: Disk, results: Results) -> None:
        self.config = config
        self.disk = disk
        self.results = results
        win = config.windows
        self.runner = win.runner_distribution
        self.agent = win.agent_distribution
        self.runner_root = wsl_exec(self.runner, "root")
        self.agent_root = wsl_exec(self.agent, "root")
        self.agent_user = wsl_exec(self.agent, win.agent_user)
        user = wsl_exec(self.runner, win.runner_user)
        self.uid, self.gid = self.out(user, "id", "-u"), self.out(user, "id", "-g")
        # A second `env`: the kit's time limit goes right behind the prefix of wsl_exec.
        self.user = (*user, "env", f"XDG_RUNTIME_DIR=/run/user/{self.uid}")
        self.image = config.image_digests[0]

    def run(self, prefix: Sequence[str], *command: str, timeout: int = 60) -> tuple[int, str]:
        done = HOST.run([*prefix, *command], timeout=timeout)
        return done.returncode, (done.stdout + done.stderr).decode("utf-8", "replace").strip()

    def out(self, prefix: Sequence[str], *command: str) -> str:
        return HOST.run([*prefix, *command]).stdout.decode("utf-8", "replace").strip()

    def share_parent(self) -> None:
        """Make the folder above the mount one whose later mounts and unmounts reach Podman's
        own namespace (a boot unit's work on an owner's machine). Podman's namespace is made
        anew afterwards, and before the disk is mounted."""
        self.run(self.runner_root, "mkdir", "-p", MOUNT)
        info = self.out(self.runner_root, "cat", "/proc/self/mountinfo")
        if not mounts_at(info, PARENT):
            self.run(self.runner_root, "mount", "--bind", PARENT, PARENT)
            self.run(self.runner_root, "mount", "--make-shared", PARENT)
        self.new_podman_namespace()
        self.run(self.user, "podman", "ps", "--all")

    def new_podman_namespace(self) -> None:
        self.run(self.user, "podman", "system", "migrate")

    def mount(self) -> tuple[int, str]:
        self.run(self.runner_root, "mkdir", "-p", MOUNT)
        options = f"ro,nosuid,nodev,noexec,uid={self.uid},gid={self.gid},umask=077"
        return self.run(
            self.runner_root, "mount", "-t", "drvfs", "-o", options, f"{LETTER}:", MOUNT
        )

    def unmount(self) -> tuple[int, str]:
        return self.run(self.runner_root, "umount", MOUNT)

    def container_argv(self, script: str, name: str) -> list[str]:
        """The kit's own container command, with the mounted disk as /data."""
        run = dataclasses.replace(self.config.run, entry=("sh", "-c", script))
        paths = runner.RunPaths(code=f"{WORK}/code", data=f"{MOUNT}/data", out=f"{WORK}/out")
        config = dataclasses.replace(self.config, run=run)
        return runner.podman_argv(config, paths, self.image, name)

    def container(self, script: str) -> tuple[int, str]:
        name = "airlock-run-" + secrets.token_hex(8)
        return self.run(self.user, *self.container_argv(script, name), timeout=120)

    def prepare_folders(self) -> None:
        self.run(self.user, "podman", "unshare", "rm", "-rf", "--", WORK)
        self.run(self.user, "mkdir", "-p", f"{WORK}/code", f"{WORK}/out")

    def processes_with_mount(self) -> str:
        """The processes of the runner instance whose mounts include the drive, at any path (in
        a container it is /data): Podman's own namespace could hold what the others dropped."""
        code, said = self.run(
            self.runner_root,
            "sh",
            "-c",
            f"grep -l 'path={LETTER}:' /proc/[0-9]*/mountinfo 2>/dev/null | "
            'while read f; do p=${f%/mountinfo}; echo "${p#/proc/} $(cat $p/comm)"; done',
        )
        return said if code == 0 else f"unreadable (exit {code})"

    # 1

    def check_mount(self) -> None:
        r = self.results
        # Podman's own namespace exists before the disk is mounted, as on an owner's machine.
        self.run(self.user, "podman", "ps", "--all")
        code, said = self.mount()
        info = self.out(self.runner_root, "cat", "/proc/self/mountinfo")
        lines = mounts_at(info, MOUNT)
        r.answer("mount_works", code == 0 and len(lines) == 1, f"exit {code}; {lines or said}")
        r.info("runner_root_reads", self.out(self.runner_root, "ls", "-ln", MOUNT))
        code, said = self.run(self.runner_root, "touch", f"{MOUNT}/root-wrote")
        wrote = Path(f"{LETTER}:\\root-wrote").exists()
        r.answer("mount_is_read_only", code != 0 and not wrote, f"root's touch: {said}")
        got = self.out(self.user, "cat", f"{MOUNT}/vault.id")
        r.answer("runner_user_reads", got == self.disk.vault_id, "the ID file's content agrees")
        code, said = self.run(wsl_exec(self.runner, "nobody"), "cat", f"{MOUNT}/vault.id")
        r.answer("other_user_cannot_read", code != 0, said if code else "it was read")

    def container_reads(self) -> tuple[bool, str]:
        started = time.monotonic()
        code, said = self.container("sha256sum /data/big.bin; id -u; ls -ln /data")
        want = hashlib.sha256(self.disk.big).hexdigest()
        seconds = time.monotonic() - started
        detail = f"exit {code}; {BIG_BYTES >> 20} MiB in {seconds:.1f} s with the start; "
        detail += "hash agrees" if want in said else said[:400]
        return code == 0 and want in said, detail

    def check_namespace_restart(self) -> None:
        """The disk mounted after Podman's namespace was made, and that namespace made anew."""
        r = self.results
        good, detail = self.container_reads()
        r.info("container_as_it_is", f"reads {good}: {detail}")
        self.new_podman_namespace()
        good, detail = self.container_reads()
        r.info("container_after_migrate", f"reads {good}: {detail}")
        self.unmount()
        r.info("unmount_after_migrate", f"still mounted for: {self.processes_with_mount()}")
        self.new_podman_namespace()
        r.info("and_migrated_again", f"still mounted for: {self.processes_with_mount()}")

    def check_shared_parent(self) -> None:
        """The same with the parent folder shared: the way the other checks go on with."""
        r = self.results
        self.share_parent()
        code, said = self.mount()
        r.info("mount_below_shared_parent", f"exit {code} {said}")
        good, detail = self.container_reads()
        r.answer("container_reads", good, detail)
        code, said = self.container("touch /data/container-wrote; echo touch=$?")
        wrote = Path(f"{LETTER}:\\data\\container-wrote").exists()
        good = code == 0 and "touch=1" in said and not wrote
        r.answer("container_cannot_write", good, said)

    # 2

    def check_agent(self, before: Sequence[str]) -> None:
        """The agent instance's mounts now against those before the disk was mounted."""
        info = self.out(self.agent_root, "cat", "/proc/self/mountinfo")
        first = self.out(self.agent_root, "cat", "/proc/1/mountinfo")
        new = new_lines(before, info.splitlines())
        found = mounts_at(info, MOUNT) + mounts_at(first, MOUNT)
        # The same look must find the mount where it is, or finding none says nothing.
        control = mounts_at(self.out(self.runner_root, "cat", "/proc/self/mountinfo"), MOUNT)
        readable = [
            self.run(prefix, "cat", f"{MOUNT}/vault.id")[0] == 0
            for prefix in (self.agent_root, self.agent_user)
        ]
        # Mounts of other kinds may appear while the instance starts; they are only shown.
        shown = bool(windows_mounts("\n".join(new)) or found or any(readable))
        good = bool(before and info and first and control) and not shown
        self.results.answer(
            "agent_sees_no_mount",
            good,
            f"new mounts {new}; at the vault's path {found}; read there {readable};"
            f" the same look in the runner instance finds {len(control)}",
        )
        self.results.info("agent_windows_mounts", str(windows_mounts(info)))

    # 3

    def check_detach(self, kind: str) -> None:
        r = self.results
        code, said = self.unmount()
        left = self.processes_with_mount()
        r.answer("unmount_leaves_nothing", code == 0 and not left, f"exit {code} {said}; {left}")
        free, detail = volume_free()
        r.answer("disk_free_after_unmount", free, f"{kind}: {detail}")
        r.answer("disk_detaches", self.disk.detach(), f"{kind}: the drive letter is gone")

    # 5

    def start_long_run(self) -> tuple[subprocess.Popen[bytes], str] | None:
        """A container that holds a file of the vault open and writes a heartbeat."""
        self.prepare_folders()
        name = "airlock-run-" + secrets.token_hex(8)
        script = "exec 3</data/big.bin; while :; do date +%s >/out/beat; sleep 1; done"
        argv = [*self.user, *self.container_argv(script, name)]
        proc = subprocess.Popen(
            argv, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
        )
        for _ in range(30):
            if self.run(self.user, "test", "-e", f"{WORK}/out/beat")[0] == 0:
                return proc, name
            time.sleep(1)
        proc.kill()
        self.results.info("long_run", "did not start")
        return None

    def check_killed_client(self) -> None:
        """Windows' side of the run is killed: does the container go on?"""
        started = self.start_long_run()
        if started is None:
            return
        proc, name = started
        busy, detail = volume_free(tries=1)
        self.results.info("disk_during_a_run", f"{detail} (expected busy: {not busy})")
        proc.kill()
        proc.wait()
        time.sleep(3)
        code, _ = self.run(self.user, "podman", "container", "exists", name)
        state = {0: "still runs", 1: "is gone"}.get(code, f"unknown (exit {code})")
        self.results.info("killed_wsl_exe", f"after 3 s the container {state}")
        code, said = self.unmount()
        left = self.processes_with_mount()
        self.results.info("unmount_during_a_run", f"exit {code} {said}; mounted for: {left}")
        self.run(self.user, "podman", "rm", "--force", "--time=0", "--ignore", name)
        code, said = self.unmount() if code else (0, "")
        left = self.processes_with_mount()
        self.results.answer(
            "unmount_after_forced_end", code == 0 and not left, f"exit {code} {said}; {left}"
        )

    def check_stop(self, name: str, argv: list[str]) -> None:
        """The instance (or all of WSL) stops while a run has a file of the vault open."""
        r = self.results
        self.share_parent()
        code, said = self.mount()
        started = self.start_long_run() if code == 0 else None
        if started is None:
            r.answer(f"no_mount_after_{name}", False, f"no run to stop; mount exit {code} {said}")
            return
        proc, container = started
        done = HOST.run(argv, timeout=120)
        with contextlib.suppress(subprocess.TimeoutExpired):
            proc.wait(timeout=30)
        proc.kill()
        # First Windows alone, before a command starts the instance again.
        free, detail = volume_free()
        r.answer(f"disk_free_after_{name}", free, f"stop exit {done.returncode}; {detail}")
        info = self.out(self.runner_root, "cat", "/proc/self/mountinfo")
        lines = mounts_at(info, MOUNT)
        r.answer(f"no_mount_after_{name}", bool(info) and not lines, f"mounts {lines}")
        _, left = self.run(self.user, "podman", "ps", "--all", "--format", "{{.Names}} {{.Status}}")
        r.info(f"containers_after_{name}", f"{left or 'none'} (the run was {container})")
        self.run(self.user, "podman", "rm", "--force", "--time=0", "--ignore", container)

    # 4

    def check_swap(self) -> None:
        r = self.results
        swaps = self.out(self.runner_root, "cat", "/proc/swaps")
        r.info("swap_as_installed", f"in use: {swap_in_use(swaps)}; {swaps.splitlines()}")
        _, said = self.container("cat /sys/fs/cgroup/memory.swap.max")
        r.info("container_swap_limit", said)
        if WSLCONFIG.exists():
            r.info("swap_off", ".wslconfig exists; not touched")
            return
        WSLCONFIG.write_text("[wsl2]\nswap=0\n", encoding="ascii", newline="\r\n")
        try:
            HOST.run(["wsl.exe", "--shutdown"], timeout=120)
            swaps = self.out(self.runner_root, "cat", "/proc/swaps")
            off = swaps.startswith("Filename") and not swap_in_use(swaps)
            r.answer("swap_can_be_off", off, f"with [wsl2] swap=0: {swaps.splitlines()}")
        finally:
            WSLCONFIG.unlink()
            HOST.run(["wsl.exe", "--shutdown"], timeout=120)


def main(argv: list[str]) -> int:
    settings = owner.state().settings
    if settings is None:
        print("== the owner's settings are not installed")
        return 1
    config = load_config(Path(argv[0]), settings)
    folder = Path(argv[1])
    folder.mkdir(parents=True)
    results = Results()
    probe = Probe(config, disk := Disk(folder, results), results)
    probe.prepare_folders()
    # Before the disk exists, so that what the agent instance shows later is compared with it.
    before = probe.out(probe.agent_root, "cat", "/proc/self/mountinfo").splitlines()
    disk.create()
    try:
        probe.check_mount()
        probe.check_agent(before)
        probe.check_namespace_restart()
        probe.check_shared_parent()
        probe.check_agent(before)
        probe.check_detach("first time")
        if not disk.attach():
            raise SystemExit("== the disk could not be attached again")
        probe.share_parent()
        code, said = probe.mount()
        results.info("mount_after_attach_again", f"exit {code} {said}")
        probe.check_killed_client()
        probe.check_stop("terminate", ["wsl.exe", "--terminate", probe.runner])
        probe.check_stop("shutdown", ["wsl.exe", "--shutdown"])
        results.answer("disk_detaches", disk.detach(), "after the stops")
        if not disk.attach():
            raise SystemExit("== the disk could not be attached a third time")
        probe.share_parent()
        probe.mount()
        probe.prepare_folders()
        probe.check_swap()
    finally:
        disk.detach()
    left = results.open()
    print(f"== {len(NEEDED) - len(left)} of {len(NEEDED)} needed answers are yes; open: {left}")
    return 1 if left else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
