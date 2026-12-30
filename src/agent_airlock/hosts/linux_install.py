"""The Linux half of install: provision a runner host (docs/install-linux.md).

It runs on a plain Debian-family Linux machine with systemd (`airlock provision`), and inside the
runner instance of a Windows host, called by the Windows half through `wsl.exe --exec`. Run by the
owner, never by an agent.

Like the Windows half it is a dry run by default, and it never overwrites. The one thing it
removes is a virtual environment that an unfinished run left, before a kit is recorded. Every file
it would write must be absent or already hold exactly the bytes it would write; anything else
refuses the whole provisioning before the first change. Files are written with `dd conv=excl`,
which fails instead of overwriting if a file appeared after the plan was made.

Two phases. Phase A makes the user, installs the packages, gives sub-ids, delegates the cgroup
controllers and lets the user's systemd manager linger. Phase B needs the user's uid: it mounts
the output area and installs the kit, the owner's files and the launcher, and writes the kit pin
last. In a dry run where the user does not exist yet, phase B shows `<uid>` and `<gid>`.
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Callable, Sequence
from dataclasses import dataclass

from agent_airlock import vault, zone
from agent_airlock.code import MIN_GIT, git_new_enough
from agent_airlock.config import RunSettings, size_bytes
from agent_airlock.hosts import agent_room, linux
from agent_airlock.hosts.command import Host
from agent_airlock.hosts.linux import Target
from agent_airlock.hosts.plan import (
    EXIT_OK,
    EXIT_REFUSED,
    SHARED,
    USER_TIMEOUT,
    InstallRefusedError,
    Outcome,
    Plan,
    Step,
    print_plan,
    print_steps,
    run_steps,
    under_umask,
    write_new,
)
from agent_airlock.hosts.windows import OK, WRONG, folder_probe, folder_refusal, owned_probe

APT_TIMEOUT = 1800
PIP_TIMEOUT = 600
ASSUMED_PAGE = 4096
_HEX64 = re.compile(r"[0-9a-f]{64}", re.ASCII)
_PAGE = re.compile(r"([1-9][0-9]{2,7})\n?", re.ASCII)


@dataclass(frozen=True)
class Settings:
    """What provisioning needs from the owner: the limits, the pinned kit, the owner's files."""

    output_size: int  # bytes, from [run] output_size
    output_entries: int  # from [run] output_entries
    wheel: str  # file name of the kit's wheel, pinned in the owner's pins file
    wheel_sha256: str
    wheel_data: bytes | None  # its bytes, checked against the pin; None: not given (dry run)
    # The bytes of the owner's settings file, as read from its trusted place; like pins_text.
    owner_text: bytes
    # The bytes of the owner's pins file, as read from its trusted place. On a plain Linux
    # machine that place is PINS_PATH itself, so nothing is written; in the runner instance of
    # a Windows host they are installed there, so that doctor and the self-test inside it
    # compare against the same pins.
    pins_text: bytes

    def expected(self) -> linux.Expected:
        return linux.Expected(self.output_size, self.output_entries, self.wheel, self.wheel_sha256)


def check_settings(settings: Settings) -> None:
    if linux.WHEEL_NAME.fullmatch(settings.wheel) is None:
        raise InstallRefusedError("the pinned wheel name is not allowed")
    if _HEX64.fullmatch(settings.wheel_sha256) is None:
        raise InstallRefusedError("the pinned wheel SHA-256 is not valid")
    data = settings.wheel_data
    if data is not None and hashlib.sha256(data).hexdigest() != settings.wheel_sha256:
        # Both are 64 hex digits (the pin was checked above): nothing of the file is printed.
        raise InstallRefusedError(
            f"the wheel file has SHA-256 {hashlib.sha256(data).hexdigest()}, not the pinned"
            f" {settings.wheel_sha256}"
        )
    if not 1 <= settings.output_entries <= 10**9:
        raise InstallRefusedError("output_entries is not allowed")


def _read_state(host: Host, target: Target, path: str, content: bytes) -> bool:
    """True if the file must be written, False if it already holds `content`. Raises if the
    path holds anything else or cannot be read."""
    code = host.run(list(target.root("test", "-e", path))).returncode
    if code == 1:
        return True
    if code != 0:
        raise InstallRefusedError(f"cannot check whether {path} exists")
    done = host.run(list(target.root("cat", path)))
    if done.returncode != 0:
        raise InstallRefusedError(f"{path} exists but cannot be read; nothing is overwritten")
    if done.stdout != content:
        raise InstallRefusedError(f"{path} exists with other content; nothing is overwritten")
    return False


def _write(target: Target, title: str, path: str, content: bytes, mode: str = "0644") -> list[Step]:
    """Write a new file, root's alone (plan.write_new), then set its owner and mode."""
    return [
        Step(
            title,
            write_new(target.root_prefix, path),
            instance=target.instance,
            stdin=content,
            writes=path,
        ),
        *_own(target, path, mode),
    ]


def _own(target: Target, path: str, mode: str, owner: str = "root") -> list[Step]:
    return [
        Step(
            f"make {path} {owner}'s",
            target.root("chown", f"{owner}:{owner}", path),
            target.instance,
        ),
        Step(
            f"set the mode of {path} to {mode}", target.root("chmod", mode, path), target.instance
        ),
    ]


def leftover_venv(target: Target, host: Host, venv: str) -> bool:
    """Whether an earlier run left an environment at `venv`, which no record names: venv_steps
    removes it. Raises if something else than a folder of root's is there (a link is not
    followed)."""
    done = host.run(
        list(target.root("find", venv, "-maxdepth", "0", "-type", "d", "-user", "root", "-print"))
    )
    if done.returncode == 1:
        return False
    if done.returncode == 0 and done.stdout == f"{venv}\n".encode("ascii"):
        return True
    raise InstallRefusedError(
        f"{venv} is not a folder of root's (a link is not one); it is left as it is"
    )


def user_folder_missing(target: Target, host: Host, folder: str) -> bool:
    """Whether a folder of the runner user's is still to be made. Raises if something else is at
    its place: a link (not followed), a file, another owner or mode."""
    done = host.run(list(target.root(*owned_probe(folder, "0700", "d", target.user))))
    if done.returncode == 1:
        return True
    if done.returncode == 0 and done.stdout == f"{folder}\n".encode("ascii"):
        return False
    raise InstallRefusedError(
        f"{folder} is not a folder of {target.user}'s with mode 0700 (a link is not one); it is"
        " left as it is"
    )


def user_folder_steps(target: Target, folder: str, what: str) -> list[Step]:
    """Make a missing folder of the runner user's and check it. The ledger folder lies in a
    folder of root's, so root makes it. The folders inside it are made by the runner user: root
    creates and changes nothing in a folder that belongs to that user."""
    title = f"make the {what}, owned by {target.user}"
    if folder == linux.LEDGER_DIR:
        make = Step(
            title,
            target.root(
                "install", "-d", "-m", "0700", "-o", target.user, "-g", target.user, folder
            ),
            target.instance,
            unless=target.root("test", "-d", folder),
        )
    else:
        make = Step(
            title,
            target.as_user("mkdir", "-m", "0700", "--", folder),
            target.instance,
            unless=target.as_user("test", "-d", folder),
        )
    expected = f"{folder}\n".encode("ascii")
    return [
        make,
        Step(
            f"check {folder}",
            target.as_user(*owned_probe(folder, "0700", "d", target.user)),
            target.instance,
            require=lambda out: out == expected,
            require_text=f"a folder of {target.user}'s, mode 0700, and no link",
        ),
    ]


def venv_steps(target: Target, venv: str, wheel: str, first: Sequence[Step] = ()) -> list[Step]:
    """A virtual environment holding the kit from `wheel` alone, made anew. Its folder is closed
    to everyone but root while root fills it and opened last; venv and pip run under a umask of
    their own, so that nothing in it is ever writable by another account. -I: the caller's
    folder and environment are not looked in for modules (a venv.py or pip.py there would
    otherwise run as root). `first` runs in the new folder before anything else does."""
    where = target.instance

    def filling(*command: str) -> tuple[str, ...]:
        return under_umask(target.root_prefix, SHARED, *command)

    return [
        Step(
            f"remove what an earlier, unfinished run left at {venv}",
            target.root("rm", "-rf", "--", venv),
            where,
        ),
        Step(
            "make the folder of the virtual environment, closed to everyone but root",
            target.root("install", "-d", "-m", "0700", "-o", "root", "-g", "root", venv),
            where,
        ),
        *first,
        Step(
            "make the kit's virtual environment",
            filling("python3", "-I", "-m", "venv", venv),
            where,
        ),
        Step(
            "install the kit from the wheel only (no index, no other package)",
            filling(
                f"{venv}/bin/python", "-I", "-m", "pip", "install",
                "--no-index", "--no-deps", "--no-cache-dir", wheel,
            ),
            where,
            timeout=PIP_TIMEOUT,
        ),
        Step(
            "take write access to the virtual environment from everyone but root",
            target.root("chmod", "-R", "go-w", venv),
            where,
        ),
        Step("open the finished environment", target.root("chmod", "0755", venv), where),
    ]  # fmt: skip


def loose_check(target: Target) -> Step:
    """Stop unless every file of the kit is root's alone (linux.find_loose)."""
    return Step(
        "check that no file of the kit can be written by others",
        target.root(*linux.find_loose((linux.KIT_DIR,))),
        target.instance,
        require=lambda out: out == b"",
        require_text="no file",
    )


def pins_steps(target: Target, data: bytes, title: str) -> list[Step]:
    return trusted_steps(target, [(linux.PINS_PATH, data, title)])


def trusted_steps(target: Target, files: Sequence[tuple[str, bytes, str]]) -> list[Step]:
    """Create the owner's files (the pins, the owner settings) with their folder, root's and
    writable by root alone; `files` are path, content and title. The folder is made only if it is
    missing, and a file only if nothing is at its place (dd conv=excl).

    While a file is written the folder is closed to everyone but root (mode 0700), so that
    no other account can open the new file before its owner and mode are set: an open handle
    would outlive the chmod. dd makes the file under a umask of its own (plan.write_new).
    """
    folder = ("install", "-d", "-m", "0700", "-o", "root", "-g", "root", linux.PINS_DIR)
    return [
        Step(
            "make the folder of the owner's files",
            target.root(*folder),
            target.instance,
            unless=target.root("test", "-d", linux.PINS_DIR),
        ),
        *_own(target, linux.PINS_DIR, "0700"),
        *(step for path, data, title in files for step in _write(target, title, path, data)),
        Step(
            f"set the mode of {linux.PINS_DIR} to 0755",
            target.root("chmod", "0755", linux.PINS_DIR),
            target.instance,
        ),
    ]


def _packages_installed(stdout: bytes) -> bool:
    """`dpkg-query` shows every package as installed (status ii)."""
    return stdout == b"ii \n" * len(linux.PACKAGES)


def packages_query(target: Target) -> tuple[str, ...]:
    return target.root("dpkg-query", "-W", "-f=${db:Status-Abbrev}\\n", *linux.PACKAGES)


def preflight(target: Target, host: Host) -> list[str]:
    """Read-only checks before anything is planned. Returns notes; raises if the host cannot be
    provisioned."""
    if not linux.valid_user(target.user):
        raise InstallRefusedError("the runner user name is not allowed")
    probes = (
        (
            ("test", "-d", "/run/systemd/system"),
            "systemd is not the init system (on WSL: [boot] systemd=true in /etc/wsl.conf and a"
            " restart of the instance; elsewhere a distribution started by systemd)",
            "systemd is the init system",
        ),
        (
            ("test", "-f", "/sys/fs/cgroup/cgroup.controllers"),
            "the cgroup v2 hierarchy is not mounted at /sys/fs/cgroup",
            "cgroup v2 is mounted",
        ),
        (
            ("test", "-x", "/usr/bin/apt-get"),
            "apt-get was not found: only Debian-family systems are supported",
            "apt-get is present",
        ),
    )
    notes = []
    for command, refusal, note in probes:
        code = host.run(list(target.root(*command))).returncode
        if code == 1:
            raise InstallRefusedError(refusal)
        if code != 0:
            raise InstallRefusedError(f"the host cannot be read (exit code {code})")
        notes.append(note)
    return notes


def _user_state(target: Target, host: Host) -> int | None:
    """The user's uid; None if there is no such user. Raises for root or an unreadable answer."""
    done = host.run(list(target.root("id", "-u", target.user)))
    if done.returncode == 1:
        return None
    if done.returncode == 0:
        if done.stdout.strip() == b"0":
            raise InstallRefusedError(f"{target.user} is root under another name")
        uid = linux.parse_uid(done.stdout)
        if uid is not None:
            return uid
    raise InstallRefusedError("the user database cannot be read")


def check_folders(target: Target, host: Host, folders: Sequence[str]) -> None:
    """Raise unless each of these folders that exists is a folder (no link) of root's that no
    other account may write to: root writes files into them by name."""
    done = host.run(list(target.root(*folder_probe(folders))))
    problem = folder_refusal(done.returncode, done.stdout, target.instance)
    if problem is not None:
        raise InstallRefusedError(problem)


def base_plan(
    target: Target,
    host: Host,
    settings: Settings,
    *,
    fresh: bool,
    user_made: bool = False,
    delegate: bool = True,
) -> Plan:
    """Phase A. With `fresh` the host does not exist yet (a WSL instance not yet imported):
    nothing is read and everything is assumed absent, except the user if `user_made` (the
    Windows half creates it). Without `delegate` the drop-in is left to the caller (`update`
    replaces one that differs). Such a plan is only printed: before it runs it is made again
    from the host's own answers."""
    check_settings(settings)
    plan = Plan()
    if fresh:
        plan.notes.append("the runner host does not exist yet; it is read before phase A runs")
        uid = 0 if user_made else None
        delegate_missing = True
    else:
        plan.notes += preflight(target, host)
        check_folders(target, host, linux.ROOT_FOLDERS)
        uid = _user_state(target, host)
        delegate_missing = delegate and _read_state(
            host, target, linux.DELEGATE_PATH, linux.delegate_conf()
        )
    user = target.user
    root = target.root
    where = target.instance
    if uid is None:
        plan.steps.append(
            Step(
                f"create the unprivileged user {user}",
                root("useradd", "--create-home", "--user-group", "--shell", "/bin/sh", user),
                instance=where,
                timeout=USER_TIMEOUT,
            )
        )
    elif fresh:
        plan.notes.append(f"user {user} is made by the Windows half")
    else:
        plan.notes.append(f"user {user} exists (uid {uid}); kept")
    apt = ("env", "DEBIAN_FRONTEND=noninteractive", "apt-get")
    # On a re-run with every package installed, apt is not run at all (the version of podman
    # is checked right after either way).
    skip = {
        "unless": packages_query(target),
        "unless_output": _packages_installed,
        "unless_text": "every package installed (ii)",
    }
    plan.steps += [
        Step(
            "update the package lists",
            root(*apt, "update"),
            instance=where,
            timeout=APT_TIMEOUT,
            **skip,  # type: ignore[arg-type]
        ),
        Step(
            "install rootless podman, Python's venv and git",
            root(*apt, "install", "--yes", "--no-install-recommends", *linux.PACKAGES),
            instance=where,
            timeout=APT_TIMEOUT,
            **skip,  # type: ignore[arg-type]
        ),
        Step(
            "check the podman version",
            root("podman", "--version"),
            instance=where,
            require=linux.podman_new_enough,
            require_text="podman {}.{} or newer".format(*linux.MIN_PODMAN),
        ),
        Step(
            "check the git version",
            root("git", "--version"),
            instance=where,
            require=git_new_enough,
            require_text="git {}.{} or newer".format(*MIN_GIT),
        ),
    ]
    plan.steps += _subid_steps(target, host, uid, fresh=fresh)
    if delegate_missing:
        folder = linux.DELEGATE_DIR
        plan.steps.append(
            Step(
                "make the folder for drop-ins of each user's systemd manager",
                root("install", "-d", "-m", "0755", "-o", "root", "-g", "root", folder),
                where,
                unless=root("test", "-d", folder),
            )
        )
        plan.steps += _write(
            target,
            "delegate cpu, memory and pids to each user's systemd manager",
            linux.DELEGATE_PATH,
            linux.delegate_conf(),
        )
        plan.steps.append(Step("reload systemd", root("systemctl", "daemon-reload"), where))
    elif delegate:
        plan.notes.append(f"{linux.DELEGATE_PATH} is in place; kept")
    plan.steps.append(
        Step(
            f"let the systemd manager of {user} run without a login",
            root("loginctl", "enable-linger", user),
            instance=where,
            unless=root("test", "-f", f"{linux.LINGER_DIR}/{user}"),
        )
    )
    if where:
        # A WSL instance of the kit's own, never a person's Linux machine. After the packages,
        # which bring such files; on every run, so an install stopped before it is completed.
        kept = agent_room.RUNNER_PRIVILEGED_ALLOWED
        plan.steps.append(
            Step(
                f"remove every set-uid and set-gid bit and file capability of a system account in"
                f" {where}, but on {' and '.join(kept)}, which rootless podman needs",
                root("python3", "-I", "-c", agent_room.PRIVILEGED_SCRIPT, "strip", "system", *kept),
                instance=where,
                timeout=APT_TIMEOUT,
            )
        )
    return plan


def _read_subids(target: Target, host: Host, path: str) -> linux.Subids:
    code = host.run(list(target.root("test", "-e", path))).returncode
    if code == 1:
        return []
    done = host.run(list(target.root("cat", path))) if code == 0 else None
    entries = None if done is None or done.returncode != 0 else linux.parse_subids(done.stdout)
    if entries is None:
        raise InstallRefusedError(f"{path} cannot be read")
    return entries


def _subid_steps(target: Target, host: Host, uid: int | None, *, fresh: bool) -> list[Step]:
    """Give the user sub-ids of its own if it has none (useradd usually gives them). An existing
    range shared with another user is refused, never changed."""
    user = target.user
    needed = list(linux.SUBID_FILES)
    if fresh:
        shown = "<the next free range>"
    else:
        tables = [_read_subids(target, host, path) for path in linux.SUBID_FILES]
        if uid is not None:
            found = [linux.subid_status(t, user, uid) for t in tables]
            if WRONG in found:
                raise InstallRefusedError(
                    f"the sub-ids of {user} overlap another user's, are fewer than"
                    f" {linux.SUBID_COUNT} or are split; they are not changed"
                )
            if all(f == OK for f in found):
                return []
            # A table that already holds the user's range (by name or by uid) is left alone:
            # usermod --add-sub*ids adds a range, it never replaces one.
            needed = [p for p, f in zip(linux.SUBID_FILES, found, strict=True) if f != OK]
        start = linux.free_subid_start(*tables)
        shown = f"{start}-{start + linux.SUBID_COUNT - 1}"
    steps = []
    for kind, path in (("uids", "/etc/subuid"), ("gids", "/etc/subgid")):
        if path not in needed:
            continue
        steps.append(
            Step(
                f"give {user} sub-{kind[:-1]}s of its own for rootless podman, if it has none",
                target.root("usermod", f"--add-sub{kind}", shown, user),
                instance=target.instance,
                timeout=USER_TIMEOUT,
                unless=target.root("grep", "-q", "-e", f"^{user}:", path),
            )
        )
    return steps


def vault_folder_step(target: Target) -> Step:
    return Step(
        "make the folder a vault is mounted below, root's",
        target.root("install", "-d", "-m", "0755", "-o", "root", "-g", "root", vault.PARENT),
        target.instance,
    )


def vault_enable_step(target: Target) -> Step:
    return Step(
        "make it a shared mount, now and at every start, before Podman runs",
        target.root("systemctl", "enable", "--now", vault.UNIT),
        target.instance,
    )


def _vault_steps(
    target: Target, host: Host, uid: int | str, *, fresh: bool, plan: Plan
) -> list[Step]:
    unit = vault.unit(uid)
    missing = True
    if not fresh and isinstance(uid, int):
        missing = _read_state(host, target, vault.UNIT_PATH, unit)
    steps = [vault_folder_step(target)]
    if missing:
        steps += [
            *_write(target, "describe the vault's mount point", vault.UNIT_PATH, unit),
            Step("reload systemd", target.root("systemctl", "daemon-reload"), target.instance),
        ]
    else:
        plan.notes.append(f"{vault.UNIT_PATH} is in place; kept")
    return [*steps, vault_enable_step(target)]


def rest_plan(target: Target, host: Host, settings: Settings, *, fresh: bool) -> Plan:
    """Phase B: the output area, the kit, the configuration, the launcher, the kit pin."""
    check_settings(settings)
    plan = Plan()
    root = target.root
    where = target.instance
    uid: int | str = "<uid>"
    gid: int | str = "<gid>"
    page = ASSUMED_PAGE
    unit_missing = owner_missing = launcher_missing = pins_missing = True
    kit_missing = wheel_missing = True
    pin = linux.kit_pin(settings.wheel, settings.wheel_sha256)
    if fresh:
        plan.notes.append(f"page size assumed to be {ASSUMED_PAGE} until the host can be read")
    else:
        found = _user_state(target, host)
        if found is not None:
            gid_done = host.run(list(root("id", "-g", target.user)))
            gid_found = linux.parse_uid(gid_done.stdout) if gid_done.returncode == 0 else None
            if gid_found is None:
                raise InstallRefusedError(f"the group of {target.user} cannot be read")
            uid, gid = found, gid_found
        page_done = host.run(list(root("getconf", "PAGESIZE")))
        page_match = _PAGE.fullmatch(page_done.stdout.decode("ascii", "replace"))
        if page_done.returncode != 0 or page_match is None:
            raise InstallRefusedError("the page size cannot be read")
        page = int(page_match.group(1))
    size = linux.page_capped(settings.output_size, page)
    if size <= 0:
        raise InstallRefusedError(
            f"output_size is below one page ({page} bytes); a tmpfs cannot be capped below it"
        )
    unit = linux.output_unit(size, settings.output_entries, uid, gid)
    folders = (
        (linux.LEDGER_DIR, "ledger folder"),
        (zone.SHAPES_DIR, "folder of the shapes to approve"),
        (zone.PROJECTS_DIR, "folder of the project files sent with a request"),
        (zone.APPROVED_DIR, "folder of the settings of each approval"),
        (zone.CODE_DIR, "folder of the code of runs"),
        (zone.DATA_DIR, "folder of the stand-in data of previews"),
    )
    if not fresh and isinstance(uid, int):
        for folder, _ in folders:
            user_folder_missing(target, host, folder)  # refused here, before the first change
    if not fresh:
        # Every refusal is decided here, before the first change, even when the user does not
        # exist yet (provision creates it in phase A): only the unit depends on its uid.
        if isinstance(uid, int):
            unit_missing = _read_state(host, target, linux.OUTPUT_UNIT_PATH, unit)
        else:
            code = host.run(list(root("test", "-e", linux.OUTPUT_UNIT_PATH))).returncode
            if code != 1:
                raise InstallRefusedError(
                    f"{linux.OUTPUT_UNIT_PATH} exists although {target.user} does not;"
                    " nothing is overwritten"
                )
        kit_missing = _read_state(host, target, linux.KIT_PIN_PATH, pin)
        owner_missing = _read_state(host, target, linux.OWNER_PATH, settings.owner_text)
        pins_missing = _read_state(host, target, linux.PINS_PATH, settings.pins_text)
        venv = linux.VENV
        updated = linux.venv_path(settings.wheel_sha256)
        if not kit_missing:
            read = host.run(list(root("cat", linux.LAUNCHER)))
            if read.returncode == 0 and read.stdout == linux.launcher(updated):
                venv = updated
        launcher_missing = _read_state(host, target, linux.LAUNCHER, linux.launcher(venv))
        wheel_path = f"{linux.WHEEL_DIR}/{settings.wheel}"
        code = host.run(list(root("test", "-e", wheel_path))).returncode
        if code not in (0, 1):
            raise InstallRefusedError(f"cannot check whether {wheel_path} exists")
        wheel_missing = code == 1
        # A kit folder with a file others could write cannot be trusted: the pin covers the
        # wheel, not the virtual environment built from it. Never repaired in place. Checked
        # also without the pin (an install stopped before it): provisioning would run the
        # existing environment's Python as root.
        loose_paths: tuple[str, ...] | None = None
        if not kit_missing:
            loose_paths = linux.KIT_PATHS
        else:
            code = host.run(list(root("test", "-e", linux.KIT_DIR))).returncode
            if code not in (0, 1):
                raise InstallRefusedError(f"cannot check whether {linux.KIT_DIR} exists")
            if code == 0:
                loose_paths = (linux.KIT_DIR,)
        if not kit_missing:
            code = host.run(list(root("test", "-x", linux.entry_of(venv)))).returncode
            if code != 0:
                raise InstallRefusedError(
                    f"the pin is in place but {linux.entry_of(venv)} is not; the kit is"
                    " incomplete and"
                    " is never repaired in place. Remove /opt/airlock, /etc/airlock and"
                    " /usr/local/bin/airlock by hand (docs/install-linux.md, removal) and"
                    " provision again"
                )
        if loose_paths is not None:
            loose = host.run(list(root(*linux.find_loose(loose_paths))))
            if loose.returncode != 0 or loose.stdout != b"":
                raise InstallRefusedError(
                    "a file of the installed kit is not root's alone or can be written by others;"
                    " the kit cannot be trusted. Remove /opt/airlock, /etc/airlock and"
                    " /usr/local/bin/airlock by hand (docs/install-linux.md, removal) and"
                    " provision again"
                )
        if (
            not wheel_missing
            and host.run(
                list(root("sha256sum", "--check", "--strict", "--quiet", "-")), stdin=pin
            ).returncode
            != 0
        ):
            raise InstallRefusedError(f"{wheel_path} exists with other content; not overwritten")
    if unit_missing:
        plan.steps += [
            *_write(
                target,
                f"describe the output area: a tmpfs of {size} bytes and"
                f" {settings.output_entries} entries",
                linux.OUTPUT_UNIT_PATH,
                unit,
            ),
            Step("reload systemd", root("systemctl", "daemon-reload"), where),
        ]
    else:
        plan.notes.append(f"{linux.OUTPUT_UNIT_PATH} is in place; kept")
    plan.steps.append(
        Step(
            f"mount the output area at {linux.OUTPUT_AREA}, now and at every start",
            root("systemctl", "enable", "--now", linux.OUTPUT_UNIT),
            where,
        )
    )
    if where:  # a Windows host's runner instance: the place a vault is mounted at
        plan.steps += _vault_steps(target, host, uid, fresh=fresh, plan=plan)
    if not kit_missing:
        plan.notes.append("the pinned kit is installed; kept")
    else:
        if not fresh and leftover_venv(target, host, linux.VENV):
            plan.notes.append(
                f"{linux.VENV} is left from an unfinished run, with no kit recorded: it is removed"
                " and built anew"
            )
        wheel_path = f"{linux.WHEEL_DIR}/{settings.wheel}"
        plan.steps.append(
            Step(
                "make the root-owned folders for the kit",
                root(
                    "install",
                    "-d",
                    "-m",
                    "0755",
                    "-o",
                    "root",
                    "-g",
                    "root",
                    linux.KIT_DIR,
                    linux.WHEEL_DIR,
                    linux.CONFIG_DIR,
                ),
                where,
            )
        )
        if wheel_missing:
            plan.steps.append(
                Step(
                    f"copy the pinned wheel {settings.wheel}",
                    write_new(target.root_prefix, wheel_path),
                    instance=where,
                    stdin=settings.wheel_data if settings.wheel_data is not None else b"",
                    writes=wheel_path,
                    shown_stdin=False,
                )
            )
            plan.steps += _own(target, wheel_path, "0644")
        plan.steps += [
            Step(
                "check the copied wheel against the pin",
                root("sha256sum", "--check", "--strict", "--quiet", "-"),
                where,
                stdin=pin,
            ),
            *venv_steps(target, linux.VENV, wheel_path),
        ]
    files = []
    for missing, path, data, what in (
        (pins_missing, linux.PINS_PATH, settings.pins_text, "pins file"),
        (owner_missing, linux.OWNER_PATH, settings.owner_text, "owner settings"),
    ):
        if missing:
            files.append((path, data, f"install a copy of the {what}"))
        else:
            plan.notes.append(f"{path} is in place; kept")
    if files:
        plan.steps += trusted_steps(target, files)
    if launcher_missing:
        plan.steps += _write(
            target, "install the launcher", linux.LAUNCHER, linux.launcher(), "0755"
        )
    for folder, what in folders:
        plan.steps += user_folder_steps(target, folder, what)
    if kit_missing:
        plan.steps.append(loose_check(target))
        plan.steps += _write(target, "record the installed kit", linux.KIT_PIN_PATH, pin)
    return plan


def print_both(base: Plan, rest: Plan, out: Callable[[str], None], first: int = 1) -> None:
    """Both phases; step numbers start at `first` (after the Windows half's steps)."""
    for note in base.notes + rest.notes:
        out(f"checked: {note}")
    for line in base.manual:
        out(f"manual: {line}")
    print_steps(base.steps, out, first=first)
    print_steps(rest.steps, out, first=first + len(base.steps))


def apply_both(
    target: Target,
    host: Host,
    settings: Settings,
    out: Callable[[str], None],
    *,
    base: Plan | None = None,
    first: int = 1,
) -> Outcome:
    """Run phase A, then read the host again and run phase B. No confirmation is asked here.

    Without `base` phase A is planned here from the host's answers and printed first (the
    Windows half, whose dry run could only show a plan for an instance not yet made)."""
    if base is None:
        try:
            base = base_plan(target, host, settings, fresh=False)
        except InstallRefusedError as err:
            return Outcome(EXIT_REFUSED, [], f"refused: {err}")
        for note in base.notes:
            out(f"checked: {note}")
        print_steps(base.steps, out, first=first)
    done = run_steps(base.steps, host, out, first=first)
    if done.code != EXIT_OK:
        return done
    try:
        rest = rest_plan(target, host, settings, fresh=False)
    except InstallRefusedError as err:
        return Outcome(EXIT_REFUSED, done.touched, f"refused: {err}")
    for note in rest.notes:
        out(f"checked: {note}")
    first += len(base.steps)
    print_steps(rest.steps, out, first=first)
    second = run_steps(rest.steps, host, out, first=first)
    touched = done.touched + [t for t in second.touched if t not in done.touched]
    return Outcome(second.code, touched, second.message)


def provision(
    target: Target,
    host: Host,
    settings: Settings,
    out: Callable[[str], None],
    ask: Callable[[str], str],
    *,
    apply: bool,
) -> int:
    """`airlock provision` on a plain Linux machine. 0 ok, 1 refused, 2 could not run."""
    try:
        base = base_plan(target, host, settings, fresh=False)
        rest = rest_plan(target, host, settings, fresh=False)
    except InstallRefusedError as err:
        out(f"refused: {err}")
        return EXIT_REFUSED
    if not apply:
        out("provision: dry run; nothing is changed. Add --apply to make these changes.")
        if settings.wheel_data is None:
            out(f"manual: pass --wheel with the pinned wheel {settings.wheel}")
        print_both(base, rest, out)
        out("last: doctor (read-only); every check must be ok")
        return EXIT_OK
    if settings.wheel_data is None:
        out(f"refused: --apply needs --wheel with the pinned wheel {settings.wheel}")
        return EXIT_REFUSED
    print_plan(base, out)
    out("then phase B, planned again once phase A is done")
    try:
        typed = ask(f"Type the runner user's name to apply ({target.user}): ")
    except (EOFError, KeyboardInterrupt):
        typed = ""
    if typed.strip() != target.user:
        out("refused: the confirmation did not match; nothing was changed")
        return EXIT_REFUSED
    outcome = apply_both(target, host, settings, out, base=base)
    if outcome.code != EXIT_OK:
        out("nothing of an installed kit was removed.")
        out(outcome.message)
        return outcome.code
    return final_doctor(target, host, settings, out)


def final_doctor(target: Target, host: Host, settings: Settings, out: Callable[[str], None]) -> int:
    checks = linux.doctor(target, lambda argv: host.run(list(argv)), settings.expected())
    for check in checks:
        out(f"{check.status:<8}{check.name}")
    for line in (line for c in checks for line in c.found):
        out("note    " + line)
    if any(c.status != OK for c in checks):
        out("refused: doctor does not find every check ok")
        return EXIT_REFUSED
    out("provision: done; run `airlock selftest` next")
    return EXIT_OK


def run_limits(run: RunSettings) -> tuple[int, int]:
    """The caps of the output area: [run] output_size in bytes and output_entries."""
    return size_bytes(run.output_size), run.output_entries
