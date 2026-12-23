"""`install` for a Windows host, the Windows half (docs/install-windows.md). Run by the owner,
never by an agent.

The Windows half checks WSL, verifies the pinned image, creates the two instances and writes their
/etc/wsl.conf (the runner's starts systemd); then it calls the Linux half (hosts/linux_install.py)
inside the runner instance through `wsl.exe --exec`, which installs podman, the output area and
the kit there. The agent instance gets no kit: nothing in it can write the kit, the ledger or the
output area, which all live in the runner instance.

The default is a dry run: it reads the host, prints every command it would run and every file it
would write, in order, and changes nothing. Only `apply=True` together with a typed confirmation
naming both instances changes the host. It never unregisters an instance or overwrites a file (what
the Linux half removes: hosts/linux_install.py). An
instance that already exists is kept only if it carries this kit's marker and `doctor` finds what
the Windows half made of it intact; otherwise the whole install is refused before the first
change. In a kept runner instance the Linux half runs again; it changes only what is missing.
"""

from __future__ import annotations

import os
import re
from collections.abc import Callable, Mapping, Sequence
from pathlib import PureWindowsPath

from agent_airlock.config import WindowsHost
from agent_airlock.hosts import agent_room, linux, linux_install, windows, windows_probe
from agent_airlock.hosts.command import Host, display
from agent_airlock.hosts.plan import (
    CLOSED,
    EXIT_OK,
    EXIT_REFUSED,
    EXIT_USAGE,
    USER_TIMEOUT,
    InstallRefusedError,
    Plan,
    Step,
    print_plan,
    run_steps,
    under_umask,
    write_new,
)
from agent_airlock.hosts.windows import ALL_CHECK_NAMES, Check, CommandResult, wsl_exec
from agent_airlock.pins import ImagePin

__all__ = [
    "EXIT_OK",
    "EXIT_REFUSED",
    "EXIT_USAGE",
    "InstallRefusedError",
    "Plan",
    "Step",
    "install",
    "make_plan",
]

WSL = "wsl.exe"
# Oldest WSL release accepted. 2.0.0 is the first release line of WSL from the Store that is
# still supported; earlier ones lack `--version` or behave differently. Owner to confirm.
MIN_WSL_VERSION = (2, 0, 0)
MARKER_PATH = windows.MARKER_PATH
CONF_PATH = windows.CONF_PATH

IMPORT_TIMEOUT = 900

_VERSION = re.compile(r"(?<![0-9.])([0-9]{1,4})\.([0-9]{1,4})\.([0-9]{1,6})(?:\.[0-9]{1,6})?")
# A Windows path: drive letter and segments of plain characters; no segment may start or end
# with a space or a dot (Windows strips those), so "." and ".." are impossible.
_SEGMENT = r"[A-Za-z0-9_()-](?:[A-Za-z0-9 _.()-]{0,62}[A-Za-z0-9_()-])?"
_WINDOWS_PATH = re.compile(rf"[A-Za-z]:\\(?:{_SEGMENT}\\){{0,30}}{_SEGMENT}", re.ASCII)
_HEX64 = re.compile(r"[0-9a-f]{64}", re.ASCII)
_IMAGE_NAME = re.compile(r"[a-z0-9][a-z0-9._-]{0,63}", re.ASCII)
# The pinned url again, here as the guard of the printed download line: no character that
# cmd.exe or PowerShell treats specially (no %, $, &, quotes, spaces, backtick, parentheses).
_SAFE_URL = re.compile(r"https://[a-z0-9.-]{1,253}(?::[0-9]{1,5})?/[A-Za-z0-9._~/+-]{1,1000}")

AGENT = "agent"
RUNNER = "runner"


def wsl_conf(default_user: str, *, systemd: bool = False, boot_command: str = "") -> bytes:
    """The /etc/wsl.conf of an instance (windows.wsl_conf); doctor compares it byte for byte."""
    try:
        return windows.wsl_conf(default_user, systemd=systemd, boot_command=boot_command)
    except ValueError:
        raise InstallRefusedError("user name is not allowed") from None


def own_steps(name: str, path: str, mode: str = "0644") -> list[Step]:
    """Owner and mode of a file install wrote, set explicitly: never left to root's umask."""
    return [
        Step(
            f"make {path} in {name} root's",
            _inside(name, "root", "chown", "root:root", path),
            instance=name,
        ),
        Step(
            f"set the mode of {path} in {name} to {mode}",
            _inside(name, "root", "chmod", mode, path),
            instance=name,
        ),
    ]


def marker(name: str, role: str) -> bytes:
    """The marker file that says this kit made an instance, and for which role."""
    return f"agent-airlock install\ninstance={name}\nrole={role}\n".encode("ascii")


def parse_wsl_version(stdout: bytes) -> tuple[int, int, int] | None:
    """The WSL version from the first line of `wsl.exe --version` (UTF-16).

    The label in front of the number is in the user's language and is not read; only the first
    dotted number of the first line is taken.
    """
    text = windows._decode_wsl(stdout)
    if text is None:
        return None
    lines = text.strip().splitlines()
    if not lines:
        return None
    match = _VERSION.search(lines[0])
    if match is None:
        return None
    return (int(match.group(1)), int(match.group(2)), int(match.group(3)))


def valid_windows_path(path: str) -> bool:
    return type(path) is str and _WINDOWS_PATH.fullmatch(path) is not None


def _inside(name: str, user: str, *command: str) -> tuple[str, ...]:
    return (*wsl_exec(name, user), *command)


def _write_inside(name: str, path: str) -> tuple[str, ...]:
    """Root writes its standard input to `path` in the instance; a new file is root's alone
    (plan.under_umask) until own_steps sets its mode."""
    return _inside(name, "root", *under_umask((), CLOSED, "tee", path))


def _role_checks(checks: Sequence[Check], role: str) -> bool:
    """For the agent: all its checks. For the runner: what the Windows half made of it (the
    Linux half runs again in a kept runner instance)."""
    if role == RUNNER:
        mine = [c for c in checks if c.name in windows.WINDOWS_RUNNER_CHECKS]
    else:
        mine = [
            c
            for c in checks
            if c.name.startswith(role + "_") and c.name not in windows.SHARE_CHECKS
        ]
    return bool(mine) and all(c.status == windows.OK for c in mine)


def counter_test(name: str, user: str, probe: windows_probe.Probe) -> Step:
    """Start the probe as `user` in the new instance while interop is still on (its wsl.conf is
    not written yet), and record the result there for selftest. Never stops install, so the
    instance is locked down as before whatever happens."""

    def act(host: Host, out: Callable[[str], None]) -> None:
        found, removed = windows_probe.launch(host, name, user, probe)
        out(f"  counter-test: {windows_probe.describe(found)}: {found.reason}")
        for line in found.stderr_tail:
            out(f"  stderr | {line}")
        if not removed:
            out("  warning: the probe's folder in /tmp could not be removed")
        verdict = found.verdict
        wrote = host.run(
            list(write_new(wsl_exec(name, "root"), windows_probe.RECORD_PATH)),
            stdin=windows_probe.record(verdict, probe),
        )
        owned = wrote.returncode == 0 and all(
            host.run(list(_inside(name, "root", *command))).returncode == 0
            for command in (
                ("chown", "root:root", windows_probe.RECORD_PATH),
                ("chmod", "0644", windows_probe.RECORD_PATH),
            )
        )
        if not owned:
            out(
                "  warning: the counter-test could not be recorded as root's, mode 0644;"
                " selftest will say not_run"
            )

    return Step(
        f"counter-test: start {windows_probe.PROBE_NAME} as {user} in {name} while interop is"
        " still on, and record the result (never stops install)",
        (),
        instance=name,
        action=act,
        shown=(
            f"copies {probe.source} ({len(probe.data)} bytes, SHA-256 {probe.sha256}, signed"
            " by Microsoft Corporation) through standard input into a new folder"
            " /tmp/airlock-probe.<random> (mktemp -d, dd conv=excl, sha256sum must agree)",
            f"starts, as {user}: {display(windows_probe.launch_argv(name, user, '-')[:-4])}"
            " -I -c <the probe's wrapper, windows_probe.WRAPPER> <folder>/whoami.exe (the wrapper"
            " starts it with execve and prints one JSON line of what happened)",
            "removes the folder (rm -rf), then writes"
            f" {windows_probe.RECORD_PATH} in {name} (dd conv=excl, then chown root:root and"
            f" chmod 0644): counter_test <result> sha256={probe.sha256}",
        ),
    )


def folder_step(name: str, folders: Sequence[str]) -> Step:
    """Right after the import, before the kit writes anything into the new instance."""
    return Step(
        f"check the folders of {name} that the kit writes into as root",
        _inside(name, "root", *windows.folder_probe(folders)),
        instance=name,
        require=lambda out: out == b"",
        require_text="no folder that others than root may write to",
        refusal=lambda out: windows.folder_refusal(0, out, name) or "",
    )


def _instance_steps(
    name: str,
    user: str,
    role: str,
    folder: str,
    image_file: str,
    image: ImagePin,
    probe: windows_probe.Probe | None = None,
) -> list[Step]:
    # The agent user gets the fixed uid its network rules narrow (hosts/agent_room.py), and no
    # subordinate ids: with them it could own sockets under other uids than the rules match.
    uid = (
        ("--uid", str(agent_room.AGENT_UID), "-K", "SUB_UID_COUNT=0", "-K", "SUB_GID_COUNT=0")
        if role == AGENT
        else ()
    )
    # The agent user's home is mounted by its boot script, last (hosts/agent_room.py).
    home = (
        ("--no-create-home", "--home-dir", agent_room.HOME_PATH)
        if role == AGENT
        else ("--create-home",)
    )
    steps = [
        Step(
            f"create instance {name} from image {image.name}",
            (WSL, "--import", name, folder, image_file, "--version", "2"),
            instance=name,
            timeout=IMPORT_TIMEOUT,
            image_check=(image_file, image.sha256),
        ),
        folder_step(name, windows.AGENT_FOLDERS if role == AGENT else linux.ROOT_FOLDERS),
        Step(
            f"create the unprivileged user {user} in {name}",
            _inside(
                name,
                "root",
                "useradd",
                *home,
                "--user-group",
                *uid,
                "--shell",
                agent_room.SHELL_PATH if role == AGENT else "/bin/sh",
                user,
            ),
            instance=name,
            timeout=USER_TIMEOUT,
        ),
    ]
    if role == AGENT:
        steps += home_steps(name, user)
    if probe is not None:
        steps.append(counter_test(name, user, probe))
    if role == AGENT:
        steps += hardening_steps(name)
    else:
        steps += upgrade_steps(name)
    steps += [
        Step(
            f"write {CONF_PATH} in {name}",
            _write_inside(name, CONF_PATH),
            stdin=wsl_conf(
                user,
                systemd=role == RUNNER,
                boot_command=agent_room.BOOT_PATH if role == AGENT else "",
            ),
            writes=f"{CONF_PATH} in {name}",
            instance=name,
        ),
        *own_steps(name, CONF_PATH),
        Step(
            f"mark {name} as made by agent-airlock",
            _write_inside(name, MARKER_PATH),
            stdin=marker(name, role),
            writes=f"{MARKER_PATH} in {name}",
            instance=name,
        ),
        *own_steps(name, MARKER_PATH),
        Step(
            f"stop {name} so that {CONF_PATH} applies at its next start",
            (WSL, "--terminate", name),
            instance=name,
        ),
    ]
    return steps


def agent_packages_query(name: str) -> tuple[str, ...]:
    return _inside(
        name, "root", "dpkg-query", "-W", "-f=${db:Status-Abbrev}\\n", *agent_room.AGENT_PACKAGES
    )


def _agent_packages_installed(stdout: bytes) -> bool:
    return stdout == b"ii \n" * len(agent_room.AGENT_PACKAGES)


def home_steps(name: str, user: str) -> list[Step]:
    """The agent user's home behind its boot script (hosts/agent_room.py): the vault, root's
    (0700); the home's data inside it, the user's (0700); the path in /etc/passwd, an empty
    folder of root's (0755) the boot script mounts the data onto."""
    return [
        Step(
            f"create {path} in {name}: {what}",
            _inside(name, "root", "install", "-d", "-m", mode, "-o", owner, "-g", owner, path),
            instance=name,
        )
        for path, owner, mode, what in (
            (agent_room.VAULT_PATH, "root", "0700", "root's, closed to the agent user"),
            (agent_room.DATA_PATH, user, "0700", f"the home of {user}, inside it"),
            (agent_room.HOME_PATH, "root", "0755", "empty; the boot script mounts the home here"),
        )
    ]


APT = ("env", "DEBIAN_FRONTEND=noninteractive", "apt-get")


def upgrade_steps(name: str) -> list[Step]:
    """Both instances, once, at their creation: the image is a snapshot."""
    return [
        Step(
            f"update the package lists in {name}",
            _inside(name, "root", *APT, "update"),
            instance=name,
            timeout=linux_install.APT_TIMEOUT,
        ),
        Step(
            f"upgrade every package in {name}, once, at its creation (the image is a"
            " snapshot: its packages may have known flaws)",
            _inside(name, "root", *APT, "upgrade", "--yes"),
            instance=name,
            timeout=linux_install.APT_TIMEOUT,
        ),
    ]


def hardening_steps(name: str) -> list[Step]:
    """The agent instance's own closing of WSL's shared channels (hosts/agent_room.py): nft and
    python3, the boot script and the rule file; wsl.conf's [boot] command (written next) runs
    the script at every start. Only at the instance's creation: apt runs while its network is
    still unnarrowed; the lists are updated and every package upgraded (the image is a snapshot),
    the two packages installed only if missing; then every set-uid and set-gid bit and file
    capability is removed (agent_room.PRIVILEGED_SCRIPT)."""
    skip = {
        "unless": agent_packages_query(name),
        "unless_output": _agent_packages_installed,
        "unless_text": "every package installed (ii)",
    }
    return [
        *upgrade_steps(name),
        Step(
            f"install {' and '.join(agent_room.AGENT_PACKAGES)} in {name}",
            _inside(
                name,
                "root",
                *APT,
                "install",
                "--yes",
                "--no-install-recommends",
                *agent_room.AGENT_PACKAGES,
            ),
            instance=name,
            timeout=linux_install.APT_TIMEOUT,
            **skip,  # type: ignore[arg-type]
        ),
        Step(
            f"remove every set-uid and set-gid bit and file capability in {name}: no program"
            " there can raise a user's privileges",
            _inside(name, "root", "python3", "-I", "-c", agent_room.PRIVILEGED_SCRIPT, "strip"),
            instance=name,
            timeout=linux_install.APT_TIMEOUT,
        ),
        Step(
            f"write {agent_room.NFT_PATH} in {name}: the agent user's network rules",
            _write_inside(name, agent_room.NFT_PATH),
            stdin=agent_room.NFT_RULES,
            writes=f"{agent_room.NFT_PATH} in {name}",
            instance=name,
        ),
        *own_steps(name, agent_room.NFT_PATH),
        Step(
            f"write {agent_room.BOOT_PATH} in {name}: closes WSL's shared channels at every start",
            _write_inside(name, agent_room.BOOT_PATH),
            stdin=agent_room.BOOT_SCRIPT,
            writes=f"{agent_room.BOOT_PATH} in {name}",
            instance=name,
        ),
        *own_steps(name, agent_room.BOOT_PATH, "0755"),
        Step(
            f"write {agent_room.SHELL_PATH} in {name}: the agent user's shell, which waits for it",
            _write_inside(name, agent_room.SHELL_PATH),
            stdin=agent_room.SHELL_SCRIPT,
            writes=f"{agent_room.SHELL_PATH} in {name}",
            instance=name,
        ),
        *own_steps(name, agent_room.SHELL_PATH, "0755"),
    ]


def _doctor(
    windows_host: WindowsHost, host: Host, expected: linux.Expected | None = None
) -> tuple[Check, ...]:
    def run(argv: Sequence[str]) -> CommandResult:
        return host.run(list(argv), timeout=windows.command_timeout(argv))

    return windows.doctor(windows_host, run, expected)


def make_plan(
    windows_host: WindowsHost,
    host: Host,
    *,
    image_file: str | None,
    instances_dir: str,
    environ: Mapping[str, str] | None = None,
    image: ImagePin | None,
) -> Plan:
    """Read the host and build the plan. Only read commands. Raises InstallRefusedError.

    `image` is the entry of the owner's pins file that the project names, or None if it names
    none or the file has no such entry."""
    for name in (windows_host.agent_distribution, windows_host.runner_distribution):
        if windows._DISTRIBUTION_RE.fullmatch(name) is None:
            raise InstallRefusedError("an instance name is not allowed")
    for user in (windows_host.agent_user, windows_host.runner_user):
        if windows._USER_RE.fullmatch(user) is None or user == "root":
            raise InstallRefusedError("a user name is not allowed")
    if windows_host.agent_distribution.lower() == windows_host.runner_distribution.lower():
        raise InstallRefusedError("the two instances must have different names")
    if not valid_windows_path(instances_dir):
        raise InstallRefusedError("the instances folder is not an allowed absolute Windows path")

    plan = Plan()
    version = host.run([WSL, "--version"])
    if version.returncode != 0:
        raise InstallRefusedError(
            "WSL is not installed or too old for --version; install WSL 2 first"
        )
    found = parse_wsl_version(version.stdout)
    if found is None:
        raise InstallRefusedError("the WSL version cannot be read")
    if found < MIN_WSL_VERSION:
        raise InstallRefusedError("WSL is older than the oldest accepted version")
    plan.notes.append("WSL version {}.{}.{}".format(*found))

    listed = windows.listed_names(lambda argv: host.run(list(argv)))
    if listed is None:
        raise InstallRefusedError("the list of WSL instances cannot be read")
    listed_lower = {n.lower(): n for n in listed}

    roles = (
        (windows_host.agent_distribution, windows_host.agent_user, AGENT),
        (windows_host.runner_distribution, windows_host.runner_user, RUNNER),
    )
    to_create: list[tuple[str, str, str]] = []
    checks: tuple[Check, ...] | None = None
    for name, user, role in roles:
        if name not in listed:
            if name.lower() in listed_lower:
                raise InstallRefusedError(
                    f"an instance named like {name} but in other case exists; not touched"
                )
            folder = str(PureWindowsPath(instances_dir) / name)
            if host.exists(folder):
                raise InstallRefusedError(
                    f"the folder for {name} already exists; nothing is overwritten"
                )
            to_create.append((name, user, role))
            plan.notes.append(f"{name} does not exist; it will be created")
            continue
        if checks is None:
            checks = _doctor(windows_host, host)
        seen = host.run(list(_inside(name, "root", "cat", MARKER_PATH)))
        if seen.returncode != 0 or seen.stdout != marker(name, role):
            raise InstallRefusedError(
                f"{name} exists but has no marker of this kit (perhaps a failed install);"
                " it is not touched. If you know it holds nothing you need,"
                " docs/install-windows.md (removal) says how to remove it by hand"
            )
        # Before doctor's own verdict, so that this refusal says what it is about.
        linux_install.check_folders(
            linux.Target(user, windows.wsl_exec(name, "root"), (), name),
            host,
            windows.AGENT_FOLDERS if role == AGENT else linux.ROOT_FOLDERS,
        )
        if not _role_checks(checks, role):
            raise InstallRefusedError(
                f"{name} was made by this kit but doctor finds it not intact; it is not touched."
                " Run `airlock doctor` to see what differs; never remove an instance that holds"
                " the ledger (docs/install-windows.md, removal)"
            )
        plan.notes.append(f"{name} exists, was made by this kit and is intact; kept")

    if not to_create:
        return plan
    if image is None:
        raise InstallRefusedError(
            "no image is pinned: [hosts.windows] image must name an [image.<name>] entry of the"
            " owner's pins file"
        )
    if _HEX64.fullmatch(image.sha256) is None or _IMAGE_NAME.fullmatch(image.name) is None:
        raise InstallRefusedError("the pinned image is not valid")
    if _SAFE_URL.fullmatch(image.url) is None or _SAFE_URL.fullmatch(image.checksums) is None:
        raise InstallRefusedError("the pinned image url is not allowed")
    # What the owner compares before trusting the image: the pin, and the vendor's own list.
    plan.notes += [
        f"pinned image {image.name}: {image.url}",
        f"its pinned SHA-256 is {image.sha256}; compare it with the vendor's own list at"
        f" {image.checksums}",
    ]
    if image_file is None:
        shown_file = "<image file>"
        # Every character of this line means the same in cmd.exe and in PowerShell: the url
        # and the file name hold only letters, digits and . _ ~ / : + -.
        plan.manual += [
            "download the pinned image yourself; install never downloads. In the folder you"
            " choose, run:",
            "  curl.exe --fail --location --output image.tar " + image.url,
            "then pass --image-file with the full path of image.tar;"
            f" its SHA-256 must be {image.sha256}",
        ]
    else:
        if not valid_windows_path(image_file):
            raise InstallRefusedError("the image file is not an allowed absolute Windows path")
        digest = host.sha256(image_file)
        if digest is None:
            raise InstallRefusedError("the image file cannot be read")
        if _HEX64.fullmatch(digest) is None:
            raise InstallRefusedError("the image file cannot be read")
        if digest != image.sha256:
            raise InstallRefusedError(
                f"the image file has SHA-256 {digest}, not the pinned {image.sha256}"
            )
        plan.notes.append(f"image file {image_file} has SHA-256 {digest}, the pinned one")
        shown_file = image_file
    if not host.exists(instances_dir):
        # wsl.exe --import makes the instance's own folder but not a missing parent (observed
        # on WSL 3.0.5: Wsl/ERROR_PATH_NOT_FOUND).
        plan.steps.append(
            Step(f"make the instances folder {instances_dir}", (), make_folder=instances_dir)
        )
    probe: windows_probe.Probe | None = None
    if any(role == AGENT for _, _, role in to_create):
        # The counter-test of selftest's launch probe needs the verified probe.
        loaded = windows_probe.load_probe(host, os.environ if environ is None else environ)
        if isinstance(loaded, str):
            raise InstallRefusedError(f"the counter-test cannot run: {loaded}")
        probe = loaded
        plan.notes.append(
            f"{loaded.source} is a Windows program signed by Microsoft Corporation,"
            f" SHA-256 {loaded.sha256}"
        )
    for name, user, role in to_create:
        folder = str(PureWindowsPath(instances_dir) / name)
        plan.steps += _instance_steps(
            name, user, role, folder, shown_file, image, probe if role == AGENT else None
        )
    return plan


def runner_target(windows_host: WindowsHost) -> linux.Target:
    return linux.wsl_target(windows_host.runner_distribution, windows_host.runner_user)


def _runner_is_new(plan: Plan, windows_host: WindowsHost) -> bool:
    return any(
        s.argv[:3] == (WSL, "--import", windows_host.runner_distribution) for s in plan.steps
    )


def linux_plans(
    windows_host: WindowsHost, host: Host, plan: Plan, settings: linux_install.Settings
) -> tuple[Plan, Plan]:
    """The Linux half's two phases in the runner instance. If install creates the instance,
    nothing in it can be read yet: phase A is planned for a fresh instance, and phase B is
    planned again with the instance's own answers before it runs."""
    target = runner_target(windows_host)
    fresh = _runner_is_new(plan, windows_host)
    base = linux_install.base_plan(target, host, settings, fresh=fresh, user_made=fresh)
    rest = linux_install.rest_plan(target, host, settings, fresh=fresh)
    return base, rest


def confirmation_text(windows_host: WindowsHost) -> str:
    return f"{windows_host.agent_distribution} {windows_host.runner_distribution}"


def created_instances(plan: Plan, touched: Sequence[str]) -> list[str]:
    """The instances this very run created (its `wsl.exe --import` step ran): only these hold
    nothing yet and may be offered for removal."""
    made = [s.argv[2] for s in plan.steps if s.argv[:2] == (WSL, "--import")]
    return [name for name in touched if name in made]


def removal_lines(names: Sequence[str], instances_dir: str) -> list[str]:
    """How to remove instances this run created, by hand. Printed only; install never runs
    these. An instance that existed before is never offered: it may hold the ledger."""
    if not names:
        return []
    lines = [
        "remove: if you want to start again, remove by hand what this run created; it holds"
        " nothing yet (there is no undo; docs/install-windows.md, removal):"
    ]
    for name in names:
        lines.append(f"remove:   {display([WSL, '--unregister', name])}")
        folder = str(PureWindowsPath(instances_dir) / name)
        lines.append(f"remove:   then delete the folder {folder} if it is still there")
    return lines


def install(
    windows_host: WindowsHost,
    host: Host,
    out: Callable[[str], None],
    ask: Callable[[str], str],
    *,
    apply: bool,
    image_file: str | None,
    instances_dir: str,
    settings: linux_install.Settings,
    environ: Mapping[str, str] | None = None,
    image: ImagePin | None,
) -> int:
    """Dry run (default) or apply. Returns the exit code: 0 ok, 1 refused, 2 could not run."""
    try:
        plan = make_plan(
            windows_host,
            host,
            image_file=image_file,
            instances_dir=instances_dir,
            environ=environ,
            image=image,
        )
        base, rest = linux_plans(windows_host, host, plan, settings)
    except InstallRefusedError as err:
        for line in removal_lines(err.remove, instances_dir):
            out(line)
        out(f"refused: {err}")
        return EXIT_REFUSED
    runner = windows_host.runner_distribution

    def show() -> None:
        print_plan(plan, out)
        out(f"then the Linux half, inside {runner} as root (hosts/linux_install.py):")
        linux_install.print_both(base, rest, out, first=len(plan.steps) + 1)
        out("last: doctor (read-only); every check must be ok")

    if not apply:
        out("install: dry run; nothing is changed. Add --apply to make these changes.")
        if settings.wheel_data is None:
            out(f"manual: pass --wheel with the pinned wheel {settings.wheel}")
        show()
        return EXIT_OK
    show()
    if plan.steps and image_file is None:
        out("refused: --apply needs --image-file with the pinned image")
        return EXIT_REFUSED
    if image_file is not None and image is not None and host.sha256(image_file) != image.sha256:
        out("refused: the image file changed since it was checked; nothing was changed")
        return EXIT_REFUSED
    if settings.wheel_data is None:
        out(f"refused: --apply needs --wheel with the pinned wheel {settings.wheel}")
        return EXIT_REFUSED
    expected = confirmation_text(windows_host)
    try:
        typed = ask(f"Type the two instance names to apply ({expected}): ")
    except (EOFError, KeyboardInterrupt):
        typed = ""
    if typed.strip() != expected:
        out("refused: the confirmation did not match; nothing was changed")
        return EXIT_REFUSED
    done = run_steps(plan.steps, host, out)
    touched = list(done.touched)
    planned = list(dict.fromkeys(s.instance for s in plan.steps if s.instance))
    if done.code == EXIT_OK:
        planned += [n for n in (windows_host.runner_distribution,) if n not in planned]
        # Phase A is planned again from the runner instance's own answers: the dry run's plan
        # was for an instance that did not exist yet.
        done = linux_install.apply_both(
            runner_target(windows_host), host, settings, out, first=len(plan.steps) + 1
        )
        touched += [t for t in done.touched if t not in touched]
    created = created_instances(plan, touched)
    if done.code != EXIT_OK:
        out("no instance and no installed kit was removed.")
        # Every instance this run keeps (no import step), whether or not a step on it ran:
        # never to be removed.
        kept = [n for n in planned if n not in created_instances(plan, planned)]
        if kept:
            out(
                f"kept instances ({' '.join(kept)}) are not removed and must not be: run install"
                " again once the cause is fixed; it changes only what is missing"
            )
        for line in removal_lines(created, instances_dir):
            out(line)
        out(done.message)
        return done.code
    checks = _doctor(windows_host, host, settings.expected())
    for check in checks:
        out(f"{check.status:<8}{check.name}")
    for line in (line for c in checks if c.name.endswith("files_owned") for line in c.found):
        out("note    " + line)
    complete = tuple(c.name for c in checks) == ALL_CHECK_NAMES
    needed = [c for c in checks if c.name not in windows.SHARE_CHECKS]
    if not complete or any(c.status != windows.OK for c in needed):
        for line in removal_lines(created, instances_dir):
            out(line)
        out("refused: doctor does not find every check ok")
        return EXIT_REFUSED
    open_shares = [c.name for c in checks if c.name in windows.SHARE_CHECKS and c.status != "ok"]
    if open_shares:
        out(
            "open: WSL itself mounts shares in the instances that install cannot remove"
            f" ({' '.join(open_shares)}): WSLg, /mnt/wsl, Windows folders. They stay until the"
            " owner decides (docs/install-windows.md, known limits); doctor and selftest"
            " report them"
        )
    out("install: done; run `airlock selftest` next")
    return EXIT_OK
