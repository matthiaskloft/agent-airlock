"""`install` for a Windows host (docs/install-windows.md). Run by the owner, never by an agent.

The default is a dry run: it reads the host, prints every command it would run and every file it
would write, in order, and changes nothing. Only `apply=True` together with a typed confirmation
naming both instances changes the host. It never removes, unregisters or overwrites anything: an
instance that already exists is kept only if it carries this kit's marker and `doctor` finds it
intact; otherwise the whole install is refused before the first change.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from pathlib import PureWindowsPath

from agent_airlock.config import WindowsHost, WindowsImage
from agent_airlock.hosts import windows
from agent_airlock.hosts.command import Host, display
from agent_airlock.hosts.windows import CHECK_NAMES, Check, CommandResult

EXIT_OK = 0
EXIT_REFUSED = 1
EXIT_USAGE = 2

WSL = "wsl.exe"
# Oldest WSL release accepted. 2.0.0 is the first release line of WSL from the Store that is
# still supported; earlier ones lack `--version` or behave differently. Owner to confirm.
MIN_WSL_VERSION = (2, 0, 0)
MARKER_PATH = "/etc/agent-airlock-instance"
CONF_PATH = "/etc/wsl.conf"
# Sub-id range given to the runner user if the image gave it none (rootless podman needs one).
SUBID_RANGE = "100000-165535"
PODMAN_PACKAGES = ("podman", "uidmap")

IMPORT_TIMEOUT = 900
APT_TIMEOUT = 1800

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


class InstallRefusedError(Exception):
    """Install cannot go on. The message is a fixed text, never host output.

    `remove` names instances the owner has to remove by hand before install can go on.
    """

    def __init__(self, message: str, remove: tuple[str, ...] = ()) -> None:
        super().__init__(message)
        self.remove = remove


@dataclass(frozen=True)
class Step:
    """One change to the host: a command, optionally with standard input (a file it writes)."""

    title: str
    argv: tuple[str, ...]
    instance: str = ""  # the instance the step changes
    stdin: bytes | None = None
    writes: str | None = None  # the file the command writes, for the person reading the plan
    timeout: int = 60
    # Run only if this read command exits with a code other than 0.
    unless: tuple[str, ...] | None = None
    # Before running: the file at this path must still have this SHA-256.
    image_check: tuple[str, str] | None = None


@dataclass
class Plan:
    notes: list[str] = field(default_factory=list)
    steps: list[Step] = field(default_factory=list)
    manual: list[str] = field(default_factory=list)


def wsl_conf(default_user: str) -> bytes:
    """The /etc/wsl.conf of both instances, in the form `doctor` accepts."""
    if windows._USER_RE.fullmatch(default_user) is None or default_user == "root":
        raise InstallRefusedError("user name is not allowed")
    return (
        "# Written by agent-airlock install. Changing it can undo the isolation.\n"
        "[automount]\n"
        "enabled = false\n"
        "mountFsTab = false\n"
        "\n"
        "[interop]\n"
        "enabled = false\n"
        "appendWindowsPath = false\n"
        "\n"
        "[user]\n"
        f"default = {default_user}\n"
    ).encode("ascii")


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
    return (WSL, "-d", name, "-u", user, "--exec", *command)


def _role_checks(checks: Sequence[Check], role: str) -> bool:
    mine = [c for c in checks if c.name.startswith(role + "_")]
    return bool(mine) and all(c.status == windows.OK for c in mine)


def _instance_steps(
    name: str, user: str, role: str, folder: str, image_file: str, image: WindowsImage
) -> list[Step]:
    steps = [
        Step(
            f"create instance {name} from image {image.name}",
            (WSL, "--import", name, folder, image_file, "--version", "2"),
            instance=name,
            timeout=IMPORT_TIMEOUT,
            image_check=(image_file, image.sha256),
        ),
        Step(
            f"create the unprivileged user {user} in {name}",
            _inside(
                name, "root", "useradd", "--create-home", "--user-group", "--shell", "/bin/sh", user
            ),
        ),
    ]
    if role == RUNNER:
        apt = ("env", "DEBIAN_FRONTEND=noninteractive", "apt-get")
        steps += [
            Step(
                f"update the package lists in {name}",
                _inside(name, "root", *apt, "update"),
                timeout=APT_TIMEOUT,
            ),
            Step(
                f"install rootless podman in {name}",
                _inside(
                    name,
                    "root",
                    *apt,
                    "install",
                    "--yes",
                    "--no-install-recommends",
                    *PODMAN_PACKAGES,
                ),
                timeout=APT_TIMEOUT,
            ),
            Step(
                f"give {user} sub-ids for rootless podman, if the image gave none",
                _inside(
                    name,
                    "root",
                    "usermod",
                    "--add-subuids",
                    SUBID_RANGE,
                    "--add-subgids",
                    SUBID_RANGE,
                    user,
                ),
                unless=_inside(name, "root", "grep", "-q", "-e", f"^{user}:", "/etc/subuid"),
            ),
        ]
    steps += [
        Step(
            f"write {CONF_PATH} in {name}",
            _inside(name, "root", "tee", CONF_PATH),
            stdin=wsl_conf(user),
            writes=f"{CONF_PATH} in {name}",
        ),
        Step(
            f"mark {name} as made by agent-airlock",
            _inside(name, "root", "tee", MARKER_PATH),
            stdin=marker(name, role),
            writes=f"{MARKER_PATH} in {name}",
        ),
        Step(
            f"stop {name} so that {CONF_PATH} applies at its next start",
            (WSL, "--terminate", name),
        ),
    ]
    return steps


def _doctor(windows_host: WindowsHost, host: Host) -> tuple[Check, ...]:
    def run(argv: Sequence[str]) -> CommandResult:
        return host.run(list(argv))

    return windows.doctor(windows_host, run)


def make_plan(
    windows_host: WindowsHost, host: Host, *, image_file: str | None, instances_dir: str
) -> Plan:
    """Read the host and build the plan. Only read commands. Raises InstallRefusedError."""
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

    listed = windows._listed_names(lambda argv: host.run(list(argv)))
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
                " it is not touched",
                remove=(name,),
            )
        if not _role_checks(checks, role):
            raise InstallRefusedError(
                f"{name} was made by this kit but doctor finds it not intact; it is not touched",
                remove=(name,),
            )
        plan.notes.append(f"{name} exists, was made by this kit and is intact; kept")

    if not to_create:
        return plan
    image = windows_host.image
    if image is None:
        raise InstallRefusedError(
            "no image is pinned: [hosts.windows.image] with name, url and sha256 is required"
        )
    if _HEX64.fullmatch(image.sha256) is None or _IMAGE_NAME.fullmatch(image.name) is None:
        raise InstallRefusedError("the pinned image is not valid")
    if image_file is None:
        shown_file = "<image file>"
        if _SAFE_URL.fullmatch(image.url) is None:
            raise InstallRefusedError("the pinned image url is not allowed")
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
        if digest != image.sha256:
            raise InstallRefusedError("the image file does not have the pinned SHA-256")
        plan.notes.append(f"image file has the pinned SHA-256 {image.sha256}")
        shown_file = image_file
    for name, user, role in to_create:
        folder = str(PureWindowsPath(instances_dir) / name)
        plan.steps += _instance_steps(name, user, role, folder, shown_file, image)
    return plan


def print_plan(plan: Plan, out: Callable[[str], None]) -> None:
    for note in plan.notes:
        out(f"checked: {note}")
    for line in plan.manual:
        out(f"manual: {line}")
    for number, step in enumerate(plan.steps, start=1):
        out(f"step {number}: {step.title}")
        if step.unless is not None:
            out(f"  only if this exits with a code other than 0: {display(list(step.unless))}")
        out(f"  run: {display(list(step.argv))}")
        if step.stdin is not None:
            out(f"  writes {step.writes}:")
            for line in step.stdin.decode("ascii").splitlines():
                out(f"    | {line}")
    out("last: doctor (read-only); every check must be ok")


def confirmation_text(windows_host: WindowsHost) -> str:
    return f"{windows_host.agent_distribution} {windows_host.runner_distribution}"


def removal_lines(names: Sequence[str], instances_dir: str) -> list[str]:
    """How to remove instances by hand. Printed only; install never runs these."""
    if not names:
        return []
    lines = [
        "remove: to start again, remove by hand what install made (this destroys the instance"
        " and all it holds; there is no undo; docs/install-windows.md, removal):"
    ]
    for name in names:
        lines.append(f"remove:   {display([WSL, '--unregister', name])}")
        folder = str(PureWindowsPath(instances_dir) / name)
        lines.append(f"remove:   then delete the folder {folder} if it is still there")
    return lines


def _execute(
    plan: Plan, host: Host, out: Callable[[str], None], instances_dir: str
) -> tuple[int, list[str]]:
    """Run the steps; return the exit code and the instances touched so far."""
    touched: list[str] = []

    def stop(code: int, message: str) -> tuple[int, list[str]]:
        out("nothing was removed.")
        for line in removal_lines(touched, instances_dir):
            out(line)
        out(message)
        return code, touched

    for number, step in enumerate(plan.steps, start=1):
        if step.image_check is not None:
            path, expected = step.image_check
            if host.sha256(path) != expected:
                return stop(EXIT_REFUSED, f"refused: step {number}: the image file changed")
        if step.unless is not None:
            probe = host.run(list(step.unless)).returncode
            if probe == 0:
                out(f"skipped: step {number}: {step.title}")
                continue
            if probe != 1:  # 1: the condition is false; anything else: no answer
                return stop(
                    EXIT_USAGE,
                    f"failed: step {number}: its condition could not be checked"
                    f" (exit code {probe})",
                )
        if step.instance and step.instance not in touched:
            touched.append(step.instance)
        done = host.run(list(step.argv), stdin=step.stdin, timeout=step.timeout)
        if done.returncode != 0:
            return stop(
                EXIT_USAGE, f"failed: step {number}: {step.title}: exit code {done.returncode}"
            )
        out(f"done: step {number}: {step.title}")
    return EXIT_OK, touched


def install(
    windows_host: WindowsHost,
    host: Host,
    out: Callable[[str], None],
    ask: Callable[[str], str],
    *,
    apply: bool,
    image_file: str | None,
    instances_dir: str,
) -> int:
    """Dry run (default) or apply. Returns the exit code: 0 ok, 1 refused, 2 could not run."""
    try:
        plan = make_plan(windows_host, host, image_file=image_file, instances_dir=instances_dir)
    except InstallRefusedError as err:
        for line in removal_lines(err.remove, instances_dir):
            out(line)
        out(f"refused: {err}")
        return EXIT_REFUSED
    if not apply:
        out("install: dry run; nothing is changed. Add --apply to make these changes.")
        print_plan(plan, out)
        return EXIT_OK
    print_plan(plan, out)
    if plan.steps:
        if image_file is None:
            out("refused: --apply needs --image-file with the pinned image")
            return EXIT_REFUSED
        expected = confirmation_text(windows_host)
        try:
            typed = ask(f"Type the two instance names to apply ({expected}): ")
        except (EOFError, KeyboardInterrupt):
            typed = ""
        if typed.strip() != expected:
            out("refused: the confirmation did not match; nothing was changed")
            return EXIT_REFUSED
        code, touched = _execute(plan, host, out, instances_dir)
        if code != EXIT_OK:
            return code
    else:
        touched = []
    checks = _doctor(windows_host, host)
    for check in checks:
        out(f"{check.status:<8}{check.name}")
    if tuple(c.name for c in checks) != CHECK_NAMES or any(c.status != windows.OK for c in checks):
        # A new install refuses instances that are not intact; say how to start again.
        for line in removal_lines(touched, instances_dir):
            out(line)
        out("refused: doctor does not find every check ok")
        return EXIT_REFUSED
    out("install: done; run `airlock selftest` next")
    return EXIT_OK
