"""The `airlock` command. No subcommand releases anything; `preview` runs code on invented data.

Settings come from two files (agent_airlock/config.py). The owner's has one fixed place and is
read only if it is trusted (agent_airlock/owner.py); no argument names another. The project's
(`--config`) is read only by the commands about a project's export: PROJECT_COMMANDS."""

from __future__ import annotations

import argparse
import difflib
import hashlib
import importlib.metadata
import json
import os
import re
import signal
import subprocess
import sys
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path

from agent_airlock import (
    binding,
    code,
    committed,
    execute,
    export,
    ledger,
    owner,
    render,
    runner,
    shape,
    standin,
    zone,
)
from agent_airlock import pins as pins_file
from agent_airlock import selftest as selftest_checks
from agent_airlock.config import (
    MAX_CONFIG_BYTES,
    NO_LINUX,
    Config,
    ConfigError,
    OwnerSettings,
    decode,
    owner_config,
    parse_config,
    read_project,
    settings_hash,
    settings_text,
)
from agent_airlock.export import Finding
from agent_airlock.files import READ_CODES, ReadError, read_limited
from agent_airlock.hosts import (
    linux,
    linux_install,
    linux_update,
    windows,
    windows_install,
    windows_selftest,
    windows_update,
)
from agent_airlock.hosts.command import RealHost
from agent_airlock.hosts.plan import Step, print_steps, run_steps
from agent_airlock.hosts.settings import change as change_settings

EXIT_OK = 0
EXIT_REFUSED = 1  # the input was read and refused
EXIT_USAGE = 2  # the command could not run: bad arguments, configuration or an unreadable file

# At most this many findings are printed; the rest are counted.
MAX_FINDINGS_SHOWN = 20


def _print_findings(findings: Sequence[Finding]) -> None:
    for f in findings[:MAX_FINDINGS_SHOWN]:
        where = "file" if f.line == 0 else f"line {f.line}"
        field = f" ({f.field})" if f.field else ""
        print(f"refused: {where}: {f.code}{field}")
    if len(findings) > MAX_FINDINGS_SHOWN:
        print(f"and {len(findings) - MAX_FINDINGS_SHOWN} more")


INDENT = "  "
# Before the rest of a folded name, so that it cannot be read as a line of its own.
CONTINUED = INDENT + "  ... "


def _show(text: str) -> None:
    """Print text that comes from files (cells, names, entry arguments, digests) indented.

    Every line the kit prints itself starts at column 0 and no line of content does, so no
    value in a file can form or imitate one of the kit's lines, such as `binding <hash>`.
    """
    for line in text.removesuffix("\n").split("\n"):
        print(INDENT + line if line else "")


def _print_settings(config: Config) -> None:
    _show(settings_text(config.export))
    print(f"settings {settings_hash(config.export)}")


_HASH = re.compile(r"[0-9a-f]{64}")
_COMMIT = re.compile(r"[0-9a-f]{40}")
_BY = re.compile(r"[a-z0-9][a-z0-9_-]{0,39}")
BY_TEXT = "--by is not a name of the form [a-z0-9][a-z0-9_-]{0,39}"
VAULT_TEXT = "--vault is not a label of the form [a-z][a-z0-9-]{0,31}"
# The commands about a project's export: the only ones that read the project's file.
PROJECT_COMMANDS = frozenset(
    {"shape", "approve", "check", "preview", "preview-receive", "project-keep"}
)


def _read(path: Path, limit: int, what: str) -> bytes | int:
    """The bytes of a regular file, or the exit code. More than `limit` bytes are never loaded."""
    try:
        return read_limited(path, limit)
    except ReadError as err:
        if str(err) == "too_large":
            print("refused: file: too_large")
            return EXIT_REFUSED
        # The path is not printed: it is the caller's text and may not be printable.
        print(f"cannot read the {what} file: {err}", file=sys.stderr)
        return EXIT_USAGE


# The kit's wheel is refused above this size, before it is read.
MAX_WHEEL_BYTES = 16 * 1024 * 1024
# Subcommands the launcher on Windows runs inside the runner instance, where the kit lives.
FORWARDED = frozenset({"shape", "approve", "check", "preview", "ledger-verify", "clear"})
# Arguments the launcher passes on: no space, no quote, nothing a shell would read (none does:
# they go through `wsl.exe --exec` as an argument list).
_FORWARD_ARG = re.compile(r"[A-Za-z0-9._/:=+-]{1,4096}", re.ASCII)


def _caller() -> str | None:
    """The name of the user running this command, on Linux."""
    if sys.platform == "win32":
        return None
    import pwd

    try:
        return pwd.getpwuid(os.geteuid()).pw_name
    except KeyError:
        return None


def _is_root() -> bool:
    return sys.platform != "win32" and os.geteuid() == 0


@dataclass(frozen=True)
class PinsState:
    """What the owner's pins file is on this host, as doctor and the self-test report it."""

    status: str  # ok; missing: there is none; wrong: it is not trusted or not valid
    code: str  # why it is not ok (a code of agent_airlock/pins.py), or ""
    path: str  # where it lies; "" if the place cannot be named
    pins: pins_file.Pins | None = None
    data: bytes | None = None


def pins_state() -> PinsState:
    """Read the pins file from its one place, only if no account but the administrator's could
    have written it (agent_airlock/pins.py). Never raises."""
    try:
        path = pins_file.trusted_path()
    except pins_file.PinsError as err:
        return PinsState(windows.WRONG, str(err), "")
    try:
        data = pins_file.read_trusted()
        parsed = pins_file.parse_pins(data)
    except pins_file.PinsError as err:
        code = str(err)
        return PinsState(windows.MISSING if code == "missing" else windows.WRONG, code, path)
    return PinsState(windows.OK, "", path, parsed, data)


def _pins_note(state: PinsState) -> str:
    """One line for the person reading: the reason and the place. Fixed text and the path the
    kit itself computed; nothing of the file."""
    where = f" ({state.path})" if state.path else ""
    return f"pins: {state.code}: {pins_file.reason(state.code)}{where}"


def _expected(config: Config, state: PinsState) -> linux.Expected:
    """What doctor compares the runner host against. Without a pin the kit check cannot be ok."""
    limits = linux_install.run_limits(config.run)
    kit = state.pins.kit(config.kit) if state.pins is not None else None
    return linux.Expected(
        limits[0], limits[1], kit.wheel if kit else "", kit.sha256 if kit else "0" * 64
    )


NO_KIT = (
    "refused: no kit is pinned: [hosts] kit must name a [kit.<name>] entry of the owner's pins file"
)


def _linux_settings(
    config: Config, args: argparse.Namespace, state: PinsState
) -> linux_install.Settings | int:
    if state.pins is None or state.data is None:
        print("refused: " + _pins_note(state))
        return EXIT_REFUSED
    kit = state.pins.kit(config.kit)
    if kit is None:
        print(NO_KIT)
        return EXIT_REFUSED
    print(
        f"pins: {state.path} could only have been written by the administrator;"
        f" its SHA-256 is {pins_file.digest(state.data)}"
    )
    limits = linux_install.run_limits(config.run)
    wheel: bytes | None = None
    if args.wheel is not None:
        data = _read(args.wheel, MAX_WHEEL_BYTES, "wheel")
        if isinstance(data, int):
            return data
        wheel = data
        print(f"pins: the wheel file has SHA-256 {pins_file.digest(wheel)}; pinned {kit.sha256}")
    settings = owner.state()
    if settings.data is None:  # it was trusted when this command started; it is not any more
        print("refused: " + settings.note())
        return EXIT_REFUSED
    if settings.settings is None or owner_config(settings.settings) != config:
        print("refused: the owner settings changed while this command ran; run it again")
        return EXIT_REFUSED
    return linux_install.Settings(
        output_size=limits[0],
        output_entries=limits[1],
        wheel=kit.wheel,
        wheel_sha256=kit.sha256,
        wheel_data=wheel,
        owner_text=settings.data,
        pins_text=state.data,
    )


def runner_copy(config: Config, data: bytes | None, path: str) -> str:
    """On Windows: ok when the copy of an owner's file at `path` inside the runner instance is
    byte for byte this machine's (`data`); wrong when it differs; missing when either cannot be
    read."""
    if data is None:
        return windows.MISSING
    win = config.windows_host()
    done = RealHost().run(
        [*windows.wsl_exec(win.runner_distribution, win.runner_user), "cat", path], timeout=60
    )
    if done.returncode != 0:
        return windows.MISSING
    return windows.OK if done.stdout == data else windows.WRONG


def cmd_doctor(config: Config, _args: argparse.Namespace) -> int:
    state = pins_state()
    notes: list[str] = []
    settings = owner.state()
    extra = [("pins_owner_only", state.status), (OWNER_NAME, settings.status)]
    if sys.platform == "win32":
        checks = windows.doctor(
            config.windows_host(), windows.real_runner, _expected(config, state)
        )
        extra.append(
            ("runner_pins_are_installed", runner_copy(config, state.data, linux.PINS_PATH))
        )
        installed = runner_copy(config, settings.data, linux.OWNER_PATH)
        extra.append(("runner_owner_settings_are_installed", installed))
        if installed != windows.OK:
            notes.append(DRIFT_TEXT)
        win = config.windows_host()
        target = linux.wsl_target(win.runner_distribution, win.runner_user)
        change = change_status(target, lambda argv: RealHost().run(list(argv)))
    else:
        caller = _caller()
        if caller is None:
            print("doctor: the calling user cannot be named", file=sys.stderr)
            return EXIT_USAGE
        # Inside a Windows host's runner instance: its runner user, as for the self-test.
        target = linux.caller_target(runner_user(config, caller), caller, is_root=_is_root())
        checks = linux.doctor(target, windows.real_runner, _expected(config, state))
        change = change_status(target, windows.real_runner)
    extra.append((CHANGE_NAME, change))
    if checks:
        # On Windows the file is in the runner instance.
        inside = target.root_prefix if sys.platform == "win32" else ()
        notes.append(
            kit_note(config, state, lambda argv: RealHost().run(list(argv)), inside, checks)
        )
    if change == windows.WRONG:
        notes.append(OPEN_TEXT)
    for check in checks:
        print(f"{check.status:<8}{check.name}")
    for name, status in extra:
        print(f"{status:<8}{name}")
    if state.status != windows.OK:
        notes.append(_pins_note(state))
    notes += [f"{check.name}: {found}" for check in checks for found in check.found]
    for note in notes:
        print("note    " + note)
    ok = all(c.status == "ok" for c in checks)
    ok = ok and all(status == windows.OK for _, status in extra)
    return EXIT_OK if ok else EXIT_REFUSED


DRIFT_TEXT = (
    "owner settings: this machine's file is not the one installed in the runner instance"
    f" ({linux.OWNER_PATH}), which the gate uses; `airlock settings` with the settings you want"
    " finishes an interrupted change (docs/formats.md, section 1.4)"
)


def default_instances_dir() -> str | None:
    """`%LOCALAPPDATA%\\agent-airlock\\wsl`, or None if LOCALAPPDATA is not set."""
    base = os.environ.get("LOCALAPPDATA")
    if not base:
        return None
    return base.rstrip("\\") + "\\agent-airlock\\wsl"


def cmd_install(config: Config, args: argparse.Namespace) -> int:
    """Owner only. A dry run unless --apply; --apply changes the host after a typed confirmation.

    The Windows half; it calls the Linux half (`provision`) inside the runner instance.
    """
    if sys.platform != "win32":
        print("install: the Windows half; on Linux use `airlock provision`", file=sys.stderr)
        return EXIT_USAGE
    state = pins_state()
    settings = _linux_settings(config, args, state)  # the pins and the configuration first:
    if isinstance(settings, int):  # these refusals do not depend on WSL
        return settings
    assert state.pins is not None
    instances_dir = args.instances_dir or default_instances_dir()
    if instances_dir is None:
        print("install: LOCALAPPDATA is not set; pass --instances-dir", file=sys.stderr)
        return EXIT_USAGE
    return windows_install.install(
        config.windows_host(),
        RealHost(),
        print,
        input,
        apply=args.apply,
        image_file=args.image_file,
        instances_dir=instances_dir,
        settings=settings,
        image=state.pins.image(config.windows_host().image),
    )


def cmd_provision(config: Config, args: argparse.Namespace) -> int:
    """Owner only. The Linux half on a plain Linux machine: a dry run unless --apply."""
    if sys.platform == "win32":
        print("provision: Linux only; on Windows `airlock install` runs it", file=sys.stderr)
        return EXIT_USAGE
    if config.linux is None:  # inside a Windows host's instance: `install` provisions that one
        print(f"refused: owner settings: {NO_LINUX}")
        return EXIT_REFUSED
    user = config.linux.user
    settings = _linux_settings(config, args, pins_state())
    if isinstance(settings, int):
        return settings
    target = linux.local_target(user, is_root=_is_root())
    return linux_install.provision(target, RealHost(), settings, print, input, apply=args.apply)


def cmd_update(config: Config, args: argparse.Namespace) -> int:
    """Owner only. Replace the installed kit and nothing it has recorded; a dry run unless
    --apply (hosts/linux_update.py)."""
    if sys.platform != "win32" and config.linux is None:
        print(f"refused: owner settings: {NO_LINUX}")
        return EXIT_REFUSED
    settings = _linux_settings(config, args, pins_state())
    if isinstance(settings, int):
        return settings
    problem = linux_update.checkout_problem(
        settings.wheel,
        settings.wheel_data,
        importlib.metadata.version("agent-airlock"),
        Path(__file__).parent,
    )
    if problem is not None:
        print(f"refused: {problem}")
        return EXIT_REFUSED
    host = RealHost()
    if sys.platform == "win32":
        return windows_update.update(
            config.windows_host(), host, settings, print, input,
            apply=args.apply, allow_older=args.allow_older,
        )  # fmt: skip
    target = linux.local_target(config.linux_host().user, is_root=_is_root())
    parts = linux_update.LocalParts(target, host, settings.expected())
    return linux_update.update(
        target, host, settings, parts, print, input,
        apply=args.apply, allow_older=args.allow_older,
    )  # fmt: skip


def kit_note(
    config: Config,
    state: PinsState,
    run: windows.Runner,
    root: tuple[str, ...],
    checks: Sequence[windows.Check],
) -> str:
    """For doctor: the installed kit's version and whether the pin names the same one."""
    done = run((*root, "cat", linux.KIT_PIN_PATH))
    found = linux.installed_kit(done.stdout) if done.returncode == 0 else None
    if found is None:
        return "kit: the installed version cannot be read"
    text = f"kit: installed version {linux.wheel_version(found[0])} ({found[0]})"
    script = run((*root, "cat", linux.LAUNCHER))
    if script.returncode == 0 and script.stdout == linux_update.REFUSING:
        return (
            f"{text} is recorded, but an update was stopped before its end: run `airlock update"
            " --apply` again"
        )
    pinned = state.pins.kit(config.kit) if state.pins is not None else None
    if pinned is None:
        return text + "; no pin to compare with"
    if found == (pinned.wheel, pinned.sha256):
        if any(c.name.endswith("kit_installed") and c.status != windows.OK for c in checks):
            return text + "; the pin names it, but the installation of it is not ok"
        return text + ", as pinned"
    return (
        text + f"; the pin names version {linux.wheel_version(pinned.wheel)}"
        " with another hash or name: `airlock update`"
    )


def _forward(config: Config, command: Sequence[str], stdin: bytes | None = None) -> int:
    """Run `airlock <command>` inside the runner instance, as the runner user, through the
    launcher there, with `stdin` as its input if given. Its output goes straight to this
    console. Exit codes other than 0, 1 and 2 (wsl.exe's own failures) become 2."""
    if any(_FORWARD_ARG.fullmatch(a) is None for a in command[1:]):
        print("refused: an argument holds a character the launcher does not pass on")
        return EXIT_USAGE
    win = config.windows_host()
    argv = [*windows.wsl_exec(win.runner_distribution, win.runner_user), linux.LAUNCHER, *command]
    try:
        done = subprocess.run(argv, input=stdin, check=False)
    except OSError:
        return EXIT_USAGE
    code = done.returncode
    return code if code in (EXIT_OK, EXIT_REFUSED, EXIT_USAGE) else EXIT_USAGE


def forwarded_command(args: argparse.Namespace) -> list[str] | str:
    """The command the launcher runs inside the runner instance, built from the parsed arguments
    (never the caller's own words passed through), or why it is refused. The ledger and the
    folder of the shapes are fixed here: the caller names an export, and a shape by its hash."""
    name: str = args.command
    if name == "preview":
        problem = _preview_arguments(args)
        if problem is not None:
            return problem
        image = [] if args.image is None else ["--image", args.image]
        return ["preview-receive", args.commit, "--by", args.by, *image]
    if name == "clear":
        return [name]
    if name == "ledger-verify":
        return [name, zone.LEDGER_PATH]
    if name in ("shape", "check") and args.export.startswith("-"):
        return "the export's path starts with -"  # inside it would be read as an option
    if name == "shape":
        return [name, args.export, "--keep"]
    digest = args.shape
    if digest is not None and _HASH.fullmatch(digest) is None:
        return "the shape is named by its hash, 64 lower-case hex digits (`shape` shows it)"
    if name == "check":
        shown = [] if digest is None else ["--shape", zone.shape_path(digest)]
        return [name, args.export, "--ledger", zone.LEDGER_PATH, *shown]
    problem = _approval_arguments(args)
    if problem is not None:
        return problem
    return [
        name, zone.shape_path(digest), "--binding-hash", args.binding_hash,
        "--commit", args.commit, "--vault", args.vault, "--ledger", zone.LEDGER_PATH,
        "--by", args.by,
    ]  # fmt: skip


def cmd_clear(config: Config, _args: argparse.Namespace) -> int:
    """Clear a stuck run: remove the containers of runs and empty the output area. Runs on the
    runner host (forwarded there on Windows); never while a run is going (the run lock)."""
    try:
        removed = runner.clear_stuck(Path(linux.OUTPUT_AREA), config.run.output_entries)
    except runner.RunnerError as err:
        print(f"refused: {err}")
        return EXIT_REFUSED
    print(f"cleared: {removed} container(s) of runs removed; the output area is empty")
    return EXIT_OK


def _session(argv: list[str]) -> int:
    """An interactive session: this console's input and output, its exit code."""
    try:
        return subprocess.run(argv, check=False).returncode
    except OSError:
        return EXIT_USAGE


def cmd_agent(config: Config, args: argparse.Namespace) -> int:
    """The one supported start of an agent session on Windows: waits until the agent instance
    is closed off (its boot script's marker), refuses otherwise."""
    if sys.platform != "win32":
        print("agent: Windows only (it starts the agent instance)", file=sys.stderr)
        return EXIT_USAGE
    given = list(args.agent_command)
    command = given[1:] if given[:1] == ["--"] else given
    # The kit's own lines go to stderr: stdout is the session's alone.
    return windows.start_agent(
        config.windows_host(), windows.real_runner, _session, _to_stderr, command
    )


def _to_stderr(line: str) -> None:
    print(line, file=sys.stderr)


def runner_user(config: Config, caller: str) -> str:
    """The runner user whose host doctor and the self-test check: [hosts.linux] user, or inside
    the runner instance of a Windows host (WSL's kernel, where the launcher runs as
    [hosts.windows] runner_user) that user."""
    win, plain = config.windows, config.linux
    if plain is None:  # only a Windows host's runner instance is read without it (owner.state)
        return config.windows_host().runner_user
    if win is not None and caller == win.runner_user and caller != plain.user and _in_wsl():
        return win.runner_user
    return plain.user


_in_wsl = owner.in_wsl


# The self-test's checks of the pins file: on Windows, and on the runner host (a Linux machine,
# or the runner instance, where the calling user also tries to open the file for writing).
PINS_NAME = "pins_owner_only"
RUNNER_PINS_NAME = "runner_pins_owner_only"
OWNER_NAME = "owner_settings_owner_only"
CHANGE_NAME = "owner_settings_change_finished"
OPEN_TEXT = (
    "owner settings: the ledger holds a change that was begun and not finished; `airlock settings"
    " --apply` with the same draft finishes it, with the settings now in force it is recorded as"
    " dropped (docs/formats.md, section 1.4)"
)
RUNNER_OWNER_NAME = "runner_owner_settings_owner_only"


def owned_result(name: str, state: PinsState | owner.OwnerState) -> selftest_checks.Result:
    """ok only if the file (the pins, the owner settings) is trusted and, where the attempt can
    be made, the calling user was refused when it tried to open the file for writing."""
    note = _pins_note(state) if isinstance(state, PinsState) else state.note()
    if state.status == windows.MISSING:
        return selftest_checks.not_run(name, note)
    if state.status != windows.OK or state.data is None:
        return selftest_checks.failed(name, note)
    told = f"{state.path} is the administrator's alone (SHA-256 {pins_file.digest(state.data)})"
    attempt = pins_file.write_attempt(state.path)
    if attempt == "opened":
        return selftest_checks.failed(
            name, f"{state.path} passed the check, but this user opened it for writing"
        )
    if attempt == "refused":
        return selftest_checks.ok(name, told + "; this user's attempt to open it for writing"
                                  " was refused")  # fmt: skip
    return selftest_checks.ok(name, told + "; a write was not attempted (owner and access list"
                              " were read)")  # fmt: skip


def cmd_selftest(config: Config, args: argparse.Namespace) -> int:
    if type(args.image) is not str or re.fullmatch(r"sha256:[0-9a-f]{64}", args.image) is None:
        print("refused: --image is not sha256:<64 lower-case hex digits>")
        return EXIT_USAGE
    if sys.platform == "win32":
        results = windows_selftest.agent_selftest(
            config, RealHost(), note=lambda line: print(f"info    {line}")
        )
        results = [
            *results,
            owned_result(PINS_NAME, pins_state()),
            owned_result(OWNER_NAME, owner.state()),
        ]
        for result in results:
            print(f"{result.status:<8}{result.name}: {result.reason}")
        print(f"then, inside {config.windows_host().runner_distribution}: airlock selftest")
        inner = _forward(config, ["selftest", "--image", args.image])
        outer = selftest_checks.exit_code(results)
        if EXIT_REFUSED in (outer, inner):
            return EXIT_REFUSED
        return EXIT_OK if outer == inner == EXIT_OK else EXIT_USAGE
    caller = _caller()
    if caller is None:
        print("selftest: the calling user cannot be named", file=sys.stderr)
        return EXIT_USAGE
    state = pins_state()
    results = selftest_checks.runner_selftest(
        config,
        RealHost(),
        args.image,
        selftest_checks.invented_secret(),
        linux.caller_target(runner_user(config, caller), caller, is_root=_is_root()),
        _expected(config, state),
    )
    results = [
        *results,
        owned_result(RUNNER_PINS_NAME, state),
        owned_result(RUNNER_OWNER_NAME, owner.state()),
    ]
    for result in results:
        print(f"{result.status:<8}{result.name}: {result.reason}")
    return selftest_checks.exit_code(results)


def cmd_shape(config: Config, args: argparse.Namespace) -> int:
    """Print the shape of an export made on stand-in data, for approval."""
    data = _read(args.export, export.max_bytes(config.export.max_lines), "export")
    if isinstance(data, int):
        return data
    cells, findings = export.parse_export(data, config.export)
    if findings:
        _print_findings(findings)
        return EXIT_REFUSED
    digest = shape.shape_hash(cells)
    try:
        if args.out is not None:
            args.out.write_bytes(shape.shape_bytes(cells))
        if args.keep:
            zone.keep(zone.shape_path(digest), shape.shape_bytes(cells))
    except zone.ZoneError as err:
        return _place_refusal(err)
    except (OSError, ValueError):
        print("cannot write the shape file", file=sys.stderr)
        return EXIT_USAGE
    _show(render.render_text(cells))
    _print_binding(config, digest)
    if args.keep:
        print(f"kept for approve under its hash {digest}")
    return EXIT_OK


def _place_refusal(err: zone.ZoneError) -> int:
    code = str(err)
    print(f"refused: {zone.LEDGER_DIR}: {code}: {zone.REASONS[code]}")
    return EXIT_REFUSED


COMMIT_NOTE = (
    "approve accepts a commit only with a preview of it recorded in this ledger, with this shape"
    " and these settings; that it is the code you read is for you to check"
)


LIMITS_NOTE = "runs_per_day is recorded and bound, not enforced: nothing counts runs yet"


def _print_binding(config: Config, shape_hash: str) -> str:
    """Show everything an approval binds, then the hashes, the binding hash last; return it.

    The content (indented) comes first; the kit's own lines follow as one block at column 0.
    """
    print("an approval binds the shape above and:")
    _show(settings_text(config.export))
    _show(binding.images_bytes(config.image_digests).decode("ascii"))
    _show(binding.run_bytes(config.run).decode("ascii"))
    _show(binding.limits_bytes(config.runs_per_day).decode("ascii"))
    print(LIMITS_NOTE)
    print("not bound, a label only, the project's name:")
    _show(f"project {config.name}")
    print(COMMIT_NOTE)
    bound = binding.binding_of(config, shape_hash, "")
    for name in ("shape", "settings", "images", "run", "limits"):
        print(f"{name} {getattr(bound, name)}")
    digest = binding.binding_hash(bound)
    print(f"binding {digest}")
    return digest


def _parts(config: Config) -> dict[str, str]:
    """The settings an approval binds, each in the form whose SHA-256 the ledger holds, and the
    project's name, which it does not bind."""
    return {
        "settings": settings_text(config.export) + "\n",
        "images": binding.images_bytes(config.image_digests).decode("ascii"),
        "run": binding.run_bytes(config.run).decode("ascii"),
        "limits": binding.limits_bytes(config.runs_per_day).decode("ascii"),
        "project": config.name + "\n",
    }


def _approval_id(entry: ledger.Entry) -> str:
    return f"{entry.seq} {entry.time}"


def _kept_parts(entry: ledger.Entry) -> dict[str, str] | None:
    """The settings of an earlier approval as kept beside the ledger, or None. They are used only
    if each has the hash the ledger holds for that approval (the project's name has none), and the
    file names that very approval: another one may have the same settings and another name."""
    bound = binding.Binding("", entry.shape, entry.settings, entry.images, entry.run, entry.limits)
    try:
        path = Path(zone.approved_path(binding.binding_hash(bound)))
        zone.check_kept(path)
        parts = json.loads(read_limited(path, MAX_APPROVED_BYTES))
    except (zone.ZoneError, ReadError, ValueError, RecursionError):
        return None
    names = ("settings", "images", "run", "limits", "project")
    if type(parts) is not dict or parts.pop("approval", None) != _approval_id(entry):
        return None
    if set(parts) != set(names):
        return None
    for name in names:
        value = parts[name]
        if type(value) is not str or not value.isascii():
            return None
        if name == "project":
            if _BY.fullmatch(value.removesuffix("\n")) is None:
                return None
        elif hashlib.sha256(value.encode("ascii")).hexdigest() != getattr(entry, name):
            return None
    return parts


MAX_APPROVED_BYTES = 1024 * 1024


def _lines(parts: dict[str, str]) -> list[str]:
    """The settings one value per line, each with its name, to compare two approvals."""
    lines = ["project " + parts["project"].strip()]
    lines += parts["settings"].removeprefix("settings: ").split()
    lines += ["image " + line for line in parts["images"].splitlines()[1:]]
    run = iter(parts["run"].splitlines()[1:])
    for line in run:
        name, _, value = line.partition(" ")
        if name in ("entry", "steps", "code"):  # a list: its length, then one item per line
            lines += [f"{name}: {next(run)}" for _ in range(int(value))]
        else:
            lines.append(line)
    return lines + parts["limits"].splitlines()[1:]


def _print_changes(config: Config, shape_hash: str, commit: str, vault: str,
                   entries: Sequence[ledger.Entry], *, kept: bool) -> None:  # fmt: skip
    """Mark what differs from the last approval in the ledger. Never says "no change" where it
    could not compare."""
    last = next((e for e in reversed(entries) if e.purpose == "approval"), None)
    if last is None:
        print("changes: this is the first approval in this ledger")
        return
    print(f"changes since approval {last.seq} (- then, + now):")
    changes = []
    for name, then, now in (
        ("commit", last.commit, commit),
        ("shape", last.shape, shape_hash),
        ("vault", last.vault or "(none)", vault),
    ):
        if then != now:
            changes += [f"- {name} {then}", f"+ {name} {now}"]
    old = _kept_parts(last) if kept else None
    if old is not None:
        changes += [
            line for line in difflib.ndiff(_lines(old), _lines(_parts(config))) if line[0] in "+-"
        ]
    _show("\n".join(changes) or "none")
    if old is None:
        bound = binding.binding_of(config, shape_hash, commit)
        differ = [
            name
            for name in ("settings", "images", "run", "limits")
            if getattr(last, name) != getattr(bound, name)
        ]
        print(
            f"the settings of approval {last.seq} were not kept in readable form; by their hashes"
            f" these parts differ: {', '.join(differ) or 'none'}"
        )


# Why an entry could not be written. Nothing was refused (exit 2, stderr).
_WRITE_MESSAGES = {
    "unwritable": "cannot write the ledger file; nothing was written",
    "would_exceed_limit": "the ledger file would grow past its size limit; nothing was written",
    "locked": "another command is writing the ledger file; nothing was written",
    "lock_unavailable": "cannot lock the ledger file; nothing was written",
    "torn_write": (
        "only part of the entry reached the ledger file; every later command refuses it until "
        "a person removes the incomplete last line"
    ),
    "written_not_synced": (
        "the entry was written but not confirmed on disk; run `ledger verify` before retrying: "
        "if the entry is there, it counts, and a second approval of the same binding is refused"
    ),
}


def _ledger_refusal(err: ledger.LedgerError, prefix: str = "ledger: ") -> int:
    code = str(err)
    if code in READ_CODES:  # the file could not be read: nothing was checked
        print(f"cannot read the ledger file: {code}", file=sys.stderr)
        return EXIT_USAGE
    if code in _WRITE_MESSAGES:
        print(_WRITE_MESSAGES[code], file=sys.stderr)
        return EXIT_USAGE
    print(f"refused: {prefix}{code}")
    if code.endswith(": torn_last_line"):
        print(
            "the last line has no line feed, as after an interrupted write; a person must look "
            "at it and remove it before the ledger can be used again"
        )
    return EXIT_REFUSED


def _confirmed(vault: str) -> bool:
    """Ask the person on the terminal; only the answer `yes` counts."""
    print(f"record this approval for vault {vault}? type yes: ", end="", flush=True)
    try:
        answer = sys.stdin.readline()
    except (OSError, ValueError):
        return False
    return answer.strip() == "yes"


def _approval_arguments(args: argparse.Namespace) -> str | None:
    """Why approve cannot run with these arguments, or None."""
    for value, pattern, text in (
        (args.binding_hash, _HASH, "--binding-hash is not 64 lower-case hex digits"),
        (args.commit, _COMMIT, "--commit is not 40 lower-case hex digits"),
        (args.vault, ledger.VAULT_PATTERN, VAULT_TEXT),
        (args.by, _BY, BY_TEXT),
    ):
        if type(value) is not str or pattern.fullmatch(value) is None:
            return text
    return None


def cmd_approve(config: Config, args: argparse.Namespace) -> int:
    """Record a person's approval of a shape, for one commit and one vault, under the
    configuration now.

    The typed `yes` shows that someone answered, not who: nothing here can tell the owner from
    another program running under the same account (docs/formats.md, section 9)."""
    problem = _approval_arguments(args)
    if problem is not None:
        # Bad arguments: the command could not run, nothing was refused (exit 2, stderr).
        print(f"approve: {problem}", file=sys.stderr)
        return EXIT_USAGE
    data = _read(args.shape, shape.MAX_SHAPE_BYTES, "shape")
    if isinstance(data, int):
        return data
    approved, findings = shape.parse_shape(data)
    if findings:
        print("refused: the shape file is not valid")
        return EXIT_REFUSED
    try:
        zone.check_ledger(args.ledger)
        entries = ledger.verify(args.ledger)  # a broken ledger is reported before asking
    except zone.ZoneError as err:
        return _place_refusal(err)
    except ledger.LedgerError as err:
        return _ledger_refusal(err)
    # Show what would be approved, derived from the files as they are now.
    _show(render.render_text(approved))
    digest = _print_binding(config, shape.shape_hash(approved))
    print(f"commit {args.commit}")
    print(f"vault {args.vault}")
    kept = zone.is_ledger(args.ledger)
    shape_hash = shape.shape_hash(approved)
    _print_changes(config, shape_hash, args.commit, args.vault, entries, kept=kept)
    # The shape file and the configuration must be what the person saw: nothing is written else.
    if digest != args.binding_hash:
        print("refused: the shape file or the configuration does not have the given binding hash")
        return EXIT_REFUSED
    if binding.previewed(entries, config, shape_hash, args.commit) is None:
        print("refused: ledger: no_preview")
        print(NO_PREVIEW_TEXT)
        return EXIT_REFUSED
    if not _confirmed(args.vault):
        print("not approved: nothing was written")
        return EXIT_REFUSED
    try:
        entry = binding.approve(
            args.ledger, config, approved, commit=args.commit, vault=args.vault, by=args.by
        )
    except ledger.LedgerError as err:
        return _ledger_refusal(err)
    if kept:
        # Only once the ledger has the approval: a refused one must not replace the record of an
        # earlier one. After a stop in between, the next approval says that it cannot compare.
        parts = {**_parts(config), "approval": _approval_id(entry)}
        text = json.dumps(parts, sort_keys=True, indent=1) + "\n"
        try:
            zone.keep(zone.approved_path(digest), text.encode("ascii"))
        except (zone.ZoneError, OSError):
            print("note: the settings could not be kept in readable form; the approval counts, and"
                  " the next one will name what differs by its hashes only")  # fmt: skip
    print(f"approval {entry.seq}")
    return EXIT_OK


NO_PREVIEW_TEXT = (
    "no preview of this commit gave this shape under these settings and images; run"
    " `airlock preview` on this commit first"
)


# --- preview ---------------------------------------------------------------------------------

# The most lines of each stream shown after a failed preview, and their width.
MAX_MESSAGE_LINES = 200
MESSAGE_WIDTH = 76  # with the indent, no line wraps on an 80-column screen
PAYLOAD_HEADER = b"airlock-preview 1\n"
MAX_PAYLOAD_BYTES = len(PAYLOAD_HEADER) + 32 + code.MAX_STREAM_BYTES + standin.MAX_STREAM_BYTES
INVENTED_ONLY = (
    "Never give confidential data as the stand-in folder: its files are copied to the runner"
    " host, and what the run prints is shown on the screen."
)
# Codes of CodeError that say the kit could not do its work; the others refuse the commit.
_CODE_COULD_NOT = frozenset(
    {"git_not_found", "git_too_old", "busy", "write_failed", "cleanup_failed", "bad_parent"}
)


def _preview_arguments(args: argparse.Namespace) -> str | None:
    """Why preview cannot run with these arguments, or None."""
    for value, pattern, text in (
        (args.commit, _COMMIT, "the commit is not 40 lower-case hex digits"),
        (args.by, _BY, BY_TEXT),
    ):
        if type(value) is not str or pattern.fullmatch(value) is None:
            return text
    if args.image is not None and re.fullmatch(r"sha256:[0-9a-f]{64}", args.image) is None:
        return "--image is not sha256:<64 lower-case hex digits>"
    return None


INVENTED_IN_COMMIT = (
    "These data come from the commit, so whoever wrote the commit chose them, and an agent may"
    " have. Before you answer, look at the files listed above on the computer you normally work"
    " on, not by signing in here. Real data among them would be copied to the runner host, and"
    " what the run prints is shown on the screen. The kit cannot tell invented data from real"
    " data; if you are not sure, do not type yes."
)


def _invented(*, in_commit: bool) -> bool:
    """Ask before the stand-in folder is read, or before what a commit holds is used; only the
    answer `yes` counts."""
    print(INVENTED_IN_COMMIT if in_commit else INVENTED_ONLY)
    where = "that folder of the commit" if in_commit else "the folder"
    print(f"Is everything in {where} invented? type yes: ", end="", flush=True)
    try:
        answer = sys.stdin.readline()
    except (OSError, ValueError):
        return False
    return answer.strip() == "yes"


def _print_notes(error: BaseException) -> None:
    """What the kit noted while cleaning up (`the code folder was not removed: ...`)."""
    for note in getattr(error, "__notes__", ()):
        print(f"note: {note}", file=sys.stderr)


def _data_folder_refusal(err: code.CodeError) -> int:
    """No folder for the stand-in data could be made: not a matter of the commit."""
    name = str(err)
    print(f"refused: {zone.DATA_DIR}: {name}: {code.REASONS.get(name, '')}")
    _print_notes(err)
    return EXIT_USAGE


def _code_refusal(err: code.CodeError) -> int:
    name = str(err)
    at = f" ([run] code entry {err.entry})" if err.entry is not None else ""
    print(f"refused: code: {name}{at}: {code.REASONS.get(name, '')}")
    _print_notes(err)
    return EXIT_USAGE if name in _CODE_COULD_NOT else EXIT_REFUSED


def _standin_refusal(err: standin.StandinError) -> int:
    name = str(err)
    print(f"refused: stand-in data: {name}: {standin.REASONS[name]}")
    _print_notes(err)
    return EXIT_USAGE if name == "write_failed" else EXIT_REFUSED


def _source_problem(args: argparse.Namespace) -> str | None:
    """Why it is not clear where the project's file and the stand-in data come from, or None."""
    inside = getattr(args, "config_in_commit", None)
    if args.command == "preview" and (inside is None) != (args.standin_in_commit is None):
        return "--config-in-commit and --standin-in-commit go together: give both, or neither"
    if args.command == "approve" and inside is None and args.repo is not None:
        return "--repo is only used with --config-in-commit"
    if inside is None:
        return None
    if args.config is not None:
        return "--config and --config-in-commit name two project files: give one"
    if _COMMIT.fullmatch(args.commit) is None:
        return "the commit is not 40 lower-case hex digits"
    return None


def _read_project(args: argparse.Namespace) -> bytes | int:
    """The project's file, from the file --config names or from the commit; or the exit code.
    From a commit, the stand-in data of a preview are read with it (`args.taken`). The caller
    has checked the options (`_source_problem`). Raises ConfigError."""
    if getattr(args, "config_in_commit", None) is None:
        return read_project(args.config or Path("airlock.toml"))
    data_path = getattr(args, "standin_in_commit", None)
    try:
        taken = committed.read(
            args.repo or Path("."), args.commit, args.config_in_commit, data_path
        )
    except code.CodeError as err:
        return _code_refusal(err)
    except committed.CommittedError as err:
        name = str(err)
        print(f"refused: {err.what} in the commit: {name}: {committed.REASONS[name]}")
        return EXIT_REFUSED
    except standin.StandinError as err:
        return _standin_refusal(err)
    print(f"taken from commit {taken.commit}:")
    _show_taken(committed.lines(taken))
    args.taken = taken
    return taken.project


def _show_taken(lines: Sequence[str]) -> None:
    """Print what was taken from a commit (plain names, printable ASCII), folded so that no line
    wraps: a long name must neither reach the start of the screen nor, cut in two, look like a
    line of its own."""
    step = len(INDENT) + MESSAGE_WIDTH - len(CONTINUED)
    for line in lines:
        print(INDENT + line[:MESSAGE_WIDTH])
        for at in range(MESSAGE_WIDTH, len(line), step):
            print(CONTINUED + line[at : at + step])


def _pack_preview(args: argparse.Namespace) -> tuple[bytes, bytes] | int:
    """Ask, then pack the commit and the stand-in data; or the exit code."""
    taken: committed.Taken | None = getattr(args, "taken", None)
    from_commit = None if taken is None else taken.standin
    if from_commit is None and args.standin is None:
        print("refused: no stand-in data were taken from the commit")
        return EXIT_REFUSED
    if not _invented(in_commit=taken is not None):
        print("no preview: nothing was read or run" if taken is None else "no preview: nothing ran")
        return EXIT_REFUSED
    try:
        commit_stream = code.pack(args.repo, args.commit)
        if from_commit is not None:
            return commit_stream, from_commit
        return commit_stream, standin.pack(args.standin)
    except code.CodeError as err:
        return _code_refusal(err)
    except standin.StandinError as err:
        return _standin_refusal(err)


def preview_payload(commit_stream: bytes, data_stream: bytes) -> bytes:
    """What the launcher sends to `preview-receive` (docs/formats.md, section 12.1)."""
    length = f"{len(commit_stream)}\n".encode("ascii")
    return b"".join((PAYLOAD_HEADER, length, commit_stream, data_stream))


def split_payload(payload: bytes) -> tuple[bytes, bytes] | None:
    """The two streams of a payload, or None if it is not one."""
    if not payload.startswith(PAYLOAD_HEADER):
        return None
    end = payload.find(b"\n", len(PAYLOAD_HEADER), len(PAYLOAD_HEADER) + 32)
    length = payload[len(PAYLOAD_HEADER) : end]
    if end < 0 or not length.isdigit() or int(length) > len(payload) - end - 1:
        return None
    cut = end + 1 + int(length)
    return payload[end + 1 : cut], payload[cut:]


def _image(config: Config, given: str | None) -> str | None:
    """The image a preview runs: the one given, if approved; else the only approved one."""
    if given is None:
        return config.image_digests[0] if len(config.image_digests) == 1 else None
    return given if given in config.image_digests else None


def _interrupt_on_signals() -> None:
    """A closed window or a stopped service ends a preview like Ctrl-C, so that it cleans up."""

    def interrupt(_signal: int, _frame: object) -> None:
        raise KeyboardInterrupt

    for name in ("SIGTERM", "SIGHUP"):
        if hasattr(signal, name):
            signal.signal(getattr(signal, name), interrupt)


def cmd_preview(config: Config, args: argparse.Namespace) -> int:
    """On a runner host: pack the commit and the stand-in folder, then run them."""
    problem = _preview_arguments(args)
    if problem is not None:
        print(f"preview: {problem}", file=sys.stderr)
        return EXIT_USAGE
    packed = _pack_preview(args)
    if isinstance(packed, int):
        return packed
    return _preview(config, args, *packed)


def cmd_preview_receive(config: Config, args: argparse.Namespace) -> int:
    """Called by the launcher on Windows: run the preview whose streams are on standard input."""
    problem = _preview_arguments(args)
    if problem is not None:
        print(f"preview: {problem}", file=sys.stderr)
        return EXIT_USAGE
    try:
        payload = code.read_stream(sys.stdin.buffer, MAX_PAYLOAD_BYTES)
    except code.CodeError:
        payload = b""
    streams = split_payload(payload)
    if streams is None:
        print("refused: what was sent is not a preview's input")
        return EXIT_REFUSED
    return _preview(config, args, *streams)


def _preview(
    config: Config, args: argparse.Namespace, commit_stream: bytes, data_stream: bytes
) -> int:
    """Run the packed commit on the packed stand-in data, show the shape and record it."""
    _interrupt_on_signals()
    image = _image(config, args.image)
    if image is None:
        print("refused: give --image with one of the approved image digests")
        return EXIT_REFUSED
    ledger_path = Path(zone.LEDGER_PATH)
    in_data_folder = False
    try:
        standin.parse(data_stream)
        zone.check_ledger(ledger_path)
        ledger.verify(ledger_path)  # a broken ledger is reported before anything runs
        zone.check_code_dir()
        zone.check_data_dir()
        with code.work_folder(Path(zone.DATA_DIR), "data") as holder:
            in_data_folder = True
            data = holder / "data"
            standin.write(data_stream, data)
            done = execute.execute(
                config, commit_stream, args.commit, data, image,
                code_dir=Path(zone.CODE_DIR), out=Path(linux.OUTPUT_AREA),
            )  # fmt: skip
    except zone.ZoneError as err:
        return _place_refusal(err)
    except ledger.LedgerError as err:
        return _ledger_refusal(err)
    except standin.StandinError as err:
        return _standin_refusal(err)
    except code.CodeError as err:
        return _code_refusal(err) if in_data_folder else _data_folder_refusal(err)
    except runner.RunnerError as err:
        print(f"refused: {err}")
        _print_notes(err)
        return EXIT_USAGE
    if done.outcome != "finished":
        _print_failure(done)
        return EXIT_REFUSED
    return _record_preview(config, args, image, standin.digest(data_stream), done)


def _record_preview(
    config: Config, args: argparse.Namespace, image: str, data_hash: str, done: execute.Executed
) -> int:
    digest = shape.shape_hash(done.cells)
    try:
        zone.keep(zone.shape_path(digest), shape.shape_bytes(done.cells))
    except zone.ZoneError as err:
        return _place_refusal(err)
    except OSError:
        print("cannot write the shape file", file=sys.stderr)
        return EXIT_USAGE
    _show(render.render_text(done.cells))
    _print_binding(config, digest)
    print(f"kept for approve under its hash {digest}")
    try:
        entry = binding.record_preview(
            Path(zone.LEDGER_PATH), config, commit=args.commit, image=image, shape_hash=digest,
            standin=data_hash, by=args.by,
        )  # fmt: skip
    except ledger.LedgerError as err:
        return _ledger_refusal(err)
    print(f"preview {entry.seq} recorded for commit {args.commit}")
    return EXIT_OK


def message_lines(data: bytes) -> list[str]:
    """The lines of a run's messages, safe to print indented: printable ASCII only, so nothing
    moves the cursor, and cut short enough that no line wraps to the start of the screen."""
    text = "".join(
        chr(byte) if 0x20 <= byte <= 0x7E or byte == 0x0A else " " if byte == 0x09 else "?"
        for byte in data
    )
    lines: list[str] = []
    for line in text.removesuffix("\n").split("\n") if text else []:
        lines += [line[i : i + MESSAGE_WIDTH] for i in range(0, len(line), MESSAGE_WIDTH)] or [""]
    return lines


def _print_messages(name: str, data: bytes, truncated: bool) -> None:
    lines = message_lines(data)
    notes = []
    if len(lines) > MAX_MESSAGE_LINES:
        notes.append(f"the last {MAX_MESSAGE_LINES} lines")
        lines = lines[-MAX_MESSAGE_LINES:]
    if truncated:
        notes.append("cut off at the log size")
    print(f"{name} of the run{' (' + ', '.join(notes) + ')' if notes else ''}:")
    for line in lines:
        print(INDENT + line)


def _print_failure(done: execute.Executed) -> None:
    """The outcome, the failed step and, the data being invented, the messages."""
    print(f"preview: {done.outcome}")
    _print_findings(done.findings)
    print(f"failed step: {done.step if done.step is not None else 'not reported'}")
    _print_messages("messages", done.result.stdout, done.result.stdout_truncated)
    _print_messages("errors", done.result.stderr, done.result.stderr_truncated)
    print("nothing was recorded or kept")


def cmd_check(config: Config, args: argparse.Namespace) -> int:
    """Check an export against the rules and its approval in the ledger. Releases nothing."""
    data = _read(args.export, export.max_bytes(config.export.max_lines), "export")
    if isinstance(data, int):
        return data
    approved: Sequence[export.Cell] | None = None
    if args.shape is not None:
        shape_data = _read(args.shape, shape.MAX_SHAPE_BYTES, "shape")
        if isinstance(shape_data, int):
            return shape_data
        approved, shape_findings = shape.parse_shape(shape_data)
        if shape_findings:
            print("check: --shape is not a valid shape file", file=sys.stderr)
            return EXIT_USAGE
    cells, findings = export.parse_export(data, config.export)
    if findings:
        _print_findings(findings)
        return EXIT_REFUSED
    try:
        zone.check_ledger(args.ledger)
        entries = ledger.verify(args.ledger)
    except zone.ZoneError as err:
        return _place_refusal(err)
    except ledger.LedgerError as err:
        return _ledger_refusal(err)
    try:
        approval = binding.check(entries, config, data, cells)
    except binding.BindingError as err:
        print(f"refused: binding: {err}")
        if str(err) == "shape_differs" and approved is not None:
            _print_findings(shape.compare(cells, approved))
        return EXIT_REFUSED
    _show(render.render_text(cells))
    _print_settings(config)
    print(
        f"matches approval {approval.seq} (shape {approval.shape}, vault {approval.vault});"
        " all rules passed"
    )
    return EXIT_OK


def cmd_ledger_verify(_config: Config, args: argparse.Namespace) -> int:
    try:
        zone.check_ledger(args.ledger)
        entries, head = ledger.verify_with_head(args.ledger)  # one read: both from the same bytes
    except zone.ZoneError as err:
        return _place_refusal(err)
    except ledger.LedgerError as err:
        return _ledger_refusal(err, prefix="")
    print(f"{len(entries)} entries; head {head}")
    return EXIT_OK


def cmd_project_keep(_config: Config, _args: argparse.Namespace) -> int:
    """Called by the launcher on Windows: keep the project's file, given on standard input and
    already validated against the installed owner settings, under its hash."""
    data: bytes = _args.project_data
    digest = hashlib.sha256(data).hexdigest()
    try:
        zone.keep(zone.project_path(digest), data)
    except zone.ZoneError as err:
        return _place_refusal(err)
    except OSError:
        print("cannot keep the project's file", file=sys.stderr)
        return EXIT_USAGE
    print(f"project {digest}")
    return EXIT_OK


def cmd_settings_record(args: argparse.Namespace) -> int:
    """Called by `airlock settings` on the runner host, as the runner user: record that a change
    is begun, before it is made. Refused unless the file in force is the one the owner was
    shown. A change already open is not recorded twice; another one still open is closed first, as
    done or dropped, so that the ledger says of each whether it took effect."""
    state = owner.state()
    if state.data is None or pins_file.digest(state.data) != args.previous:
        print("refused: the owner settings in force are not the ones that were shown")
        return EXIT_REFUSED

    def entry(entries: Sequence[ledger.Entry]) -> tuple[ledger.Entry, str] | None:
        begun = ledger.open_change(entries)
        if begun is not None and (begun.sha256, begun.previous) == (args.sha256, args.previous):
            print(f"the change is begun in entry {begun.seq} of the ledger already")
            return None
        return _change(args.sha256, args.size, args.previous), "begun"

    def other(entries: Sequence[ledger.Entry]) -> tuple[ledger.Entry, str] | None:
        begun = ledger.open_change(entries)
        if begun is None or (begun.sha256, begun.previous) == (args.sha256, args.previous):
            return None
        ended = _ended(begun, args.previous)
        if ended is None:  # the file was changed by hand since: the kit cannot say how it ended
            print(f"entry {begun.seq} of the ledger stays open: another file is in force")
            return None
        return begun, ended

    code = _record_change(other, args.by)
    return code if code != EXIT_OK else _record_change(entry, args.by)


def _ended(begun: ledger.Entry, now: str) -> str | None:
    """How the open change ended, by the SHA-256 of the file in force; None: neither of its two
    files is in force."""
    return {begun.sha256: "done", begun.previous: "dropped"}.get(now)


def cmd_settings_close(args: argparse.Namespace) -> int:
    """Called by `airlock settings` on the runner host: say in the ledger how the open change
    ended. What is in force decides, never the caller: done, or dropped."""
    state = owner.state()
    if state.data is None:
        print("refused: " + state.note())
        return EXIT_REFUSED
    now = pins_file.digest(state.data)

    def entry(entries: Sequence[ledger.Entry]) -> tuple[ledger.Entry, str] | None:
        begun = ledger.open_change(entries)
        if begun is None:
            print("no change of the owner settings is open in the ledger")
            return None
        ended = _ended(begun, now)
        if ended is None:
            raise ledger.LedgerError("no_open_change")
        return begun, ended

    return _record_change(entry, args.by)


def _change(sha256: str, size: int, previous: str) -> ledger.Entry:
    return ledger.Entry(0, "", "", "settings", "", size, sha256, "", "", "", "", "",
                        previous=previous)  # fmt: skip


def _record_change(
    choose: Callable[[Sequence[ledger.Entry]], tuple[ledger.Entry, str] | None], by: str
) -> int:
    path = Path(zone.LEDGER_PATH)
    try:
        zone.check_ledger(path)
        chosen = choose(ledger.verify(path))
        if chosen is None:
            return EXIT_OK
        change, state = chosen
        entry = ledger.append(
            path, direction="internal", purpose="settings", file=owner.FILE_NAME,
            size=change.size, sha256=change.sha256, commit="", image="", decision="approved",
            by=by, previous=change.previous, state=state,
        )  # fmt: skip
    except zone.ZoneError as err:
        return _place_refusal(err)
    except ledger.LedgerError as err:
        return _ledger_refusal(err)
    print(f"the change is {state}: entry {entry.seq} of the ledger")
    return EXIT_OK


OPEN_NONE, OPEN_ONE = "no change is open", "a change is open"


def cmd_settings_open(_args: argparse.Namespace) -> int:
    """Called by `airlock doctor`: whether the ledger holds a change begun and not closed."""
    path = Path(zone.LEDGER_PATH)
    try:
        zone.check_ledger(path)
        begun = ledger.open_change(ledger.verify(path))
    except zone.ZoneError as err:
        return _place_refusal(err)
    except ledger.LedgerError as err:
        return _ledger_refusal(err)
    print(OPEN_NONE if begun is None else OPEN_ONE)
    return EXIT_OK


def change_status(target: linux.Target, run: windows.Runner) -> str:
    """ok: no change of the owner settings is open in the ledger; wrong: one is; missing: it
    could not be asked."""
    done = run(target.as_user(linux.LAUNCHER, "settings-open"))
    if done.returncode != EXIT_OK:
        return windows.MISSING
    known = {OPEN_NONE: windows.OK, OPEN_ONE: windows.WRONG}
    return known.get(done.stdout.decode("ascii", "replace").strip(), windows.MISSING)


def cmd_settings(args: argparse.Namespace) -> int:
    """Owner only: create the owner's settings file, or change it. A dry run unless --apply."""
    if _BY.fullmatch(args.by) is None:
        print(f"settings: {BY_TEXT}", file=sys.stderr)
        return EXIT_USAGE
    data = _read(args.draft, MAX_CONFIG_BYTES, "draft of the owner settings")
    if isinstance(data, int):
        return data

    def target(settings: OwnerSettings) -> linux.Target:
        config = owner_config(settings)
        if sys.platform == "win32":
            win = config.windows_host()
            return linux.wsl_target(win.runner_distribution, win.runner_user)
        return linux.local_target(config.linux_host().user, is_root=_is_root())

    return change_settings(RealHost(), target, data, args.by, print, input, apply=args.apply)


PINS_CONFIRM = pins_file.FILE_NAME
CHANGE_PINS = (
    "to change the pins, the administrator edits or replaces the file by hand; the kit never"
    " overwrites it (docs/formats.md, section 1.1)"
)


def _show_pins(parsed: pins_file.Pins, data: bytes, path: str) -> None:
    print(f"the pins file {path}, SHA-256 {pins_file.digest(data)}:")
    for line in data.decode("utf-8", "replace").splitlines():
        print(f"    | {line}")
    for image in parsed.images:
        print(f"image {image.name}: download {image.url}")
        print(f"  pinned SHA-256 {image.sha256}")
        print(f"  compare it with the vendor's own list before you go on: {image.checksums}")
    for kit in parsed.kits:
        print(f"kit {kit.name}: {kit.wheel}")
        print(f"  pinned SHA-256 {kit.sha256}")
        print("  compare it with the SHA-256 of the wheel you built or were given")


def cmd_pins(args: argparse.Namespace) -> int:
    """Owner only, as administrator: create the pins file from a draft. A dry run unless
    --apply. Never overwrites: a pins file that exists is kept or refused."""
    data = _read(args.draft, pins_file.MAX_PINS_BYTES, "draft of the pins")
    if isinstance(data, int):
        return data
    try:
        parsed = pins_file.parse_pins(data)
    except pins_file.PinsError as err:
        print(f"refused: the draft: {err}: {pins_file.reason(str(err))}")
        return EXIT_REFUSED
    state = pins_state()
    if state.path == "":
        print("refused: " + _pins_note(state))
        return EXIT_REFUSED
    if state.status == windows.OK:
        if state.data == data:
            print(f"pins: {state.path} is in place with exactly this content; kept")
            return EXIT_OK
        print(f"refused: {state.path} exists with other content; nothing is overwritten")
        print(CHANGE_PINS)
        return EXIT_REFUSED
    if state.status != windows.MISSING:
        print("refused: " + _pins_note(state))
        print("nothing is overwritten or repaired: remove it by hand, as administrator")
        return EXIT_REFUSED
    _show_pins(parsed, data, state.path)
    if sys.platform == "win32":
        from agent_airlock.hosts import windows_pins

        print("it is created with: " + windows_pins.ACCESS_IN_WORDS)
        print(f"  folder {windows_pins.FOLDER_SDDL}")
        print(f"  file   {windows_pins.FILE_SDDL}")
        steps: list[Step] = []
    else:
        problem = pins_file.place_problem()
        if problem is not None:
            print(f"refused: pins: {problem}: {pins_file.reason(problem)}")
            return EXIT_REFUSED
        prefix = () if _is_root() else ("sudo", "-n")
        steps = linux_install.pins_steps(
            linux.Target("root", prefix, ()), data, "write the pins file"
        )
        print("it is created root's, mode 0644, in a folder that is root's, mode 0755:")
        print_steps(steps, print)
    if not args.apply:
        print("pins: dry run; nothing is changed. Add --apply to create the file.")
        return EXIT_OK
    try:
        typed = input(f"Type the file's name to create it ({PINS_CONFIRM}): ")
    except EOFError:
        typed = ""
    if typed.strip() != PINS_CONFIRM:
        print("refused: the confirmation did not match; nothing was changed")
        return EXIT_REFUSED
    if sys.platform == "win32":
        try:
            windows_pins.create(data)
        except pins_file.PinsError as err:
            print(f"refused: pins: {err}: {pins_file.reason(str(err))}")
            return EXIT_REFUSED
    else:
        done = run_steps(steps, RealHost(), print)
        if done.code != EXIT_OK:
            print("nothing was removed.")
            print(done.message)
            return done.code
    after = pins_state()
    if after.status != windows.OK or after.data != data:
        print(
            "refused: the pins file was written but does not pass the check: " + _pins_note(after)
        )
        return EXIT_REFUSED
    print(f"pins: done; {after.path} is the administrator's alone")
    return EXIT_OK


def build_parser(*, launcher: bool = False) -> argparse.ArgumentParser:
    """The command line. `launcher` is its form on Windows: the FORWARDED subcommands take no
    ledger and no output path (both are fixed inside the runner instance), a shape is named by
    its hash, and paths stay text (they are paths inside the instance, not Windows ones)."""
    inside: type = str if launcher else Path
    parser = argparse.ArgumentParser(prog="airlock")
    parser.add_argument(
        "--config",
        type=Path,
        help="the project's file, default airlock.toml (shape, approve, check and preview read"
        " it, nothing else does)",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser(
        "doctor", help="report what the host has and lacks; issues only read commands"
    )
    p.set_defaults(func=cmd_doctor)

    p = sub.add_parser("shape", help="show the shape of an export made on stand-in data")
    p.add_argument("export", type=inside)
    if not launcher:
        place = p.add_mutually_exclusive_group()
        place.add_argument("--out", type=Path, help="write the shape file here")
        place.add_argument(
            "--keep",
            action="store_true",
            help=f"keep the shape for approve in {zone.SHAPES_DIR}, named by its hash",
        )
    p.set_defaults(func=cmd_shape)

    p = sub.add_parser("approve", help="record the approval of a shape in the ledger")
    if launcher:
        p.add_argument("shape", help="the hash of the shape, as `shape` showed it")
    else:
        p.add_argument("shape", type=Path, help="the shape file written by `shape --out`")
    p.add_argument(
        "--binding-hash", required=True, help="the binding hash `shape` showed, 64 hex digits"
    )
    p.add_argument("--commit", required=True, help="the commit approved, 40 hex digits")
    p.add_argument("--vault", required=True, help="the label of the one vault this is for")
    if not launcher:
        p.add_argument("--ledger", type=Path, required=True)
    p.add_argument("--by", required=True, help="who approves (a name, not a proof)")
    p.add_argument(
        "--config-in-commit", metavar="PATH",
        help="instead of --config: the project's file as it is in --commit",
    )  # fmt: skip
    p.add_argument("--repo", type=Path, help="the repository, with --config-in-commit")
    p.set_defaults(func=cmd_approve)

    p = sub.add_parser("check", help="check an export against the rules and its approval")
    p.add_argument("export", type=inside)
    if launcher:
        p.add_argument("--shape", help="the hash of the approved shape, to list differences")
    else:
        p.add_argument("--ledger", type=Path, required=True)
        p.add_argument("--shape", type=Path, help="the approved shape file, to list differences")
    p.set_defaults(func=cmd_check)

    p = sub.add_parser("ledger-verify", help="verify the chain of a ledger")
    if not launcher:
        p.add_argument("ledger", type=Path)
    p.set_defaults(func=cmd_ledger_verify)

    p = sub.add_parser(
        "pins",
        help="create the owner's pins file from a draft; a dry run unless --apply (run by the"
        " owner as administrator, before install or provision)",
    )
    p.add_argument("--from", dest="draft", type=Path, required=True, help="the draft to install")
    p.add_argument(
        "--apply", action="store_true", help="create the file, after a typed confirmation"
    )

    p = sub.add_parser(
        "settings",
        help="create the owner's settings file from a draft, or change it later; a dry run unless"
        " --apply (run by the owner, on Windows as administrator)",
    )
    p.add_argument("--from", dest="draft", type=Path, required=True, help="the new content")
    p.add_argument("--by", required=True, help="who changes it (a name, not a proof)")
    p.add_argument("--apply", action="store_true", help="make the change, after a confirmation")

    p = sub.add_parser(
        "preview",
        help="run a commit on invented stand-in data, show the shape of its export and record"
        " it for approve (never give confidential data)",
        description="Run a commit on INVENTED stand-in data in the approved image, without"
        " network, and record the shape of its export for approve. " + INVENTED_ONLY,
    )
    p.add_argument("commit", help="the commit, 40 hex digits")
    data = p.add_mutually_exclusive_group(required=True)
    data.add_argument(
        "--standin", type=Path, help="a folder of INVENTED data; never confidential data"
    )
    data.add_argument(
        "--standin-in-commit", metavar="PATH",
        help="instead of --standin: a folder of INVENTED data inside the commit; needs"
        " --config-in-commit",
    )  # fmt: skip
    p.add_argument(
        "--config-in-commit", metavar="PATH",
        help="instead of --config: the project's file inside the commit; needs"
        " --standin-in-commit",
    )  # fmt: skip
    p.add_argument("--repo", type=Path, default=Path("."), help="the project's repository")
    p.add_argument("--image", help="the approved image to run, if more than one is approved")
    p.add_argument("--by", required=True, help="who runs it (a name, not a proof)")
    p.set_defaults(func=cmd_preview)

    if not launcher:  # used by the kit itself, between Windows and the runner instance
        p = sub.add_parser("preview-receive", help="(internal) run a preview sent from Windows")
        p.add_argument("commit")
        p.add_argument("--image")
        p.add_argument("--by", required=True)
        p.set_defaults(func=cmd_preview_receive)
        p = sub.add_parser("project-keep", help="(internal) keep a project's file for a request")
        p.set_defaults(func=cmd_project_keep)
        p = sub.add_parser("settings-record", help="(internal) record a change of the settings")
        for name in ("--sha256", "--previous", "--by"):
            p.add_argument(name, required=True)
        p.add_argument("--size", type=int, required=True)
        p = sub.add_parser("settings-close", help="(internal) record how that change ended")
        p.add_argument("--by", required=True)
        sub.add_parser("settings-open", help="(internal) say whether a change is open")

    p = sub.add_parser(
        "install",
        help="set up the two WSL instances; a dry run unless --apply (run by the owner only)",
    )
    p.add_argument(
        "--apply", action="store_true", help="make the changes, after a typed confirmation"
    )
    p.add_argument("--image-file", help="the downloaded image; must have the pinned SHA-256")
    p.add_argument("--instances-dir", help="where the instances live (default under LOCALAPPDATA)")
    p.add_argument("--wheel", type=Path, help="the kit's wheel; must have the pinned SHA-256")
    p.set_defaults(func=cmd_install)

    p = sub.add_parser(
        "provision",
        help="set up this Linux machine as the runner host; a dry run unless --apply (owner only)",
    )
    p.add_argument(
        "--apply", action="store_true", help="make the changes, after a typed confirmation"
    )
    p.add_argument("--wheel", type=Path, help="the kit's wheel; must have the pinned SHA-256")
    p.set_defaults(func=cmd_provision)

    p = sub.add_parser(
        "update",
        help="replace the installed kit, keeping the ledger and images; a dry run unless --apply"
        " (owner only)",
    )
    p.add_argument(
        "--apply", action="store_true", help="make the changes, after a typed confirmation"
    )
    p.add_argument("--wheel", type=Path, help="the new kit's wheel; must have the pinned SHA-256")
    p.add_argument(
        "--allow-older", action="store_true", help="also a version older than the installed one"
    )
    p.set_defaults(func=cmd_update)

    p = sub.add_parser(
        "selftest", help="prove the installed rooms behave, with invented data (owner only)"
    )
    p.add_argument("--image", required=True, help="approved image digest, sha256:<64 hex>")
    p.set_defaults(func=cmd_selftest)

    p = sub.add_parser(
        "agent",
        help="start an agent session in the agent instance, once it is closed off (Windows)",
    )
    p.add_argument(
        "agent_command",
        nargs=argparse.REMAINDER,
        help="a command to run in the session instead of the shell, after --",
    )
    p.set_defaults(func=cmd_agent)

    p = sub.add_parser(
        "clear",
        help="after an interrupted run: remove its containers and empty the output area",
    )
    p.set_defaults(func=cmd_clear)
    return parser


INTERRUPTED = (
    "interrupted: stopped by Ctrl-C; nothing more is changed, and what ran stays as it is."
    " Run `airlock doctor` to see the state. install, provision and update may simply be run"
    " again; after an interrupted run or self-test, `airlock clear`"
    " removes its containers and empties the output area."
)


def entry() -> int:
    """The `airlock` command. On Windows it is the launcher: FORWARDED subcommands run inside
    the runner instance, where the kit, the ledger and the output area are; `install`, `doctor`
    and `selftest` run here (selftest forwards its runner part itself)."""
    try:
        return _entry(sys.argv[1:])
    except KeyboardInterrupt as err:
        print(INTERRUPTED, file=sys.stderr)
        _print_notes(err)
        return EXIT_USAGE


def _entry(argv: list[str]) -> int:
    if sys.platform == "win32":
        # Bad arguments end here, with exit code 2: also --ledger and --out, which it lacks.
        args = build_parser(launcher=True).parse_args(argv)
        if args.command in FORWARDED:
            return _launch(args)
    return main(argv)


def _launch(args: argparse.Namespace) -> int:
    """Run a forwarded command inside the runner instance that the owner's settings name. The
    project's file is sent there first; it cannot say where."""
    problem = _source_problem(args)
    if problem is not None:
        print(f"{args.command}: {problem}", file=sys.stderr)
        return EXIT_USAGE
    command = forwarded_command(args)
    if isinstance(command, str):
        print(f"{args.command}: {command}", file=sys.stderr)
        return EXIT_USAGE
    state = owner.state()
    if state.settings is None:
        print("refused: " + state.note())
        return EXIT_REFUSED
    config = owner_config(state.settings)
    project: list[str] = []
    payload: bytes | None = None
    if args.command in PROJECT_COMMANDS:
        try:
            data = _read_project(args)
            if isinstance(data, int):
                return data
            parse_config(decode(data), state.settings)
        except ConfigError as err:
            print(f"configuration: {err}", file=sys.stderr)
            return EXIT_USAGE
        if args.command == "preview":  # ask and pack before anything is sent
            packed = _pack_preview(args)
            if isinstance(packed, int):
                return packed
            payload = preview_payload(*packed)
        sent = _send_project(config, data)
        if isinstance(sent, int):
            return sent
        project = ["--config", sent]
    if runner_copy(config, state.data, linux.OWNER_PATH) != windows.OK:
        print("note    " + DRIFT_TEXT)
    return _forward(config, [*project, *command], stdin=payload)


def _send_project(config: Config, data: bytes) -> str | int:
    """Keep the project's file in the runner instance, where the gate checks it against the
    settings installed there. Its path inside, or the exit code."""
    win = config.windows_host()
    done = RealHost().run(
        [
            *windows.wsl_exec(win.runner_distribution, win.runner_user),
            linux.LAUNCHER,
            "project-keep",
        ],
        stdin=data,
        timeout=60,
    )
    digest = hashlib.sha256(data).hexdigest()
    if done.returncode == EXIT_OK and done.stdout == f"project {digest}\n".encode():
        return zone.project_path(digest)
    print(done.stdout.decode("utf-8", "replace"), end="")
    print(done.stderr.decode("utf-8", "replace"), end="", file=sys.stderr)
    print("the project's file could not be sent to the runner instance", file=sys.stderr)
    return EXIT_REFUSED if done.returncode == EXIT_REFUSED else EXIT_USAGE


def _project_data(args: argparse.Namespace) -> bytes | int:
    """The bytes of the project's file: from standard input for project-keep, else the file
    --config names. A kept one must have the hash it is named by. Or the exit code."""
    if args.command == "project-keep":
        data = sys.stdin.buffer.read(MAX_CONFIG_BYTES + 1)
        if len(data) > MAX_CONFIG_BYTES:
            raise ConfigError("configuration file is too large")
        return data
    if args.config is None or not zone.kept_project(args.config):
        return _read_project(args)
    try:
        zone.check_kept(args.config)
    except zone.ZoneError as err:
        return _place_refusal(err)
    data = read_project(args.config)
    if args.config.as_posix() != zone.project_path(hashlib.sha256(data).hexdigest()):
        raise ConfigError("the kept project file does not have the hash it is named by")
    return data


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return _main(args)
    except KeyboardInterrupt as err:
        print(INTERRUPTED, file=sys.stderr)
        _print_notes(err)
        return EXIT_USAGE


def _main(args: argparse.Namespace) -> int:
    # These read the owner's files themselves, or need no settings.
    alone = {
        "pins": cmd_pins,
        "settings": cmd_settings,
        "settings-record": cmd_settings_record,
        "settings-close": cmd_settings_close,
        "settings-open": cmd_settings_open,
    }
    if args.command in alone:
        return alone[args.command](args)
    state = owner.state()
    if state.settings is None:
        if args.command == "doctor":
            print(f"{state.status:<8}{OWNER_NAME}")
        print("refused: " + state.note())
        return EXIT_REFUSED
    if args.command in PROJECT_COMMANDS:
        problem = _source_problem(args)
        if problem is not None:
            print(f"{args.command}: {problem}", file=sys.stderr)
            return EXIT_USAGE
        try:
            data = _project_data(args)
            if isinstance(data, int):
                return data
            config = parse_config(decode(data), state.settings)
        except ConfigError as err:
            print(f"configuration: {err}", file=sys.stderr)
            return EXIT_USAGE
        args.project_data = data
    else:
        config = owner_config(state.settings)
    result: int = args.func(config, args)
    return result


if __name__ == "__main__":
    raise SystemExit(entry())
