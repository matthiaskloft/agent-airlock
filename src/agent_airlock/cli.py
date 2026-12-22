"""The `airlock` command. No subcommand releases anything. `shape --out` and `shape --keep` write
a file and `approve` appends to the ledger; nothing else writes."""

from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

from agent_airlock import binding, export, ledger, render, runner, shape, zone
from agent_airlock import pins as pins_file
from agent_airlock import selftest as selftest_checks
from agent_airlock.config import (
    MAX_CONFIG_BYTES,
    Config,
    ConfigError,
    load_config,
    settings_hash,
    settings_text,
)
from agent_airlock.export import Finding
from agent_airlock.files import READ_CODES, ReadError, read_limited
from agent_airlock.hosts import linux, linux_install, windows, windows_install, windows_selftest
from agent_airlock.hosts.command import RealHost
from agent_airlock.hosts.plan import Step, print_steps, run_steps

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
FORWARDED = frozenset({"shape", "approve", "check", "ledger-verify", "clear"})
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
    text = _read(args.config, MAX_CONFIG_BYTES, "configuration")
    if isinstance(text, int):
        return text
    return linux_install.Settings(
        output_size=limits[0],
        output_entries=limits[1],
        wheel=kit.wheel,
        wheel_sha256=kit.sha256,
        wheel_data=wheel,
        config_text=text,
        pins_text=state.data,
    )


def runner_pins(config: Config, state: PinsState) -> str:
    """On Windows: ok when the copy of the pins file inside the runner instance is byte for byte
    this machine's pins file; wrong when it differs; missing when either cannot be read."""
    if state.data is None:
        return windows.MISSING
    win = config.windows
    done = RealHost().run(
        [*windows.wsl_exec(win.runner_distribution, win.runner_user), "cat", linux.PINS_PATH],
        timeout=60,
    )
    if done.returncode != 0:
        return windows.MISSING
    return windows.OK if done.stdout == state.data else windows.WRONG


def cmd_doctor(config: Config, args: argparse.Namespace) -> int:
    state = pins_state()
    extra = [("pins_owner_only", state.status)]
    if sys.platform == "win32":
        checks = windows.doctor(config.windows, windows.real_runner, _expected(config, state))
        extra.append(("runner_pins_are_installed", runner_pins(config, state)))
    else:
        caller = _caller()
        if caller is None:
            print("doctor: the calling user cannot be named", file=sys.stderr)
            return EXIT_USAGE
        # Inside a Windows host's runner instance: its runner user, as for the self-test.
        target = linux.caller_target(runner_user(config, caller), caller, is_root=_is_root())
        checks = linux.doctor(target, windows.real_runner, _expected(config, state))
    for check in checks:
        print(f"{check.status:<8}{check.name}")
    for name, status in extra:
        print(f"{status:<8}{name}")
    if state.status != windows.OK:
        print("note    " + _pins_note(state))
    drift = config_drift(config, args.config)
    print(f"{drift:<8}project_config_is_installed")
    if drift != "ok":
        print(DRIFT_TEXT.format(path=args.config, installed=linux.CONFIG_PATH))
    ok = drift == "ok" and all(c.status == "ok" for c in checks)
    ok = ok and all(status == windows.OK for _, status in extra)
    return EXIT_OK if ok else EXIT_REFUSED


DRIFT_TEXT = (
    "note    the project's configuration ({path}) is not the installed one ({installed}):"
    " `check`, `shape`, `ledger-verify` and the self-test's runner part use the installed one."
    " A changed configuration is not applied by install yet (an owner decision is pending);"
    " until then, put back the installed version or see docs/install-windows.md, Known limits."
)


def installed_config(config: Config) -> bytes | None:
    """The bytes of the runner's installed configuration, or None if they cannot be read."""
    if sys.platform != "win32":
        try:
            return Path(linux.CONFIG_PATH).read_bytes()
        except OSError:
            return None
    win = config.windows
    done = RealHost().run(
        [*windows.wsl_exec(win.runner_distribution, win.runner_user), "cat", linux.CONFIG_PATH],
        timeout=60,
    )
    return done.stdout if done.returncode == 0 else None


def config_drift(config: Config, path: Path) -> str:
    """ok when the project's airlock.toml is byte for byte the installed one; wrong when it
    differs; missing when either cannot be read."""
    try:
        project = Path(path).read_bytes()
    except OSError:
        return "missing"
    installed = installed_config(config)
    if installed is None:
        return "missing"
    return "ok" if installed == project else "wrong"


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
        config.windows,
        RealHost(),
        print,
        input,
        apply=args.apply,
        image_file=args.image_file,
        instances_dir=instances_dir,
        settings=settings,
        image=state.pins.image(config.windows.image),
    )


def cmd_provision(config: Config, args: argparse.Namespace) -> int:
    """Owner only. The Linux half on a plain Linux machine: a dry run unless --apply."""
    if sys.platform == "win32":
        print("provision: Linux only; on Windows `airlock install` runs it", file=sys.stderr)
        return EXIT_USAGE
    settings = _linux_settings(config, args, pins_state())
    if isinstance(settings, int):
        return settings
    target = linux.local_target(config.linux.user, is_root=_is_root())
    return linux_install.provision(target, RealHost(), settings, print, input, apply=args.apply)


def _forward(config: Config, command: Sequence[str]) -> int:
    """Run `airlock <command>` inside the runner instance, as the runner user, through the
    launcher there. Its output goes straight to this console. Exit codes other than 0, 1 and
    2 (wsl.exe's own failures) become 2."""
    if any(_FORWARD_ARG.fullmatch(a) is None for a in command[1:]):
        print("refused: an argument holds a character the launcher does not pass on")
        return EXIT_USAGE
    win = config.windows
    argv = [*windows.wsl_exec(win.runner_distribution, win.runner_user), linux.LAUNCHER, *command]
    try:
        code = subprocess.run(argv, check=False).returncode
    except OSError:
        return EXIT_USAGE
    return code if code in (EXIT_OK, EXIT_REFUSED, EXIT_USAGE) else EXIT_USAGE


def forwarded_command(args: argparse.Namespace) -> list[str] | str:
    """The command the launcher runs inside the runner instance, built from the parsed arguments
    (never the caller's own words passed through), or why it is refused. The ledger and the
    folder of the shapes are fixed here: the caller names an export, and a shape by its hash."""
    name: str = args.command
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
        "--commit", args.commit, "--ledger", zone.LEDGER_PATH, "--by", args.by,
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
    return windows.start_agent(config.windows, windows.real_runner, _session, _to_stderr, command)


def _to_stderr(line: str) -> None:
    print(line, file=sys.stderr)


def runner_user(config: Config, caller: str) -> str:
    """The runner user whose host doctor and the self-test check: [hosts.linux] user, or inside
    the runner instance of a Windows host (WSL's kernel, where the launcher runs as
    [hosts.windows] runner_user) that user."""
    if caller == config.windows.runner_user and caller != config.linux.user and _in_wsl():
        return config.windows.runner_user
    return config.linux.user


def _in_wsl() -> bool:
    """Running under WSL 2's kernel (inside a Windows host's instance), not on a Linux machine
    where a login of the same name may exist (GitHub's Ubuntu runner logs in as `runner`)."""
    try:
        release = Path("/proc/sys/kernel/osrelease").read_text(encoding="ascii", errors="replace")
    except OSError:
        return False
    return "microsoft" in release.lower()


# The self-test's checks of the pins file: on Windows, and on the runner host (a Linux machine,
# or the runner instance, where the calling user also tries to open the file for writing).
PINS_NAME = "pins_owner_only"
RUNNER_PINS_NAME = "runner_pins_owner_only"


def pins_result(name: str, state: PinsState) -> selftest_checks.Result:
    """ok only if the pins file is trusted and, where the attempt can be made, the calling user
    was refused when it tried to open the file for writing."""
    if state.status == windows.MISSING:
        return selftest_checks.not_run(name, _pins_note(state))
    if state.status != windows.OK or state.data is None:
        return selftest_checks.failed(name, _pins_note(state))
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
        results = [*results, pins_result(PINS_NAME, pins_state())]
        for result in results:
            print(f"{result.status:<8}{result.name}: {result.reason}")
        print(f"then, inside {config.windows.runner_distribution}: airlock selftest")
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
    results = [*results, pins_result(RUNNER_PINS_NAME, state)]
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
            zone.keep_shape(digest, shape.shape_bytes(cells))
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
    "the commit is recorded as typed at approve (a 40-digit SHA-1 id); "
    "nothing checks that it exists or that it is the code that ran"
)


def _print_binding(config: Config, shape_hash: str) -> str:
    """Show everything an approval binds, then the hashes, the binding hash last; return it.

    The content (indented) comes first; the kit's own lines follow as one block at column 0.
    """
    print("an approval binds the shape above and:")
    _show(settings_text(config.export))
    _show(binding.images_bytes(config.image_digests).decode("ascii"))
    _show(binding.run_bytes(config.run).decode("ascii"))
    _show(binding.limits_bytes(config.runs_per_day).decode("ascii"))
    print(COMMIT_NOTE)
    bound = binding.binding_of(config, shape_hash, "")
    for name in ("shape", "settings", "images", "run", "limits"):
        print(f"{name} {getattr(bound, name)}")
    digest = binding.binding_hash(bound)
    print(f"binding {digest}")
    return digest


# Why an entry could not be written. Nothing was refused (exit 2, stderr).
_WRITE_MESSAGES = {
    "unwritable": "cannot write the ledger file; nothing was written",
    "would_exceed_limit": "the ledger file would grow past its size limit; nothing was written",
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


def _confirmed() -> bool:
    """Ask the person on the terminal; only the answer `yes` counts."""
    print("record this approval? type yes: ", end="", flush=True)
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
        (args.by, _BY, "--by is not a name of the form [a-z0-9][a-z0-9_-]{0,39}"),
    ):
        if type(value) is not str or pattern.fullmatch(value) is None:
            return text
    return None


def cmd_approve(config: Config, args: argparse.Namespace) -> int:
    """Record a person's approval of a shape, for one commit, under the configuration now.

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
        ledger.verify(args.ledger)  # a broken ledger is reported before the person is asked
    except zone.ZoneError as err:
        return _place_refusal(err)
    except ledger.LedgerError as err:
        return _ledger_refusal(err)
    # Show what would be approved, derived from the files as they are now.
    _show(render.render_text(approved))
    digest = _print_binding(config, shape.shape_hash(approved))
    print(f"commit {args.commit}")
    # The shape file and the configuration must be what the person saw: nothing is written else.
    if digest != args.binding_hash:
        print("refused: the shape file or the configuration does not have the given binding hash")
        return EXIT_REFUSED
    if not _confirmed():
        print("not approved: nothing was written")
        return EXIT_REFUSED
    try:
        entry = binding.approve(args.ledger, config, approved, commit=args.commit, by=args.by)
    except ledger.LedgerError as err:
        return _ledger_refusal(err)
    print(f"approval {entry.seq}")
    return EXIT_OK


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
    print(f"matches approval {approval.seq} (shape {approval.shape}); all rules passed")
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
    parser.add_argument("--config", type=Path, default=Path("airlock.toml"))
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
    if not launcher:
        p.add_argument("--ledger", type=Path, required=True)
    p.add_argument("--by", required=True, help="who approves (a name, not a proof)")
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
    " Run `airlock doctor` to see the state. install and provision may simply be run again"
    " (they change only what is missing); after an interrupted run or self-test, `airlock clear`"
    " removes its containers and empties the output area."
)


def entry() -> int:
    """The `airlock` command. On Windows it is the launcher: FORWARDED subcommands run inside
    the runner instance, where the kit, the ledger and the output area are; `install`, `doctor`
    and `selftest` run here (selftest forwards its runner part itself)."""
    try:
        return _entry(sys.argv[1:])
    except KeyboardInterrupt:
        print(INTERRUPTED, file=sys.stderr)
        return EXIT_USAGE


def _entry(argv: list[str]) -> int:
    if sys.platform == "win32":
        # Bad arguments end here, with exit code 2: also --ledger and --out, which it lacks.
        args = build_parser(launcher=True).parse_args(argv)
        if args.command in FORWARDED:
            command = forwarded_command(args)
            if isinstance(command, str):
                print(f"{args.command}: {command}", file=sys.stderr)
                return EXIT_USAGE
            try:
                config = load_config(args.config)
            except ConfigError as err:
                print(f"configuration: {err}", file=sys.stderr)
                return EXIT_USAGE
            if config_drift(config, args.config) == "wrong":
                print(DRIFT_TEXT.format(path=args.config, installed=linux.CONFIG_PATH))
            return _forward(config, command)
    return main(argv)


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.command == "pins":  # the owner's file, outside every project: no configuration
        try:
            return cmd_pins(args)
        except KeyboardInterrupt:
            print(INTERRUPTED, file=sys.stderr)
            return EXIT_USAGE
    try:
        config = load_config(args.config)
    except ConfigError as err:
        print(f"configuration: {err}", file=sys.stderr)
        return EXIT_USAGE
    try:
        result: int = args.func(config, args)
    except KeyboardInterrupt:
        print(INTERRUPTED, file=sys.stderr)
        return EXIT_USAGE
    return result


if __name__ == "__main__":
    raise SystemExit(entry())
