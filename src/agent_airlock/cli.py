"""The `airlock` command. No subcommand releases anything; only `shape --out` writes a file."""

from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys
from collections.abc import Sequence
from pathlib import Path

from agent_airlock import export, ledger, render, shape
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


def _print_settings(config: Config) -> None:
    print(settings_text(config.export))
    print(f"settings {settings_hash(config.export)}")


_HASH = re.compile(r"[0-9a-f]{64}")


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
FORWARDED = frozenset({"shape", "check", "ledger-verify"})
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


def _expected(config: Config) -> linux.Expected:
    """What doctor compares the runner host against. Without a pin or the run limits the
    checks that need them cannot be ok."""
    limits = linux_install.run_limits(config.run) or (0, 0)
    kit = config.kit
    return linux.Expected(
        limits[0], limits[1], kit.wheel if kit else "", kit.sha256 if kit else "0" * 64
    )


def _linux_settings(config: Config, args: argparse.Namespace) -> linux_install.Settings | int:
    if config.kit is None:
        print("refused: no kit is pinned: [hosts.kit] with wheel and sha256 is required")
        return EXIT_REFUSED
    limits = linux_install.run_limits(config.run)
    if limits is None:
        print("refused: [run] output_size and output_entries are required")
        return EXIT_REFUSED
    wheel: bytes | None = None
    if args.wheel is not None:
        data = _read(args.wheel, MAX_WHEEL_BYTES, "wheel")
        if isinstance(data, int):
            return data
        wheel = data
    text = _read(args.config, MAX_CONFIG_BYTES, "configuration")
    if isinstance(text, int):
        return text
    return linux_install.Settings(
        output_size=limits[0],
        output_entries=limits[1],
        wheel=config.kit.wheel,
        wheel_sha256=config.kit.sha256,
        wheel_data=wheel,
        config_text=text,
    )


def cmd_doctor(config: Config, _args: argparse.Namespace) -> int:
    if sys.platform == "win32":
        checks = windows.doctor(config.windows, windows.real_runner, _expected(config))
    else:
        caller = _caller()
        if caller is None:
            print("doctor: the calling user cannot be named", file=sys.stderr)
            return EXIT_USAGE
        target = linux.caller_target(config.linux.user, caller, is_root=_is_root())
        checks = linux.doctor(target, windows.real_runner, _expected(config))
    for check in checks:
        print(f"{check.status:<8}{check.name}")
    return EXIT_OK if all(c.status == "ok" for c in checks) else EXIT_REFUSED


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
    settings = _linux_settings(config, args)  # the configuration first: refusals do not
    if isinstance(settings, int):  # depend on the environment
        return settings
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
    )


def cmd_provision(config: Config, args: argparse.Namespace) -> int:
    """Owner only. The Linux half on a plain Linux machine: a dry run unless --apply."""
    if sys.platform == "win32":
        print("provision: Linux only; on Windows `airlock install` runs it", file=sys.stderr)
        return EXIT_USAGE
    settings = _linux_settings(config, args)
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
    argv = [
        "wsl.exe",
        "-d",
        win.runner_distribution,
        "-u",
        win.runner_user,
        "--exec",
        linux.LAUNCHER,
        *command,
    ]
    try:
        code = subprocess.run(argv, check=False).returncode
    except OSError:
        return EXIT_USAGE
    return code if code in (EXIT_OK, EXIT_REFUSED, EXIT_USAGE) else EXIT_USAGE


def cmd_selftest(config: Config, args: argparse.Namespace) -> int:
    if type(args.image) is not str or re.fullmatch(r"sha256:[0-9a-f]{64}", args.image) is None:
        print("refused: --image is not sha256:<64 lower-case hex digits>")
        return EXIT_USAGE
    if sys.platform == "win32":
        results = windows_selftest.agent_selftest(config, RealHost())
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
    results = selftest_checks.runner_selftest(
        config,
        RealHost(),
        args.image,
        selftest_checks.invented_secret(),
        linux.caller_target(caller, caller, is_root=_is_root()),
        _expected(config),
    )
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
    if args.out is not None:
        try:
            args.out.write_bytes(shape.shape_bytes(cells))
        except (OSError, ValueError):
            print("cannot write the shape file", file=sys.stderr)
            return EXIT_USAGE
    print(render.render_text(cells))
    _print_settings(config)
    print(f"shape {shape.shape_hash(cells)}")
    return EXIT_OK


def cmd_check(config: Config, args: argparse.Namespace) -> int:
    """Check an export against the rules and an approved shape. Releases nothing."""
    if type(args.shape_hash) is not str or _HASH.fullmatch(args.shape_hash) is None:
        print("refused: --shape-hash is not 64 lower-case hex digits")
        return EXIT_USAGE
    approved_data = _read(args.shape, shape.MAX_SHAPE_BYTES, "shape")
    if isinstance(approved_data, int):
        return approved_data
    approved, shape_findings = shape.parse_shape(approved_data)
    if shape_findings:
        print("refused: the approved shape file is not valid")
        return EXIT_REFUSED
    if shape.shape_hash(approved) != args.shape_hash:
        print("refused: the shape file does not have the approved hash")
        return EXIT_REFUSED
    data = _read(args.export, export.max_bytes(config.export.max_lines), "export")
    if isinstance(data, int):
        return data
    cells, findings = export.parse_export(data, config.export)
    if not findings:
        findings = shape.compare(cells, approved)
    if findings:
        _print_findings(findings)
        return EXIT_REFUSED
    print(render.render_text(cells))
    _print_settings(config)
    print(f"matches shape {shape.shape_hash(approved)}; all rules passed")
    return EXIT_OK


def cmd_ledger_verify(_config: Config, args: argparse.Namespace) -> int:
    try:
        entries = ledger.verify(args.ledger)
    except ledger.LedgerError as err:
        if str(err) in READ_CODES:  # the file could not be read: nothing was checked
            print(f"cannot read the ledger file: {err}", file=sys.stderr)
            return EXIT_USAGE
        print(f"refused: {err}")
        return EXIT_REFUSED
    print(f"{len(entries)} entries; head {ledger.head(args.ledger)}")
    return EXIT_OK


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="airlock")
    parser.add_argument("--config", type=Path, default=Path("airlock.toml"))
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser(
        "doctor", help="report what the host has and lacks; issues only read commands"
    )
    p.set_defaults(func=cmd_doctor)

    p = sub.add_parser("shape", help="show the shape of an export made on stand-in data")
    p.add_argument("export", type=Path)
    p.add_argument("--out", type=Path, help="write the shape file here")
    p.set_defaults(func=cmd_shape)

    p = sub.add_parser("check", help="check an export against the rules and an approved shape")
    p.add_argument("export", type=Path)
    p.add_argument("--shape", type=Path, required=True)
    p.add_argument("--shape-hash", required=True, help="approved shape hash, 64 hex digits")
    p.set_defaults(func=cmd_check)

    p = sub.add_parser("ledger-verify", help="verify the chain of a ledger")
    p.add_argument("ledger", type=Path)
    p.set_defaults(func=cmd_ledger_verify)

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
    return parser


def entry() -> int:
    """The `airlock` command. On Windows it is the launcher: FORWARDED subcommands run inside
    the runner instance, where the kit, the ledger and the output area are; `install`, `doctor`
    and `selftest` run here (selftest forwards its runner part itself)."""
    argv = sys.argv[1:]
    if sys.platform == "win32":
        args = build_parser().parse_args(argv)  # bad arguments end here, with exit code 2
        if args.command in FORWARDED:
            try:
                config = load_config(args.config)
            except ConfigError as err:
                print(f"configuration: {err}", file=sys.stderr)
                return EXIT_USAGE
            # The subcommand's own word: the first one not given as the value of --config.
            at = next(
                i
                for i, a in enumerate(argv)
                if a == args.command and argv[i - 1 : i] != ["--config"]
            )
            return _forward(config, argv[at:])
    return main(argv)


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        config = load_config(args.config)
    except ConfigError as err:
        print(f"configuration: {err}", file=sys.stderr)
        return EXIT_USAGE
    result: int = args.func(config, args)
    return result


if __name__ == "__main__":
    raise SystemExit(entry())
