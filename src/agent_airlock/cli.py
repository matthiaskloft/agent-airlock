"""The `airlock` command. No subcommand releases anything; only `shape --out` writes a file."""

from __future__ import annotations

import argparse
import os
import re
import sys
from collections.abc import Sequence
from pathlib import Path

from agent_airlock import export, ledger, render, shape
from agent_airlock import selftest as selftest_checks
from agent_airlock.config import Config, ConfigError, load_config, settings_hash, settings_text
from agent_airlock.export import Finding
from agent_airlock.files import READ_CODES, ReadError, read_limited
from agent_airlock.hosts import windows, windows_install, windows_selftest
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


def cmd_doctor(config: Config, _args: argparse.Namespace) -> int:
    if sys.platform != "win32":
        print("doctor: only the Windows host is implemented", file=sys.stderr)
        return EXIT_USAGE
    checks = windows.doctor(config.windows, windows.real_runner)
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

    `selftest` creates and removes temporary files in the runner instance; also owner only.
    """
    if sys.platform != "win32":
        print("install: only the Windows host is implemented", file=sys.stderr)
        return EXIT_USAGE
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
    )


def cmd_selftest(config: Config, args: argparse.Namespace) -> int:
    if sys.platform != "win32":
        print("selftest: only the Windows host is implemented", file=sys.stderr)
        return EXIT_USAGE
    if type(args.image) is not str or re.fullmatch(r"sha256:[0-9a-f]{64}", args.image) is None:
        print("refused: --image is not sha256:<64 lower-case hex digits>")
        return EXIT_USAGE
    results = windows_selftest.selftest(
        config, RealHost(), args.image, selftest_checks.invented_secret()
    )
    for result in results:
        print(f"{result.status:<8}{result.name}: {result.reason}")
    return EXIT_OK if all(r.status == selftest_checks.OK for r in results) else EXIT_REFUSED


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
    p.set_defaults(func=cmd_install)

    p = sub.add_parser(
        "selftest", help="prove the installed rooms behave, with invented data (owner only)"
    )
    p.add_argument("--image", required=True, help="approved image digest, sha256:<64 hex>")
    p.set_defaults(func=cmd_selftest)
    return parser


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
    raise SystemExit(main())
