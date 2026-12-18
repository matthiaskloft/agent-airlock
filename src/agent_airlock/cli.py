"""The `airlock` command. No subcommand releases anything. `shape --out` writes a file and
`approve` appends to the ledger; nothing else writes."""

from __future__ import annotations

import argparse
import re
import sys
from collections.abc import Sequence
from pathlib import Path

from agent_airlock import binding, export, ledger, render, shape
from agent_airlock.config import Config, ConfigError, load_config, settings_hash, settings_text
from agent_airlock.export import Finding
from agent_airlock.files import READ_CODES, ReadError, read_limited
from agent_airlock.hosts import windows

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


def cmd_doctor(config: Config, _args: argparse.Namespace) -> int:
    if sys.platform != "win32":
        print("doctor: only the Windows host is implemented", file=sys.stderr)
        return EXIT_USAGE
    checks = windows.doctor(config.windows, windows.real_runner)
    for check in checks:
        print(f"{check.status:<8}{check.name}")
    return EXIT_OK if all(c.status == "ok" for c in checks) else EXIT_REFUSED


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
    _show(render.render_text(cells))
    _print_binding(config, shape.shape_hash(cells))
    return EXIT_OK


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


def cmd_approve(config: Config, args: argparse.Namespace) -> int:
    """Record a person's approval of a shape, for one commit, under the configuration now."""
    for value, pattern, text in (
        (args.binding_hash, _HASH, "--binding-hash is not 64 lower-case hex digits"),
        (args.commit, _COMMIT, "--commit is not 40 lower-case hex digits"),
        (args.by, _BY, "--by is not a name of the form [a-z0-9][a-z0-9_-]{0,39}"),
    ):
        if type(value) is not str or pattern.fullmatch(value) is None:
            # Bad arguments: the command could not run, nothing was refused (exit 2, stderr).
            print(f"approve: {text}", file=sys.stderr)
            return EXIT_USAGE
    data = _read(args.shape, shape.MAX_SHAPE_BYTES, "shape")
    if isinstance(data, int):
        return data
    approved, findings = shape.parse_shape(data)
    if findings:
        print("refused: the shape file is not valid")
        return EXIT_REFUSED
    try:
        ledger.verify(args.ledger)  # a broken ledger is reported before the person is asked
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
        entries = ledger.verify(args.ledger)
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
        entries, head = ledger.verify_with_head(args.ledger)  # one read: both from the same bytes
    except ledger.LedgerError as err:
        return _ledger_refusal(err, prefix="")
    print(f"{len(entries)} entries; head {head}")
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

    p = sub.add_parser("approve", help="record the approval of a shape in the ledger")
    p.add_argument("shape", type=Path, help="the shape file written by `shape --out`")
    p.add_argument(
        "--binding-hash", required=True, help="the binding hash `shape` showed, 64 hex digits"
    )
    p.add_argument("--commit", required=True, help="the commit approved, 40 hex digits")
    p.add_argument("--ledger", type=Path, required=True)
    p.add_argument("--by", required=True, help="who approves")
    p.set_defaults(func=cmd_approve)

    p = sub.add_parser("check", help="check an export against the rules and its approval")
    p.add_argument("export", type=Path)
    p.add_argument("--ledger", type=Path, required=True)
    p.add_argument("--shape", type=Path, help="the approved shape file, to list differences")
    p.set_defaults(func=cmd_check)

    p = sub.add_parser("ledger-verify", help="verify the chain of a ledger")
    p.add_argument("ledger", type=Path)
    p.set_defaults(func=cmd_ledger_verify)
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
