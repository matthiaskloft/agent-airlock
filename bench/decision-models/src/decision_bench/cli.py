"""Command line: `decision-bench <command>`.

Exit status: 0 passed, 3 passed with something to look at, 1 failed or refused, 2 the command
was used wrongly.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from pathlib import Path

from decision_bench import gguf, report, variants
from decision_bench.checks import (
    Settings,
    executable_identity,
    run_checks,
    run_stem,
    server_settings,
    unpinned_refusal,
)
from decision_bench.compare import CompareError, compare_runs
from decision_bench.server import ServerError, running_server
from decision_bench.sheet import (
    LICENCE_USES,
    SheetError,
    VerifyError,
    build_files_in_archive,
    build_fingerprint_of,
    check_metadata,
    check_size_and_hash,
    load_runtime,
    load_sheet,
    verify_model_file,
)

PROJECT = Path(__file__).resolve().parents[2]
DEFAULT_RUNTIME = PROJECT / "runtime.toml"
EXIT = {"pass": 0, "look": 3, "fail": 1}


def _say(text: str) -> None:
    print(text)


def cmd_fetch(args: argparse.Namespace) -> int:
    if not args.dry_run:
        print(
            "decision-bench never downloads anything. Use --dry-run to print the address, "
            "size and hash, then download the file yourself.",
            file=sys.stderr,
        )
        return 2
    if args.runtime_assets:
        runtime = load_runtime(args.runtime)
        _say(f"llama.cpp build {runtime.tag} (commit {runtime.commit})")
        for asset in runtime.assets:
            _say("")
            _say(f"  for:     {asset.use}")
            _say(f"  address: {runtime.asset_url(asset)}")
            _say(f"  size:    {asset.size} bytes")
            _say(f"  sha256:  {asset.sha256}")
        return 0
    if args.sheet is None:
        print("give --sheet or --runtime-assets", file=sys.stderr)
        return 2
    sheet = load_sheet(args.sheet)
    _say(f"model:   {sheet.name} ({sheet.kind}, {sheet.quantisation}, licence {sheet.licence})")
    _say(f"licence: {sheet.licence_use}: {LICENCE_USES[sheet.licence_use]}")
    _say(f"address: {sheet.download_url}")
    _say(f"size:    {sheet.size} bytes")
    _say(f"sha256:  {sheet.sha256}")
    for n, extra in enumerate(sheet.extra_files, start=2):
        _say(f"part {n} address: {sheet.url_of(extra.file)}")
        _say(f"part {n} size:    {extra.size} bytes")
        _say(f"part {n} sha256:  {extra.sha256}")
    if sheet.extra_files:
        _say(f"total:   {sheet.total_size} bytes; put every part in the same folder")
    return 0


def cmd_verify_file(args: argparse.Namespace) -> int:
    sheet = load_sheet(args.sheet)
    runtime = load_runtime(args.runtime)
    try:
        result = verify_model_file(sheet, args.file, runtime)
    except VerifyError as err:
        _say(f"REFUSED ({err.code}): {err}")
        return 1
    _say(
        f"OK: {args.file.name} is the file of sheet {sheet.name} "
        f"(size {result.size}, sha256 {result.sha256}, architecture {result.architecture}"
        + (f", decision type {result.decision_type}" if result.decision_type else "")
        + ")"
    )
    return 0


def cmd_verify_header(args: argparse.Namespace) -> int:
    """Check only the stored metadata: the first part of a file is enough (CI reads 64 MB)."""
    sheet = load_sheet(args.sheet)
    runtime = load_runtime(args.runtime)
    try:
        meta = gguf.read_metadata(args.file)
    except gguf.GGUFError as err:
        _say(f"REFUSED (not_gguf): {args.file.name}: {err}")
        return 1
    arch = meta.get("general.architecture")
    for key in sorted(meta):
        value = meta[key]
        shown = isinstance(value, (str, int, float, bool)) and len(str(value)) <= 200
        if shown and (key.startswith(f"{arch}.decision.") or key in _HEADER_KEYS):
            _say(f"  {key} = {value}")
    try:
        result = check_metadata(sheet, args.file, runtime, sheet.size)
    except VerifyError as err:
        _say(f"REFUSED ({err.code}): {err}")
        return 1
    _say(
        f"OK: the stored metadata matches sheet {sheet.name} (architecture "
        f"{result.architecture}"
        + (f", decision type {result.decision_type}" if result.decision_type else "")
        + "); size and hash are not checked here"
    )
    return 0


def cmd_file_keys(args: argparse.Namespace) -> int:
    """Print the short metadata keys and the tensor names of a GGUF file or one of its parts."""
    try:
        meta = gguf.read_metadata(args.file)
        names = gguf.read_tensor_names(args.file)
    except gguf.GGUFError as err:
        _say(f"REFUSED (not_gguf): {args.file.name}: {err}")
        return 1
    for key in sorted(meta):
        value = meta[key]
        if isinstance(value, (str, int, float, bool)) and len(str(value)) <= 200:
            _say(f"  {key} = {value}")
    _say(f"tensors: {len(names)}")
    for name in names[: args.tensors]:
        _say(f"  {name}")
    return 0


_HEADER_KEYS = frozenset(
    {
        "general.architecture",
        "general.license",
        "general.file_type",
        "split.no",
        "split.count",
        "split.tensors.count",
    }
)


def cmd_verify_runtime(args: argparse.Namespace) -> int:
    runtime = load_runtime(args.runtime)
    try:
        asset = runtime.asset_named(args.archive.name)
        check_size_and_hash(args.archive, asset.size, asset.sha256)
    except VerifyError as err:
        _say(f"REFUSED ({err.code}): {err}")
        return 1
    _say(f"OK: {asset.name} is the pinned build {runtime.tag} ({asset.use})")
    return 0


def cmd_server_hash(args: argparse.Namespace) -> int:
    runtime = load_runtime(args.runtime)
    try:
        asset = runtime.asset_named(args.archive.name)
        check_size_and_hash(args.archive, asset.size, asset.sha256)
        member, files = build_files_in_archive(args.archive, asset)
    except VerifyError as err:
        _say(f"REFUSED ({err.code}): {err}")
        return 1
    fingerprint = build_fingerprint_of(files)
    _say(f"{asset.name}: program {member}")
    for name, sha in sorted(files.items()):
        _say(f"  {sha}  {name}")
    _say(f"build fingerprint {fingerprint}")
    if not asset.build_fingerprint:
        _say("NOT PINNED: runtime.toml has no build_fingerprint for this archive yet.")
        return 3
    if fingerprint != asset.build_fingerprint:
        _say(f"REFUSED (build_differs): runtime.toml pins {asset.build_fingerprint}")
        return 1
    _say("OK: the program and its libraries are the pinned ones.")
    return 0


def cmd_check(args: argparse.Namespace) -> int:
    sheet = load_sheet(args.sheet)
    runtime = load_runtime(args.runtime)
    settings = Settings(
        command=[str(args.server)],
        sheet=sheet,
        runtime=runtime,
        model=args.file,
        out_dir=args.out,
        gpu_layers=args.gpu_layers,
        threads=args.threads,
        label=args.label,
        run_name=run_stem(sheet.name, args.label),
        use_socket=False if args.tcp else None,
        allow_unpinned=args.allow_unpinned_program,
    )
    _say(f"Checking {sheet.name}; this starts llama-server twice and stops it each time.")
    result = run_checks(settings)
    data = result.to_json()
    md, js = report.write(args.out, settings.run_name, report.render_check(data), data)
    _say(f"Result: {report.WORD[result.overall]}")
    _say(f"Report: {md}")
    _say(f"Data:   {js}")
    return EXIT[result.overall]


def cmd_compare(args: argparse.Namespace) -> int:
    try:
        a = json.loads(args.first.read_text(encoding="utf-8"))
        b = json.loads(args.second.read_text(encoding="utf-8"))
        cmp = compare_runs(args.mode, a, b)
    except (OSError, json.JSONDecodeError, KeyError, TypeError) as err:
        _say(f"REFUSED: the files cannot be read as check results ({type(err).__name__})")
        return 1
    except CompareError as err:
        _say(f"REFUSED: {err}")
        return 1
    # comparisons go to their own folder, so they are never taken for check results
    first = a["facts"]["sheet"]["name"] + (
        f"-{a['facts']['label']}" if a["facts"].get("label") else ""
    )
    stem = run_stem(f"compare-{args.mode}", first)
    folder = args.out if args.out.name == "comparisons" else args.out / "comparisons"
    md, js = report.write(folder, stem, report.render_compare(cmp), cmp)
    _say(f"Result: {report.WORD[cmp['status']]}")
    _say(f"Report: {md}")
    _say(f"Data:   {js}")
    return EXIT[cmp["status"]]


def cmd_prompt_variants(args: argparse.Namespace) -> int:
    sheet = load_sheet(args.sheet)
    runtime = load_runtime(args.runtime)
    if sheet.kind != "ordinary":
        _say("REFUSED: prompt variants are for ordinary models (adapter b) only")
        return 1
    try:
        verify_model_file(sheet, args.file, runtime)
    except VerifyError as err:
        _say(f"REFUSED ({err.code}): {err}")
        return 1
    stem = run_stem(f"prompt-variants-{sheet.name}")
    settings = Settings(
        command=[str(args.server)],
        sheet=sheet,
        runtime=runtime,
        model=args.file,
        out_dir=args.out,
        gpu_layers=args.gpu_layers,
        use_socket=False if args.tcp else None,
    )
    try:
        refusal = unpinned_refusal(executable_identity(settings), args.allow_unpinned_program)
    except VerifyError as err:
        _say(f"REFUSED ({err.code}): {err}")
        return 1
    if refusal:
        _say(f"REFUSED: {refusal}")
        return 1
    _say(f"Trying {len(variants.STYLES)} wordings on {sheet.name}; this starts llama-server once.")
    try:
        with running_server(
            settings.command,
            server_settings(settings, cache_prompt=False),
            args.out / "logs" / stem / "server.log",
            use_socket=settings.use_socket,
        ) as server:
            data = variants.run_variants(server)
    except ServerError as err:
        _say(f"FAILED: {err}")
        return 1
    data["sheet"] = sheet.name
    md, js = report.write(
        args.out / "investigations", stem, variants.render_variants(data, sheet.name), data
    )
    _say(f"Report: {md}")
    _say(f"Data:   {js}")
    return 0


def parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="decision-bench", description=__doc__)
    p.add_argument(
        "--runtime",
        type=Path,
        default=DEFAULT_RUNTIME,
        help="the pinned build's file (default: runtime.toml of this project)",
    )
    sub = p.add_subparsers(dest="command", required=True)

    f = sub.add_parser("fetch", help="print where to download a file; never downloads")
    f.add_argument("--dry-run", action="store_true", help="print only (the only mode)")
    f.add_argument("--sheet", type=Path, help="a model sheet")
    f.add_argument(
        "--runtime-assets",
        action="store_true",
        help="print the pinned llama.cpp archives instead of a model",
    )
    f.set_defaults(func=cmd_fetch)

    v = sub.add_parser("verify-file", help="check a model file against its sheet")
    v.add_argument("--sheet", type=Path, required=True)
    v.add_argument("--file", type=Path, required=True)
    v.set_defaults(func=cmd_verify_file)

    vh = sub.add_parser(
        "verify-header",
        help="check only the stored metadata of a model file (its first part is enough)",
    )
    vh.add_argument("--sheet", type=Path, required=True)
    vh.add_argument("--file", type=Path, required=True)
    vh.set_defaults(func=cmd_verify_header)

    fk = sub.add_parser(
        "file-keys", help="print the short metadata and the tensor names of a GGUF file or part"
    )
    fk.add_argument("--file", type=Path, required=True)
    fk.add_argument("--tensors", type=int, default=20, help="how many tensor names to print")
    fk.set_defaults(func=cmd_file_keys)

    r = sub.add_parser("verify-runtime", help="check a downloaded llama.cpp archive")
    r.add_argument("--archive", type=Path, required=True)
    r.set_defaults(func=cmd_verify_runtime)

    h = sub.add_parser(
        "server-hash",
        help="fingerprint the llama-server program and its libraries inside a downloaded "
        "archive, without unpacking",
    )
    h.add_argument("--archive", type=Path, required=True)
    h.set_defaults(func=cmd_server_hash)

    c = sub.add_parser("check", help="run the checks of design 9.7 and write a report")
    c.add_argument("--server", type=Path, required=True, help="the llama-server program")
    c.add_argument("--sheet", type=Path, required=True)
    c.add_argument("--file", type=Path, required=True, help="the model file")
    c.add_argument("--out", type=Path, default=Path("reports"))
    c.add_argument(
        "--gpu-layers",
        type=int,
        default=None,
        help="layers on the graphics chip (0: processor only)",
    )
    c.add_argument(
        "--threads", type=int, default=None, help="processor threads (default: the build's choice)"
    )
    c.add_argument("--label", default="", help="a short word for the report's name")
    c.add_argument("--tcp", action="store_true", help="listen on 127.0.0.1, not a socket")
    c.add_argument(
        "--allow-unpinned-program",
        action="store_true",
        help="start a program that matches no pinned archive (its server check is LOOK)",
    )
    c.set_defaults(func=cmd_check)

    pv = sub.add_parser(
        "prompt-variants",
        help="adapter b under several wordings: validity and known answers (an investigation)",
    )
    pv.add_argument("--server", type=Path, required=True, help="the llama-server program")
    pv.add_argument("--sheet", type=Path, required=True)
    pv.add_argument("--file", type=Path, required=True, help="the model file")
    pv.add_argument("--out", type=Path, default=Path("reports"))
    pv.add_argument("--gpu-layers", type=int, default=None)
    pv.add_argument("--tcp", action="store_true", help="listen on 127.0.0.1, not a socket")
    pv.add_argument(
        "--allow-unpinned-program",
        action="store_true",
        help="start a program that matches no pinned archive",
    )
    pv.set_defaults(func=cmd_prompt_variants)

    m = sub.add_parser("compare", help="compare two check results")
    m.add_argument(
        "--mode",
        choices=["quant", "backend"],
        required=True,
        help="quant: quantised (first) against BF16 (second); backend: graphics "
        "chip (first) against processor (second)",
    )
    m.add_argument("first", type=Path)
    m.add_argument("second", type=Path)
    m.add_argument(
        "--out",
        type=Path,
        default=Path("reports"),
        help="the reports folder; comparisons go to its comparisons folder (default: reports)",
    )
    m.set_defaults(func=cmd_compare)
    return p


def main(argv: Sequence[str] | None = None) -> int:
    args = parser().parse_args(argv)
    try:
        code: int = args.func(args)
    except SheetError as err:
        print(f"decision-bench: {err}", file=sys.stderr)
        return 2
    return code
