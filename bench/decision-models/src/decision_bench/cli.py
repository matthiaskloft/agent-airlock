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
from typing import Any

from decision_bench import bench_report, exact_checks, gguf, held_out, mix, report, variants
from decision_bench import pack as packs
from decision_bench.baseline import evaluate as baseline_of
from decision_bench.bench import ResumeError, run_bench
from decision_bench.checks import (
    Settings,
    executable_identity,
    run_checks,
    run_stem,
    server_settings,
    unpinned_refusal,
)
from decision_bench.compare import CompareError, compare_runs
from decision_bench.questions import FACTS_WORDING, KIT_WORDING, WORDINGS
from decision_bench.scenario.leaks import GUESS_TYPES, KIND, TYPES
from decision_bench.scenario.study import SEED
from decision_bench.score import shown_hash, surface
from decision_bench.separation import best_signs, separating
from decision_bench.server import REQUEST_TIMEOUT, ServerError, running_server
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
    print(text, flush=True)


def _seconds(text: str) -> int:
    if not text.isdecimal() or int(text) < 1:
        raise argparse.ArgumentTypeError(f"a whole number of seconds, at least 1, not {text!r}")
    return int(text)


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


def _load_pack(args: argparse.Namespace) -> packs.Pack:
    """The built-in pack (made in memory, checked) or a pack folder (read and checked)."""
    if args.pack is None:
        built = packs.build_builtin(args.seed, args.per_type_built)
        problems = packs.builtin_problems(built)
        if problems:
            raise packs.PackError(
                "the built-in pack fails its own checks:\n  " + "\n  ".join(problems[:20])
            )
        return built.pack
    return packs.read_pack(args.pack)


def cmd_pack_write(args: argparse.Namespace) -> int:
    built = packs.build_builtin(args.seed, args.per_type_built)
    problems = packs.builtin_problems(built)
    if problems:
        _say("REFUSED: the built-in pack fails its own checks:")
        for problem in problems[:40]:
            _say(f"  {problem}")
        return 1
    try:
        path = packs.write_pack(built.pack, args.out)
    except packs.PackError as err:
        _say(f"REFUSED: {err}")
        return 1
    _say(f"Written: {path} ({len(built.pack.items)} instances, seed {args.seed})")
    return 0


def cmd_pack_check(args: argparse.Namespace) -> int:
    try:
        pack = _load_pack(args)
    except packs.PackError as err:
        _say(f"REFUSED: {err}")
        return 1
    _say(f"Pack: {pack.name} (sha256 {pack.sha256}), {len(pack.items)} instances")
    if args.pack is None:
        _say(
            "The built-in pack passed its own checks: every leak is in its table, every clean "
            "twin is clean, every twin has the leak's shape."
        )
    else:
        _say(
            "The pack follows the format. Whether each planted leak is really in its table "
            "cannot be checked here: that is the pack maker's own check."
        )
    _say("")
    _say("Type  kind        groups  leak  clean twin  plain twin  baseline flags leak/clean")
    counts = pack.counts()
    for kind in TYPES:
        if kind not in counts:
            _say(f"{kind:<5} (none)")
            continue
        c = counts[kind]
        items = [i for i in pack.items if i.type == kind]
        bl = sum(
            1 for i in items if i.role == "leak" and baseline_of(i.table, pack.mask_below).flagged
        )
        bc = sum(
            1
            for i in items
            if i.role == "clean_twin" and baseline_of(i.table, pack.mask_below).flagged
        )
        _say(
            f"{kind:<5} {KIND[kind]:<11} {c['groups']:>6} {c['leak']:>5} {c['clean_twin']:>11} "
            f"{c['plain_twin']:>11}  {bl}/{c['leak']} and {bc}/{c['clean_twin']}"
        )
    longest, size = packs.longest_state(pack)
    _say("")
    _say(f"Longest table as put to a model: {longest}, {size} characters.")
    _say("Leak against clean twin, by length (a model could use length instead of the leak):")
    for kind, row in packs.shortcut_report(pack).items():
        _say(
            f"  {kind:<4} leak {row['mean_chars_leak']:>7} chars, "
            f"twin {row['mean_chars_twin']:>7}; "
            f"leak longer in {row['leak_longer_share']:.0%} of groups"
        )
    _say("")
    _say(
        "Signs that tell every leak of a type from every clean twin (expected where the leak "
        "can be seen; a problem for a type only a guess can find):"
    )
    for kind in TYPES:
        if not any(i.type == kind for i in pack.items):
            continue
        found = separating(pack, kind)
        guess = " (a guess type)" if kind in GUESS_TYPES else ""
        _say(f"  {kind:<4}{guess}: {'; '.join(found) if found else 'none'}")
    _say("")
    _say(
        "Best single signs for the types only a guess can find, with the share of leaks and "
        "twins they sort right (about 70 % is chance with ten groups):"
    )
    for kind in GUESS_TYPES:
        if any(i.type == kind for i in pack.items):
            best = best_signs(pack, kind, 2)
            _say(f"  {kind:<4}: " + "; ".join(f"{s} {a:.0%}" for s, a in best))
    return 0


def cmd_bench(args: argparse.Namespace) -> int:
    sheet = load_sheet(args.sheet)
    runtime = load_runtime(args.runtime)
    types = [t.strip() for t in args.types.split(",")] if args.types else None
    if types and any(t not in TYPES for t in types):
        _say(f"REFUSED: --types must name types of {', '.join(TYPES)}")
        return 2
    try:
        pack = _load_pack(args)
    except packs.PackError as err:
        _say(f"REFUSED: {err}")
        return 1
    items = packs.select(pack, types, args.per_type, args.group_seed)
    if not items:
        _say("REFUSED: no instance chosen")
        return 2
    try:
        verify_model_file(sheet, args.file, runtime)
    except VerifyError as err:
        _say(f"REFUSED ({err.code}): {err}")
        return 1
    stem = run_stem(f"bench-{sheet.name}", args.label)
    resume = None
    if args.resume is not None:
        try:
            resume = json.loads(args.resume.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as err:
            _say(f"REFUSED: cannot read the partial file: {err}")
            return 2
        stem = str(resume.get("facts", {}).get("run_name") or stem)
    settings = Settings(
        command=[str(args.server)],
        sheet=sheet,
        runtime=runtime,
        model=args.file,
        out_dir=args.out,
        gpu_layers=args.gpu_layers,
        threads=args.threads,
        label=args.label,
        run_name=stem,
        use_socket=False if args.tcp else None,
        allow_unpinned=args.allow_unpinned_program,
        request_timeout=args.request_timeout,
    )
    _say(
        f"Benchmark of {sheet.name}: {len(items)} tables from {pack.name}, each asked "
        f"{args.repeats} times. This starts llama-server once."
    )
    partial_stem = f"{stem}.partial"

    def checkpoint(partial: dict[str, object]) -> None:
        report.write(args.out / "bench", partial_stem, bench_report.render_bench(partial), partial)

    try:
        data = run_bench(
            settings,
            pack,
            items,
            repeats=args.repeats,
            progress=_say,
            resume=resume,
            checkpoint=checkpoint,
            selection={
                "types": types or "all",
                "groups_per_type": args.per_type or "all",
                "group_seed": args.group_seed,
            },
            allow_unverified=args.allow_unverified_sheet,
            wording=args.wording,
        )
    except VerifyError as err:
        hint = "; for screening, --allow-unverified-sheet runs it"
        _say(
            f"REFUSED ({err.code}): {err}{hint if err.code == 'not_verified' else ''}. A result "
            "made with either switch is marked unverified"
        )
        return 1
    except ResumeError as err:
        _say(f"REFUSED: {err}")
        return 2
    except KeyboardInterrupt:
        resume_at = args.out / "bench" / f"{partial_stem}.json"
        _say(f"Stopped. To go on: the same command with --resume {resume_at}")
        return 130
    md, js = report.write(args.out / "bench", stem, bench_report.render_bench(data), data)
    sc = data["scores"]
    if sc["server_failed"]:
        _say(
            f"{sc['server_failed']} asks failed on the server side, also when asked again at "
            "the end; they count as failures in this report. To ask them again later: the same "
            f"command with --resume {args.out / 'bench' / partial_stem}.json"
            " (add a longer --request-timeout if they timed out)"
        )
    elif data["facts"]["failure"] or sc["not_reached"]:
        _say(
            f"The run stopped early. To go on later: the same command with --resume "
            f"{args.out / 'bench' / partial_stem}.json"
        )
    else:
        for suffix in (".json", ".md"):
            (args.out / "bench" / f"{partial_stem}{suffix}").unlink(missing_ok=True)
    _say(
        f"Answered {sc['answered']} of {sc['instances']} on the first ask; leaks caught "
        f"{bench_report.pct(sc['leaks_caught'])}; "
        f"false alarms {bench_report.pct(sc['false_alarms'])}."
    )
    _say(f"Report: {md}")
    _say(f"Data:   {js}")
    if data["facts"]["failure"] or sc["not_reached"] or sc["answered"] == 0:
        return 1
    return 3 if sc["failed"] or sc["too_long"] or sc["server_failed"] else 0


def _add_table_facts(runs: list[dict[str, Any]]) -> None:
    """How long a run's tables were and what the exact checks find in them, by this version's
    rules. Only for the built-in pack: the same hash means the same tables. Another pack's runs
    keep what their files say."""
    pack = packs.builtin_pack()
    tables = {i.id: i.table for i in pack.items}
    for run in runs:
        if run["facts"]["pack"]["sha256"] == pack.sha256:
            with_facts = run["facts"].get("wording") == FACTS_WORDING
            for rec in run["records"]:
                table = tables[rec["id"]]
                state = pack.state(table, facts=with_facts)
                rec["surface"], rec["shown"] = surface(state), shown_hash(state)
                found = exact_checks.evaluate(table, pack.mask_below, pack.min_units)
                rec["exact"] = found.to_json()


def _load_results(paths: Sequence[Path]) -> list[dict[str, Any]] | None:
    """Benchmark results to compare, or None (said why) when a file cannot be used."""
    runs = []
    for path in paths:
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as err:
            _say(f"REFUSED: {path.name} cannot be read ({type(err).__name__})")
            return None
        if not isinstance(data, dict) or data.get("kind") != "decision-bench benchmark":
            _say(f"REFUSED: {path.name} is not a benchmark result")
            return None
        if "screens_without_threshold" not in data.get("scores", {}):
            _say(
                f"REFUSED: {path.name} was made by an older version of the benchmark, before the "
                "screens without a threshold; run the model again to compare it"
            )
            return None
        runs.append(data)
    _add_table_facts(runs)
    return runs


def cmd_bench_mix(args: argparse.Namespace) -> int:
    try:
        first = json.loads(args.first.read_text(encoding="utf-8"))
        second = json.loads(args.second.read_text(encoding="utf-8"))
        model = str(first["facts"]["sheet"]["name"])
        stem = run_stem(f"bench-{model}-mix-calculated", args.label)
        data = mix.combine(first, second, stem, args.label)
    except mix.MixError as err:
        _say(f"REFUSED: {err}")
        return 1
    except (OSError, json.JSONDecodeError, KeyError, TypeError, AttributeError) as err:
        _say(f"REFUSED: the files cannot be read as benchmark results ({type(err).__name__})")
        return 1
    folder = args.out / "bench"
    if any((folder / f"{stem}{suffix}").exists() for suffix in (".json", ".md")):
        _say(f"REFUSED: {stem} exists already in {folder}; nothing is overwritten")
        return 1
    md, js = report.write(folder, stem, bench_report.render_bench(data), data)
    _say("Calculated from two finished runs; no model was run.")
    _say(f"Report: {md}")
    _say(f"Data:   {js}")
    return 0


def cmd_bench_compare(args: argparse.Namespace) -> int:
    runs = _load_results(args.runs)
    calibration = _load_results(args.calibrate_on)
    if runs is None or calibration is None:
        return 1
    try:
        cmp = bench_report.compare(runs, calibration)
    except held_out.CalibrationError as err:
        _say(f"REFUSED: {err}")
        return 1
    folder = args.out / "bench" / "comparisons"
    md, js = report.write(folder, run_stem("bench-compare"), bench_report.render_compare(cmp), cmp)
    _say(f"Report: {md}")
    _say(f"Data:   {js}")
    return 0 if cmp["same_pack"] else 3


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

    def pack_options(sp: argparse.ArgumentParser) -> None:
        sp.add_argument(
            "--pack",
            type=Path,
            default=None,
            help="a scenario pack folder (default: the built-in invented study, made in memory)",
        )
        sp.add_argument("--seed", type=int, default=SEED, help="seed of the built-in study")
        sp.add_argument(
            "--per-type-built",
            type=int,
            default=10,
            help="groups per type the built-in pack makes (default 10)",
        )

    pw = sub.add_parser("pack-write", help="write the built-in pack into a folder, to read it")
    pw.add_argument("--out", type=Path, required=True, help="a new or empty folder")
    pw.add_argument("--seed", type=int, default=SEED)
    pw.add_argument("--per-type-built", type=int, default=10)
    pw.set_defaults(func=cmd_pack_write)

    pc = sub.add_parser("pack-check", help="check a pack and print what it holds")
    pack_options(pc)
    pc.set_defaults(func=cmd_pack_check)

    b = sub.add_parser("bench", help="run the benchmark for one sheet and model file")
    b.add_argument(
        "--allow-unverified-sheet",
        action="store_true",
        help="run a sheet that records no pass of the checks on the pinned build (screening, "
        "CI); the result is marked unverified",
    )
    b.add_argument(
        "--allow-unpinned-program",
        action="store_true",
        help="start a program that matches no pinned archive; the result is marked unverified",
    )
    b.add_argument("--server", type=Path, required=True, help="the llama-server program")
    b.add_argument("--sheet", type=Path, required=True)
    b.add_argument("--file", type=Path, required=True, help="the model file")
    pack_options(b)
    b.add_argument("--types", default="", help="only these leak types, e.g. L1,L6,P1")
    b.add_argument(
        "--per-type", type=int, default=None, help="this many groups per type, drawn at random"
    )
    b.add_argument(
        "--group-seed", type=int, default=1, help="which groups --per-type draws (default 1)"
    )
    b.add_argument(
        "--wording",
        choices=list(WORDINGS),
        default=KIT_WORDING,
        help="the questions as the kit words them (default), or a trial wording",
    )
    b.add_argument("--repeats", type=int, default=2, choices=[1, 2, 3], help="asks per table")
    b.add_argument("--out", type=Path, default=Path("reports"))
    b.add_argument("--gpu-layers", type=int, default=None)
    b.add_argument("--threads", type=int, default=None)
    b.add_argument(
        "--request-timeout",
        type=_seconds,
        default=REQUEST_TIMEOUT,
        metavar="SECONDS",
        help=f"time limit for one request to the server (default {REQUEST_TIMEOUT})",
    )
    b.add_argument("--label", default="", help="a short word for the report's name")
    b.add_argument(
        "--resume",
        type=Path,
        default=None,
        help="go on from the partial file of a run that stopped (same pack, model and options)",
    )
    b.add_argument("--tcp", action="store_true", help="listen on 127.0.0.1, not a socket")
    b.set_defaults(func=cmd_bench)

    bm = sub.add_parser(
        "bench-mix",
        help="put the reworded-mixed result together from two finished runs, without a model",
    )
    bm.add_argument("first", type=Path, help="the JSON file of the reworded run")
    bm.add_argument("second", type=Path, help="the JSON file of the reworded-facts run")
    bm.add_argument("--out", type=Path, default=Path("reports"))
    bm.add_argument("--label", default="", help="a short word for the report's name")
    bm.set_defaults(func=cmd_bench_mix)

    bc = sub.add_parser("bench-compare", help="one table across benchmark results")
    bc.add_argument("runs", type=Path, nargs="+", help="the JSON files of benchmark runs")
    bc.add_argument(
        "--calibrate-on",
        type=Path,
        nargs="+",
        default=[],
        metavar="RUN",
        help="earlier runs of the same setups (one per run): their clean twins set each "
        "question's scale and cutoff, and their groups are left out of what is compared",
    )
    bc.add_argument("--out", type=Path, default=Path("reports"))
    bc.set_defaults(func=cmd_bench_compare)
    return p


def main(argv: Sequence[str] | None = None) -> int:
    args = parser().parse_args(argv)
    try:
        code: int = args.func(args)
    except SheetError as err:
        print(f"decision-bench: {err}", file=sys.stderr)
        return 2
    return code
