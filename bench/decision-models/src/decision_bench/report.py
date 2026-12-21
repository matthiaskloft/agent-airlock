"""Readable reports: a Markdown file for the owner and the same facts as JSON next to it."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

WORD = {"pass": "PASS", "look": "LOOK", "fail": "FAIL", "not_applicable": "NOT APPLICABLE"}

SHOWS = """\
**What this run shows.** Whether this one model file, under this one llama-server build and
backend, gives answers that the review tool can read correctly: the file is the one its sheet
names, the server is the pinned build, the right adapter is used, and (for ordinary models) the
probabilities are read the way the design assumes. It also shows whether repeated questions give
the same probabilities.

**What it does not show.** How good the model is at finding problems in tables (that is the
benchmark, design section 9), how fast it is, or how it behaves on another machine, build or
backend. Whether the context size in the sheet is enough for real requests (the sheet says
`context_measured`; the invented cases are short). How many layers ran on a graphics chip:
the servers report only how much of the model's weights each device held (the backend row).
The known-answer cases are invented and easy; getting them right shows that the setup works,
not that the model is a good reviewer.

**Repeatability.** Every server is started with weight repacking off (`--no-repack`). With it
on, the pinned build gave probabilities that drifted between requests on processors with Intel
AMX (measured on CI; one thread did not help); with it off, repeats were exactly equal on every
machine tried. If a repeat check in this report is not PASS anyway, do not use the model's
numbers: keep the report and its server logs, and report it."""


def _fmt(value: Any) -> str:
    if isinstance(value, float):
        if value == 0.0:
            return "0"
        return f"{value:.3g}" if abs(value) < 0.001 else f"{value:.4f}".rstrip("0").rstrip(".")
    if isinstance(value, bool):
        return "yes" if value else "no"
    if value is None:
        return "(none)"
    if isinstance(value, dict | list):
        return f"`{json.dumps(value, ensure_ascii=False)}`"
    return str(value)


def _backend(value: Any) -> str:
    if not isinstance(value, dict):
        return _fmt(value)
    asked = (
        f"layers asked for the graphics chip: {value.get('gpu_layers_asked')}; graphics build: "
        f"{_fmt(value.get('graphics_build'))}"
    )
    shown = value.get("shown")
    if shown == "graphics chip":
        devices = ", ".join(
            f"{d.get('name')} ({d.get('description')}) {d.get('model_mib')} MiB"
            for d in value.get("devices", [])
        )
        share = value.get("share_on_devices")
        where = (
            f"weights on the chip: {devices}; in main memory {value.get('host_model_mib')} MiB"
            + (f" ({share:.0%} on the chip)" if isinstance(share, float) else "")
        )
        return f"graphics chip ({where}; {asked})"
    if shown == "processor":
        return f"processor (no weights on a graphics chip; {asked})"
    reason = value.get("reason")
    return (
        f"{_escape(str(shown))}" + (f": {_escape(str(reason))}" if reason else "") + f" ({asked})"
    )


def _escape(text: str) -> str:
    return text.replace("|", "\\|").replace("\n", " ")


def _short(measured: dict[str, Any]) -> str:
    """The headline numbers of a check, without the per-case tables."""
    parts = []
    for key, value in measured.items():
        if key in ("per_case", "codes", "tolerance"):
            continue
        parts.append(f"{key.replace('_', ' ')}: {_fmt(value)}")
    return "; ".join(parts) if parts else "-"


def render_check(run: dict[str, Any]) -> str:
    facts = run["facts"]
    sheet = facts["sheet"]
    checks = run["checks"]
    counts = {s: sum(1 for c in checks if c["status"] == s) for s in WORD}
    lines = [
        f"# Decision model check: {sheet['name']}",
        "",
        f"**Result: {WORD[run['overall']]}** - {counts['pass']} passed, {counts['look']} to "
        f"look at, {counts['fail']} failed, {counts['not_applicable']} not applicable.",
        "",
    ]
    not_applicable = [c["title"] for c in checks if c["status"] == "not_applicable"]
    if run["overall"] == "pass":
        lines.append(
            "Every check that applies to this model passed."
            + (
                f" Not tested ({len(not_applicable)} not applicable): "
                + "; ".join(not_applicable)
                + "."
                if not_applicable
                else ""
            )
            + (
                " Not tested either: whether the context size of the sheet is enough for real "
                "requests (context_measured = false)."
                if not (sheet.get("server") or {}).get("context_measured", False)
                else ""
            )
        )
    elif run["overall"] == "look":
        lines.append("No check failed, but some numbers need a person's look (see below).")
    else:
        lines.append(
            "At least one check failed. Do not use this model file with this build "
            "and backend until the cause is known."
        )
    if sheet["test_only"]:
        lines += [
            "",
            "**This is a random test model** (its sheet says `test_only`). It shows "
            "that the tool and the server work together; its answers mean nothing. The "
            "known-answer and validity checks do not apply to it and apply to every real "
            "model.",
        ]
    if sheet.get("licence_use") == "comparison":
        lines += [
            "",
            f"**Comparison only.** Its licence ({sheet['licence']}) does not allow recommending "
            "this model (design decision 13); it is measured to compare, not to be used.",
        ]
    elif sheet.get("licence_use") == "unread":
        lines += [
            "",
            "**Licence text not read.** This model is measured but may not be recommended "
            "until its licence text has been read (design decision 13).",
        ]
    lines += [
        "",
        "## What was tested",
        "",
        "| | |",
        "|---|---|",
        f"| Model file | `{sheet['file']}` ({sheet['size']} bytes) |",
        f"| From | `{sheet['repository']}` at commit `{sheet['commit']}` |",
        f"| SHA-256 | `{sheet['sha256']}` |",
        f"| Kind | {sheet['kind']} (adapter {'a' if sheet['kind'] == 'native' else 'b'}) |",
        f"| Quantisation | {sheet['quantisation']} |",
        f"| Licence | {sheet['licence']} ({_escape(sheet['licence_source'])})"
        + (f"; use: {sheet['licence_use']}" if sheet.get("licence_use") else "")
        + " |",
        f"| Pinned build | {facts['pinned_build']['tag']} (`{facts['pinned_build']['commit']}`) |",
        f"| Build the server reported | {_fmt(facts.get('build_reported'))} |",
        f"| Backend | {_backend(facts.get('backend'))} |",
        "| Weight repacking | "
        + (
            "off (`--no-repack`: with it on, processors with Intel AMX gave answers that "
            "drift between requests)"
            if facts.get("weight_repacking") == "off"
            else "on (a report made before the tool turned it off)"
        )
        + " |",
        f"| Machine | {facts['machine']} |",
        f"| Started, finished | {facts['started']}, {facts.get('finished', '')} |",
    ]
    exe = facts.get("server_executable")
    if isinstance(exe, dict):
        lines.append(
            f"| Server program | `{exe.get('program')}`, SHA-256 `{exe.get('sha256')}`, from "
            f"pinned archive: {_fmt(exe.get('pinned_archive'))} |"
        )
    if facts.get("log_folder"):
        lines.append(f"| Server logs | `{facts['log_folder']}` |")
    if facts.get("label"):
        lines.append(f"| Label | {_escape(facts['label'])} |")
    if facts.get("server_argv"):
        lines.append(f"| Server command | `{' '.join(facts['server_argv'])}` |")
    for key in ("server_error", "server_error_second"):
        if facts.get(key):
            lines.append(f"| Server problem | {_escape(facts[key])} |")
    lines += [
        "",
        SHOWS,
        "",
        "## Checks",
        "",
        "| Check | Result | Measured | What it means |",
        "|---|---|---|---|",
    ]
    for c in checks:
        lines.append(
            f"| {_escape(c['title'])} | **{WORD[c['status']]}** | "
            f"{_escape(_short(c['measured']))} | {_escape(c['meaning'])} |"
        )
    lines += ["", "## Details", ""]
    for c in checks:
        lines += [
            f"### {c['title']}: {WORD[c['status']]}",
            "",
            f"*How:* {c['what']}",
            "",
            f"*Result:* {c['meaning']}",
            "",
        ]
        measured = c["measured"]
        if "tolerance" in measured:
            tol = ", ".join(
                f"{k.replace('_', ' ')} {v:g}" for k, v in measured["tolerance"].items()
            )
            lines += [f"*Tolerance:* {tol}.", ""]
        for key, value in measured.items():
            if key in ("tolerance",):
                continue
            if (
                isinstance(value, dict)
                and value
                and all(isinstance(v, dict) for v in value.values())
            ):
                columns = list(next(iter(value.values())).keys())
                lines += [
                    f"{key.replace('_', ' ').capitalize()}:",
                    "",
                    "| | " + " | ".join(col.replace("_", " ") for col in columns) + " |",
                    "|---|" + "---|" * len(columns),
                ]
                for row, cells in value.items():
                    lines.append(
                        f"| {row} | "
                        + " | ".join(_escape(_fmt(cells.get(col))) for col in columns)
                        + " |"
                    )
                lines.append("")
            else:
                lines.append(f"- {key.replace('_', ' ')}: {_escape(_fmt(value))}")
        lines.append("")
    if run.get("answers"):
        lines += [
            "## Answers recorded",
            "",
            "Probabilities per case, as the model gave them (first pass). Used by the "
            "comparison command.",
            "",
            "| Case | Probabilities |",
            "|---|---|",
        ]
        for case, probs in run["answers"].items():
            text = ", ".join(f"{k}: {_fmt(v)}" for k, v in probs.items())
            lines.append(f"| {case} | {_escape(text)} |")
        lines.append("")
    if run["overall"] == "pass" and not sheet["test_only"]:
        lines += [
            "## For the sheet",
            "",
            "Every check that applies passed"
            + (f" ({len(not_applicable)} did not apply)" if not_applicable else "")
            + ". The sheet may now say:",
            "",
            "```toml",
            "[verified_with]",
            f'build = "{facts.get("build_reported", "")}"',
            f'date = "{facts["started"][:10]}"',
            "```",
            "",
        ]
    return "\n".join(lines)


def render_compare(cmp: dict[str, Any]) -> str:
    lines = [
        f"# {cmp['title']}",
        "",
        f"**Result: {WORD[cmp['status']]}** - {cmp['meaning']}",
        "",
        f"*How:* {cmp['what']}",
        "",
        "| | First run | Second run |",
        "|---|---|---|",
        f"| Role | {cmp['a']['role']} | {cmp['b']['role']} |",
        f"| File | `{cmp['a']['file']}` | `{cmp['b']['file']}` |",
        f"| SHA-256 | `{cmp['a']['sha256']}` | `{cmp['b']['sha256']}` |",
        f"| Backend | {_backend(cmp['a']['backend'])} | {_backend(cmp['b']['backend'])} |",
        f"| Lowest validity | {_fmt(cmp['a'].get('lowest_validity'))} | "
        f"{_fmt(cmp['b'].get('lowest_validity'))} |",
        f"| Label | {_escape(cmp['a']['label']) or '-'} | {_escape(cmp['b']['label']) or '-'} |",
        "",
        f"Build: {cmp['build']}. Largest probability difference: "
        f"**{_fmt(cmp['max_difference'])}**"
        + (
            f" (the difference alone: {WORD[cmp['difference_status']]})"
            if "difference_status" in cmp
            else ""
        )
        + ". Tolerance: pass at most "
        f"{cmp['tolerance']['pass_at_most']:g}, look at most "
        f"{cmp['tolerance']['look_at_most']:g}. Top answer changed in "
        f"{len(cmp['top_answer_changed'])} case(s)"
        + (f": {', '.join(cmp['top_answer_changed'])}." if cmp["top_answer_changed"] else "."),
        "",
        "| Case | Largest difference | Top answer, first | Top answer, second |",
        "|---|---|---|---|",
    ]
    for case, row in cmp["per_case"].items():
        lines.append(
            f"| {case} | {_fmt(row['max_difference'])} | {row['top_a']} | {row['top_b']} |"
        )
    lines += [
        "",
        "This compares two runs on the same invented cases only. It does not show "
        "how the two differ on other inputs.",
        "",
    ]
    return "\n".join(lines)


def write(out_dir: Path, stem: str, markdown: str, data: dict[str, Any]) -> tuple[Path, Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    md = out_dir / f"{stem}.md"
    js = out_dir / f"{stem}.json"
    md.write_text(markdown, encoding="utf-8")
    js.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return md, js
