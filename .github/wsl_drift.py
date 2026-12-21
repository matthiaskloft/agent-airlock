"""Has WSL changed the code the launch probe's reasoning rests on? (CI only: weekly and by hand.)

The launch probe (src/agent_airlock/hosts/windows_probe.py) reads a refusal from facts whose
meaning comes from WSL's own source. .github/wsl_source.json names each construct: a line that
must still be there, or a function or case block whose text (lines stripped, blank lines left
out) must still have the recorded SHA-256, and what the probe relies on it for. This fetches
those files from WSL's default branch and reports every construct that changed, with what to
re-read. A change is not necessarily a break: a person reads it, updates the probe and its
docstring if needed, runs the live test (probe_states.py, the Windows job), and records the new
state with --record.

Usage: wsl_drift.py check | wsl_drift.py --record <commit>
"""

from __future__ import annotations

import hashlib
import json
import sys
import urllib.request
from pathlib import Path

CONFIG = Path(__file__).with_name("wsl_source.json")
RAW = "https://raw.githubusercontent.com/{repo}/{ref}/{path}"


def fetch(repo: str, ref: str, path: str) -> str:
    url = RAW.format(repo=repo, ref=ref, path=path)
    request = urllib.request.Request(url, headers={"User-Agent": "wsl-drift-check"})
    with urllib.request.urlopen(request, timeout=60) as answer:
        data: bytes = answer.read()
    return data.decode("utf-8")


def normalized(lines: list[str]) -> str:
    return "\n".join(line.strip() for line in lines if line.strip())


def block(text: str, start: str, end: str | None) -> str | None:
    """The block that begins at the line `start` (stripped, not a declaration ending in ";"):
    up to the line holding `end`, or else to the brace that closes the first one opened."""
    lines = text.splitlines()
    for index, line in enumerate(lines):
        if line.strip() != start:
            continue
        if end is not None:
            for stop in range(index, len(lines)):
                if lines[stop].strip() == end:
                    return normalized(lines[index : stop + 1])
            return None
        depth, opened = 0, False
        for stop in range(index, len(lines)):
            depth += lines[stop].count("{") - lines[stop].count("}")
            opened = opened or "{" in lines[stop]
            if opened and depth == 0:
                return normalized(lines[index : stop + 1])
        return None
    return None


def digest(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def changed(construct: dict[str, str], text: str) -> str | None:
    """Why `construct` no longer holds in `text`, or None if it does."""
    if construct["kind"] == "line":
        found = any(line.strip() == construct["text"] for line in text.splitlines())
        return None if found else "the line is gone or changed"
    found_block = block(text, construct["start"], construct.get("end"))
    if found_block is None:
        return "the block is gone or its first line changed"
    if digest(found_block) != construct.get("sha256"):
        return "the block's text changed"
    return None


def check(config: dict[str, object], ref: str) -> list[str]:
    repo = str(config["repo"])
    constructs = config["constructs"]
    assert isinstance(constructs, list)
    texts: dict[str, str] = {}
    report = []
    for construct in constructs:
        path = construct["file"]
        if path not in texts:
            texts[path] = fetch(repo, ref, path)
        why = changed(construct, texts[path])
        if why is not None:
            anchor = construct.get("text") or construct.get("start")
            report.append(
                f"{path}: {anchor}\n  {why}\n  the probe relies on it for: {construct['means']}"
            )
    return report


def record(config: dict[str, object], commit: str) -> None:
    repo = str(config["repo"])
    constructs = config["constructs"]
    assert isinstance(constructs, list)
    for construct in constructs:
        if construct["kind"] == "line":
            continue
        text = fetch(repo, commit, construct["file"])
        found = block(text, construct["start"], construct.get("end"))
        if found is None:
            raise SystemExit(f"{construct['file']}: no block at {construct['start']}")
        construct["sha256"] = digest(found)
    config["confirmed_commit"] = commit
    CONFIG.write_text(json.dumps(config, indent=2) + "\n", encoding="utf-8", newline="\n")


def main(argv: list[str]) -> int:
    config = json.loads(CONFIG.read_text(encoding="utf-8"))
    if argv[:1] == ["--record"] and len(argv) == 2:
        record(config, argv[1])
        return 0
    if argv != ["check"]:
        print(__doc__)
        return 2
    report = check(config, str(config["branch"]))
    if not report:
        print(f"every construct the probe relies on is as at {config['confirmed_commit']}")
        return 0
    print(
        f"WSL changed code the launch probe relies on (confirmed at {config['confirmed_commit']}):"
    )
    for item in report:
        print(item)
    print("Re-read each, update src/agent_airlock/hosts/windows_probe.py if needed, run the live")
    print("test (probe_states.py in the Windows job), then: wsl_drift.py --record <commit>")
    return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
