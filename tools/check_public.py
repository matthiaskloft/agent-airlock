"""Fail on content that must not be committed to a repository that is meant to become public.

Scans the files git tracks (or, with `--staged`, the content staged for the next commit), their
names as well as their content, for personal paths, e-mail addresses and secret tokens. It prints
the file, the line number and the name of the rule; a finding in a file name is shown as
`<file name N>:0`. It never prints the text that matched.

Standard library only. Exit status: 0 clean, 1 findings, 2 the scan itself could not be made.
"""

from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

# A name after a user-folder prefix that is a placeholder, not a person.
_PLACEHOLDER_NAMES = frozenset(
    {"<name>", "<user>", "<username>", "username", "%username%", "user", "example"}
)

_PATH_NAME = r"""([^\\/\s"'`|:*?]+)"""
_NOT_PART_OF_WORD = r"(?<![A-Za-z0-9_.~-])"

# (rule, pattern); a match counts unless `_allowed` says the captured part is a placeholder.
_PATH_RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("windows_user_path", re.compile(r"[A-Za-z]:[\\/]+Users[\\/]+" + _PATH_NAME, re.IGNORECASE)),
    ("wsl_user_path", re.compile(r"/mnt/[A-Za-z]/Users/" + _PATH_NAME, re.IGNORECASE)),
    (
        "gitbash_user_path",
        re.compile(_NOT_PART_OF_WORD + r"/[A-Za-z]/Users/" + _PATH_NAME, re.IGNORECASE),
    ),
    ("home_path", re.compile(_NOT_PART_OF_WORD + r"/home/" + _PATH_NAME)),
    ("mac_user_path", re.compile(_NOT_PART_OF_WORD + r"/Users/" + _PATH_NAME)),
)

_EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,})")
_ALLOWED_EMAILS = frozenset({"noreply@anthropic.com"})
_ALLOWED_EMAIL_DOMAINS = frozenset({"users.noreply.github.com", "example.com", "example.org"})

_TOKEN_RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("github_token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{16,}")),
    ("github_fine_grained_token", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{16,}")),
    ("anthropic_key", re.compile(r"\bsk-ant-[A-Za-z0-9_-]{16,}")),
    ("private_key", re.compile(r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----")),
)

RULE_NAMES: tuple[str, ...] = (
    *(name for name, _ in _PATH_RULES),
    "email",
    *(name for name, _ in _TOKEN_RULES),
)


@dataclass(frozen=True)
class Finding:
    path: str
    line: int  # 1-based
    rule: str


def scan_text(text: str) -> list[tuple[int, str]]:
    """Return (line number, rule name) for every violation, once per line and rule."""
    found: list[tuple[int, str]] = []
    for number, line in enumerate(text.split("\n"), start=1):
        rules_here: list[str] = []
        for rule, pattern in _PATH_RULES:
            for match in pattern.finditer(line):
                if match.group(1).lower() not in _PLACEHOLDER_NAMES:
                    rules_here.append(rule)
                    break
        for match in _EMAIL.finditer(line):
            address = match.group(0).lower()
            domain = match.group(1).lower()
            if address not in _ALLOWED_EMAILS and domain not in _ALLOWED_EMAIL_DOMAINS:
                rules_here.append("email")
                break
        for rule, pattern in _TOKEN_RULES:
            if pattern.search(line):
                rules_here.append(rule)
        found.extend((number, rule) for rule in rules_here)
    return found


def scan_bytes(data: bytes) -> list[tuple[int, str]]:
    """Scan file content. Binary content (a NUL byte) is not text and is not scanned."""
    if b"\0" in data:
        return []
    return scan_text(data.decode("utf-8", errors="replace"))


class ScanError(Exception):
    """The list of files or one of them could not be read."""


def _git(root: Path, *args: str) -> bytes:
    try:
        result = subprocess.run(
            ["git", *args], cwd=root, capture_output=True, check=False, timeout=60
        )
    except (OSError, subprocess.TimeoutExpired) as err:
        raise ScanError("git could not be run") from err
    if result.returncode != 0:
        raise ScanError(f"git {args[0]} failed")
    return result.stdout


def _repository_root() -> Path:
    here = Path(__file__).resolve().parent
    return Path(_git(here, "rev-parse", "--show-toplevel").decode("utf-8").strip())


def _names(raw: bytes) -> list[str]:
    return [item.decode("utf-8", errors="surrogateescape") for item in raw.split(b"\0") if item]


def _read_working_file(root: Path, name: str) -> bytes | None:
    path = root / name
    if not os.path.lexists(path):
        return None  # tracked but deleted in the working tree
    if path.is_symlink():
        return os.readlink(path).encode("utf-8", errors="surrogateescape")  # never follow it
    try:
        return path.read_bytes()
    except OSError as err:
        raise ScanError(f"cannot read {name}") from err


def scan_repository(root: Path, *, staged: bool) -> list[Finding]:
    findings: list[Finding] = []
    if staged:
        names = _names(_git(root, "diff", "--cached", "--name-only", "--diff-filter=ACMR", "-z"))
    else:
        names = _names(_git(root, "ls-files", "-z"))
    for index, name in enumerate(names, start=1):
        # The name itself is scanned too. It is reported by its position in the list of files
        # (git ls-files order, or the staged list), so that the matched text is not printed.
        if scan_text(name):
            findings.extend(
                Finding(f"<file name {index}>", 0, rule) for _line, rule in scan_text(name)
            )
        data = _git(root, "show", f":{name}") if staged else _read_working_file(root, name)
        if data is None:
            continue
        findings.extend(Finding(name, line, rule) for line, rule in scan_bytes(data))
    return findings


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0] if __doc__ else None)
    parser.add_argument(
        "--staged", action="store_true", help="scan the staged content instead of tracked files"
    )
    args = parser.parse_args(argv)
    try:
        findings = scan_repository(_repository_root(), staged=args.staged)
    except ScanError as err:
        print(f"check_public: cannot scan: {err}", file=sys.stderr)
        return 2
    for finding in findings:
        print(f"{finding.path}:{finding.line}: {finding.rule}")
    if findings:
        print(f"check_public: {len(findings)} finding(s); matched text is not shown")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
