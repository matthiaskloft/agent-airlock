"""Refuse to publish a version whose tag, commit or checks are not in order.

The release workflow runs this before anything is built. It needs the tag, the commit and the
three answers of GitHub's API: the protection of the environment `release`, the tags and
branches allowed to use it, and the runs of `ci.yml` for that commit:

    gh api "repos/OWNER/REPO/actions/workflows/ci.yml/runs?head_sha=SHA&branch=main&event=push" \
        | python tools/release_check.py v1.2.3 SHA environment.json policies.json

where `environment.json` holds `gh api repos/OWNER/REPO/environments/release` and `policies.json`
holds `gh api repos/OWNER/REPO/environments/release/deployment-branch-policies`.

It passes only if the tag is `v` plus the version in `pyproject.toml`, the commit is on
`origin/main`, CI ran for exactly that commit on `main` and its newest run succeeded, and the
environment needs an approval that an admin cannot skip and is open to `v*` tags only. Without
that last check, a missing environment would be created by GitHub with no protection, and
publishing would not wait.

These checks catch mistakes. They are no protection against someone who may create tags: a tag
runs the workflow and this file as they are in the tagged commit.

Standard library only. Exit status: 0 passed, 1 not passed.
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
import tomllib
from collections.abc import Sequence
from pathlib import Path

_VERSION = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+")


class RefusedError(Exception):
    """A check did not pass or could not be made."""


def check_tag(tag: str, pyproject: str) -> None:
    try:
        version = tomllib.loads(pyproject)["project"]["version"]
    except (tomllib.TOMLDecodeError, KeyError, TypeError) as err:
        raise RefusedError("pyproject.toml names no version") from err
    if not isinstance(version, str) or not _VERSION.fullmatch(version):
        raise RefusedError("the version in pyproject.toml is not three numbers, such as 1.2.3")
    if tag != f"v{version}":
        raise RefusedError(f"the tag must be v{version}, the version in pyproject.toml")


def check_runs(answer: str, commit: str) -> None:
    """`answer` is GitHub's list of the runs of the CI workflow."""
    try:
        runs = json.loads(answer)["workflow_runs"]
        ours = [
            run
            for run in runs
            if run["head_sha"] == commit and run["head_branch"] == "main" and run["event"] == "push"
        ]
        if not ours:
            raise RefusedError("CI has no run for this commit on main")
        newest = max(ours, key=lambda run: run["run_number"])
        state = (newest["status"], newest["conclusion"])
    except (json.JSONDecodeError, KeyError, TypeError) as err:
        raise RefusedError("GitHub's answer about the CI runs could not be read") from err
    if state != ("completed", "success"):
        raise RefusedError("the newest CI run for this commit has not succeeded (yet)")


def check_environment(answer: str, policies: str) -> None:
    """`answer` is GitHub's description of the environment the publish job runs in, `policies`
    the list of tags and branches that may use it."""
    try:
        environment = json.loads(answer)
        rules = [rule["type"] for rule in environment["protection_rules"]]
        deployment = environment["deployment_branch_policy"]
    except (json.JSONDecodeError, KeyError, TypeError) as err:
        raise RefusedError("GitHub's answer about the environment could not be read") from err
    if "required_reviewers" not in rules:
        raise RefusedError("the environment release needs no approval (docs/releasing.md)")
    # GitHub's documentation does not list this field, though its answers have it.
    if "can_admins_bypass" not in environment:
        raise RefusedError(
            "GitHub's answer does not say whether admins can skip the approval, so this cannot "
            "be checked; nothing is wrong with your settings as far as is known "
            "(docs/releasing.md)"
        )
    if environment["can_admins_bypass"] is not False:
        raise RefusedError("admins can skip the approval of the environment release")
    only_tags = "the environment release must allow tags v* and nothing else (docs/releasing.md)"
    if not isinstance(deployment, dict) or deployment.get("custom_branch_policies") is not True:
        raise RefusedError(only_tags)
    try:
        allowed = [(rule["type"], rule["name"]) for rule in json.loads(policies)["branch_policies"]]
    except (json.JSONDecodeError, KeyError, TypeError) as err:
        raise RefusedError("GitHub's list of allowed tags could not be read") from err
    if allowed != [("tag", "v*")]:
        raise RefusedError(only_tags)


def check_on_main(root: Path, commit: str) -> None:
    result = subprocess.run(
        ["git", "merge-base", "--is-ancestor", commit, "refs/remotes/origin/main"],
        cwd=root,
        capture_output=True,
        check=False,
    )
    if result.returncode != 0:  # 1: not on main; anything else: could not be told
        raise RefusedError("the commit is not on main")


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0] if __doc__ else None)
    parser.add_argument("tag")
    parser.add_argument("commit", help="the full commit ID the tag points to")
    parser.add_argument("environment", type=Path, help="file with the environment's description")
    parser.add_argument("policies", type=Path, help="file with the tags allowed to use it")
    args = parser.parse_args(argv)
    root = Path(__file__).resolve().parents[1]
    try:
        check_tag(args.tag, (root / "pyproject.toml").read_text(encoding="utf-8"))
        check_environment(
            args.environment.read_text(encoding="utf-8"),
            args.policies.read_text(encoding="utf-8"),
        )
        check_on_main(root, args.commit)
        check_runs(sys.stdin.read(), args.commit)
    except (RefusedError, OSError) as err:
        print(f"release_check: refused: {err}", file=sys.stderr)
        return 1
    print("release_check: passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
