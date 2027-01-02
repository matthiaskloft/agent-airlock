import io
import json
import sys
import zipfile
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

import build_wheel
import release_check

COMMIT = "a" * 40


def made_on(system: int) -> bytes:
    """A small zip as a build on the given system writes it."""
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for name in ("pkg/one.py", "pkg-1.0.dist-info/RECORD"):
            info = zipfile.ZipInfo(name, date_time=(2020, 2, 2, 0, 0, 0))
            info.create_system = system
            info.compress_type = zipfile.ZIP_DEFLATED
            archive.writestr(info, "x = 1\n")
    return buffer.getvalue()


def test_a_windows_and_a_linux_zip_become_the_same_bytes() -> None:
    windows, linux = made_on(0), made_on(3)
    assert windows != linux
    assert build_wheel.mark_as_unix(windows) == linux
    assert build_wheel.mark_as_unix(linux) == linux
    with zipfile.ZipFile(io.BytesIO(build_wheel.mark_as_unix(windows))) as archive:
        assert archive.testzip() is None


@pytest.mark.parametrize("data", [b"", b"x" * 100, made_on(0)[:-1], made_on(0) + b"x"])
def test_anything_else_than_such_a_zip_is_refused(data: bytes) -> None:
    with pytest.raises(ValueError):
        build_wheel.mark_as_unix(data)


def test_the_tag_is_v_plus_the_version() -> None:
    release_check.check_tag("v1.2.3", '[project]\nversion = "1.2.3"\n')


@pytest.mark.parametrize(
    ("tag", "pyproject"),
    [
        ("v1.2.4", '[project]\nversion = "1.2.3"\n'),
        ("1.2.3", '[project]\nversion = "1.2.3"\n'),
        ("v1.2.3rc1", '[project]\nversion = "1.2.3rc1"\n'),
        ("v1.2.3", "[project]\n"),
        ("v1.2.3", "not toml ["),
    ],
)
def test_a_tag_that_does_not_fit_is_refused(tag: str, pyproject: str) -> None:
    with pytest.raises(release_check.RefusedError):
        release_check.check_tag(tag, pyproject)


def answer(*runs: dict[str, object]) -> str:
    base: dict[str, object] = {
        "head_sha": COMMIT,
        "head_branch": "main",
        "event": "push",
        "status": "completed",
        "conclusion": "success",
        "run_number": 1,
    }
    return json.dumps({"workflow_runs": [{**base, **run} for run in runs]})


def test_a_successful_run_on_main_passes() -> None:
    release_check.check_runs(answer({}), COMMIT)


@pytest.mark.parametrize(
    "runs",
    [
        answer(),
        answer({"conclusion": "failure"}),
        answer({"conclusion": "cancelled"}),
        answer({"status": "in_progress", "conclusion": None}),
        answer({"head_sha": "b" * 40}),
        answer({"head_branch": "topic"}),
        answer({"event": "pull_request"}),
        answer({}, {"run_number": 2, "conclusion": "failure"}),
        '{"message": "Not Found"}',
        "",
    ],
)
def test_without_a_successful_newest_run_it_is_refused(runs: str) -> None:
    with pytest.raises(release_check.RefusedError):
        release_check.check_runs(runs, COMMIT)


def environment(*rules: str, bypass: bool = False, custom: bool = True) -> str:
    return json.dumps(
        {
            "can_admins_bypass": bypass,
            "protection_rules": [{"type": rule} for rule in rules],
            "deployment_branch_policy": {"custom_branch_policies": custom},
        }
    )


def policies(*allowed: tuple[str, str]) -> str:
    return json.dumps({"branch_policies": [{"type": t, "name": n} for t, n in allowed]})


APPROVAL = environment("required_reviewers", "branch_policy")
TAGS_ONLY = policies(("tag", "v*"))


def test_an_environment_with_an_approval_for_version_tags_passes() -> None:
    release_check.check_environment(APPROVAL, TAGS_ONLY)


@pytest.mark.parametrize(
    "described",
    [
        environment(),
        environment("branch_policy", "wait_timer"),
        environment("required_reviewers", bypass=True),
        environment("required_reviewers", custom=False),
        '{"protection_rules": [{"type": "required_reviewers"}], "deployment_branch_policy": null}',
        '{"message": "Not Found"}',
        "",
    ],
)
def test_an_unprotected_or_unreadable_environment_is_refused(described: str) -> None:
    with pytest.raises(release_check.RefusedError):
        release_check.check_environment(described, TAGS_ONLY)


@pytest.mark.parametrize(
    "allowed",
    [
        policies(),
        policies(("branch", "v*")),
        policies(("tag", "*")),
        policies(("tag", "v*"), ("branch", "main")),
        '{"message": "Forbidden"}',
        "",
    ],
)
def test_an_environment_open_to_more_than_version_tags_is_refused(allowed: str) -> None:
    with pytest.raises(release_check.RefusedError):
        release_check.check_environment(APPROVAL, allowed)
