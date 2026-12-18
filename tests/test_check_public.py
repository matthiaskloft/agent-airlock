"""The public-content check: for every rule one case it blocks and one it allows.

The sample strings are built by concatenation so that this file passes the check itself.
"""

import importlib.util
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
_SPEC = importlib.util.spec_from_file_location("check_public", ROOT / "tools" / "check_public.py")
assert _SPEC is not None and _SPEC.loader is not None
check_public = importlib.util.module_from_spec(_SPEC)
sys.modules["check_public"] = check_public
_SPEC.loader.exec_module(check_public)


@pytest.fixture(autouse=True)
def _no_outer_git(monkeypatch: pytest.MonkeyPatch) -> None:
    """Run git in a test repository, not the one whose hook runs this test.

    A git hook exports variables such as GIT_INDEX_FILE (in a worktree, an absolute path), and
    every git call in a temporary repository would otherwise use the outer repository's index.
    """
    import os

    for name in list(os.environ):
        if name.startswith("GIT_"):
            monkeypatch.delenv(name)


BS = "\\"
USERS = "Us" + "ers"
AT = "@"

# rule -> (a line that must be blocked, a line that must be allowed)
CASES: dict[str, tuple[str, str]] = {
    "windows_user_path": (
        "C:" + BS + USERS + BS + "jsmith" + BS + "data",
        "C:" + BS + USERS + BS + "<name>" + BS + "data",
    ),
    "windows_user_path/forward": (
        "d:/" + USERS + "/jsmith/data",
        "C:/" + USERS + "/USERNAME/data",
    ),
    "windows_user_path/escaped": (
        '"C:' + BS + BS + USERS + BS + BS + "jsmith" + BS + BS + 'x"',
        "C:" + BS + USERS + BS + "user" + BS + "x",
    ),
    "wsl_user_path": (
        "/mnt/c/" + USERS + "/jsmith/data",
        "/mnt/c/" + USERS + "/example/data",
    ),
    "home_path": (
        "/ho" + "me/jsmith/project",
        "/ho" + "me/user/project",
    ),
    "mac_user_path": (
        "/" + USERS + "/jsmith/project",
        "/" + USERS + "/<name>/project",
    ),
    "mac_user_path/no_slash": (
        "see /" + USERS + "/jsmith",
        "see /" + USERS + "/<name>",
    ),
    "home_path/no_slash": (
        "cd /ho" + "me/jsmith",
        "cd /ho" + "me/<name>",
    ),
    "gitbash_user_path": (
        "/c/" + USERS + "/jsmith",
        "/c/" + USERS + "/<name>/x",
    ),
    "gitbash_user_path/upper": (
        "cd /D/" + USERS + "/jsmith/data",
        "/mnt/c/" + USERS + "/example/data",
    ),
    "email": (
        "contact: j.smith" + AT + "company.test",
        "Co-Authored-By: Claude <noreply" + AT + "anthropic.com>",
    ),
    "email/github": (
        "someone" + AT + "company.example.net",
        "12345+someone" + AT + "users.noreply.github.com",
    ),
    "email/example": (
        "someone" + AT + "gmail.com",
        "someone" + AT + "example.com and other" + AT + "example.org",
    ),
    "github_token": (
        "token = gh" + "p_" + "a1B2c3D4e5F6g7H8i9J0k1L2",
        "tokens start with gh" + "p_ and are secret",
    ),
    "github_fine_grained_token": (
        "github" + "_pat_" + "11ABCDEFG0123456789_abcdefghijklmn",
        "a github" + "_pat_ is a fine-grained token",
    ),
    "anthropic_key": (
        "key: sk-" + "ant-" + "api03-abcdefghijklmnop0123456789",
        "keys start with sk-" + "ant-",
    ),
    "private_key": (
        "-----BEGIN " + "RSA PRIVATE" + " KEY-----",
        "-----BEGIN " + "PUBLIC" + " KEY-----",
    ),
}


def rules_of(text: str) -> list[str]:
    return [rule for _line, rule in check_public.scan_text(text)]


@pytest.mark.parametrize("case", sorted(CASES))
def test_blocks(case: str) -> None:
    blocked, _allowed = CASES[case]
    expected = case.split("/")[0]
    assert expected in rules_of(blocked)


@pytest.mark.parametrize("case", sorted(CASES))
def test_allows(case: str) -> None:
    _blocked, allowed = CASES[case]
    assert rules_of(allowed) == []


def test_every_rule_has_a_case() -> None:
    covered = {case.split("/")[0] for case in CASES}
    assert covered == set(check_public.RULE_NAMES)


def test_line_numbers_are_one_based() -> None:
    text = "fine\n" + CASES["email"][0] + "\nfine\n"
    assert check_public.scan_text(text) == [(2, "email")]


def test_binary_content_is_not_scanned() -> None:
    assert check_public.scan_bytes(b"\0" + CASES["email"][0].encode()) == []


def test_output_never_shows_the_matched_text(tmp_path: Path) -> None:
    secret = "j.smith" + AT + "company.test"

    def run(*args: str) -> None:
        subprocess.run(["git", *args], cwd=tmp_path, capture_output=True, check=True)

    run("init", "-q")
    (tmp_path / "notes.txt").write_text("fine\ncontact " + secret + "\n", encoding="utf-8")
    run("add", "notes.txt")
    script = ROOT / "tools" / "check_public.py"
    # The script finds its repository from its own location, so run a copy inside the new one.
    copy = tmp_path / "tools" / "check_public.py"
    copy.parent.mkdir()
    copy.write_bytes(script.read_bytes())
    for extra in ([], ["--staged"]):
        result = subprocess.run(
            [sys.executable, str(copy), *extra], capture_output=True, check=False
        )
        out = (result.stdout + result.stderr).decode()
        assert result.returncode == 1
        assert "notes.txt:2: email" in out
        assert secret not in out and "company" not in out


def test_file_names_are_scanned_and_not_shown(tmp_path: Path) -> None:
    def run(*args: str) -> None:
        subprocess.run(["git", *args], cwd=tmp_path, capture_output=True, check=True)

    run("init", "-q")
    secret = "jsmith" + AT + "company.test"
    (tmp_path / (secret + ".txt")).write_text("fine\n", encoding="utf-8")
    (tmp_path / "plain.txt").write_text("fine\n", encoding="utf-8")
    run("add", ".")
    copy = tmp_path / "tools" / "check_public.py"
    copy.parent.mkdir()
    copy.write_bytes((ROOT / "tools" / "check_public.py").read_bytes())
    for extra in ([], ["--staged"]):
        result = subprocess.run(
            [sys.executable, str(copy), *extra], capture_output=True, check=False
        )
        out = (result.stdout + result.stderr).decode()
        assert result.returncode == 1, out
        assert ":0: email" in out
        assert "company" not in out and "jsmith" not in out
