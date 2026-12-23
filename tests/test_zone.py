"""The fixed ledger and shapes folder: only the calling user may be able to write there."""

from __future__ import annotations

import os
import stat
import sys
from pathlib import Path

import pytest
import settingsfiles
from test_cli import CONFIG, PREVIEW, approve, make_shape

from agent_airlock import cli, zone

pytestmark = pytest.mark.usefixtures("approvals_without_preview")

posix = pytest.mark.skipif(sys.platform == "win32", reason="needs owners and modes")
ME = 1001


def st(mode: int, uid: int) -> os.stat_result:
    return os.stat_result((mode, 0, 0, 1, uid, uid, 0, 0, 0, 0))


ROOTS = st(stat.S_IFDIR | 0o755, 0)
MINE = st(stat.S_IFDIR | 0o700, ME)
LEDGER = st(stat.S_IFREG | 0o600, ME)


def test_the_fixed_place_as_provisioning_makes_it_is_accepted() -> None:
    assert zone.problem([ROOTS], [MINE], LEDGER, uid=ME) is None
    assert zone.problem([ROOTS, ROOTS], [MINE, MINE], None, uid=ME) is None  # no ledger yet


@pytest.mark.parametrize(
    ("above", "own", "file", "code"),
    [
        (st(stat.S_IFDIR | 0o777, 0), MINE, LEDGER, "folder_others_can_write"),
        (st(stat.S_IFDIR | 0o755, 7), MINE, LEDGER, "folder_owner_is_not_root"),
        (st(stat.S_IFLNK | 0o777, 0), MINE, LEDGER, "folder_is_not_a_plain_folder"),
        (ROOTS, st(stat.S_IFLNK | 0o700, ME), LEDGER, "own_folder_is_not_a_plain_folder"),
        (ROOTS, st(stat.S_IFDIR | 0o700, 7), LEDGER, "own_folder_is_not_yours"),
        (ROOTS, st(stat.S_IFDIR | 0o700, 0), LEDGER, "own_folder_is_not_yours"),
        (ROOTS, st(stat.S_IFDIR | 0o702, ME), LEDGER, "own_folder_open_to_others"),
        (ROOTS, st(stat.S_IFDIR | 0o720, ME), LEDGER, "own_folder_open_to_others"),
        (ROOTS, st(stat.S_IFDIR | 0o755, ME), LEDGER, "own_folder_open_to_others"),
        (ROOTS, MINE, st(stat.S_IFLNK | 0o600, ME), "file_is_not_a_regular_file"),
        (ROOTS, MINE, st(stat.S_IFREG | 0o600, 7), "file_is_not_yours"),
        (ROOTS, MINE, st(stat.S_IFREG | 0o602, ME), "file_open_to_others"),
        (ROOTS, MINE, st(stat.S_IFREG | 0o660, ME), "file_open_to_others"),
    ],
)
def test_every_other_place_is_refused(
    above: os.stat_result, own: os.stat_result, file: os.stat_result, code: str
) -> None:
    assert zone.problem([above], [own], file, uid=ME) == code
    assert code in zone.REASONS


def test_a_kept_project_file_is_read_only_from_a_place_that_is_closed(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    def loose(path: str, **_: object) -> None:
        assert path == zone.project_path("5a" * 32)
        raise zone.ZoneError("own_folder_open_to_others")

    settingsfiles.write(tmp_path, CONFIG)
    settingsfiles.trust(monkeypatch, tmp_path)
    monkeypatch.setattr(zone, "_uid", lambda: ME)
    monkeypatch.setattr(zone, "check_place", loose)
    monkeypatch.setattr(cli, "read_project", lambda _path: pytest.fail("the file was read"))
    kept = zone.project_path("5a" * 32)
    assert cli.main(["--config", kept, "check", "x.tsv", "--ledger", "x"]) == 1
    assert "own_folder_open_to_others" in capsys.readouterr().out


def test_the_second_own_folder_is_checked_too() -> None:
    loose = st(stat.S_IFDIR | 0o777, ME)
    assert zone.problem([ROOTS], [MINE, loose], None, uid=ME) == "own_folder_open_to_others"


@posix
def test_the_real_file_system(tmp_path: Path) -> None:
    uid = os.geteuid() if sys.platform != "win32" else 0
    top, base = tmp_path / "top", tmp_path / "top" / "airlock"
    ledger = base / "ledger.jsonl"
    top.mkdir(mode=0o755)

    def code() -> str:
        try:
            zone.check_place(str(ledger), uid=uid, base=str(base), top=str(top), root=uid)
        except zone.ZoneError as err:
            return str(err)
        return "ok"

    assert code() == "missing"
    base.mkdir()
    base.chmod(0o755)
    assert code() == "own_folder_open_to_others"
    base.chmod(0o700)
    assert code() == "ok"
    ledger.write_bytes(b"")
    ledger.chmod(0o666)
    assert code() == "file_open_to_others"
    ledger.chmod(0o600)
    assert code() == "ok"
    ledger.unlink()
    ledger.symlink_to(tmp_path / "elsewhere")  # also a link to nothing
    assert code() == "file_is_not_a_regular_file"


@posix
@pytest.mark.parametrize("name", ["code", "data"])
def test_the_code_and_data_folders_place_on_a_real_file_system(
    name: str, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    uid = os.geteuid() if sys.platform != "win32" else 0
    monkeypatch.setattr(zone, "_uid", lambda: uid)
    top, base = tmp_path / "top", tmp_path / "top" / "airlock"
    folder, lock = base / name, base / name / ".lock"
    top.mkdir(mode=0o755)
    base.mkdir(mode=0o700)
    folder.mkdir(mode=0o700)

    def code() -> str:
        try:
            getattr(zone, f"check_{name}_dir")(base=str(base), top=str(top), root=uid)
        except zone.ZoneError as err:
            return str(err)
        return "ok"

    assert code() == "ok"  # no lock file yet
    lock.write_bytes(b"")
    lock.chmod(0o600)
    assert code() == "ok"
    folder.chmod(0o750)
    assert code() == "own_folder_open_to_others"
    folder.chmod(0o700)
    lock.unlink()
    lock.symlink_to(tmp_path / "elsewhere")
    assert code() == "file_is_not_a_regular_file"
    lock.unlink()
    folder.rmdir()
    (tmp_path / "other").mkdir(mode=0o700)
    folder.symlink_to(tmp_path / "other")
    assert code() == "own_folder_is_not_a_plain_folder"


def test_a_shape_is_written_whole_and_replaces_a_damaged_one(tmp_path: Path) -> None:
    (tmp_path / "a.shape").write_bytes(b"dam")
    zone.write_whole(str(tmp_path), "a.shape", b"whole\n")
    assert [p.name for p in tmp_path.iterdir()] == ["a.shape"]
    assert (tmp_path / "a.shape").read_bytes() == b"whole\n"


def test_only_the_fixed_ledger_is_checked() -> None:
    assert zone.is_ledger(Path("/var/lib/airlock/ledger.jsonl"))
    assert zone.is_ledger(Path("/var/lib/airlock/./ledger.jsonl"))
    assert not zone.is_ledger(Path("/tmp/x/ledger.jsonl"))
    zone.check_ledger(Path("/tmp/x/ledger.jsonl"))  # the caller's own affair


@pytest.fixture
def project(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    settingsfiles.write(tmp_path, CONFIG)
    settingsfiles.trust(monkeypatch, tmp_path)
    return tmp_path


def refuse(monkeypatch: pytest.MonkeyPatch, code: str) -> None:
    def check(*_: object, **__: object) -> None:
        raise zone.ZoneError(code)

    monkeypatch.setattr(zone, "check_place", check)
    monkeypatch.setattr(zone, "_uid", lambda: ME)


@pytest.mark.parametrize("command", ["approve", "check", "ledger-verify"])
def test_commands_refuse_the_fixed_ledger_in_a_place_others_can_write(
    project: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    command: str,
) -> None:
    """Before the person is asked, and before the ledger is read or written."""
    shape_file, digest = make_shape(project)
    export = project / "x.tsv"
    export.write_bytes(PREVIEW.encode())
    refuse(monkeypatch, "own_folder_open_to_others")
    monkeypatch.setattr(cli, "_confirmed", lambda: pytest.fail("nobody must be asked"))
    argv = {
        "approve": [
            *("approve", shape_file, "--binding-hash", digest, "--commit", "0" * 40),
            *("--vault", "real"),
            *("--ledger", zone.LEDGER_PATH, "--by", "alice"),
        ],
        "check": ["check", str(export), "--ledger", zone.LEDGER_PATH],
        "ledger-verify": ["ledger-verify", zone.LEDGER_PATH],
    }[command]
    capsys.readouterr()
    assert cli.main(["--config", str(project / "airlock.toml"), *argv]) == 1
    out = capsys.readouterr().out
    assert out.startswith("refused: /var/lib/airlock: own_folder_open_to_others: ")


def test_another_ledger_is_used_as_before(project: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    shape_file, digest = make_shape(project)
    refuse(monkeypatch, "own_folder_open_to_others")
    monkeypatch.setattr(cli, "_confirmed", lambda _vault: True)
    assert approve(project, shape_file, digest) == 0


def test_shape_keep_stores_the_shape_under_its_hash(
    project: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    import hashlib

    folder = project / "shapes"
    folder.mkdir()
    monkeypatch.setattr(zone, "SHAPES_DIR", folder.as_posix())
    monkeypatch.setattr(zone, "check_place", lambda *a, **k: None)
    monkeypatch.setattr(zone, "_uid", lambda: ME)
    export = project / "x.tsv"
    export.write_bytes(PREVIEW.encode())
    config = str(project / "airlock.toml")
    assert cli.main(["--config", config, "shape", str(export), "--keep"]) == 0
    (kept,) = folder.iterdir()
    assert kept.name == hashlib.sha256(kept.read_bytes()).hexdigest() + ".shape"
    last = capsys.readouterr().out.splitlines()[-1]
    assert last == f"kept for approve under its hash {kept.name.removesuffix('.shape')}"


def test_shape_keep_refuses_a_place_others_can_write(
    project: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    refuse(monkeypatch, "own_folder_is_not_yours")
    monkeypatch.setattr(zone, "write_whole", lambda *a: pytest.fail("nothing must be written"))
    export = project / "x.tsv"
    export.write_bytes(PREVIEW.encode())
    assert (
        cli.main(["--config", str(project / "airlock.toml"), "shape", str(export), "--keep"]) == 1
    )
    assert "own_folder_is_not_yours" in capsys.readouterr().out
