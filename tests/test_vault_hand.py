"""The judging, refusals and cleaning of .github/vault_hand.py (run by hand by an owner)."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
_spec = importlib.util.spec_from_file_location("vault_hand", ROOT / ".github" / "vault_hand.py")
assert _spec is not None and _spec.loader is not None
vh = importlib.util.module_from_spec(_spec)
sys.modules["vault_hand"] = vh
_spec.loader.exec_module(vh)

TABLE = "\n".join(
    (
        "mnt:[1]|99 61 0:52 / /srv/airlock-vault/disk ro,nosuid shared:2 - 9p x ro",
        "mnt:[2]|98 61 0:52 / /data ro - 9p x ro",
        "mnt:[2]|97 61 0:9 / /srv/airlock-vault rw - ext4 /dev/sdd rw",
    )
)


class Fake:
    def __init__(self, names: str = "", status: int = 0) -> None:
        self.names, self.status = names, status
        self.calls: list[list[str]] = []

    def __call__(self, argv, timeout=120, stdin=None):
        self.calls.append(list(argv))
        return (self.status, "") if "--status" in argv else (0, self.names)


def test_a_mount_is_found_by_place_and_followed_by_device() -> None:
    found = vh.mounted_at(TABLE, vh.MOUNT)
    assert found == [("mnt:[1]", "0:52", "ro,nosuid")]
    assert vh.holding(TABLE, "0:52") == {"mnt:[1]", "mnt:[2]"}
    assert vh.read_only(found)
    assert not vh.read_only([*found, ("mnt:[3]", "0:52", "rw,relatime")])
    assert not vh.read_only([])


def test_a_result_is_one_of_three_words(capsys: pytest.CaptureFixture[str]) -> None:
    for good in (True, False, None):
        vh.say("name", good)
    assert capsys.readouterr().out == "name = yes\nname = no\nname = not measured\n"


def test_without_apply_only_the_plan_is_shown(monkeypatch, capsys) -> None:
    monkeypatch.setattr(vh, "run", lambda *a, **k: pytest.fail("something was run"))
    assert vh.main([]) == 0
    assert "Nothing was changed." in capsys.readouterr().out


def test_an_existing_folder_or_instance_refuses(tmp_path: Path) -> None:
    with pytest.raises(vh.StopError, match="folder"):
        vh.refuse_existing(tmp_path, Fake())
    with pytest.raises(vh.StopError, match="instance"):
        vh.refuse_existing(tmp_path / "new", Fake("Ubuntu\r\nAirlock-Hand-Test"))
    with pytest.raises(vh.StopError, match="wsl_missing"):
        vh.refuse_existing(tmp_path / "new", Fake(status=1))
    vh.refuse_existing(tmp_path / "new", Fake("Ubuntu"))


def test_a_wrong_image_refuses(tmp_path: Path) -> None:
    (tmp_path / "image").write_bytes(b"x")
    with pytest.raises(vh.StopError):
        vh.check_image(tmp_path / "image")


def test_cleaning_keeps_what_it_did_not_make(tmp_path: Path) -> None:
    folder = tmp_path / "test"
    folder.mkdir()
    (folder / vh.MARKER).write_text("x")
    (folder / "request").write_text("x")
    (folder / "someone-elses").write_text("x")
    fake = Fake()
    assert not vh.clean(folder, fake)
    assert sorted(p.name for p in folder.iterdir()) == [vh.MARKER, "someone-elses"]
    assert fake.calls == []  # no instance disk in the folder: nothing is unregistered


def test_a_folder_without_the_marker_is_not_touched(tmp_path: Path) -> None:
    (tmp_path / "vault.vhdx").write_text("x")
    fake = Fake()
    assert not vh.clean(tmp_path, fake)
    assert [p.name for p in tmp_path.iterdir()] == ["vault.vhdx"]
    assert fake.calls == []


def test_cleaning_removes_its_own_instance(tmp_path: Path) -> None:
    folder = tmp_path / "test"
    (folder / "instance").mkdir(parents=True)
    (folder / "instance" / "ext4.vhdx").write_text("x")
    (folder / vh.MARKER).write_text("x")

    class Unregisters(Fake):
        def __call__(self, argv, timeout=120, stdin=None):
            (folder / "instance" / "ext4.vhdx").unlink()
            return super().__call__(argv, timeout, stdin)

    fake = Unregisters()
    assert vh.clean(folder, fake)
    assert fake.calls == [["wsl.exe", "--unregister", vh.DISTRO]]


def test_the_container_flags_are_the_kits() -> None:
    """A flag of the hand test that the kit does not use would measure something else."""
    source = (ROOT / "src" / "agent_airlock" / "runner.py").read_text(encoding="utf-8")
    argv = vh.container_argv("1000")
    flags = [a for a in argv[argv.index("run") + 1 :] if a.startswith("--")]
    for flag in flags:
        if not flag.startswith("--volume="):
            assert f'"{flag}"' in source, flag


def test_both_files_agree_on_names_and_data() -> None:
    helper = (ROOT / ".github" / "vault_hand.ps1").read_text(encoding="ascii")
    for shared in (vh.DISTRO, vh.USER, vh.FOLDER, vh.INVENTED, "vault.vhdx", "airlock-hand-"):
        assert shared in helper
    assert "Add-Type" not in helper.replace("No Add-Type", "")


def test_the_elevated_window_writes_no_file_and_takes_no_module_from_the_account() -> None:
    helper = (ROOT / ".github" / "vault_hand.ps1").read_text(encoding="ascii")
    for writing in ("AppendAllText", "Set-Content", "Out-File", "Remove-Item", " /s "):
        assert writing not in helper
    assert helper.index("$env:PSModulePath") < helper.index("Import-Module")


def test_the_disk_is_proven_to_be_the_practice_disk_before_it_is_encrypted() -> None:
    helper = (ROOT / ".github" / "vault_hand.ps1").read_text(encoding="ascii")
    before = helper[: helper.index("Enable-BitLocker")]
    looks = (
        "Get-DiskImage -ImagePath $image | Get-Disk",
        "$partition.DiskNumber -ne $disk.Number",
        "$disk.Size -ne 256MB",
        '-cne "HANDTEST"',
    )
    for look in looks:
        assert look in before
    assert helper.count("Enable-BitLocker") == 1


@pytest.mark.skipif(sys.platform != "win32", reason="a Windows pipe")
def test_the_pipe_gives_what_a_client_writes() -> None:
    pipe = vh.Pipe()
    with open(rf"\\.\pipe\{pipe.name}", "wb", buffering=0) as client:
        client.write(b"letter=V\nready=1\nhalf")
    pipe.reader.join(timeout=10)
    assert pipe.facts() == {"letter": "V", "ready": "1"}
