"""`vault marker`, the internal commands of a vault and doctor's `vaults_closed`
(docs/formats.md, section 13). Nothing here opens a vault."""

from __future__ import annotations

import dataclasses
from pathlib import Path

import pytest
from test_vault_settings import parsed

from agent_airlock import cli, owner, vault, vault_inside
from agent_airlock.config import Vault

FOUND = Vault("rehearsal", r"D:\vaults\rehearsal.vhdx", "0" * 32, "data", True)


def settings(monkeypatch: pytest.MonkeyPatch, *vaults: Vault) -> None:
    state = owner.OwnerState("ok", settings=dataclasses.replace(parsed(), vaults=vaults))
    monkeypatch.setattr(owner, "state", lambda: state)


def test_the_marker_is_written_once_and_never_over_a_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    settings(monkeypatch, FOUND)
    place = tmp_path / vault.MARKER_NAME
    assert cli.main(["vault", "marker", "rehearsal", str(tmp_path)]) == 0
    assert place.read_bytes() == vault.marker("rehearsal", "0" * 32, True)
    assert "invented data" in capsys.readouterr().out
    place.write_bytes(b"another\n")
    assert cli.main(["vault", "marker", "rehearsal", str(tmp_path)]) == 1
    assert place.read_bytes() == b"another\n"


@pytest.mark.parametrize(("label", "folder", "code"), [("other", ".", 1), ("rehearsal", "no", 2)])
def test_no_marker_for_an_unknown_vault_or_a_missing_folder(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, label: str, folder: str, code: int
) -> None:
    settings(monkeypatch, FOUND)
    assert cli.main(["vault", "marker", label, str(tmp_path / folder)]) == code
    assert list(tmp_path.iterdir()) == []


@pytest.mark.parametrize("launcher", [True, False])
def test_the_command_line_has_no_command_that_opens_a_vault(launcher: bool) -> None:
    parser = cli.build_parser(launcher=launcher)
    for argv in (["vault", "try", "rehearsal"], ["vault", "close", "rehearsal"]):
        with pytest.raises(SystemExit):
            parser.parse_args(argv)
    if launcher:  # the Windows side: the commands of the runner instance are not there
        with pytest.raises(SystemExit):
            parser.parse_args(["vault-hold", "rehearsal"])


@pytest.mark.parametrize(
    ("command", "function"), [("vault-hold", "hold"), ("vault-try-inside", "try_inside")]
)
def test_the_internal_commands_reach_the_parts_in_the_instance(
    monkeypatch: pytest.MonkeyPatch, command: str, function: str
) -> None:
    asked: list[str] = []
    monkeypatch.setattr(vault_inside, function, lambda label: asked.append(label) or 7)
    assert cli.main([command, "rehearsal"]) == 7 and asked == ["rehearsal"]


@pytest.mark.parametrize(
    ("errors", "status"),
    [((), "ok"), ((0, 0), "ok"), ((32,), "wrong"), ((5,), "not_run"), ((33, 5), "wrong")],
)
def test_doctor_says_whether_every_vaults_disk_file_is_free(
    errors: tuple[int, ...], status: str
) -> None:
    files = [Vault(f"v{i}", f"D:\\{i}.vhdx", str(i) * 32, "", False) for i in range(len(errors))]
    answers = dict(zip((v.file for v in files), errors, strict=True))
    found, notes = cli.vault_states(files, ask=answers.__getitem__)
    assert found == status and len(notes) == sum(bool(e) for e in errors)
    assert not any(".vhdx" in note for note in notes)
