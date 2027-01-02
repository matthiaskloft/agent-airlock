"""The vault tables of the owner's settings, and what holds a change of them back."""

from __future__ import annotations

from dataclasses import replace
from pathlib import Path

import pytest

from agent_airlock import owner
from agent_airlock.config import (
    ConfigError,
    Vault,
    parse_config,
    parse_owner,
    vault_file_allowed,
)
from agent_airlock.hosts import windows_disk
from agent_airlock.hosts.settings import _vault_refusal

TEMPLATE = (Path(__file__).parents[1] / "templates" / "owner.toml").read_text(encoding="utf-8")
ID = "0123456789abcdef0123456789abcdef"
OTHER = "f" * 32


def table(label: str = "rehearsal", **changed: str) -> str:
    values = {
        "file": r"'D:\vaults\rehearsal.vhdx'",
        "id": f'"{ID}"',
        "folder": '"data"',
        "simulated": "true",
    } | changed
    return f"\n[vault.{label}]\n" + "".join(f"{k} = {v}\n" for k, v in values.items() if v)


def parsed(*tables: str):
    return parse_owner(TEMPLATE + "".join(tables))


def test_a_file_without_vaults_stays_valid() -> None:
    assert parse_owner(TEMPLATE).vaults == ()


def test_vaults_are_read_in_the_order_of_their_labels() -> None:
    second = table("b", file=r"'E:\x y\ü.VHDX'", id=f'"{OTHER}"', folder='""', simulated="false")
    settings = parsed(table("b2"), second)
    assert [v.label for v in settings.vaults] == ["b", "b2"]
    assert settings.vault("b") == Vault("b", r"E:\x y\ü.VHDX", OTHER, "", False)
    assert settings.vault("c") is None


@pytest.mark.parametrize(
    "path",
    [
        r"vaults\a.vhdx",
        r"\\server\share\a.vhdx",
        r"D:a.vhdx",
        r"D:\a.vhd",
        r"D:\..\a.vhdx",
        r"D:\.\a.vhdx",
        "D:\\a\n.vhdx",
        r"D:\a:b.vhdx",
        r"D:\a|b.vhdx",
        "D:/vaults/a.vhdx",
        "D:\\" + "a" * 240 + ".vhdx",
    ],
)
def test_a_path_that_is_not_allowed_is_refused(path: str) -> None:
    assert not vault_file_allowed(path)


@pytest.mark.parametrize(
    "changed",
    [
        {"file": '"relative.vhdx"'},
        {"file": "3"},
        {"id": '"ABC"'},
        {"id": f'"{ID[:-1]}"'},
        {"folder": '"../x"'},
        {"folder": '"/data"'},
        {"folder": "1"},
        {"simulated": '"yes"'},
        {"simulated": ""},  # a key left out
        {"extra": "1"},
    ],
)
def test_every_refused_value(changed: dict[str, str]) -> None:
    with pytest.raises(ConfigError) as refused:
        parsed(table(**changed))
    assert "relative" not in str(refused.value)  # no value in a message


def test_labels_ids_files_and_number_of_vaults() -> None:
    with pytest.raises(ConfigError, match="label"):
        parsed(table("Upper"))
    with pytest.raises(ConfigError, match="same id"):
        parsed(table("a", file=r"'D:\a.vhdx'"), table("b", file=r"'D:\b.vhdx'"))
    with pytest.raises(ConfigError, match="same file"):
        parsed(table("a", file=r"'D:\A.vhdx'"), table("b", file=r"'D:\a.vhdx'", id=f'"{OTHER}"'))
    many = [table(f"v{n}", file=rf"'D:\{n}.vhdx'", id=f'"{n:032x}"') for n in range(33)]
    with pytest.raises(ConfigError, match="too many"):
        parsed(*many)


def test_the_change_of_settings_shows_each_value_of_a_vault() -> None:
    old, new = parsed(), parsed(table())
    changes = owner.changed(old, new)
    assert ("vault.rehearsal.id", "none", ID) in changes
    assert ("vault.rehearsal.id", ID, "none") in owner.changed(new, old)
    assert not any(owner.tied(name) for name, _, _ in changes)


def test_a_label_keeps_its_id_and_whether_it_is_invented() -> None:
    old = parsed(table())
    for new in (parsed(table(id=f'"{OTHER}"')), parsed(table(simulated="false"))):
        refusal = _vault_refusal(old, None, new, lambda _file: 0)
        assert refusal is not None and refusal.startswith("vault_identity")
        assert _vault_refusal(None, old, new, lambda _file: 0) == refusal
    moved = parsed(table(file=r"'E:\moved.vhdx'"))
    assert _vault_refusal(old, old, moved, lambda _file: 0) is None


def test_nothing_changes_while_a_vaults_disk_file_is_attached() -> None:
    old = parsed(table())
    without = replace(old, vaults=())
    refusal = _vault_refusal(old, None, without, lambda _file: 32)
    assert refusal is not None and refusal.startswith("vault_attached")
    assert _vault_refusal(without, None, old, lambda _file: 32) is None  # a new one


def test_attached_unless_the_file_opens_alone() -> None:
    def answers(*codes: int):
        left = list(codes)
        return lambda _path: left.pop(0) if len(left) > 1 else left[0]

    def quiet(_seconds: float) -> None:
        return None

    assert windows_disk.open_error("x", answers(0), quiet) == 0
    assert windows_disk.open_error("x", answers(2), quiet) == 0
    assert windows_disk.open_error("x", answers(32, 32, 0), quiet) == 0  # a scanner lets go
    assert windows_disk.open_error("x", answers(32), quiet) == 32
    assert windows_disk.open_error("x", answers(5), quiet) == 5


def test_the_owner_adds_agent_programs_and_they_are_shown() -> None:
    one = parsed('[agents]\nprograms = ["myagent.exe", "My Tool"]')
    assert one.agents == ("myagent.exe", "My Tool")
    assert ("agents.programs", "myagent.exe, My Tool") in owner.values(one)
    assert parsed().agents == ()
    assert "agents.programs" not in dict(owner.values(parsed()))


@pytest.mark.parametrize(
    "value",
    ['["a/b.exe"]', '[""]', '[" x"]', '["x", "x"]', '"x.exe"', str([f"p{i}" for i in range(65)])],
)
def test_an_agent_list_that_is_not_allowed_is_refused(value: str) -> None:
    with pytest.raises(ConfigError):
        parsed(f"[agents]\nprograms = {value}")


def test_a_projects_file_cannot_name_agent_programs() -> None:
    with pytest.raises(ConfigError, match=r"\[agents\]"):
        parse_config("[agents]\nprograms = []\n", parsed())


def test_a_file_that_cannot_be_opened_for_another_reason_keeps_no_vault_in_the_settings() -> None:
    old = parsed(table())
    without = replace(old, vaults=())
    assert _vault_refusal(old, None, without, lambda _file: 5) is None
    refusal = _vault_refusal(old, None, old, lambda _file: 5)
    assert refusal is not None and refusal.startswith("vault_file_unreadable")
    assert "Windows error 5" in refusal
    in_use = _vault_refusal(old, None, without, lambda _file: 32)
    assert in_use is not None and "airlock vault" not in in_use


def test_a_projects_file_cannot_name_a_vault() -> None:
    with pytest.raises(ConfigError, match=r"\[vault\]"):
        parse_config(table(), parsed())
