"""The stand-in data of a preview: what is packed, sent and written. Invented data only."""

from __future__ import annotations

import os
import re
import stat
from pathlib import Path

import pytest

from agent_airlock import code, standin
from agent_airlock.standin import HEADER, StandinError


def stream(*files: tuple[str, bytes]) -> bytes:
    """A stream in the exact form, in the order given."""
    return HEADER + b"".join(f"{len(d)} {p}\n".encode("latin-1") + d for p, d in files)


def folder(tmp_path: Path, files: dict[str, bytes]) -> Path:
    top = tmp_path / "standin"
    top.mkdir()
    for path, data in files.items():
        place = top / path
        place.parent.mkdir(parents=True, exist_ok=True)
        place.write_bytes(data)
    return top


def writable(top: Path) -> None:
    """So that pytest can remove what `write` made read-only."""
    for current, _, files in os.walk(top):
        os.chmod(current, 0o700)
        for name in files:
            os.chmod(os.path.join(current, name), 0o600)


def test_the_files_arrive_as_they_were_read_only(tmp_path: Path) -> None:
    files = {"b.csv": b"x;y\r\n1;2\n", "a/c.bin": bytes(range(256)), "a/empty": b""}
    sent = standin.pack(folder(tmp_path, files))
    target = tmp_path / "data"
    standin.write(sent, target)
    found = {p.relative_to(target).as_posix(): p for p in target.rglob("*") if p.is_file()}
    assert {path: place.read_bytes() for path, place in found.items()} == files
    assert not found["b.csv"].stat().st_mode & stat.S_IWUSR
    writable(target)


def test_the_hash_covers_names_and_bytes() -> None:
    one = standin.digest(stream(("a", b"1")))
    assert one != standin.digest(stream(("b", b"1")))
    assert one != standin.digest(stream(("a", b"2")))


def test_a_link_is_refused(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    top = folder(tmp_path, {"a": b"1", "secret": b"2"})
    real = code.is_link
    monkeypatch.setattr(code, "is_link", lambda p: str(p).endswith("secret") or real(p))
    with pytest.raises(StandinError, match=r"^link$"):
        standin.pack(top)


def test_a_folder_that_is_a_link_is_refused(tmp_path: Path) -> None:
    top = folder(tmp_path, {"a": b"1"})
    other = tmp_path / "linked"
    try:
        other.symlink_to(top, target_is_directory=True)
    except OSError:
        pytest.skip("this account may not make a symbolic link")
    with pytest.raises(StandinError, match="not_a_folder"):
        standin.pack(other)
    (top / "inner").symlink_to(top / "a")
    with pytest.raises(StandinError, match=r"^link$"):
        standin.pack(top)


def test_a_file_with_another_hard_link_is_refused(tmp_path: Path) -> None:
    (tmp_path / "elsewhere").write_bytes(b"not for this folder")
    top = folder(tmp_path, {"a": b"1"})
    os.link(tmp_path / "elsewhere", top / "b")
    with pytest.raises(StandinError, match="hard_link"):
        standin.pack(top)


@pytest.mark.parametrize("name", [".git", "git~1"])
def test_a_name_that_is_not_plain_is_refused(tmp_path: Path, name: str) -> None:
    with pytest.raises(StandinError, match="name_not_allowed"):
        standin.pack(folder(tmp_path, {f"{name}/a": b"1"}))


def test_an_empty_folder_and_no_folder_are_refused(tmp_path: Path) -> None:
    with pytest.raises(StandinError, match="empty"):
        standin.pack(folder(tmp_path, {}))
    with pytest.raises(StandinError, match="not_a_folder"):
        standin.pack(tmp_path / "missing")


@pytest.mark.parametrize(
    ("limit", "value", "refusal"),
    [
        ("MAX_FILES", 1, "too_many_files"),
        ("MAX_ENTRIES", 2, "too_many_files"),
        ("MAX_FILE_BYTES", 3, "file_too_large"),
        ("MAX_BYTES", 7, "too_large"),
    ],
)
def test_limits_are_refused_before_a_file_is_read(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, limit: str, value: int, refusal: str
) -> None:
    top = folder(tmp_path, {"a/x": b"1234", "a/y": b"5678"})
    sent = standin.pack(top)

    def never(*_args: object) -> bytes:
        raise AssertionError("a file was read")

    monkeypatch.setattr(standin, limit, value)
    monkeypatch.setattr(standin, "read_limited", never)
    with pytest.raises(StandinError, match=refusal):
        standin.pack(top)
    # The receiver does not rely on the sender's check.
    with pytest.raises(StandinError, match=refusal):
        standin.parse(sent)


@pytest.mark.parametrize(
    ("sent", "refusal"),
    [
        (b"something else\n", "bad_stream"),
        (HEADER, "empty"),
        (stream(("b", b"1"), ("a", b"2")), "bad_stream"),
        (stream(("a", b"1"), ("a", b"2")), "bad_stream"),
        (HEADER + b"01 a\nx", "bad_stream"),
        (HEADER + b"-1 a\n", "bad_stream"),
        (HEADER + b"2 a\nx", "bad_stream"),
        (HEADER + b"1 a\nxy", "bad_stream"),
        (HEADER + b"1\nx", "bad_stream"),
        (stream(("../a", b"1")), "name_not_allowed"),
        (stream(("/a", b"1")), "name_not_allowed"),
        (stream(("a\\b", b"1")), "name_not_allowed"),
        (stream(("a/", b"1")), "name_not_allowed"),
        (stream(("nul", b"1")), "name_not_allowed"),
        (stream(("x" * 201, b"1")), "name_not_allowed"),
        (stream(("A", b"1"), ("a", b"2")), "case_collision"),
        (stream(("D/x", b"1"), ("d/y", b"2")), "case_collision"),
        (stream(("a", b"1"), ("a/b", b"2")), "name_not_allowed"),
    ],
)
def test_a_stream_in_another_form_writes_nothing(tmp_path: Path, sent: bytes, refusal: str) -> None:
    target = tmp_path / "data"
    with pytest.raises(StandinError, match=refusal):
        standin.write(sent, target)
    assert not target.exists()


def test_the_data_folder_is_new(tmp_path: Path) -> None:
    target = tmp_path / "data"
    target.mkdir()
    with pytest.raises(StandinError, match="write_failed"):
        standin.write(stream(("a", b"1")), target)
    assert list(target.iterdir()) == []


def test_every_refusal_has_a_text() -> None:
    source = Path(standin.__file__).read_text(encoding="utf-8")
    used = set(re.findall(r'(?:StandinError\(|return )"([a-z_]+)"', source))
    assert used <= set(standin.REASONS)


@pytest.mark.parametrize("how", ["replaced", "hard_linked", "folder_replaced"])
def test_what_changes_after_the_walk_is_refused(
    how: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    folder, other = tmp_path / "standin", tmp_path / "other"
    (folder / "group").mkdir(parents=True)
    (folder / "group" / "table.csv").write_bytes(b"invented")
    other.mkdir()
    (other / "table.csv").write_bytes(b"not this")  # the same size
    walk = standin._walk

    def then_change(top: Path) -> object:
        walked = walk(top)
        table = folder / "group" / "table.csv"
        if how == "replaced":
            os.replace(other / "table.csv", table)
        elif how == "hard_linked":
            os.link(table, tmp_path / "second")
        else:
            os.rename(folder / "group", tmp_path / "moved")
            os.rename(other, folder / "group")
        return walked

    monkeypatch.setattr(standin, "_walk", then_change)
    with pytest.raises(StandinError, match="changed"):
        standin.pack(folder)
