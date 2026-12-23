"""The stand-in data of a preview: what is packed, sent and written. Invented data only."""

from __future__ import annotations

import os
import re
import stat
import sys
from collections.abc import Callable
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


def link(place: Path, target: Path) -> None:
    """A link to a folder: a junction on Windows, which any account may make."""
    if sys.platform == "win32":
        import _winapi

        _winapi.CreateJunction(str(target), str(place))
    else:
        place.symlink_to(target, target_is_directory=True)


def unlink(place: Path) -> None:
    os.rmdir(place) if sys.platform == "win32" else place.unlink()


def test_a_link_is_refused(tmp_path: Path) -> None:
    top = folder(tmp_path, {"a": b"1"})
    (tmp_path / "outside").mkdir()
    link(top / "linked", tmp_path / "outside")
    try:
        with pytest.raises(StandinError, match=r"^link$"):
            standin.pack(top)
    finally:
        unlink(top / "linked")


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
    ("limit", "value", "refusal", "read"),
    [
        ("MAX_FILES", 1, "too_many_files", 1),
        ("MAX_ENTRIES", 2, "too_many_files", 1),
        ("MAX_FILE_BYTES", 3, "file_too_large", 0),
        ("MAX_BYTES", 7, "too_large", 1),
    ],
)
def test_a_file_that_would_break_a_limit_is_not_read(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, limit: str, value: int, refusal: str, read: int
) -> None:
    top = folder(tmp_path, {"a/x": b"1234", "a/y": b"5678"})
    reads: list[int] = []
    real = standin._read

    def counted(fd: int, info: os.stat_result) -> bytes:
        reads.append(info.st_size)
        return real(fd, info)

    monkeypatch.setattr(standin, "_read", counted)
    standin.pack(top)
    assert reads == [4, 4]
    reads.clear()
    monkeypatch.setattr(standin, limit, value)
    with pytest.raises(StandinError, match=refusal):
        standin.pack(top)
    assert len(reads) == read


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


# --- a folder that changes while it is packed ------------------------------------------------

SECRET = b"SECRET!!"  # as long as b"invented"
posix_only = pytest.mark.skipif(sys.platform == "win32", reason="needs POSIX")


def with_outside(tmp_path: Path) -> tuple[Path, Path]:
    top = folder(tmp_path, {"group/table.csv": b"invented"})
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "table.csv").write_bytes(SECRET)
    return top, outside


@pytest.mark.parametrize("back", [True, False])
def test_a_folder_swapped_for_a_link_as_it_is_listed_leaks_nothing(
    back: bool, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    top, outside = with_outside(tmp_path)
    group, aside = top / "group", tmp_path / "aside"
    listings: list[object] = []
    swapped: list[bool] = []
    scandir, close = os.scandir, os.close

    def swap_then_list(where: object) -> object:
        listings.append(where)
        if len(listings) == 2:  # the subfolder, after it was checked
            os.rename(group, aside)
            link(group, outside)
            swapped.append(True)
        return scandir(where)

    def close_then_swap_back(fd: int) -> None:
        close(fd)
        if back and swapped:
            swapped.pop()
            unlink(group)
            os.rename(aside, group)

    monkeypatch.setattr(os, "scandir", swap_then_list)
    monkeypatch.setattr(os, "close", close_then_swap_back)
    try:
        sent = standin.pack(top)
    except StandinError as err:
        assert str(err) == "changed"
    else:
        assert SECRET not in sent and b"invented" in sent
    finally:
        monkeypatch.undo()
        if swapped:
            unlink(group)
    assert len(listings) >= 2


def test_the_folder_itself_swapped_for_a_link_leaks_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    top, outside = with_outside(tmp_path)
    is_link = code.is_link
    swapped: list[bool] = []

    def check_then_swap(path: str | Path) -> bool:
        found = is_link(path)
        os.rename(top, tmp_path / "aside")
        link(top, outside)
        swapped.append(True)
        return found

    monkeypatch.setattr(code, "is_link", check_then_swap)
    try:
        with pytest.raises(StandinError, match=r"^(changed|unreadable)$"):
            standin.pack(top)
    finally:
        if swapped:
            unlink(top)


def before_the_file_is_opened(
    monkeypatch: pytest.MonkeyPatch, name: str, change: Callable[[], None]
) -> list[bool]:
    """Run `change` after `name` was checked and before it is opened."""
    hook = "_open_file" if sys.platform == "win32" else "_open_at"
    opened = getattr(standin, hook)
    done: list[bool] = []

    def change_then_open(place: str, *rest: object) -> int:
        if place.endswith(name) and not done:
            done.append(True)
            change()
        return int(opened(place, *rest))

    monkeypatch.setattr(standin, hook, change_then_open)
    return done


@pytest.mark.parametrize("how", ["hard_linked", "grown", "shrunk"])
def test_a_file_that_changes_after_its_check_is_refused(
    how: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    top, _ = with_outside(tmp_path)
    table = top / "group" / "table.csv"
    changes = {
        "hard_linked": lambda: os.link(table, tmp_path / "second"),
        "grown": lambda: table.write_bytes(b"invented and more"),
        "shrunk": lambda: table.write_bytes(b"inv"),
    }
    read = standin._read

    def change_then_read(fd: int, checked: os.stat_result) -> bytes:
        changes[how]()
        return read(fd, checked)

    monkeypatch.setattr(standin, "_read", change_then_read)
    with pytest.raises(StandinError, match=r"^changed$"):
        standin.pack(top)


@posix_only
def test_a_file_replaced_before_it_is_opened_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    top, outside = with_outside(tmp_path)
    table = top / "group" / "table.csv"
    done = before_the_file_is_opened(
        monkeypatch, "table.csv", lambda: os.replace(outside / "table.csv", table)
    )
    with pytest.raises(StandinError, match=r"^changed$"):
        standin.pack(top)
    assert done


@pytest.mark.skipif(sys.platform != "win32", reason="needs a junction and Windows handles")
def test_a_hard_link_there_only_for_the_open_brings_nothing_in(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The folder leads outside while the file is looked at; then the folder is back, the name
    is a hard link to the outside file while it is opened, and is removed right after."""
    top, outside = with_outside(tmp_path)
    group, aside = top / "group", tmp_path / "aside"
    table = group / "table.csv"
    listings: list[object] = []
    done: list[bool] = []
    scandir = os.scandir
    opened = getattr(standin, "_open_file")  # noqa: B009 (exists on Windows only)

    def swap_then_list(where: object) -> object:
        listings.append(where)
        if len(listings) == 2:
            os.rename(group, aside)
            link(group, outside)
        return scandir(where)

    def link_open_unlink(place: str, expected: str) -> int:
        unlink(group)
        os.rename(aside, group)
        table.unlink()
        os.link(outside / "table.csv", table)
        fd = int(opened(place, expected))
        table.unlink()
        done.append(True)
        return fd

    monkeypatch.setattr(os, "scandir", swap_then_list)
    monkeypatch.setattr(standin, "_open_file", link_open_unlink)
    with pytest.raises(StandinError, match=r"^changed$"):
        standin.pack(top)
    assert done


@posix_only
@pytest.mark.parametrize("how", ["link", "other_folder"])
def test_a_folder_swapped_before_it_is_opened_is_refused(
    how: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    top, outside = with_outside(tmp_path)

    def swap() -> None:
        os.rename(top / "group", tmp_path / "aside")
        if how == "link":
            link(top / "group", outside)
        else:
            os.rename(outside, top / "group")

    before_the_file_is_opened(monkeypatch, "group", swap)
    with pytest.raises(StandinError, match=r"^changed$"):
        standin.pack(top)


@posix_only
def test_what_is_no_file_or_folder_is_refused(tmp_path: Path) -> None:
    top = folder(tmp_path, {"a": b"1"})
    os.mkfifo(top / "pipe")
    with pytest.raises(StandinError, match="not_regular"):
        standin.pack(top)


def test_the_walk_refuses_a_long_path_itself(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(code, "MAX_PATH_CHARS", 8)
    monkeypatch.setattr(standin, "_paths_problem", lambda _: None)
    with pytest.raises(StandinError, match="name_not_allowed"):
        standin.pack(folder(tmp_path, {"abcd/efgh": b"1"}))


# --- crafted streams -------------------------------------------------------------------------

WHOLE = stream(("a", b"12\n"), ("b/c", b""), ("d", b"3 d\n"))


def test_a_stream_cut_at_any_length_gives_no_other_files() -> None:
    whole = standin.parse(WHOLE)
    for length in range(len(WHOLE)):
        try:
            found = standin.parse(WHOLE[:length])
        except StandinError:
            continue
        assert found == whole[: len(found)], length  # cut exactly between two files


@pytest.mark.parametrize(
    ("sent", "refusal"),
    [
        (WHOLE + b"x", "bad_stream"),
        (HEADER + b"11111111111 a\n", "bad_stream"),  # more than ten digits
        (HEADER + b"9999999999 a\n", "file_too_large"),
        (HEADER + b"2 a\n1", "bad_stream"),
        (HEADER + b"01 a\n1", "bad_stream"),
        (HEADER + b"-1 a\n", "bad_stream"),
        (HEADER + b"1 " + b"a" * 300 + b"\n1", "bad_stream"),  # the line, not only the path
        (HEADER + b"1 \xc3\xa9\n1", "bad_stream"),
        (stream(("a", b"1"), ("a", b"1")), "bad_stream"),
        (stream(("b", b"1"), ("a", b"1")), "bad_stream"),
        (stream(("A", b"1"), ("a", b"1")), "case_collision"),
        (stream(("A/x", b"1"), ("a/y", b"1")), "case_collision"),
        (stream(("a", b"1"), ("a/b", b"1")), "name_not_allowed"),
        *[
            (stream((name, b"1")), "name_not_allowed")
            for name in ("..", "a/../b", "/a", "a//b", "a/", "a\\b", "c:a", "con", "a.", "a ",
                         "", "a\x00b", "a\rb", ".git/config")
        ],
    ],
)  # fmt: skip
def test_a_crafted_stream_is_refused(sent: bytes, refusal: str) -> None:
    with pytest.raises(StandinError, match=f"^{refusal}$"):
        standin.parse(sent)


@pytest.mark.parametrize(
    ("limit", "value", "refusal"),
    [
        ("MAX_STREAM_BYTES", len(WHOLE) - 1, "too_large"),
        ("MAX_FILES", 2, "too_many_files"),
        ("MAX_ENTRIES", 3, "too_many_files"),
        ("MAX_BYTES", 6, "too_large"),
    ],
)
def test_the_limits_hold_for_a_stream(
    limit: str, value: int, refusal: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert len(standin.parse(WHOLE)) == 3
    monkeypatch.setattr(standin, limit, value)
    with pytest.raises(StandinError, match=f"^{refusal}$"):
        standin.parse(WHOLE)


def test_write_overwrites_nothing(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    mkdir = os.mkdir

    def mkdir_then_plant(path: Path, mode: int = 0o777) -> None:
        mkdir(path, mode)
        (path / "a").write_bytes(b"there before")

    monkeypatch.setattr(os, "mkdir", mkdir_then_plant)
    with pytest.raises(StandinError, match="write_failed"):
        standin.write(stream(("a", b"new")), tmp_path / "data")
    assert (tmp_path / "data" / "a").read_bytes() == b"there before"


@posix_only
def test_the_folders_written_are_read_only(tmp_path: Path) -> None:
    target = tmp_path / "data"
    standin.write(stream(("b/c/d", b"1")), target)
    for place in (target, target / "b", target / "b" / "c"):
        assert stat.S_IMODE(place.stat().st_mode) == 0o500, place
    writable(target)
