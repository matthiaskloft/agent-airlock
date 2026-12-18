import hashlib
import os
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest

from agent_airlock import ledger
from agent_airlock.ledger import LedgerError, append, file_sha256, head, verify

COMMIT = "0123456789abcdef0123456789abcdef01234567"
HASH = "ab" * 32
IMAGE = "sha256:" + "cd" * 32
T0 = datetime(2030, 1, 2, 3, 4, 5, tzinfo=UTC)

GOOD: dict[str, Any] = {
    "direction": "in",
    "purpose": "code",
    "file": "a.txt",
    "size": 3,
    "sha256": HASH,
    "commit": COMMIT,
    "image": IMAGE,
    "decision": "approved",
    "by": "tester",
}


def add(path: Path, n: int = 0, **changes: Any) -> Any:
    fields = {**GOOD, **changes}
    return append(path, now=T0 + timedelta(seconds=n), **fields)


def three(path: Path) -> list[bytes]:
    for n in range(3):
        add(path, n, file=f"f{n}.txt")
    return path.read_bytes().split(b"\n")[:-1]


def write_lines(path: Path, lines: list[bytes]) -> None:
    path.write_bytes(b"".join(line + b"\n" for line in lines))


def test_append_and_verify(tmp_path: Path) -> None:
    p = tmp_path / "l.jsonl"
    three(p)
    entries = verify(p)
    assert [e.seq for e in entries] == [1, 2, 3]
    assert entries[0].prev == "0" * 64
    assert entries[0].time == "2030-01-02T03:04:05Z"
    assert entries[1].prev == hashlib.sha256(p.read_bytes().split(b"\n")[0] + b"\n").hexdigest()
    assert head(p) == hashlib.sha256(p.read_bytes().split(b"\n")[2] + b"\n").hexdigest()


def test_lf_only_and_canonical(tmp_path: Path) -> None:
    p = tmp_path / "l.jsonl"
    three(p)
    data = p.read_bytes()
    assert b"\r" not in data
    assert data.endswith(b"\n")
    assert data.split(b"\n")[0].startswith(b'{"by":"tester","commit":')


def test_time_converted_to_utc(tmp_path: Path) -> None:
    p = tmp_path / "l.jsonl"
    zone = timezone(timedelta(hours=2))
    e = append(p, now=datetime(2030, 1, 1, 12, 0, 0, tzinfo=zone), **GOOD)
    assert e.time == "2030-01-01T10:00:00Z"


def test_naive_now_refused(tmp_path: Path) -> None:
    with pytest.raises(LedgerError):
        append(tmp_path / "l", now=datetime(2030, 1, 1), **GOOD)


def test_default_now(tmp_path: Path) -> None:
    e = append(tmp_path / "l", **GOOD)
    assert e.time.endswith("Z")


def test_changed_byte_in_middle_line(tmp_path: Path) -> None:
    p = tmp_path / "l.jsonl"
    lines = three(p)
    lines[1] = lines[1].replace(b"f1.txt", b"f9.txt")
    write_lines(p, lines)
    with pytest.raises(LedgerError, match="line 3"):
        verify(p)


def test_changed_last_line_content_still_valid_json(tmp_path: Path) -> None:
    p = tmp_path / "l.jsonl"
    lines = three(p)
    lines[2] = lines[2].replace(b'"size":3', b'"size":4')
    write_lines(p, lines)
    assert verify(p)[2].size == 4  # not detectable by the chain; head() exists for this
    # but head changes
    assert head(p) != hashlib.sha256(three_head_original(lines)).hexdigest()


def three_head_original(lines: list[bytes]) -> bytes:
    return (lines[2].replace(b'"size":4', b'"size":3')) + b"\n"


def test_delete_middle_line(tmp_path: Path) -> None:
    p = tmp_path / "l.jsonl"
    lines = three(p)
    write_lines(p, [lines[0], lines[2]])
    with pytest.raises(LedgerError, match="line 2"):
        verify(p)


def test_swap_lines(tmp_path: Path) -> None:
    p = tmp_path / "l.jsonl"
    lines = three(p)
    write_lines(p, [lines[0], lines[2], lines[1]])
    with pytest.raises(LedgerError, match="line 2"):
        verify(p)


def test_insert_line(tmp_path: Path) -> None:
    p = tmp_path / "l.jsonl"
    lines = three(p)
    write_lines(p, [lines[0], lines[0], lines[1], lines[2]])
    with pytest.raises(LedgerError, match="line 2"):
        verify(p)


def test_reordered_keys(tmp_path: Path) -> None:
    p = tmp_path / "l.jsonl"
    add(p)
    line = p.read_bytes()[:-1]
    # swap first two keys: "by" and "commit"
    start = line.index(b'"by":"tester",') + len(b'"by":"tester",')
    end = line.index(b',"direction"')
    commit_part = line[start:end]
    reordered = b"{" + commit_part + b',"by":"tester"' + line[end:]
    p.write_bytes(reordered + b"\n")
    with pytest.raises(LedgerError, match="not_canonical"):
        verify(p)


def test_extra_spaces(tmp_path: Path) -> None:
    p = tmp_path / "l.jsonl"
    add(p)
    p.write_bytes(p.read_bytes().replace(b",", b", ", 1))
    with pytest.raises(LedgerError, match="not_canonical"):
        verify(p)


def test_extra_field(tmp_path: Path) -> None:
    p = tmp_path / "l.jsonl"
    add(p)
    p.write_bytes(p.read_bytes().replace(b"{", b'{"zz":1,', 1))
    with pytest.raises(LedgerError, match="bad_keys"):
        verify(p)


def test_missing_field(tmp_path: Path) -> None:
    p = tmp_path / "l.jsonl"
    add(p)
    p.write_bytes(p.read_bytes().replace(b'"by":"tester",', b"", 1))
    with pytest.raises(LedgerError, match="bad_keys"):
        verify(p)


def test_crlf_refused(tmp_path: Path) -> None:
    p = tmp_path / "l.jsonl"
    three(p)
    p.write_bytes(p.read_bytes().replace(b"\n", b"\r\n"))
    with pytest.raises(LedgerError):
        verify(p)


def test_blank_line_and_no_final_newline(tmp_path: Path) -> None:
    p = tmp_path / "l.jsonl"
    add(p)
    good = p.read_bytes()
    p.write_bytes(good + b"\n")
    with pytest.raises(LedgerError, match="line 2"):
        verify(p)
    p.write_bytes(good[:-1])
    with pytest.raises(LedgerError, match="torn_last_line"):
        verify(p)


def test_non_ascii_refused(tmp_path: Path) -> None:
    p = tmp_path / "l.jsonl"
    add(p)
    p.write_bytes(p.read_bytes().replace(b"tester", "täster".encode()))
    with pytest.raises(LedgerError, match="not_ascii"):
        verify(p)


def test_duplicate_key_in_line(tmp_path: Path) -> None:
    p = tmp_path / "l.jsonl"
    add(p)
    p.write_bytes(p.read_bytes().replace(b"{", b'{"by":"x",', 1))
    with pytest.raises(LedgerError, match="bad_json"):
        verify(p)


def test_append_to_broken_ledger_fails(tmp_path: Path) -> None:
    p = tmp_path / "l.jsonl"
    lines = three(p)
    write_lines(p, [lines[0], lines[2]])
    before = p.read_bytes()
    with pytest.raises(LedgerError):
        add(p)
    assert p.read_bytes() == before


def test_head_absent_empty_filled(tmp_path: Path) -> None:
    p = tmp_path / "l.jsonl"
    assert head(p) == "0" * 64
    assert verify(p) == ()
    p.write_bytes(b"")
    assert head(p) == "0" * 64
    three(p)
    assert head(p) != "0" * 64


def test_head_of_broken_ledger_refused(tmp_path: Path) -> None:
    p = tmp_path / "l.jsonl"
    p.write_bytes(b"garbage\n")
    with pytest.raises(LedgerError):
        head(p)


def test_truncation_verifies_but_changes_head(tmp_path: Path) -> None:
    p = tmp_path / "l.jsonl"
    lines = three(p)
    full_head = head(p)
    write_lines(p, lines[:2])
    assert len(verify(p)) == 2
    assert head(p) != full_head


def test_directory_is_not_a_ledger(tmp_path: Path) -> None:
    with pytest.raises(LedgerError):
        verify(tmp_path)


# Field validation ----------------------------------------------------------------------------

BAD: list[tuple[str, Any]] = [
    ("direction", "sideways"),
    ("direction", ""),
    ("purpose", "other"),
    ("purpose", "Code"),
    ("file", "a/b.txt"),
    ("file", ".hidden"),
    ("file", "a" * 129),
    ("file", "a b"),
    ("file", "a.txt\n"),
    ("size", -1),
    ("size", True),
    ("size", 1.5),
    ("size", "3"),
    ("size", 2**53 + 1),
    ("sha256", "AB" * 32),
    ("sha256", "ab" * 31),
    ("sha256", HASH + "\n"),
    ("sha256", ""),  # file set but no hash
    ("commit", COMMIT.upper()),
    ("commit", COMMIT[:39]),
    ("commit", COMMIT + "\n"),
    ("image", "sha256:" + "cd" * 31),
    ("image", "image:latest"),
    ("image", HASH),
    ("decision", "maybe"),
    ("by", ""),
    ("by", "Tester"),
    ("by", "-a"),
    ("by", "a" * 41),
    ("by", "a\n"),
]


@pytest.mark.parametrize(("name", "value"), BAD)
def test_append_validates_each_field(tmp_path: Path, name: str, value: Any) -> None:
    p = tmp_path / "l.jsonl"
    with pytest.raises(LedgerError):
        add(p, **{name: value})
    assert not p.exists()


def test_hash_without_file_refused(tmp_path: Path) -> None:
    with pytest.raises(LedgerError):
        add(tmp_path / "l", file="")


def test_empty_optional_fields_allowed(tmp_path: Path) -> None:
    p = tmp_path / "l.jsonl"
    add(p, file="", sha256="", size=0, commit="", image="", direction="internal", purpose="form")
    assert verify(p)[0].file == ""


def test_boundary_values_allowed(tmp_path: Path) -> None:
    p = tmp_path / "l.jsonl"
    add(p, file="a" * 128, by="a" * 40, size=0)
    assert len(verify(p)) == 1


def _tamper(p: Path, old: bytes, new: bytes) -> None:
    data = p.read_bytes()
    assert old in data
    p.write_bytes(data.replace(old, new, 1))


@pytest.mark.parametrize(
    ("old", "new"),
    [
        (b'"direction":"in"', b'"direction":"up"'),
        (b'"purpose":"code"', b'"purpose":"x"'),
        (b'"time":"2030-01-02T03:04:05Z"', b'"time":"2030-01-02 03:04:05Z"'),
        (b'"time":"2030-01-02T03:04:05Z"', b'"time":"2030-13-02T03:04:05Z"'),
        (b'"size":3', b'"size":-3'),
        (b'"size":3', b'"size":true'),
        (b'"size":3', b'"size":3.0'),
        (b'"seq":1', b'"seq":true'),
        (b'"seq":1', b'"seq":2'),
        (b'"decision":"approved"', b'"decision":"maybe"'),
        (b'"by":"tester"', b'"by":"TESTER"'),
        (b'"prev":"' + b"0" * 64 + b'"', b'"prev":"' + b"1" * 64 + b'"'),
        (b'"prev":"' + b"0" * 64 + b'"', b'"prev":"' + b"0" * 63 + b'"'),
    ],
)
def test_verify_validates_each_field(tmp_path: Path, old: bytes, new: bytes) -> None:
    p = tmp_path / "l.jsonl"
    add(p)
    _tamper(p, old, new)
    with pytest.raises(LedgerError, match="line 1"):
        verify(p)


def test_error_never_echoes_content(tmp_path: Path) -> None:
    p = tmp_path / "l.jsonl"
    add(p)
    _tamper(p, b'"by":"tester"', b'"by":"zq7secret!"')
    with pytest.raises(LedgerError) as info:
        verify(p)
    assert "zq7secret" not in str(info.value)


def test_file_sha256(tmp_path: Path) -> None:
    f = tmp_path / "x.bin"
    f.write_bytes(b"abc")
    assert file_sha256(f) == (3, hashlib.sha256(b"abc").hexdigest())
    with pytest.raises(LedgerError):
        file_sha256(tmp_path / "absent")


def test_size_upper_limit(tmp_path: Path) -> None:
    assert add(tmp_path / "l.jsonl", size=2**53).size == 2**53


@pytest.mark.parametrize(
    "changes",
    [
        {"direction": ["in"]},
        {"purpose": {"code": 1}},
        {"file": None},
        {"size": None},
        {"sha256": 5},
        {"by": object()},
        {"now": "2030-01-02T03:04:05Z"},
        {"now": 0},
        {"now": datetime(1, 1, 1, tzinfo=timezone(timedelta(hours=5)))},
        {"now": datetime(2030, 1, 2)},
    ],
)
def test_append_raises_only_ledger_error(tmp_path: Path, changes: dict[str, Any]) -> None:
    fields: dict[str, Any] = {**GOOD, "now": T0, **changes}
    with pytest.raises(LedgerError):
        append(tmp_path / "l.jsonl", **fields)


@pytest.mark.parametrize("path", ["l.jsonl", None, 3, b"l.jsonl"])
def test_append_bad_path_type(path: Any) -> None:
    with pytest.raises(LedgerError):
        append(path, now=T0, **GOOD)


def test_append_path_with_null_byte(tmp_path: Path) -> None:
    with pytest.raises(LedgerError):
        append(tmp_path / "a\x00b", now=T0, **GOOD)


def test_approved_export_without_hash_refused(tmp_path: Path) -> None:
    p = tmp_path / "l.jsonl"
    with pytest.raises(LedgerError, match="export_without_hash"):
        add(p, purpose="export", file="", sha256="", size=0)
    # A refused export may have no file; an approved one with a hash passes.
    add(p, 0, purpose="export", decision="refused", file="", sha256="", size=0)
    add(p, 1, purpose="export", file="export.tsv")
    assert len(verify(p)) == 2


def test_verify_refuses_approved_export_without_hash(tmp_path: Path) -> None:
    p = tmp_path / "l.jsonl"
    add(p, purpose="export", decision="refused", file="", sha256="", size=0)
    data = p.read_bytes().replace(b'"decision":"refused"', b'"decision":"approved"')
    p.write_bytes(data)
    with pytest.raises(LedgerError, match="line 1: export_without_hash"):
        verify(p)


def test_append_refuses_time_before_last_line(tmp_path: Path) -> None:
    p = tmp_path / "l.jsonl"
    add(p, 10)
    add(p, 10)  # the same second is allowed
    with pytest.raises(LedgerError, match="time_order"):
        add(p, 9)
    assert len(verify(p)) == 2


def test_verify_refuses_time_before_previous_line(tmp_path: Path) -> None:
    p = tmp_path / "l.jsonl"
    add(p, 0)
    first = p.read_bytes()
    add(p, 0)
    second = p.read_bytes()[len(first) :]
    later = first.replace(b"03:04:05Z", b"03:04:06Z")
    # Rebuild a chain whose second line is earlier than the first, with valid hashes.
    earlier = second.replace(
        hashlib.sha256(first).hexdigest().encode(), hashlib.sha256(later).hexdigest().encode()
    )
    p.write_bytes(later + earlier)
    with pytest.raises(LedgerError, match="line 2: time_order"):
        verify(p)


@pytest.mark.skipif(not hasattr(__import__("os"), "symlink"), reason="no symlinks")
def test_symlinked_ledger_is_not_read(tmp_path: Path) -> None:
    target = tmp_path / "real.jsonl"
    add(target)
    link = tmp_path / "l.jsonl"
    try:
        link.symlink_to(target)
    except OSError:
        pytest.skip("this platform cannot create a symlink here")
    with pytest.raises(LedgerError, match="not_regular"):
        verify(link)


def test_append_refuses_to_grow_past_the_read_limit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from agent_airlock import ledger

    p = tmp_path / "l.jsonl"
    add(p)
    size = len(p.read_bytes())
    monkeypatch.setattr(ledger, "MAX_LEDGER_BYTES", 2 * size - 1)
    with pytest.raises(LedgerError, match="would_exceed_limit"):
        add(p, 1)
    assert len(p.read_bytes()) == size
    assert len(verify(p)) == 1
    monkeypatch.setattr(ledger, "MAX_LEDGER_BYTES", 2 * size)
    add(p, 1)
    assert len(verify(p)) == 2


def test_a_flood_of_line_feeds_is_refused_at_the_first_line(tmp_path: Path) -> None:
    p = tmp_path / "l.jsonl"
    p.write_bytes(b"\n" * 4_000_000)
    with pytest.raises(LedgerError, match=r"^line 1: bad_json$"):
        verify(p)
    with pytest.raises(LedgerError, match=r"^line 1: bad_json$"):
        head(p)


def test_a_line_only_partly_written_is_reported(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    p = tmp_path / "l.jsonl"
    add(p, 0)
    real_write = os.write
    monkeypatch.setattr(ledger.os, "write", lambda fd, data: real_write(fd, data[:10]))
    with pytest.raises(LedgerError, match=r"^torn_write$"):
        add(p, 1)
    monkeypatch.undo()
    with pytest.raises(LedgerError, match=r"^line 2: torn_last_line$"):
        verify(p)


def test_a_line_written_but_not_synced_is_reported_and_counts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    p = tmp_path / "l.jsonl"

    def fail(_fd: int) -> None:
        raise OSError("no sync")

    monkeypatch.setattr(ledger.os, "fsync", fail)
    with pytest.raises(LedgerError, match=r"^written_not_synced$"):
        add(p, 0)
    monkeypatch.undo()
    assert len(verify(p)) == 1


def test_verify_with_head_reads_once(tmp_path: Path) -> None:
    p = tmp_path / "l.jsonl"
    three(p)
    entries, last = ledger.verify_with_head(p)
    assert entries == verify(p)
    assert last == head(p)
