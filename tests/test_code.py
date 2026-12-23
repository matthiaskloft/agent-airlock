"""The code of a run (docs/formats.md, section 11), with real git.

Commits are built from raw objects, so that a test can hold what `git add` never makes; some
streams are written by hand, as a sender that is not the kit could write them.
"""

from __future__ import annotations

import hashlib
import io
import os
import re
import stat
import subprocess
import tracemalloc
import zlib
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from agent_airlock import code

GIT = code.find_git()
CONTENT = b"line one\r\nline two\n\x00\xff $Id$ no newline at the end"


class Link(str):
    pass


class Sub(str):
    pass


class Exe(bytes):
    pass


Spec = dict[str, Any]


def git(repo: Path, *args: str, data: bytes | None = None) -> bytes:
    done = subprocess.run(
        [GIT, "-C", str(repo), *args],
        input=data if data is not None else b"",
        capture_output=True,
        env=code.git_environment(),
        check=True,
    )
    return done.stdout


def new_repo(path: Path) -> Path:
    path.mkdir()
    git(path, "init", "-q")
    return path


def put(repo: Path, kind: str, data: bytes) -> str:
    return (
        git(repo, "hash-object", "-t", kind, "-w", "--stdin", "--literally", data=data)
        .decode()
        .strip()
    )


def tree_bytes(entries: list[tuple[str, str, str]]) -> bytes:
    """(mode, name, ID) in git's order: a folder sorts as if its name ended in a slash."""
    ordered = sorted(entries, key=lambda e: (e[1] + ("/" if e[0] == "40000" else "")).encode())
    return b"".join(
        mode.encode() + b" " + name.encode() + b"\0" + bytes.fromhex(oid)
        for mode, name, oid in ordered
    )


def tree(repo: Path, spec: Spec) -> str:
    entries = []
    for name, value in spec.items():
        if isinstance(value, dict):
            entries.append(("40000", name, tree(repo, value)))
        elif isinstance(value, Link):
            entries.append(("120000", name, put(repo, "blob", value.encode())))
        elif isinstance(value, Sub):
            entries.append(("160000", name, str(value)))
        else:
            mode = "100755" if isinstance(value, Exe) else "100644"
            entries.append((mode, name, put(repo, "blob", bytes(value))))
    return put(repo, "tree", tree_bytes(entries))


def commit_of(repo: Path, root: str, parent: str | None = None) -> str:
    text = f"tree {root}\n" + (f"parent {parent}\n" if parent else "")
    who = "Invented <someone@example.com> 1700000000 +0000"
    return put(repo, "commit", f"{text}author {who}\ncommitter {who}\n\ninvented\n".encode())


def commit(repo: Path, spec: Spec, parent: str | None = None) -> str:
    return commit_of(repo, tree(repo, spec), parent)


PROJECT: Spec = {
    "analysis.R": b"x <- 1\n",
    "R": {"helpers.R": CONTENT, "tool.sh": Exe(b"#!/bin/sh\n"), "deep": {"a.R": b""}},
    ".gitattributes": b"*.R text eol=crlf ident filter=trap\n",
    "lnk": Link("/nowhere"),
    "module": Sub("1" * 40),
    "notes": {"CON": b"not listed", "\u00fcbersicht": b"", "A": b"", "a": b""},
}
LISTED = ("analysis.R", "R")


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    return new_repo(tmp_path / "repo")


@pytest.fixture
def parent(tmp_path: Path) -> Iterator[Path]:
    path = tmp_path / "work"
    path.mkdir(mode=0o700)
    yield path
    # Whatever a test did, no call leaves a folder behind.
    assert [p.name for p in path.iterdir() if p.name != ".lock"] == []


def files_of(folder: Path) -> dict[str, bytes]:
    return {
        p.relative_to(folder).as_posix(): p.read_bytes()
        for p in sorted(folder.rglob("*"))
        if p.is_file()
    }


def refused(
    data: bytes, oid: str, parent: Path, listed: tuple[str, ...] = LISTED
) -> code.CodeError:
    with pytest.raises(code.CodeError) as found, code.code_folder(data, oid, listed, parent):
        pass
    return found.value


# --- what is written ------------------------------------------------------------------------


def test_round_trip_writes_the_listed_files_byte_for_byte(repo: Path, parent: Path) -> None:
    git(repo, "config", "core.autocrlf", "true")
    git(repo, "config", "core.eol", "crlf")
    # With a parent, as every real commit has one; it is not sent.
    oid = commit(repo, PROJECT, parent=commit(repo, {"old": b""}))
    with code.code_folder(code.pack(repo, oid), oid, LISTED, parent) as folder:
        assert files_of(folder) == {
            "analysis.R": b"x <- 1\n",
            "R/helpers.R": CONTENT,
            "R/tool.sh": b"#!/bin/sh\n",
            "R/deep/a.R": b"",
        }
        for path in folder.rglob("*"):
            assert not path.stat().st_mode & stat.S_IWUSR, path
        if os.name != "nt":
            assert stat.S_IMODE((folder / "R/tool.sh").stat().st_mode) == 0o500
            assert stat.S_IMODE((folder / "R/helpers.R").stat().st_mode) == 0o400
            assert stat.S_IMODE((folder / "R").stat().st_mode) == 0o500
        # The imported repository is gone before the code is handed out.
        assert sorted(p.name for p in folder.parent.iterdir()) == ["code", "lock"]
    assert not folder.parent.exists()


def test_large_files_pass_the_check_of_sizes(repo: Path, parent: Path) -> None:
    """Far more out than in, and far more than one step of the check reads or gives."""
    spec = {"a": bytes(3 * code.MIB + 7), "b": os.urandom(300_000), "c": bytes(code.MIB)}
    oid = commit(repo, spec)
    with code.code_folder(code.pack(repo, oid), oid, ("a", "b", "c"), parent) as folder:
        assert files_of(folder) == spec


def test_listed_paths_may_lie_below_folders(repo: Path, parent: Path) -> None:
    oid = commit(repo, PROJECT)
    listed = ("R/deep", "R/helpers.R")
    with code.code_folder(code.pack(repo, oid), oid, listed, parent) as folder:
        assert sorted(files_of(folder)) == ["R/deep/a.R", "R/helpers.R"]


def test_no_history_and_no_delta(repo: Path) -> None:
    big = b"".join(b"%d\n" % n for n in range(3000))
    first = commit(repo, {"a": big, "old": b"gone"})
    second = commit(repo, {"a": big + b"more\n", "b": big}, parent=first)
    git(repo, "update-ref", "refs/heads/main", second)
    git(repo, "gc", "-q")  # the repository now holds deltas
    stream = code.pack(repo, second)
    # The commit, its tree, the two files; inspect_pack also refuses any delta.
    assert code.inspect_pack(stream) == 4


@pytest.mark.parametrize(
    ("oid", "why"),
    [
        ("main", "bad_commit"),
        ("A" * 40, "bad_commit"),
        ("--all", "bad_commit"),
        ("1" * 40, "not_a_commit"),
    ],
)
def test_pack_refuses_what_is_no_commit_id(repo: Path, oid: str, why: str) -> None:
    with pytest.raises(code.CodeError, match=why):
        code.pack(repo, oid)


def test_pack_refuses_a_tree_and_a_missing_file(repo: Path) -> None:
    root = tree(repo, {"a": b"content"})
    with pytest.raises(code.CodeError, match="not_a_commit"):
        code.pack(repo, root)
    oid = commit_of(repo, root)
    blob = put(repo, "blob", b"content")
    (repo / ".git" / "objects" / blob[:2] / blob[2:]).chmod(0o600)
    (repo / ".git" / "objects" / blob[:2] / blob[2:]).unlink()
    with pytest.raises(code.CodeError, match="incomplete"):
        code.pack(repo, oid)


def test_pack_refuses_another_object_format(tmp_path: Path) -> None:
    other = tmp_path / "sha256"
    other.mkdir()
    git(other, "init", "-q", "--object-format=sha256")
    with pytest.raises(code.CodeError, match="object_format"):
        code.pack(other, "1" * 40)


# --- an untrusted repository ----------------------------------------------------------------


def trap(marker: Path) -> str:
    """A shell command, as a git setting holds one, that leaves the marker."""
    return f"!touch '{marker.as_posix()}'; true"


def test_nothing_the_repository_names_is_run(repo: Path, tmp_path: Path, parent: Path) -> None:
    oid = commit(repo, PROJECT)
    git(repo, "update-ref", "refs/heads/main", oid)
    marker = tmp_path / "marker"
    run = f"touch '{marker.as_posix()}'"
    hooks = tmp_path / "hooks"
    hooks.mkdir()
    for name in ("post-index-change", "reference-transaction", "pre-auto-gc"):
        (hooks / name).write_text(f"#!/bin/sh\n{run}\n", newline="\n")
        (hooks / name).chmod(0o755)
    settings = {
        "core.fsmonitor": run,
        "core.hooksPath": hooks.as_posix(),
        "core.pager": run,
        "pager.cat-file": "true",
        "pager.rev-list": run,
        "alias.rev-list": trap(marker),
        "alias.pack-objects": trap(marker),
        "filter.trap.clean": run,
        "filter.trap.smudge": run,
        "filter.trap.process": run,
        "diff.external": run,
        "diff.trap.textconv": run,
        "core.sshCommand": run,
        "core.alternateRefsCommand": run,
        "core.gitProxy": run,
        "gpg.program": run,
        "uploadpack.packObjectsHook": run,
        "log.showSignature": "true",
    }
    for key, value in settings.items():
        git(repo, "config", key, value)
    stream = code.pack(repo, oid)
    with code.code_folder(stream, oid, LISTED, parent) as folder:
        assert files_of(folder)["R/helpers.R"] == CONTENT
    assert not marker.exists()
    # The trap works: an ordinary git command in this repository springs it.
    subprocess.run(
        [GIT, "-C", str(repo), "status"],
        capture_output=True,
        env=code.git_environment(),
        check=False,
    )
    assert marker.exists()


def partial_clone(repo: Path, marker: Path) -> str:
    """A repository that says a missing file can be fetched, and how to fetch it is a trap."""
    oid = commit(repo, {"a": b"to be fetched"})
    blob = put(repo, "blob", b"to be fetched")
    lost = repo / ".git" / "objects" / blob[:2] / blob[2:]
    lost.chmod(0o600)
    lost.unlink()
    for key, value in {
        "core.repositoryformatversion": "1",
        "extensions.partialclone": "origin",
        "remote.origin.url": "ssh://nowhere.invalid/x",
        "remote.origin.promisor": "true",
        "core.sshCommand": f"touch '{marker.as_posix()}'; false",
    }.items():
        git(repo, "config", key, value)
    return oid


def test_a_partial_clone_is_refused_and_nothing_fetched(repo: Path, tmp_path: Path) -> None:
    marker = tmp_path / "marker"
    oid = partial_clone(repo, marker)
    with pytest.raises(code.CodeError, match="partial_clone"):
        code.pack(repo, oid)
    assert not marker.exists()


def test_the_environment_alone_stops_a_lazy_fetch(repo: Path, tmp_path: Path) -> None:
    marker = tmp_path / "marker"
    oid = partial_clone(repo, marker)
    argv = [GIT, "-C", str(repo), "rev-list", "--objects", "--no-walk", oid]
    subprocess.run(argv, capture_output=True, env=code.git_environment(), check=False)
    assert not marker.exists()
    unguarded = {k: v for k, v in code.git_environment().items() if k != "GIT_NO_LAZY_FETCH"}
    del unguarded["GIT_ALLOW_PROTOCOL"]
    subprocess.run(argv, capture_output=True, env=unguarded, check=False)
    assert marker.exists()


def test_alternates_are_refused(repo: Path, tmp_path: Path) -> None:
    other = new_repo(tmp_path / "other")
    oid = commit(other, {"a": b"elsewhere"})
    info = repo / ".git" / "objects" / "info"
    info.mkdir(exist_ok=True)
    (info / "alternates").write_text((other / ".git" / "objects").as_posix() + "\n")
    with pytest.raises(code.CodeError, match="alternates"):
        code.pack(repo, oid)


def test_a_replace_ref_does_not_replace(repo: Path, parent: Path) -> None:
    oid = commit(repo, {"a": b"approved"})
    other = commit(repo, {"a": b"put in its place"})
    git(repo, "update-ref", f"refs/replace/{oid}", other)
    with code.code_folder(code.pack(repo, oid), oid, ("a",), parent) as folder:
        assert files_of(folder) == {"a": b"approved"}


def test_git_is_never_taken_from_the_repository_or_the_current_folder(
    repo: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    name = "git.exe" if os.name == "nt" else "git"
    planted = repo / name
    planted.write_bytes(b"#!/bin/sh\nexit 1\n")
    planted.chmod(0o755)
    monkeypatch.chdir(repo)
    real = str(Path(GIT).parent)
    monkeypatch.setenv("PATH", os.pathsep.join(["", ".", str(repo), real]))
    assert code.find_git(avoid=repo) == str((Path(real) / name).resolve())
    monkeypatch.setenv("PATH", str(repo))
    with pytest.raises(code.CodeError, match="git_not_found"):
        code.find_git(avoid=repo)


@pytest.mark.parametrize("what", ["the file", "its folder"])
def test_a_link_in_the_repository_is_not_followed_to_git(
    repo: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, what: str
) -> None:
    name = "git.exe" if os.name == "nt" else "git"
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / name).write_bytes(b"#!/bin/sh\nexit 1\n")
    (outside / name).chmod(0o755)
    folder = repo / "bin"
    try:
        if what == "the file":
            folder.mkdir()
            (folder / name).symlink_to(outside / name)
        else:
            folder.symlink_to(outside, target_is_directory=True)
    except OSError:
        pytest.skip("this account may not make links")
    monkeypatch.setenv("PATH", str(folder))
    with pytest.raises(code.CodeError, match="git_not_found"):
        code.find_git(avoid=repo)
    assert code.find_git() == str((outside / name).resolve())


def test_settings_of_the_caller_are_removed(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GIT_DIR", "somewhere")
    monkeypatch.setenv("GIT_SSH_COMMAND", "something")
    env = code.git_environment()
    assert "GIT_DIR" not in env and "GIT_SSH_COMMAND" not in env


# --- a hostile stream -----------------------------------------------------------------------

KINDS = {"commit": 1, "tree": 2, "blob": 3}


def entry(kind: int, size: int, content: bytes) -> bytes:
    head = [(kind << 4) | (size & 15)]
    size >>= 4
    while size:
        head[-1] |= 0x80
        head.append(size & 0x7F)
        size >>= 7
    return bytes(head) + zlib.compress(content)


def pack_bytes(entries: list[bytes], count: int | None = None) -> bytes:
    number = len(entries) if count is None else count
    body = b"PACK" + (2).to_bytes(4, "big") + number.to_bytes(4, "big") + b"".join(entries)
    return body + hashlib.sha1(body).digest()


def objects_of(repo: Path, oid: str) -> dict[str, tuple[str, bytes]]:
    ids = git(repo, "rev-list", "--objects", "--no-object-names", "--no-walk", oid).split()
    found = {}
    for raw in ids:
        name = raw.decode()
        kind = git(repo, "cat-file", "-t", name).decode().strip()
        found[name] = (kind, git(repo, "cat-file", kind, name))
    return found


def packed(objects: list[tuple[str, bytes]]) -> bytes:
    return pack_bytes([entry(KINDS[kind], len(data), data) for kind, data in objects])


@pytest.fixture
def small(repo: Path) -> tuple[str, list[tuple[str, bytes]]]:
    oid = commit(repo, {"analysis.R": b"x <- 1\n", "R": {"a.R": b"y <- 2\n"}})
    return oid, list(objects_of(repo, oid).values())


def test_a_stream_written_by_hand_passes(
    small: tuple[str, list[tuple[str, bytes]]], parent: Path
) -> None:
    oid, objects = small
    with code.code_folder(packed(objects), oid, LISTED, parent) as folder:
        assert sorted(files_of(folder)) == ["R/a.R", "analysis.R"]


def test_a_changed_file_under_the_same_commit_id(
    small: tuple[str, list[tuple[str, bytes]]], parent: Path
) -> None:
    oid, objects = small
    changed = [(k, b"x <- 2\n" if d == b"x <- 1\n" else d) for k, d in objects]
    assert changed != objects
    assert str(refused(packed(changed), oid, parent)) == "pack_refused"
    # With the changed file as an extra object, so that git's link check passes.
    with_both = [*objects[:], ("blob", b"x <- 2\n")]
    assert str(refused(packed(with_both), oid, parent)) == "extra_objects"


def test_a_missing_file_or_tree(small: tuple[str, list[tuple[str, bytes]]], parent: Path) -> None:
    oid, objects = small
    for index, (kind, _data) in enumerate(objects):
        rest = objects[:index] + objects[index + 1 :]
        why = str(refused(packed(rest), oid, parent))
        assert why == ("pack_refused" if kind != "commit" else "commit_missing"), kind


def test_extra_objects(small: tuple[str, list[tuple[str, bytes]]], parent: Path) -> None:
    oid, objects = small
    assert str(refused(packed([*objects, ("blob", b"more")]), oid, parent)) == "extra_objects"
    assert str(refused(packed([*objects, objects[-1]]), oid, parent)) == "pack_refused"


def test_another_commit_than_the_requested(
    small: tuple[str, list[tuple[str, bytes]]], parent: Path
) -> None:
    _oid, objects = small
    assert str(refused(packed(objects), "2" * 40, parent)) == "commit_missing"


def test_truncated_and_lengthened_streams(
    small: tuple[str, list[tuple[str, bytes]]], parent: Path
) -> None:
    oid, objects = small
    stream = packed(objects)
    for cut in (0, 4, 11, 12, len(stream) // 2, len(stream) - 21, len(stream) - 1):
        assert str(refused(stream[:cut], oid, parent)) == "pack_refused", cut
    assert str(refused(stream + b"junk", oid, parent)) == "pack_refused"
    assert str(refused(stream + stream, oid, parent)) == "pack_refused"
    broken = stream[:-1] + bytes([stream[-1] ^ 1])  # the checksum
    assert str(refused(broken, oid, parent)) == "pack_refused"


def test_sizes_are_checked_before_git_sees_the_stream(
    parent: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    huge = pack_bytes([entry(3, code.MAX_UNPACKED_BYTES + 1, b"x")])
    assert str(refused(huge, "1" * 40, parent)) == "too_large"
    lied = pack_bytes([entry(3, 1, b"\0" * 100_000)])
    assert str(refused(lied, "1" * 40, parent)) == "pack_refused"
    many = pack_bytes([], count=code.MAX_OBJECTS + 1)
    assert str(refused(many, "1" * 40, parent)) == "too_large"
    delta = pack_bytes([entry(6, 4, b"abcd")])
    assert str(refused(delta, "1" * 40, parent)) == "pack_refused"
    monkeypatch.setattr(code, "MAX_UNPACKED_BYTES", 150)
    two = pack_bytes([entry(3, 100, b"a" * 100), entry(3, 100, b"b" * 100)])
    assert str(refused(two, "1" * 40, parent)) == "too_large"
    monkeypatch.setattr(code, "MAX_STREAM_BYTES", 10)
    assert str(refused(two, "1" * 40, parent)) == "too_large"


def test_reading_a_stream_stops_at_the_limit() -> None:
    assert code.read_stream(io.BytesIO(b"1234"), limit=4) == b"1234"
    source = io.BytesIO(b"123456789")
    with pytest.raises(code.CodeError, match="too_large"):
        code.read_stream(source, limit=4)
    assert source.tell() == 5


@pytest.mark.parametrize(
    ("limit", "value", "why"),
    [("MAX_STREAM_BYTES", 10, "too_large"), ("MAX_UNPACKED_BYTES", 10, "too_large"),
     ("MAX_OBJECTS", 2, "too_large")],
)  # fmt: skip
def test_the_packing_side_has_the_same_limits(
    repo: Path, monkeypatch: pytest.MonkeyPatch, limit: str, value: int, why: str
) -> None:
    oid = commit(repo, PROJECT)
    monkeypatch.setattr(code, limit, value)
    with pytest.raises(code.CodeError, match=why):
        code.pack(repo, oid)


# --- paths, names, links --------------------------------------------------------------------


@pytest.mark.parametrize(
    "item",
    ["", "/a", "a/", "a//b", "..", "../a", "a/..", "a/./b", ".", "a\\b", "C:/a", "a:b",
     ".git", "R/.GIT", "git~1", "con", "R/Nul.txt", "com1", "a.", "a ", " a", "\u00fc", "a\nb",
     "a*", "x" * 201],
)  # fmt: skip
def test_entries_of_the_list_that_are_refused(item: str) -> None:
    assert code.listed_problem((item,)) == "listed_not_allowed"


def test_the_list_itself() -> None:
    assert code.listed_problem(("R", "analysis.R", ".Rprofile", "a b/c-d_e+f", "Rx")) is None
    assert code.listed_problem(()) == "listed_not_allowed"
    assert code.listed_problem([str(n) for n in range(101)]) == "listed_not_allowed"
    for overlap in (("R", "R"), ("R", "R/a"), ("R/a", "r"), ("data", "DATA")):
        assert code.listed_problem(overlap) == "listed_overlap", overlap


# Git's strict import refuses these anywhere in a commit; the kit refuses them too, where it writes.
GIT_REFUSES = [".", "..", ".git", ".GIT", "git~1"]
KIT_REFUSES = ["a\\b", "c:", "CON", "nul.txt", "com1.R", "\u00fc", "a.", "a ", "a\tb", "a?b", "a|b"]


@pytest.mark.parametrize("name", GIT_REFUSES + KIT_REFUSES)
def test_names_inside_a_listed_path_that_are_refused(repo: Path, parent: Path, name: str) -> None:
    oid = commit(repo, {"R": {"ok.R": b"", name: b"x"}})
    why = "pack_refused" if name in GIT_REFUSES else "name_not_allowed"
    assert str(refused(code.pack(repo, oid), oid, parent, ("R",))) == why


@pytest.mark.parametrize("name", [*GIT_REFUSES, "a/b"])
def test_the_kit_refuses_those_names_also_without_git(name: str) -> None:
    objects = {
        "1" * 40: ("tree", tree_bytes([("40000", "R", "2" * 40)])),
        "2" * 40: ("tree", tree_bytes([("100644", name, "3" * 40)])),
        "3" * 40: ("blob", b"x"),
    }
    trees = {oid: code._tree_entries(objects[oid][1], 10) for oid in ("1" * 40, "2" * 40)}
    with pytest.raises(code.CodeError, match="name_not_allowed"):
        code._plan(objects, trees, "1" * 40, ("R",))


def test_a_slash_in_a_name_of_a_tree(repo: Path, parent: Path) -> None:
    blob = put(repo, "blob", b"x")
    root = put(repo, "tree", tree_bytes([("100644", "../outside", blob)]))
    oid = commit_of(repo, root)
    refused(packed(list(objects_of(repo, oid).values())), oid, parent, ("R",))
    assert not (parent.parent / "outside").exists()


@pytest.mark.parametrize(
    ("spec", "listed", "why"),
    [
        ({"R": {"a": Link("x")}}, ("R",), "link"),
        ({"R": Link("x")}, ("R",), "link"),
        ({"R": Link("x")}, ("R/a",), "link"),
        ({"R": {"m": Sub("1" * 40)}}, ("R",), "submodule"),
        ({"R": Sub("1" * 40)}, ("R/a",), "submodule"),
        ({"R": {"a": b""}}, ("missing",), "listed_missing"),
        ({"R": {"a": b""}}, ("R/a/b",), "listed_missing"),
        ({"R": {"a": b""}}, ("r",), "listed_missing"),
        ({"R": {"a": b"", "A": b""}}, ("R",), "case_collision"),
        ({"R": {"d": {"x": b""}, "D": {"y": b""}}}, ("R",), "case_collision"),
        ({"R": {"x": b""}, "r": {"y": b""}}, ("R", "r/y"), "listed_overlap"),
        ({"R": {"a": b""}}, ("../R",), "listed_not_allowed"),
    ],
)
def test_links_submodules_and_case(
    repo: Path, parent: Path, spec: Spec, listed: tuple[str, ...], why: str
) -> None:
    oid = commit(repo, spec)
    assert str(refused(code.pack(repo, oid), oid, parent, listed)) == why


def test_the_refusal_names_the_entry_of_the_list(repo: Path, parent: Path) -> None:
    oid = commit(repo, {"a": b"", "R": {"m": Sub("1" * 40)}})
    assert refused(code.pack(repo, oid), oid, parent, ("a", "R")).entry == 2


def test_an_unusual_mode(repo: Path, parent: Path) -> None:
    blob = put(repo, "blob", b"x")
    oid = commit_of(repo, put(repo, "tree", tree_bytes([("100664", "a", blob)])))
    stream = packed(list(objects_of(repo, oid).values()))
    assert str(refused(stream, oid, parent, ("a",))) in ("mode_not_allowed", "pack_refused")


@pytest.mark.parametrize(
    ("limit", "value", "why"),
    [
        ("MAX_FILES", 2, "too_many_files"),
        ("MAX_ENTRIES", 3, "too_many_files"),
        ("MAX_FILE_BYTES", 10, "file_too_large"),
        ("MAX_CODE_BYTES", 40, "code_too_large"),
    ],
)
def test_limits_of_what_is_written(
    repo: Path, parent: Path, monkeypatch: pytest.MonkeyPatch, limit: str, value: int, why: str
) -> None:
    oid = commit(repo, PROJECT)
    stream = code.pack(repo, oid)
    monkeypatch.setattr(code, limit, value)
    assert str(refused(stream, oid, parent)) == why


@pytest.mark.parametrize("leaf", [{"f": b""}, {}])
def test_a_tree_that_unfolds_without_end(repo: Path, parent: Path, leaf: Spec) -> None:
    """Every folder holds the one below it ten times: few objects, 10**8 paths."""
    child = tree(repo, leaf)
    for _ in range(8):
        child = put(repo, "tree", tree_bytes([("40000", str(n), child) for n in range(10)]))
    oid = commit_of(repo, put(repo, "tree", tree_bytes([("40000", "R", child)])))
    assert str(refused(code.pack(repo, oid), oid, parent, ("R",))) == "too_many_files"


# --- cleaning up ----------------------------------------------------------------------------


def test_the_folder_is_removed_after_an_error_in_the_block(repo: Path, parent: Path) -> None:
    oid = commit(repo, PROJECT)
    stream = code.pack(repo, oid)
    folders: list[Path] = []
    with pytest.raises(KeyboardInterrupt), code.code_folder(stream, oid, LISTED, parent) as folder:
        folders.append(folder)
        raise KeyboardInterrupt
    assert not folders[0].parent.exists()


def test_leftovers_are_recognised_and_a_folder_in_use_is_kept(repo: Path, parent: Path) -> None:
    oid = commit(repo, PROJECT)
    stream = code.pack(repo, oid)
    left = parent / f"airlock-code-{'0' * 16}"
    (left / "code" / "R").mkdir(parents=True)
    (left / "code" / "R" / "a").write_bytes(b"x")
    (left / "code" / "R" / "a").chmod(0o400)
    (left / "code" / "R").chmod(0o500)
    (left / "lock").write_bytes(b"")
    other = parent / "not-ours"
    other.mkdir()
    with code.code_folder(stream, oid, LISTED, parent) as first:
        assert not left.exists()
        # A second call while the first is open: it removes nothing of the first.
        with code.code_folder(stream, oid, LISTED, parent) as second:
            assert first != second and first.exists()
        assert code.remove_leftovers(parent) == 0 and first.exists()
    assert other.exists()
    other.rmdir()
    left.mkdir()  # interrupted before its lock file was made
    assert code.remove_leftovers(parent) == 1


def test_the_parent_folder_is_checked(repo: Path, tmp_path: Path) -> None:
    oid = commit(repo, PROJECT)
    stream = code.pack(repo, oid)
    (tmp_path / "file").write_bytes(b"")
    for bad in (tmp_path / "missing", tmp_path / "file"):
        assert str(refused(stream, oid, bad)) == "bad_parent"
    if os.name != "nt":
        shared = tmp_path / "shared"
        shared.mkdir()
        shared.chmod(0o777)
        assert str(refused(stream, oid, shared)) == "bad_parent"


def test_every_code_has_a_reason() -> None:
    source = Path(code.__file__).read_text(encoding="utf-8")
    used = set(re.findall(r'CodeError\(\s*"([a-z_]+)"', source))
    used |= set(re.findall(r'return "(listed_[a-z_]+)"', source))
    assert used <= set(code.REASONS)


# --- the number of tree entries --------------------------------------------------------------


def test_the_entries_of_all_trees_together_are_limited(
    repo: Path, parent: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    oid = commit(repo, {"a": {"x": b"", "y": b""}, "b": {"z": b"", "w": b""}})  # 2 + 2 + 2
    stream = code.pack(repo, oid)
    monkeypatch.setattr(code, "MAX_TREE_ENTRIES", 6)
    with code.code_folder(stream, oid, ("a",), parent):
        pass
    monkeypatch.setattr(code, "MAX_TREE_ENTRIES", 5)
    assert str(refused(stream, oid, parent, ("a",))) == "too_large"


def test_each_tree_is_read_once_however_long_the_list(
    repo: Path, parent: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    names = [f"f{n}" for n in range(20)]
    other = {"x": b"x", "y": b"y"}
    oid = commit(repo, {"R": {name: name.encode() for name in names}, "S": other})
    stream = code.pack(repo, oid)
    read: list[bytes] = []
    real = code._tree_entries

    def counting(data: bytes, most: int) -> code.Tree:
        read.append(data)
        return real(data, most)

    monkeypatch.setattr(code, "_tree_entries", counting)
    with code.code_folder(stream, oid, [*(f"R/{name}" for name in names), "S"], parent):
        pass
    assert len(read) == 3  # the root, R and S, however many entries of the list lead there


# --- the check of sizes on its own ----------------------------------------------------------


def bomb(declared: int, real: int) -> bytes:
    """A pack of one file that says `declared` bytes and unpacks to `real` zeros."""
    squeeze = zlib.compressobj()
    block = bytes(code.MIB)
    parts = [squeeze.compress(block) for _ in range(real // code.MIB)]
    body = b"".join([*parts, squeeze.flush()])
    head = entry(3, declared, b"")
    return pack_bytes([head[: -len(zlib.compress(b""))] + body])


@pytest.mark.parametrize("declared", [1, 100 * code.MIB])
def test_unpacking_to_check_needs_little_memory(declared: int) -> None:
    data = bomb(declared, 100 * code.MIB)
    tracemalloc.start()
    try:
        if declared == 1:
            with pytest.raises(code.CodeError, match="pack_refused"):
                code.inspect_pack(data)
        else:
            assert code.inspect_pack(data) == 1
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert peak < 8 * code.MIB


def test_the_check_of_sizes_refuses_trailing_bytes_and_deltas() -> None:
    good = entry(3, 1, b"a")
    assert code.inspect_pack(pack_bytes([good])) == 1
    for data in (
        pack_bytes([good + b"junk"], count=1),
        pack_bytes([good, good], count=1),
        pack_bytes([entry(6, 4, b"abcd")]),
        pack_bytes([entry(7, 4, b"abcd")]),
    ):
        with pytest.raises(code.CodeError, match="pack_refused"):
            code.inspect_pack(data)


# --- settings outside the repository --------------------------------------------------------


@pytest.mark.parametrize(
    "where", ["HOME", "XDG_CONFIG_HOME", "GIT_CONFIG_GLOBAL", "GIT_CONFIG_SYSTEM"]
)
def test_settings_of_the_account_and_the_system_are_not_read(
    repo: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, where: str
) -> None:
    """A setting outside the repository that would make `pack` refuse, if it were read."""
    oid = commit(repo, {"a": b""})
    hostile = tmp_path / "hostile"
    (hostile / "git").mkdir(parents=True)
    file = {"HOME": hostile / ".gitconfig", "XDG_CONFIG_HOME": hostile / "git" / "config"}.get(
        where, hostile / "settings"
    )
    file.write_text('[remote "x"]\n\tpromisor = true\n')
    monkeypatch.setenv(where, str(file if where.startswith("GIT_") else hostile))
    if where == "XDG_CONFIG_HOME":
        monkeypatch.setenv("HOME", str(tmp_path / "empty"))
    # The trap works: git with these variables reads the setting.
    seen = subprocess.run(
        [GIT, "-C", str(repo), "config", "--get", "remote.x.promisor"],
        capture_output=True,
        check=False,
    )
    assert seen.stdout.strip() == b"true"
    code.pack(repo, oid)


def test_the_system_configuration_is_not_read(repo: Path, tmp_path: Path) -> None:
    """A test cannot write the file git was installed with, so one stands in for it: put into the
    kit's own environment, it is read only if system configuration were not switched off."""
    file = tmp_path / "system"
    file.write_text('[remote "x"]\n\tpromisor = true\n')
    env = {**code.git_environment(), "GIT_CONFIG_SYSTEM": str(file)}
    argv = [GIT, "-C", str(repo), "config", "--get", "remote.x.promisor"]
    assert subprocess.run(argv, capture_output=True, env=env, check=False).stdout == b""
    del env["GIT_CONFIG_NOSYSTEM"]
    assert subprocess.run(argv, capture_output=True, env=env, check=False).stdout == b"true\n"


def test_the_graft_file_is_not_read(repo: Path) -> None:
    first = commit(repo, {"a": b"1"})
    other = commit(repo, {"a": b"2"})
    oid = commit(repo, {"a": b"3"}, parent=first)
    info = repo / ".git" / "info"
    info.mkdir(exist_ok=True)
    (info / "grafts").write_text(f"{oid} {other}\n", newline="\n")
    argv = [GIT, "-C", str(repo), "rev-list", "--parents", "--max-count=1", oid]
    env = code.git_environment()
    guarded = subprocess.run(argv, capture_output=True, env=env, check=True)
    assert guarded.stdout.split() == [oid.encode(), first.encode()]
    del env["GIT_GRAFT_FILE"]
    unguarded = subprocess.run(argv, capture_output=True, env=env, check=True)
    assert unguarded.stdout.split() == [oid.encode(), other.encode()]


def test_the_length_of_a_path_inside_a_listed_folder(repo: Path, parent: Path) -> None:
    oid = commit(repo, {"R": {"a" * 100: {"b" * 97: b""}}})  # "R/" + 100 + "/" + 97 = 200
    objects = objects_of(repo, oid)
    root, trees = code._closure(objects, oid)
    # Planned only: writing it could pass the longest path Windows takes.
    assert max(len(path) for path, _, _ in code._plan(objects, trees, root, ("R",))) == 200
    oid = commit(repo, {"R": {"a" * 100: {"b" * 98: b""}}})
    assert str(refused(code.pack(repo, oid), oid, parent, ("R",))) == "name_not_allowed"


# --- an old git ------------------------------------------------------------------------------


def test_an_old_git_is_refused(repo: Path, parent: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    oid = commit(repo, {"a": b""})
    stream = code.pack(repo, oid)
    monkeypatch.setattr(code, "MIN_GIT", (99, 0))
    with pytest.raises(code.CodeError, match="git_too_old"):
        code.pack(repo, oid)
    assert str(refused(stream, oid, parent, ("a",))) == "git_too_old"


@pytest.mark.parametrize(
    ("output", "passes"),
    [
        (b"git version 2.32.0\n", True),
        (b"git version 2.56.1.windows.2\n", True),
        (b"git version 3.0.0\n", True),
        (b"git version 2.31.9\n", False),
        (b"something else\n", False),
    ],
)
def test_the_version_of_git(monkeypatch: pytest.MonkeyPatch, output: bytes, passes: bool) -> None:
    monkeypatch.setattr(code, "_ok", lambda *args, **kwargs: output)
    if passes:
        code._require_git_version("git", Path())
    else:
        with pytest.raises(code.CodeError, match="git_too_old"):
            code._require_git_version("git", Path())


# --- links and junctions when cleaning up ---------------------------------------------------


def link_folder(target: Path, link: Path) -> None:
    """A junction on Windows, which needs no special right; else a symbolic link."""
    if os.name == "nt":
        import _winapi

        _winapi.CreateJunction(str(target), str(link))
    else:
        link.symlink_to(target, target_is_directory=True)


def test_cleaning_up_does_not_reach_through_a_link(tmp_path: Path, parent: Path) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "kept").write_bytes(b"x")
    (outside / "kept").chmod(0o400)
    left = parent / f"airlock-code-{'0' * 16}"
    (left / "code").mkdir(parents=True)
    link_folder(outside, left / "code" / "inside")
    posing = parent / f"airlock-code-{'1' * 16}"
    link_folder(outside, posing)
    try:
        assert code.remove_leftovers(parent) == 1
        assert not left.exists()
        assert [p.name for p in outside.iterdir()] == ["kept"]  # no lock file either
        assert not (outside / "kept").stat().st_mode & stat.S_IWUSR
    finally:
        (outside / "kept").chmod(0o600)
        if os.name == "nt":
            os.rmdir(posing)
        else:
            posing.unlink()


# --- the parent's lock cannot be had at the end ---------------------------------------------


@pytest.mark.parametrize("failing", [True, False])
def test_a_busy_parent_at_the_end(
    repo: Path, parent: Path, monkeypatch: pytest.MonkeyPatch, failing: bool
) -> None:
    oid = commit(repo, {"a": b""})
    stream = code.pack(repo, oid)
    held: list[int] = []

    def use() -> None:
        with code.code_folder(stream, oid, ("a",), parent):
            monkeypatch.setattr(code, "_LOCK_WAIT", 0.0)
            fd = code._try_lock(parent / ".lock")
            assert fd is not None
            held.append(fd)
            if failing:
                raise ValueError("the block's own")

    try:
        if failing:
            with pytest.raises(ValueError, match="own") as found:
                use()
            assert "busy" in found.value.__notes__[0]
        else:
            with pytest.raises(code.CodeError, match="busy"):
                use()
    finally:
        os.close(held[0])
    # The folder's lock was given up: a later call takes it for a leftover and removes it.
    assert code.remove_leftovers(parent) == 1


def test_find_git_without_a_folder_to_avoid_skips_relative_entries_of_path(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A runner host calls `find_git()` in whatever folder it is in: a git there is never run."""
    name = "git.exe" if os.name == "nt" else "git"
    (tmp_path / name).write_bytes(b"#!/bin/sh\n")
    (tmp_path / name).chmod(0o755)
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("PATH", ".")
    with pytest.raises(code.CodeError, match="git_not_found"):
        code.find_git()


def test_a_leftover_that_cannot_be_examined_is_cleanup_failed(
    parent: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (parent / ("airlock-code-" + "0" * 16)).mkdir()

    def refuse(_path: object) -> bool:
        raise OSError("lstat")

    monkeypatch.setattr(code, "is_link", refuse)
    with pytest.raises(code.CodeError, match="cleanup_failed"):
        code.remove_leftovers(parent)
    (parent / ("airlock-code-" + "0" * 16)).rmdir()


def test_leftover_data_folders_are_removed_too(parent: Path) -> None:
    left = parent / ("airlock-data-" + "1" * 16)
    (left / "data").mkdir(parents=True)
    (left / "data" / "file").write_bytes(b"x")
    assert code.remove_leftovers(parent) == 1
    assert not left.exists()
