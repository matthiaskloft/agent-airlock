"""`airlock preview` with the project's file and the invented data taken from the commit
(docs/formats.md, section 12.7): from a repository that was never checked out, and from
repositories written to get something else in, run something, or break the limits."""

# ruff: noqa: F811 - the parameter `site` is pytest's use of the imported fixture

from __future__ import annotations

import hashlib
import io
import subprocess
import sys
import tracemalloc
import zlib
from pathlib import Path
from typing import Any

import pytest
from test_code import (
    GIT,
    Exe,
    Link,
    Spec,
    Sub,
    commit,
    commit_of,
    partial_clone,
    put,
    trap,
    tree,
    tree_bytes,
)
from test_preview import (  # noqa: F401 - `site` is a fixture
    EXPORT,
    Site,
    calls,
    git,
    ran,
    shown,
    site,
)

from agent_airlock import cli, code, committed, standin, zone
from agent_airlock.config import MAX_CONFIG_BYTES, Config

DATA = {"table.csv": b"invented\r\nlines\n", "more": {"b.csv": Exe(b"1,2\n"), "c.csv": b""}}
INSIDE = ["--config-in-commit", "airlock.toml", "--standin-in-commit", "invented"]


def project(site: Site) -> bytes:
    return (site.base / "airlock.toml").read_bytes()


def committed_spec(site: Site, **changes: object) -> Spec:
    spec: Spec = {"airlock.toml": project(site), "analysis.sh": b"true\n", "invented": DATA}
    spec.update(changes)
    return spec


def put_commit(site: Site, spec: Spec) -> str:
    return commit(site.repo, spec)


def preview(site: Site, oid: str, *more: str, repo: Path | None = None) -> int:
    """`airlock preview` with everything from the commit; no --config, no --standin."""
    return cli.main(
        ["preview", oid, *(more or INSIDE), "--repo", str(repo or site.repo), "--by", "tester"]
    )


def approve(site: Site, oid: str, shape_digest: str, bound: str, *source: str) -> int:
    return cli.main(
        [
            *(source[:2] if source[0] == "--config" else ()),
            "approve", str(site.shapes / f"{shape_digest}.shape"), "--binding-hash", bound,
            "--commit", oid, "--vault", "rehearsal", "--by", "tester",
            "--ledger", str(site.ledger),
            *(() if source[0] == "--config" else source),
        ]
    )  # fmt: skip


def same_as_folder(tmp_path: Path) -> str:
    """The hash a preview of the same files in an ordinary folder records."""
    folder = tmp_path / "same"
    (folder / "more").mkdir(parents=True)
    (folder / "table.csv").write_bytes(b"invented\r\nlines\n")
    (folder / "more" / "b.csv").write_bytes(b"1,2\n")
    (folder / "more" / "c.csv").write_bytes(b"")
    return standin.digest(standin.pack(folder))


# --- a repository that was fetched and never checked out -------------------------------------


@pytest.mark.parametrize("bare", [True, False], ids=["bare", "no checkout"])
def test_from_a_fetched_repository_that_was_never_checked_out(
    site: Site,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    bare: bool,
) -> None:
    oid = put_commit(site, committed_spec(site))
    git(site.repo, "update-ref", "refs/heads/main", oid)
    fetched = tmp_path / "Fetched Repos (ü)" / "project.git"
    fetched.parent.mkdir()
    # Not with code.git_environment(), which forbids every transport, this local one too.
    subprocess.run(
        [
            GIT, "-c", "transfer.fsckObjects=true", "clone", "-q",
            "--bare" if bare else "--no-checkout", "--no-hardlinks",
            str(site.repo), str(fetched),
        ],
        check=True,
        capture_output=True,
    )  # fmt: skip
    before = sorted(p.relative_to(fetched).as_posix() for p in fetched.rglob("*"))
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    monkeypatch.chdir(elsewhere)  # no airlock.toml here: nothing is read from disk

    assert preview(site, oid, repo=fetched) == cli.EXIT_OK
    out = capsys.readouterr().out
    assert f"taken from commit {oid}:\n" in out
    digest = hashlib.sha256(project(site)).hexdigest()
    assert f"  project's file airlock.toml: {len(project(site))} bytes\n  sha256 {digest}\n" in out
    assert "  stand-in folder invented: 3 file(s), 20 bytes\n  sha256 " in out
    assert "  invented/more/b.csv: 4 bytes\n" in out
    # The listing comes before the question, which says where the data come from.
    assert out.index("invented/table.csv") < out.index("come from the commit")
    assert "Is everything in that folder of the commit invented? type yes: " in out
    (entry,) = site.entries()
    assert (entry.commit, entry.standin) == (oid, same_as_folder(tmp_path))
    assert "data table.csv invented" in "\n".join(calls(site))

    shape_digest, bound = shown(out, "shape"), shown(out, "binding")
    source = ["--config-in-commit", "airlock.toml", "--repo", str(fetched)]
    assert approve(site, oid, shape_digest, bound, *source) == cli.EXIT_OK
    out = capsys.readouterr().out
    assert out.startswith(f"taken from commit {oid}:\n  project's file airlock.toml: ")
    assert out.endswith("approval 2\n")
    assert sorted(p.relative_to(fetched).as_posix() for p in fetched.rglob("*")) == before


def test_the_commit_wins_over_what_lies_in_the_folder(
    site: Site,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    oid = put_commit(site, committed_spec(site))
    (site.repo / "airlock.toml").write_bytes(b"not toml [")
    (site.repo / "invented").mkdir()
    (site.repo / "invented" / "table.csv").write_bytes(b"from the disk")
    assert preview(site, oid) == cli.EXIT_OK
    assert site.entries()[0].standin == same_as_folder(tmp_path)


def test_a_project_file_and_folder_below_other_folders(
    site: Site,
) -> None:
    spec: Spec = {
        "analysis.sh": b"true\n",
        "study": {"airlock.toml": project(site), "tests": {"invented": DATA}},
    }
    args = [
        "--config-in-commit", "study/airlock.toml",
        "--standin-in-commit", "study/tests/invented",
    ]  # fmt: skip
    assert preview(site, put_commit(site, spec), *args) == cli.EXIT_OK


def test_many_files_are_cut_short_on_the_screen() -> None:
    files = tuple((f"f{n:02}", 1) for n in range(25))
    taken = committed.Taken("0" * 40, "a.toml", b"", "d", b"", files)
    lines = committed.lines(taken)
    assert len(lines) == 4 + committed.MAX_SHOWN + 1 and lines[-1] == "and 5 more file(s)"


# --- one source, said clearly -----------------------------------------------------------------


@pytest.mark.parametrize(
    ("before", "after", "why"),
    [
        ([], ["--config-in-commit", "airlock.toml", "--standin", "x"], "go together"),
        ([], ["--standin-in-commit", "invented"], "go together"),
        (["--config", "airlock.toml"], INSIDE, "two project files"),
        ([], [*INSIDE, "--standin", "x"], "not allowed with argument"),
        ([], [], "one of the arguments --standin --standin-in-commit is required"),
    ],
)
def test_mixtures_are_refused(
    site: Site,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    before: list[str],
    after: list[str],
    why: str,
) -> None:
    oid = put_commit(site, committed_spec(site))
    monkeypatch.setattr(code, "Objects", lambda *_: pytest.fail("read"))
    argv = [*before, "preview", oid, *after, "--repo", str(site.repo), "--by", "tester"]
    try:
        assert cli.main(argv) == cli.EXIT_USAGE
    except SystemExit as stop:
        assert stop.code == cli.EXIT_USAGE
    assert why in capsys.readouterr().err
    assert not ran(site)


@pytest.mark.parametrize(
    ("before", "after", "why"),
    [
        (["--config", "x"], ["--config-in-commit", "airlock.toml"], "two project files"),
        ([], ["--repo", "."], "--repo is only used with --config-in-commit"),
    ],
)
def test_mixtures_at_approve(
    site: Site,
    capsys: pytest.CaptureFixture[str],
    before: list[str],
    after: list[str],
    why: str,
) -> None:
    argv = [
        *before, "approve", "x.shape", "--binding-hash", "0" * 64, "--commit", "0" * 40,
        "--vault", "rehearsal", "--by", "tester", "--ledger", str(site.ledger), *after,
    ]  # fmt: skip
    assert cli.main(argv) == cli.EXIT_USAGE
    assert why in capsys.readouterr().err


def kept_file(site: Site, monkeypatch: pytest.MonkeyPatch) -> str:
    """A project's file as the launcher on Windows leaves it on the runner host: in the fixed
    folder, named by its hash."""
    folder = site.base / "projects"
    folder.mkdir()
    monkeypatch.setattr(zone, "PROJECTS_DIR", folder.as_posix())
    monkeypatch.setattr(zone, "check_kept", lambda _path: None)
    path = Path(zone.project_path(hashlib.sha256(project(site)).hexdigest()))
    path.write_bytes(project(site))
    assert zone.kept_project(path)
    return path.as_posix()


@pytest.mark.parametrize(
    ("command", "options", "why"),
    [
        ("preview", INSIDE, "two project files"),
        ("preview", ["--standin-in-commit", "invented"], "go together"),
        ("approve", ["--config-in-commit", "airlock.toml"], "two project files"),
        ("approve", ["--repo", "."], "--repo is only used with --config-in-commit"),
    ],
)
def test_mixtures_are_refused_beside_a_kept_project_file(
    site: Site,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    command: str,
    options: list[str],
    why: str,
) -> None:
    oid = put_commit(site, committed_spec(site))
    kept = kept_file(site, monkeypatch)
    monkeypatch.setattr(code, "Objects", lambda *_: pytest.fail("read"))
    rest = {
        "preview": [oid, "--repo", str(site.repo), "--by", "tester"],
        "approve": [
            "x.shape", "--binding-hash", "0" * 64, "--commit", oid, "--vault", "rehearsal",
            "--by", "tester", "--ledger", str(site.ledger),
        ],
    }[command]  # fmt: skip
    assert cli.main(["--config", kept, command, *rest, *options]) == cli.EXIT_USAGE
    assert why in capsys.readouterr().err
    nothing_happened(site)


def test_a_preview_without_any_stand_in_data_is_refused(
    site: Site,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Should a path ever miss reading them from the commit: a refusal, not a crash."""
    argv = ["preview", "0" * 40, *INSIDE, "--repo", str(site.repo), "--by", "tester"]
    monkeypatch.setattr(code, "pack", lambda *_: pytest.fail("packed"))
    assert cli._pack_preview(cli.build_parser().parse_args(argv)) == cli.EXIT_REFUSED
    assert "no stand-in data" in capsys.readouterr().out


# --- hostile commits --------------------------------------------------------------------------


def nothing_happened(site: Site) -> None:
    assert not ran(site) and not site.ledger.exists() and site.left() == []


def refused(
    site: Site,
    oid: str,
    capsys: pytest.CaptureFixture[str],
    why: str,
    *args: str,
) -> None:
    assert preview(site, oid, *args) == cli.EXIT_REFUSED
    out = capsys.readouterr().out
    assert why in out, out
    assert "invented? type yes" not in out
    nothing_happened(site)


OUTSIDE = Link("../../outside")


@pytest.mark.parametrize(
    ("changes", "why"),
    [
        ({"airlock.toml": Link("/etc/passwd")}, "project's file in the commit: link"),
        ({"airlock.toml": Sub("1" * 40)}, "project's file in the commit: submodule"),
        ({"airlock.toml": {"a": b""}}, "project's file in the commit: not_a_file"),
        ({"airlock.toml": b"#" * (MAX_CONFIG_BYTES + 1)}, "in the commit: file_too_large"),
        ({"AIRLOCK.TOML": b""}, "project's file in the commit: case_collision"),
        ({"invented": Link("..")}, "stand-in folder in the commit: link"),
        ({"invented": Sub("1" * 40)}, "stand-in folder in the commit: submodule"),
        ({"invented": b"a file"}, "stand-in folder in the commit: not_a_folder"),
        ({"Invented": {"a": b""}}, "stand-in folder in the commit: case_collision"),
        ({"invented": {}}, "stand-in data: empty"),
        ({"invented": {"out": OUTSIDE}}, "stand-in data: link"),
        ({"invented": {"deep": {"out": OUTSIDE}}}, "stand-in data: link"),
        ({"invented": {"module": Sub("1" * 40)}}, "stand-in data: not_regular"),
        ({"invented": {"A.csv": b"1", "a.csv": b"2"}}, "stand-in data: case_collision"),
        ({"invented": {"D": {"x": b""}, "d": {"y": b""}}}, "stand-in data: case_collision"),
        ({"invented": {"CON": b""}}, "stand-in data: name_not_allowed"),
        ({"invented": {"..": b""}}, "stand-in data: name_not_allowed"),
        ({"invented": {".git": b""}}, "stand-in data: name_not_allowed"),
        ({"invented": {"a\\b": b""}}, "stand-in data: name_not_allowed"),
        ({"invented": {"ü.csv": b""}}, "stand-in data: name_not_allowed"),
        ({"invented": {"a" * 201: b""}}, "stand-in data: name_not_allowed"),
    ],
)
def test_a_commit_that_is_refused(
    site: Site,
    capsys: pytest.CaptureFixture[str],
    changes: dict[str, object],
    why: str,
) -> None:
    refused(site, put_commit(site, committed_spec(site, **changes)), capsys, why)


@pytest.mark.parametrize(
    ("path", "why"),
    [
        ("absent.toml", "missing"),
        ("analysis.sh/x", "missing"),
        ("Airlock.toml", "missing"),
        ("../airlock.toml", "bad_path"),
        ("/airlock.toml", "bad_path"),
        ("./airlock.toml", "bad_path"),
        ("study\\airlock.toml", "bad_path"),
        ("C:/airlock.toml", "bad_path"),
        ("invented/", "bad_path"),
        ("", "bad_path"),
    ],
)
def test_a_path_that_is_not_in_the_commit(
    site: Site,
    capsys: pytest.CaptureFixture[str],
    path: str,
    why: str,
) -> None:
    args = ["--config-in-commit", path, "--standin-in-commit", "invented"]
    oid = put_commit(site, committed_spec(site))
    refused(site, oid, capsys, f"project's file in the commit: {why}", *args)


@pytest.mark.parametrize(
    ("name", "value", "why"),
    [
        ("MAX_FILES", 2, "too_many_files"),
        ("MAX_ENTRIES", 3, "too_many_files"),
        ("MAX_FILE_BYTES", 15, "file_too_large"),
        ("MAX_BYTES", 19, "too_large"),
    ],
)
def test_the_limits_hold_before_any_data_is_read(
    site: Site,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    name: str,
    value: int,
    why: str,
) -> None:
    oid = put_commit(site, committed_spec(site))
    monkeypatch.setattr(standin, name, value)
    blobs: list[int] = []
    real = code.Objects.read

    def watched(self: code.Objects, sizes: dict[str, int], kind: str) -> dict[str, bytes]:
        if kind == "blob":
            blobs.append(len(sizes))
        return real(self, sizes, kind)

    monkeypatch.setattr(code.Objects, "read", watched)
    refused(site, oid, capsys, f"stand-in data: {why}")
    assert blobs == [1]  # the project's file, and no file of the folder


def test_the_same_content_counts_for_each_path(
    site: Site,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setattr(standin, "MAX_BYTES", 25)
    data = {f"copy{n}": b"0123456789" for n in range(3)}
    oid = put_commit(site, committed_spec(site, invented=data))
    refused(site, oid, capsys, "stand-in data: too_large")


def test_a_folder_that_unfolds_without_end(
    site: Site,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """One tree named many times at each level: few objects, a huge number of paths."""
    oid = tree(site.repo, {"leaf": b""})
    for _ in range(4):
        oid = put(site.repo, "tree", tree_bytes([("40000", f"d{n:02}", oid) for n in range(20)]))
    base = tree(site.repo, {"airlock.toml": project(site), "analysis.sh": b"true\n"})
    entries = [
        (mode, name, found)
        for mode, _, found, name in (
            line.split(None, 3) for line in git(site.repo, "ls-tree", base).splitlines()
        )
    ]
    root = put(site.repo, "tree", tree_bytes([*entries, ("40000", "invented", oid)]))
    refused(site, commit_of(site.repo, root), capsys, "too_many_files")


def test_a_project_file_the_owner_would_refuse(
    site: Site,
    capsys: pytest.CaptureFixture[str],
) -> None:
    high = project(site).replace(b"pids = 64", b"pids = 4000")
    oid = put_commit(site, committed_spec(site, **{"airlock.toml": high}))
    assert preview(site, oid) == cli.EXIT_USAGE
    assert "configuration: run.pids is above the owner's maximum" in capsys.readouterr().err
    nothing_happened(site)


@pytest.mark.parametrize(
    ("oid", "why"),
    [("f" * 40, "not_a_commit"), ("HEAD", "40 lower-case hex"), ("a" * 39, "40 lower-case hex")],
)
def test_a_commit_that_is_not_there(
    site: Site,
    capsys: pytest.CaptureFixture[str],
    oid: str,
    why: str,
) -> None:
    assert preview(site, oid) != cli.EXIT_OK
    said = capsys.readouterr()
    assert why in said.out + said.err
    nothing_happened(site)


def loose(repo: Path, oid: str) -> Path:
    path = repo / ".git" / "objects" / oid[:2] / oid[2:]
    path.chmod(0o600)
    return path


@pytest.mark.parametrize("what", ["the project's file", "a data file", "a tree"])
def test_an_object_that_is_not_what_its_id_says(
    site: Site,
    capsys: pytest.CaptureFixture[str],
    what: str,
) -> None:
    """git does not check content against the ID when it reads; the kit does."""
    oid = put_commit(site, committed_spec(site))
    name = {
        "the project's file": "airlock.toml",
        "a data file": "invented/table.csv",
        "a tree": "invented/more",
    }[what]
    target = git(site.repo, "rev-parse", f"{oid}:{name}")
    if what == "a tree":
        content = b"100644 d.csv\0" + bytes.fromhex(put(site.repo, "blob", b"other"))
        stored = b"tree %d\0%s" % (len(content), content)
    else:
        content = project(site) if what == "the project's file" else b"confidential"
        content += b"\n# changed"
        stored = b"blob %d\0%s" % (len(content), content)
    loose(site.repo, target).write_bytes(zlib.compress(stored))
    refused(site, oid, capsys, "object_mismatch")


@pytest.mark.parametrize("name", ["airlock.toml", "invented/table.csv", "invented/more", ""])
def test_a_header_that_understates_its_content_is_not_read_in_full(
    site: Site,
    name: str,
) -> None:
    """A loose object written by hand: the header, and so the size checked, says 5 bytes."""
    oid = put_commit(site, committed_spec(site))
    target = git(site.repo, "rev-parse", f"{oid}:{name}") if name else oid
    kind = git(site.repo, "cat-file", "-t", target)
    loose(site.repo, target).write_bytes(
        zlib.compress(b"%s 5\0%s" % (kind.encode(), b"x" * (30 * code.MIB)))
    )
    tracemalloc.start()
    try:
        with pytest.raises(code.CodeError, match=r"object_mismatch|incomplete|git_failed"):
            committed.read(site.repo, oid, "airlock.toml", "invented")
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    assert peak < 4 * code.MIB


def test_a_commit_that_is_not_what_its_id_says(
    site: Site,
    capsys: pytest.CaptureFixture[str],
) -> None:
    oid = put_commit(site, committed_spec(site))
    other = put_commit(site, committed_spec(site, **{"analysis.sh": b"false\n"}))
    content = git(site.repo, "cat-file", "commit", other).encode() + b"\n"
    loose(site.repo, oid).write_bytes(zlib.compress(b"commit %d\0%s" % (len(content), content)))
    refused(site, oid, capsys, "object_mismatch")


def test_grafts_change_nothing_that_is_taken(
    site: Site,
) -> None:
    oid = put_commit(site, committed_spec(site))
    other = put_commit(site, committed_spec(site, **{"airlock.toml": b"other"}))
    info = site.repo / ".git" / "info"
    info.mkdir(exist_ok=True)
    (info / "grafts").write_text(f"{oid} {other}\n", newline="\n")
    assert committed.read(site.repo, oid, "airlock.toml", None).project == project(site)


def test_the_trees_read_together_are_limited(
    site: Site,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    oid = put_commit(site, committed_spec(site))
    monkeypatch.setattr(code, "MAX_READ_TREE_BYTES", 150)
    refused(site, oid, capsys, "refused: code: too_large")


def test_no_listed_name_reaches_the_start_of_a_line(
    site: Site,
    capsys: pytest.CaptureFixture[str],
) -> None:
    name = "a" + " " * 100 + "binding " + "0" * 64
    oid = put_commit(site, committed_spec(site, invented={name: b"x"}))
    assert preview(site, oid) == cli.EXIT_OK
    out = capsys.readouterr().out
    listed = out[: out.index("These data come from the commit")].splitlines()[1:]
    assert all(line.startswith("  ") and len(line) <= 78 for line in listed), listed
    assert len([line for line in out.splitlines() if line.startswith("binding ")]) == 1


def test_the_rest_of_a_folded_name_is_marked(
    site: Site,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """A name made so that, cut where the line is folded, its rest reads like a digest line."""
    fake = "sha256 " + "0" * 64
    name = "a" + " " * (cli.MESSAGE_WIDTH - len("invented/a")) + fake
    oid = put_commit(site, committed_spec(site, invented={name: b"x"}))
    assert preview(site, oid) == cli.EXIT_OK
    out = capsys.readouterr().out
    listed = out[: out.index("These data come from the commit")].splitlines()[1:]
    assert cli.CONTINUED + fake[:70] in listed, listed
    digests = [line for line in listed if line.lstrip().startswith("sha256 ")]
    assert len(digests) == 2, listed  # the kit's own: project's file and folder
    assert all(line.startswith("  ") and len(line) <= 78 for line in listed)


def test_a_missing_object(
    site: Site,
    capsys: pytest.CaptureFixture[str],
) -> None:
    oid = put_commit(site, committed_spec(site))
    loose(site.repo, git(site.repo, "rev-parse", f"{oid}:invented/table.csv")).unlink()
    refused(site, oid, capsys, "incomplete")


def test_a_partial_clone_and_alternates(
    site: Site,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    marker = tmp_path / "marker"
    oid = put_commit(site, committed_spec(site))
    info = site.repo / ".git" / "objects" / "info"
    info.mkdir(exist_ok=True)
    (info / "alternates").write_text(str(tmp_path))
    refused(site, oid, capsys, "alternates")
    (info / "alternates").unlink()
    partial_clone(site.repo, marker)
    refused(site, oid, capsys, "partial_clone")
    assert not marker.exists()


def test_filters_hooks_and_settings_of_the_repository_do_not_run(
    site: Site,
    tmp_path: Path,
) -> None:
    marker = tmp_path / "marker"
    run = f"touch '{marker.as_posix()}'"
    attributes = b"* text eol=crlf ident filter=trap diff=trap working-tree-encoding=UTF-16\n"
    data = {**DATA, ".attributes": attributes}
    oid = put_commit(
        site,
        committed_spec(site, invented=data, **{".gitattributes": attributes}),
    )
    git(site.repo, "update-ref", "refs/heads/main", oid)
    (site.repo / ".git" / "info" / "attributes").write_bytes(attributes)
    settings = {
        "core.fsmonitor": run,
        "core.pager": run,
        "core.attributesFile": (site.repo / ".git" / "info" / "attributes").as_posix(),
        "core.autocrlf": "true",
        "pager.cat-file": "true",
        "alias.cat-file": trap(marker),
        "filter.trap.clean": run,
        "filter.trap.smudge": run,
        "filter.trap.process": run,
        "filter.trap.required": "true",
        "diff.trap.textconv": run,
        "uploadpack.packObjectsHook": run,
    }
    for key, value in settings.items():
        git(site.repo, "config", key, value)
    assert preview(site, oid) == cli.EXIT_OK
    assert not marker.exists()
    sent = committed.read(site.repo, oid, "airlock.toml", "invented")
    assert sent.project == project(site)  # no line ending, no other encoding
    assert sent.standin is not None and b"invented\r\nlines\n" in sent.standin


def test_a_replace_ref_does_not_replace_the_project_file(
    site: Site,
) -> None:
    oid = put_commit(site, committed_spec(site))
    other = put(site.repo, "blob", b"replaced")
    git(site.repo, "replace", git(site.repo, "rev-parse", f"{oid}:airlock.toml"), other)
    assert committed.read(site.repo, oid, "airlock.toml", None).project == project(site)


# --- the question -----------------------------------------------------------------------------


def test_without_a_yes_nothing_runs(
    site: Site,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    oid = put_commit(site, committed_spec(site))
    monkeypatch.setattr(sys, "stdin", io.StringIO("no\n"))
    monkeypatch.setattr(code, "pack", lambda *_: pytest.fail("packed"))
    assert preview(site, oid) == cli.EXIT_REFUSED
    assert "no preview: nothing ran" in capsys.readouterr().out
    nothing_happened(site)


# --- the project's file at preview and at approve ---------------------------------------------


@pytest.mark.parametrize(
    ("old", "new"),
    [
        (b"pids = 64", b"pids = 63"),
        (b"max_lines = 100", b"max_lines = 99"),
        (b'code = ["analysis.sh"]', b'code = ["analysis.sh", "invented"]'),
        (b'entry = ["sh", "analysis.sh"]', b'entry = ["sh", "-x", "analysis.sh"]'),
        (b'steps = ["read", "export"]', b'steps = ["export", "read"]'),
    ],
)
def test_approve_refuses_another_project_file_than_the_previewed_one(
    site: Site,
    capsys: pytest.CaptureFixture[str],
    old: bytes,
    new: bytes,
) -> None:
    oid = put_commit(site, committed_spec(site))
    assert preview(site, oid) == cli.EXIT_OK
    out = capsys.readouterr().out
    shape_digest, bound = shown(out, "shape"), shown(out, "binding")
    other = site.base / "other.toml"
    other.write_bytes(project(site).replace(old, new))
    assert other.read_bytes() != project(site)
    # With the hash the preview showed, and with the one of the other file.
    for digest in (bound, None):
        if digest is None:
            cli.main(["--config", str(other), "shape", str(export_file(site))])
            digest = shown(capsys.readouterr().out, "binding")
        assert approve(site, oid, shape_digest, digest, "--config", str(other)) == cli.EXIT_REFUSED
        capsys.readouterr()
    assert [e.purpose for e in site.entries()] == ["preview"]


def export_file(site: Site) -> Path:
    path = site.base / "export.tsv"
    path.write_bytes(EXPORT.encode())
    return path


def test_the_project_name_alone_is_not_bound(
    site: Site,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """A label (section 9): approve shows the name of the file it read."""
    oid = put_commit(site, committed_spec(site))
    assert preview(site, oid) == cli.EXIT_OK
    out = capsys.readouterr().out
    other = site.base / "other.toml"
    other.write_bytes(project(site).replace(b'name = "example"', b'name = "another"'))
    args = (shown(out, "shape"), shown(out, "binding"), "--config", str(other))
    assert approve(site, oid, *args) == cli.EXIT_OK
    assert "  project another\n" in capsys.readouterr().out


def test_approve_takes_the_project_file_of_the_commit_it_approves(
    site: Site,
    capsys: pytest.CaptureFixture[str],
) -> None:
    oid = put_commit(site, committed_spec(site))
    assert preview(site, oid) == cli.EXIT_OK
    out = capsys.readouterr().out
    low = project(site).replace(b"pids = 64", b"pids = 63")
    later = put_commit(site, committed_spec(site, **{"airlock.toml": low}))
    source = ["--config-in-commit", "airlock.toml", "--repo", str(site.repo)]
    args = (shown(out, "shape"), shown(out, "binding"))
    assert approve(site, later, *args, *source) == cli.EXIT_REFUSED
    assert "binding hash" in capsys.readouterr().out
    assert approve(site, oid, *args, *source) == cli.EXIT_OK


# --- from Windows -----------------------------------------------------------------------------


def test_the_launcher_sends_what_it_took_from_the_commit(
    site: Site,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    oid = put_commit(site, committed_spec(site))
    sent: dict[str, Any] = {}

    def forward(_config: Config, command: list[str], stdin: bytes | None = None) -> int:
        sent.update(command=command, stdin=stdin)
        return 0

    def keep(_config: Config, data: bytes) -> str:
        sent["project"] = data
        return "/kept"

    monkeypatch.setattr(cli, "_forward", forward)
    monkeypatch.setattr(cli, "_send_project", keep)
    monkeypatch.setattr(cli, "runner_copy", lambda *_args: "ok")
    argv = ["preview", oid, *INSIDE, "--repo", str(site.repo), "--by", "tester"]
    assert cli._launch(cli.build_parser(launcher=True).parse_args(argv)) == 0
    # The runner host gets what it always gets: nothing there changes.
    assert sent["command"] == ["--config", "/kept", "preview-receive", oid, "--by", "tester"]
    assert sent["project"] == project(site)
    streams = cli.split_payload(sent["stdin"])
    assert streams is not None and standin.digest(streams[1]) == same_as_folder(tmp_path)

    argv = [
        "approve", "0" * 64, "--binding-hash", "0" * 64, "--commit", oid, "--vault", "rehearsal",
        "--by", "tester", "--config-in-commit", "airlock.toml", "--repo", str(site.repo),
    ]  # fmt: skip
    sent.clear()
    assert cli._launch(cli.build_parser(launcher=True).parse_args(argv)) == 0
    assert sent["project"] == project(site) and sent["command"][:3] == [
        "--config", "/kept", "approve",
    ]  # fmt: skip
    assert "--repo" not in sent["command"] and "--config-in-commit" not in sent["command"]
