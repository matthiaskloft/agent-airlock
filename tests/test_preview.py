"""`airlock preview`: from a commit and a folder of invented data to a recorded shape that
`approve` accepts, and what it leaves behind (docs/formats.md, section 12). The container is a
stand-in (tests/fake_podman.py); real podman is in tests/product/test_preview_run.py."""

from __future__ import annotations

import contextlib
import dataclasses
import io
import json
import re
import shutil
import signal
import subprocess
import sys
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
import settingsfiles

from agent_airlock import binding, cli, code, execute, export, ledger, runner, standin, zone
from agent_airlock.config import Config, load_config
from agent_airlock.hosts import linux

FAKE = (sys.executable, str(Path(__file__).with_name("fake_podman.py")))
IMAGE = "sha256:" + "5e" * 32
OTHER_IMAGE = "sha256:" + "6f" * 32
VAULT = "rehearsal"
LEFT = "airlock-run-" + "ab" * 8
HEADER = "table\trow\tcolumn\tkind\tvalue\n"
EXPORT = HEADER + "tab1\trow_a\tn\tn\t120\n"
OTHER_SHAPE = HEADER + "tab1\trow_b\tn\tn\t120\n"

CONFIG = f"""
[project]
name = "example"

[export]
max_lines = 100
estimate_digits = 4
n_base = 10
count_base = 1
count_mask_below = 10

[limits]
runs_per_day = 0

[run]
entry = ["sh", "analysis.sh"]
steps = ["read", "export"]
code = ["analysis.sh"]
memory = "1g"
pids = 64
cpus = "1"
time_limit = 600
output_size = "16m"
output_entries = 1000
log_size = "256k"

[image]
digests = ["{IMAGE}"]
"""

GIT = code.find_git()


def git(repo: Path, *args: str) -> str:
    env = code.git_environment()
    for name in ("AUTHOR", "COMMITTER"):
        env[f"GIT_{name}_NAME"] = "tester"
        env[f"GIT_{name}_EMAIL"] = "tester@example.org"
    done = subprocess.run([GIT, "-C", str(repo), *args], capture_output=True, check=True, env=env)
    return done.stdout.decode().strip()


def make_commit(repo: Path, text: str) -> str:
    (repo / "analysis.sh").write_bytes(text.encode())
    git(repo, "add", "analysis.sh")
    git(repo, "commit", "-q", "-m", "invented")
    return git(repo, "rev-parse", "HEAD")


@dataclasses.dataclass
class Site:
    base: Path
    repo: Path
    standin: Path
    work: Path
    out: Path
    ledger: Path
    shapes: Path
    log: Path
    commit: str

    def config(self) -> Config:
        from agent_airlock import owner

        settings = owner.parse((self.base / "owner.toml").read_bytes())
        return load_config(self.base / "airlock.toml", settings)

    def run(self, *args: str) -> int:
        return cli.main(["--config", str(self.base / "airlock.toml"), *args])

    def preview(self, *more: str, commit: str | None = None) -> int:
        return self.run(
            "preview", commit or self.commit, "--standin", str(self.standin),
            "--repo", str(self.repo), "--by", "tester", *more,
        )  # fmt: skip

    def approve(self, shape_digest: str, bound: str, commit: str | None = None) -> int:
        return self.run(
            "approve", str(self.shapes / f"{shape_digest}.shape"), "--binding-hash", bound,
            "--commit", commit or self.commit, "--vault", VAULT, "--by", "tester",
            "--ledger", str(self.ledger),
        )  # fmt: skip

    def entries(self) -> tuple[ledger.Entry, ...]:
        return ledger.verify(self.ledger)

    def left(self) -> list[str]:
        """What a preview left in the code, data and output folders (the lock files stay)."""
        folders = (self.work, self.work.with_name("data"))
        return sorted(
            p.name for folder in folders for p in folder.iterdir() if p.name != ".lock"
        ) + sorted(p.name for p in self.out.iterdir())

    def say(self, variable: str, data: str, patch: pytest.MonkeyPatch) -> None:
        source = self.base / variable
        source.write_bytes(data.encode("latin-1"))
        patch.setenv(variable, str(source))


def empty_folder(out: Path, _entries: int = 0) -> None:
    for item in out.iterdir():
        shutil.rmtree(item) if item.is_dir() else item.unlink()


def make_portable(monkeypatch: pytest.MonkeyPatch) -> None:
    """On the runner host the real calls run. A tmpfs of a fixed size needs root, and Windows
    lacks the POSIX calls, so those are stood in for; test_runner_run.py tests them."""

    def area(out: Path, _limit: int, _entries: int) -> int:
        if any(out.iterdir()):
            raise runner.RunnerError("output_area_not_empty")
        return 0o700

    monkeypatch.setattr(runner, "check_output_area", area)
    if sys.platform != "win32":
        return
    monkeypatch.setattr(runner, "run_lock", contextlib.nullcontext)
    monkeypatch.setattr(runner, "_check_path", lambda _path: None)
    monkeypatch.setattr(runner, "restore_output_root", lambda _out, _mode: None)
    monkeypatch.setattr(runner, "clear_output", empty_folder)


@pytest.fixture
def site(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Site]:
    settingsfiles.write(tmp_path, CONFIG)
    settingsfiles.trust(monkeypatch, tmp_path)
    folders = {
        n: tmp_path / n for n in ("repo", "standin", "work", "data", "out", "shapes", "runtime")
    }
    for place in folders.values():
        place.mkdir(mode=0o700)
    repo = folders["repo"]
    git(repo, "init", "-q")
    commit = make_commit(repo, "true\n")
    (folders["standin"] / "table.csv").write_bytes(b"invented")
    log, ledger_file = tmp_path / "calls.log", tmp_path / "ledger.jsonl"
    monkeypatch.setattr(zone, "LEDGER_PATH", ledger_file.as_posix())
    monkeypatch.setattr(zone, "SHAPES_DIR", folders["shapes"].as_posix())
    monkeypatch.setattr(zone, "check_ledger", lambda _path: None)
    monkeypatch.setattr(zone, "is_ledger", lambda _path: False)
    for name, constant in (("work", "CODE_DIR"), ("data", "DATA_DIR")):
        monkeypatch.setattr(zone, constant, str(folders[name]))
    monkeypatch.setattr(zone, "check_code_dir", lambda: None)
    monkeypatch.setattr(zone, "check_data_dir", lambda: None)
    monkeypatch.setattr(zone, "keep", lambda path, data: Path(path).write_bytes(data))
    monkeypatch.setattr(linux, "OUTPUT_AREA", str(folders["out"]))
    monkeypatch.setenv("XDG_RUNTIME_DIR", str(folders["runtime"]))
    monkeypatch.setenv("FAKE_PODMAN_LOG", str(log))
    monkeypatch.setenv("FAKE_PODMAN_MODE", "export")
    monkeypatch.setattr(cli, "_interrupt_on_signals", lambda: None)
    monkeypatch.setitem(execute.execute.__kwdefaults__, "podman", FAKE)
    monkeypatch.setattr(sys, "stdin", io.StringIO("yes\n" * 20))
    make_portable(monkeypatch)
    site = Site(
        tmp_path, repo, folders["standin"], folders["work"], folders["out"], ledger_file,
        folders["shapes"], log, commit,
    )  # fmt: skip
    site.say("FAKE_PODMAN_EXPORT", EXPORT, monkeypatch)
    yield site


def shown(out: str, name: str) -> str:
    found = re.findall(rf"^{name} ([0-9a-f]{{64}})$", out, re.MULTILINE)
    assert len(found) == 1, out
    return str(found[0])


def calls(site: Site) -> list[str]:
    return site.log.read_text(encoding="utf-8").splitlines() if site.log.exists() else []


def ran(site: Site) -> list[str]:
    return [line for line in calls(site) if line.startswith("run ")]


# --- the record and what approve accepts -----------------------------------------------------


def test_the_recorded_preview_is_what_approve_accepts(
    site: Site, capsys: pytest.CaptureFixture[str]
) -> None:
    assert site.preview() == cli.EXIT_OK
    out = capsys.readouterr().out
    shape_digest, bound = shown(out, "shape"), shown(out, "binding")
    assert out.endswith(f"preview 1 recorded for commit {site.commit}\n")
    (entry,) = site.entries()
    assert (entry.purpose, entry.commit, entry.image) == ("preview", site.commit, IMAGE)
    assert entry.shape == shape_digest
    assert entry.settings == binding.binding_of(site.config(), shape_digest, "").settings
    assert entry.standin == standin.digest(standin.pack(site.standin))
    assert site.left() == []
    (command,) = ran(site)
    assert "--network=none" in command and ":/code:ro " in command and ":/data:ro " in command
    assert "data table.csv invented" in calls(site)

    other = make_commit(site.repo, "false\n")
    assert site.approve(shape_digest, bound, commit=other) == cli.EXIT_REFUSED
    assert "refused: ledger: no_preview\n" in capsys.readouterr().out
    assert len(site.entries()) == 1
    assert site.approve(shape_digest, bound) == cli.EXIT_OK
    assert capsys.readouterr().out.endswith("approval 2\n")


def test_approve_refuses_another_shape_and_other_settings(
    site: Site, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    assert site.preview() == cli.EXIT_OK
    shape_digest = shown(capsys.readouterr().out, "shape")
    # A shape `airlock shape` made, which no preview produced.
    (site.base / "other.tsv").write_bytes(OTHER_SHAPE.encode())
    other = site.base / "other.shape"
    assert site.run("shape", str(site.base / "other.tsv"), "--out", str(other)) == cli.EXIT_OK
    out = capsys.readouterr().out
    shutil.copy(other, site.shapes / f"{shown(out, 'shape')}.shape")
    assert site.approve(shown(out, "shape"), shown(out, "binding")) == cli.EXIT_REFUSED
    assert "no_preview" in capsys.readouterr().out
    # The previewed shape under other run settings.
    project = site.base / "airlock.toml"
    project.write_bytes(project.read_bytes().replace(b"pids = 64", b"pids = 63"))
    digest = binding.binding_hash(binding.binding_of(site.config(), shape_digest, ""))
    assert site.approve(shape_digest, digest) == cli.EXIT_REFUSED
    assert "no_preview" in capsys.readouterr().out
    assert [e.purpose for e in site.entries()] == ["preview"]


def test_the_ledger_itself_refuses_an_approval_without_a_preview(site: Site) -> None:
    config = site.config()
    cells, _ = export.parse_export(EXPORT.encode(), config.export)
    with pytest.raises(ledger.LedgerError, match="no_preview"):
        binding.approve(site.ledger, config, cells, commit=site.commit, vault=VAULT, by="x")
    assert not site.ledger.exists()


def test_an_approval_from_before_previews_still_verifies_and_starts_a_run(
    site: Site, monkeypatch: pytest.MonkeyPatch
) -> None:
    config = site.config()
    with monkeypatch.context() as old:  # as an older kit wrote it
        old.setattr(ledger, "_unpreviewed", lambda _entry, _entries: None)
        binding.approve(site.ledger, config, (), commit=site.commit, vault=VAULT, by="x")
    before = site.ledger.read_bytes()
    assert [e.purpose for e in site.entries()] == ["approval"]
    binding.start_run(
        site.ledger, config, commit=site.commit, image=IMAGE, vault=VAULT, approval=1, by="x"
    )
    assert site.ledger.read_bytes().startswith(before)


def two_images(site: Site) -> None:
    settings = site.base / "owner.toml"
    settings.write_bytes(
        settings.read_bytes().replace(
            f'["{IMAGE}"]'.encode(), f'["{IMAGE}", "{OTHER_IMAGE}"]'.encode()
        )
    )


def start(site: Site, image: str, approval: int) -> ledger.Entry:
    return binding.start_run(
        site.ledger, site.config(), commit=site.commit, image=image, vault=VAULT,
        approval=approval, by="x",
    )  # fmt: skip


def test_a_start_names_an_image_that_ran_this_commit(site: Site) -> None:
    two_images(site)
    assert site.preview("--image", IMAGE) == cli.EXIT_OK
    config = site.config()
    cells, _ = export.parse_export(EXPORT.encode(), config.export)
    binding.approve(site.ledger, config, cells, commit=site.commit, vault=VAULT, by="x")
    before = site.ledger.read_bytes()
    with pytest.raises(ledger.LedgerError, match="image_not_previewed"):
        start(site, OTHER_IMAGE, 2)
    assert site.ledger.read_bytes() == before
    assert site.preview("--image", OTHER_IMAGE) == cli.EXIT_OK  # recorded after the approval
    assert start(site, OTHER_IMAGE, 2).image == OTHER_IMAGE


def test_a_preview_of_another_commit_on_the_image_does_not_count(site: Site) -> None:
    two_images(site)
    assert site.preview("--image", IMAGE) == cli.EXIT_OK
    other = make_commit(site.repo, "echo other\n")
    assert site.preview("--image", OTHER_IMAGE, commit=other) == cli.EXIT_OK
    config = site.config()
    cells, _ = export.parse_export(EXPORT.encode(), config.export)
    binding.approve(site.ledger, config, cells, commit=site.commit, vault=VAULT, by="x")
    with pytest.raises(ledger.LedgerError, match="image_not_previewed"):
        start(site, OTHER_IMAGE, 3)


def test_an_approval_from_before_previews_starts_on_any_approved_image(
    site: Site, monkeypatch: pytest.MonkeyPatch
) -> None:
    two_images(site)
    config = site.config()
    cells, _ = export.parse_export(EXPORT.encode(), config.export)
    with monkeypatch.context() as old:
        old.setattr(ledger, "_unpreviewed", lambda _entry, _entries: None)
        binding.approve(site.ledger, config, cells, commit=site.commit, vault=VAULT, by="x")
    assert site.preview("--image", IMAGE) == cli.EXIT_OK  # a later preview changes nothing
    assert start(site, OTHER_IMAGE, 1).image == OTHER_IMAGE


@pytest.mark.parametrize("name", ["check_ledger", "check_code_dir", "check_data_dir"])
def test_a_preview_runs_nothing_where_a_place_is_refused(
    name: str, site: Site, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def refuse(*_: object) -> None:
        raise zone.ZoneError("own_folder_open_to_others")

    monkeypatch.setattr(zone, name, refuse)
    assert site.preview() == cli.EXIT_REFUSED
    assert "own_folder_open_to_others" in capsys.readouterr().out
    assert not ran(site) and not site.ledger.exists() and site.left() == []


def test_a_preview_takes_a_closed_window_as_ctrl_c(
    site: Site, monkeypatch: pytest.MonkeyPatch
) -> None:
    called: list[bool] = []
    monkeypatch.setattr(cli, "_interrupt_on_signals", lambda: called.append(True))
    assert site.preview() == cli.EXIT_OK
    assert called == [True]


def test_the_run_lock_is_held_for_all_of_a_run(site: Site, monkeypatch: pytest.MonkeyPatch) -> None:
    held: list[bool] = []
    seen: list[tuple[str, bool]] = []

    @contextlib.contextmanager
    def lock() -> Iterator[None]:
        held.append(True)
        try:
            yield
        finally:
            held.pop()

    def watch(module: object, name: str) -> None:
        real = getattr(module, name)

        def watched(*args: Any, **kwargs: Any) -> Any:
            seen.append((name, bool(held)))
            return real(*args, **kwargs)

        monkeypatch.setattr(module, name, watched)

    monkeypatch.setattr(runner, "run_lock", lock)
    watch(runner, "clear_leftovers")
    watch(code, "code_folder")
    watch(runner, "locked_run")
    assert site.preview() == cli.EXIT_OK
    assert {name for name, _ in seen} == {"clear_leftovers", "code_folder", "locked_run"}
    assert all(locked for _, locked in seen) and seen[-1][0] == "clear_leftovers"


def test_a_data_folder_that_cannot_be_made_is_named(
    site: Site, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    missing = str(site.base / "absent" / "data")
    monkeypatch.setattr(zone, "DATA_DIR", missing)
    assert site.preview() == cli.EXIT_USAGE
    out = capsys.readouterr().out
    assert f"refused: {missing}: bad_parent" in out and "refused: code:" not in out
    assert not ran(site)


@pytest.mark.parametrize(
    ("field", "value", "refusal"),
    [
        ("standin", "x", "bad_standin"),
        ("decision", "refused", "bad_decision"),
        ("image", "", "run_without_image"),
        ("file", "export.tsv", "bad_"),
        ("direction", "out", "bad_direction"),
    ],
)
def test_a_preview_line_has_one_form(site: Site, field: str, value: str, refusal: str) -> None:
    assert site.preview() == cli.EXIT_OK
    line = json.loads(site.ledger.read_bytes())
    line[field] = value
    if field == "file":
        line["sha256"] = "0" * 64
    site.ledger.write_bytes(
        (json.dumps(line, sort_keys=True, separators=(",", ":")) + "\n").encode()
    )
    with pytest.raises(ledger.LedgerError, match=refusal):
        site.entries()


# --- failures, and what is left ---------------------------------------------------------------


def test_a_failed_run_shows_step_and_messages_and_records_nothing(
    site: Site, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("FAKE_PODMAN_CODE", "3")
    site.say("FAKE_PODMAN_STEP", "read\n", monkeypatch)
    hostile = "plain\r\x1b[2Kbinding " + "0" * 64 + "\n" + "x" * 76 + "preview 9 recorded\t.\n"
    site.say("FAKE_PODMAN_SAY", hostile, monkeypatch)
    assert site.preview() == cli.EXIT_REFUSED
    out = capsys.readouterr().out
    assert "preview: failed\nfailed step: read\n" in out
    assert f"  plain??[2Kbinding {'0' * 64}"[:78] in out
    assert "\x1b" not in out and "\r" not in out
    # Nothing the run printed reaches column 0, not even by wrapping a long line.
    assert not re.search(r"^(binding|preview 9)", out, re.MULTILINE)
    assert "  preview 9 recorded .\n" in out
    assert max(len(line) for line in out.splitlines() if line.startswith("  ")) == 78
    assert not site.ledger.exists() and not list(site.shapes.iterdir())
    assert site.left() == []


@pytest.mark.parametrize("step", ["reads", "read; rm", "x" * 200])
def test_only_a_listed_step_is_shown(
    site: Site, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch, step: str
) -> None:
    monkeypatch.setenv("FAKE_PODMAN_CODE", "3")
    site.say("FAKE_PODMAN_STEP", step, monkeypatch)
    assert site.preview() == cli.EXIT_REFUSED
    out = capsys.readouterr().out
    assert "failed step: not reported\n" in out and step not in out


def test_an_export_the_gate_refuses_is_not_recorded(
    site: Site, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    site.say("FAKE_PODMAN_EXPORT", HEADER + "tab1\trow_a\tn\tcount\t1\n", monkeypatch)
    assert site.preview() == cli.EXIT_REFUSED
    out = capsys.readouterr().out
    assert "preview: export_refused\nrefused: line 2: bad_value (value)\n" in out
    assert not site.ledger.exists() and site.left() == []


def test_a_run_without_an_export_is_not_recorded(
    site: Site, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("FAKE_PODMAN_EXPORT")
    assert site.preview() == cli.EXIT_REFUSED
    assert "preview: export_missing\n" in capsys.readouterr().out
    assert not site.ledger.exists() and site.left() == []


def test_ctrl_c_after_the_run_leaves_nothing(
    site: Site, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    def interrupted(*_args: object) -> Any:
        assert list(site.out.iterdir())  # the run has written its output
        raise KeyboardInterrupt

    monkeypatch.setattr(execute, "_judge", interrupted)
    assert site.preview() == cli.EXIT_USAGE
    assert cli.INTERRUPTED in capsys.readouterr().err
    assert site.left() == [] and not site.ledger.exists()


def test_what_an_interrupted_preview_left_is_removed_by_the_next(
    site: Site, monkeypatch: pytest.MonkeyPatch
) -> None:
    for kind in ("code", "data"):
        parent = site.work if kind == "code" else site.work.with_name("data")
        left = parent / f"airlock-{kind}-{'0' * 16}"
        (left / kind).mkdir(parents=True)
        (left / kind / "file").write_bytes(b"old")
    (site.out / "export.tsv").write_bytes(b"old")
    listed = site.base / "containers"
    listed.write_text(LEFT, encoding="utf-8")
    monkeypatch.setenv("FAKE_PODMAN_PS_FILE", str(listed))
    assert site.preview() == cli.EXIT_OK
    assert f"rm --force --time=0 --ignore {LEFT}" in calls(site)
    assert site.left() == []


def test_a_clean_up_that_fails_is_said(
    site: Site, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("FAKE_PODMAN_INFO", "{}")  # the run is refused
    real = code._remove

    def stuck(folder: Path) -> None:
        if folder.name.startswith("airlock-code-"):
            raise code.CodeError("cleanup_failed")
        real(folder)

    monkeypatch.setattr(code, "_remove", stuck)
    assert site.preview() == cli.EXIT_USAGE
    captured = capsys.readouterr()
    assert captured.out.startswith(cli.INVENTED_ONLY)
    assert "refused: podman_too_old\n" in captured.out
    assert "note: the code folder was not removed: cleanup_failed\n" in captured.err


# --- the question, the image and the arguments -----------------------------------------------


@pytest.mark.parametrize("typed", ["", "no\n", "y\n"])
def test_without_a_yes_nothing_is_read(
    site: Site, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch, typed: str
) -> None:
    def never(*_args: object) -> bytes:
        raise AssertionError("read")

    monkeypatch.setattr(standin, "pack", never)
    monkeypatch.setattr(code, "pack", never)
    monkeypatch.setattr(sys, "stdin", io.StringIO(typed))
    assert site.preview() == cli.EXIT_REFUSED
    out = capsys.readouterr().out
    assert "Never give confidential data" in out and "nothing was read or run" in out
    assert calls(site) == []


def test_the_help_says_never_confidential_data(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit):
        cli.main(["preview", "--help"])
    assert "Never give confidential data" in " ".join(capsys.readouterr().out.split())


def test_an_image_must_be_approved_and_named_if_there_are_two(
    site: Site, capsys: pytest.CaptureFixture[str]
) -> None:
    assert site.preview("--image", OTHER_IMAGE) == cli.EXIT_REFUSED
    settings = site.base / "owner.toml"
    settings.write_bytes(
        settings.read_bytes().replace(
            f'["{IMAGE}"]'.encode(), f'["{IMAGE}", "{OTHER_IMAGE}"]'.encode()
        )
    )
    assert site.preview() == cli.EXIT_REFUSED
    assert not ran(site)
    assert site.preview("--image", OTHER_IMAGE) == cli.EXIT_OK
    assert site.entries()[0].image == OTHER_IMAGE


def test_a_commit_that_cannot_be_packed_is_refused(
    site: Site, capsys: pytest.CaptureFixture[str]
) -> None:
    assert site.preview(commit="0" * 40) == cli.EXIT_REFUSED
    assert "refused: code: not_a_commit" in capsys.readouterr().out
    assert not ran(site)


# --- the shared part --------------------------------------------------------------------------


def shared(site: Site, tmp_path: Path, before_start: Any) -> execute.Executed:
    data = tmp_path / "given"
    data.mkdir()
    stream = code.pack(site.repo, site.commit)
    return execute.execute(
        site.config(), stream, site.commit, data, IMAGE, code_dir=site.work, out=site.out,
        podman=FAKE, before_start=before_start,
    )  # fmt: skip


def test_before_start_is_called_after_the_checks_and_before_the_container(
    site: Site, tmp_path: Path
) -> None:
    seen: list[list[str]] = []
    done = shared(site, tmp_path, lambda: seen.append(calls(site)))
    assert done.outcome == "finished"
    assert [line.split()[0] for line in seen[0]][-2:] == ["info", "ps"]
    assert not any(line.startswith("run ") for line in seen[0]) and ran(site)


def test_no_container_starts_when_before_start_refuses(site: Site, tmp_path: Path) -> None:
    def refuse() -> None:
        raise ledger.LedgerError("run_open")

    with pytest.raises(ledger.LedgerError, match="run_open"):
        shared(site, tmp_path, refuse)
    assert not ran(site) and site.left() == []


# --- from Windows -----------------------------------------------------------------------------


def test_the_launcher_sends_the_two_streams_after_asking(
    site: Site, monkeypatch: pytest.MonkeyPatch
) -> None:
    sent: dict[str, Any] = {}

    def forward(_config: Config, command: list[str], stdin: bytes | None = None) -> int:
        sent.update(command=command, stdin=stdin)
        return 0

    monkeypatch.setattr(cli, "_forward", forward)
    monkeypatch.setattr(cli, "_send_project", lambda _config, _data: "/kept")
    monkeypatch.setattr(cli, "runner_copy", lambda *_args: "ok")
    args = [
        "--config", str(site.base / "airlock.toml"), "preview", site.commit,
        "--standin", str(site.standin), "--repo", str(site.repo), "--by", "tester",
    ]  # fmt: skip
    parsed = cli.build_parser(launcher=True).parse_args(args)
    assert cli._launch(parsed) == 0
    assert sent["command"] == [
        "--config", "/kept", "preview-receive", site.commit, "--by", "tester"
    ]  # fmt: skip
    streams = cli.split_payload(sent["stdin"])
    assert streams is not None
    assert code.inspect_pack(streams[0]) == 3 and streams[1] == standin.pack(site.standin)

    sent.clear()
    monkeypatch.setattr(sys, "stdin", io.StringIO("no\n"))
    monkeypatch.setattr(cli, "_send_project", lambda _config, _data: pytest.fail("sent"))
    assert cli._launch(parsed) == cli.EXIT_REFUSED and not sent


def receive(site: Site, payload: bytes, monkeypatch: pytest.MonkeyPatch) -> int:
    monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(io.BytesIO(payload)))
    return site.run("preview-receive", site.commit, "--by", "tester")


def test_what_was_sent_is_run_and_recorded(site: Site, monkeypatch: pytest.MonkeyPatch) -> None:
    payload = cli.preview_payload(code.pack(site.repo, site.commit), standin.pack(site.standin))
    assert receive(site, payload, monkeypatch) == cli.EXIT_OK
    assert site.entries()[0].purpose == "preview"


@pytest.mark.parametrize(
    "payload",
    [b"", b"airlock-preview 1\n", b"airlock-preview 1\n99\nx", b"airlock-preview 2\n0\n"],
)
def test_other_input_is_refused(
    site: Site, monkeypatch: pytest.MonkeyPatch, payload: bytes
) -> None:
    assert receive(site, payload, monkeypatch) == cli.EXIT_REFUSED
    assert not ran(site)


def test_a_closed_window_ends_a_preview_like_ctrl_c() -> None:
    names = [getattr(signal, n) for n in ("SIGTERM", "SIGHUP") if hasattr(signal, n)]
    before = {number: signal.getsignal(number) for number in names}
    try:
        cli._interrupt_on_signals()
        for number in names:
            handler: Any = signal.getsignal(number)
            with pytest.raises(KeyboardInterrupt):
                handler(number, None)
    finally:
        for number, handler in before.items():
            signal.signal(number, handler)
