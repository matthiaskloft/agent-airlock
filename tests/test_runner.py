import dataclasses

import pytest

from agent_airlock.config import Config, ExportRules, RunSettings, WindowsHost
from agent_airlock.runner import RunnerError, RunPaths, podman_argv

DIGEST = "sha256:" + "ab" * 32
OTHER = "sha256:" + "cd" * 32
NAME = "airlock-run-0123456789abcdef"
SETTINGS = RunSettings(
    entry=("tool", "render", "main.src"),
    steps=("a", "b"),
    code=("analysis.R",),
    memory="8g",
    pids=512,
    cpus="2",
    time_limit=3600,
    output_size="64m",
    output_entries=10000,
    log_size="1m",
)


def settings(**changes: object) -> RunSettings:
    return dataclasses.replace(SETTINGS, **changes)


def make_config(**changes: object) -> Config:
    config = Config(
        name="example",
        export=ExportRules(
            max_lines=2000, estimate_digits=4, n_base=10, count_base=1, count_mask_below=10
        ),
        runs_per_day=0,
        run=SETTINGS,
        image_digests=(DIGEST,),
        windows=WindowsHost(),
    )
    return dataclasses.replace(config, **changes)


PATHS = RunPaths(code="/srv/x/code", data="/srv/x/data", out="/srv/x/out")


def argv(
    paths: RunPaths = PATHS, digest: str = DIGEST, config: Config | None = None, name: str = NAME
) -> list[str]:
    return podman_argv(config or make_config(), paths, digest, name)


def test_exact_argv() -> None:
    assert argv() == [
        "podman",
        "run",
        "--rm",
        "--name=" + NAME,
        "--log-driver=passthrough",
        "--network=none",
        "--read-only",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges",
        "--userns=keep-id:uid=65534,gid=65534",
        "--user=65534:65534",
        "--tmpfs=/tmp:rw,noexec,nosuid,size=1g",
        "--memory=8g",
        "--memory-swap=8g",
        "--pids-limit=512",
        "--cpus=2",
        "--timeout=3600",
        "--env=HOME=/tmp",
        "--workdir=/code",
        "--volume=/srv/x/code:/code:ro",
        "--volume=/srv/x/data:/data:ro",
        "--volume=/srv/x/out:/out:rw",
        "--pull=never",
        "--http-proxy=false",
        DIGEST,
        "tool",
        "render",
        "main.src",
    ]


@pytest.mark.parametrize(
    "flag",
    [
        "--network=none",
        "--read-only",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges",
        "--rm",
        "--pull=never",
        "--http-proxy=false",
        "--log-driver=passthrough",
        "--volume=/srv/x/data:/data:ro",
        "--volume=/srv/x/code:/code:ro",
    ],
)
def test_required_flags(flag: str) -> None:
    assert flag in argv()


def test_data_never_writable() -> None:
    assert not any("/data:rw" in a for a in argv())


def test_unapproved_digest() -> None:
    with pytest.raises(RunnerError):
        argv(digest=OTHER)


def test_no_approved_digests() -> None:
    with pytest.raises(RunnerError):
        argv(config=make_config(image_digests=()))


@pytest.mark.parametrize(
    "digest",
    [
        "image:latest",
        "sha256:" + "ab" * 31,
        "sha256:" + "AB" * 32,
        DIGEST + "\n",
        "",
        "sha256:latest",
    ],
)
def test_bad_digest_even_if_listed(digest: str) -> None:
    with pytest.raises(RunnerError):
        argv(digest=digest, config=make_config(image_digests=(digest,)))


@pytest.mark.parametrize(
    "bad",
    [
        "srv/x/code",
        "",
        "/",
        "/srv/x:y",
        "/srv/x,y",
        "/srv/../x",
        "/srv/x/..",
        "/srv/./x",
        "/srv//x",
        "/srv/x/",
        "/srv/x\n",
        "/srv/\tx",
        "/srv/x\x00",
        "/srv/x\x7f",
        "/srv/ä",
    ],
)
@pytest.mark.parametrize("which", ["code", "data", "out"])
def test_bad_path(bad: str, which: str) -> None:
    paths = dataclasses.replace(PATHS, **{which: bad})
    with pytest.raises(RunnerError):
        argv(paths)


def test_equal_paths() -> None:
    with pytest.raises(RunnerError):
        argv(RunPaths(code="/srv/x/a", data="/srv/x/a", out="/srv/x/o"))
    with pytest.raises(RunnerError):
        argv(RunPaths(code="/srv/x/a", data="/srv/x/d", out="/srv/x/a"))
    with pytest.raises(RunnerError):
        argv(RunPaths(code="/srv/x/c", data="/srv/x/a", out="/srv/x/a"))


def test_nested_paths() -> None:
    with pytest.raises(RunnerError):
        argv(RunPaths(code="/srv/x", data="/srv/x/data", out="/srv/y"))
    with pytest.raises(RunnerError):
        argv(RunPaths(code="/srv/x/code", data="/srv/y", out="/srv/x"))
    with pytest.raises(RunnerError):
        argv(RunPaths(code="/srv/a", data="/srv/b", out="/srv/b/out"))


def test_sibling_with_common_prefix_is_not_nested() -> None:
    result = argv(RunPaths(code="/srv/x/code", data="/srv/x/code2", out="/srv/x/code-out"))
    assert "--volume=/srv/x/code2:/data:ro" in result


def test_empty_entry() -> None:
    config = make_config(run=settings(entry=()))
    with pytest.raises(RunnerError):
        argv(config=config)


def test_empty_first_entry_element() -> None:
    config = make_config(run=settings(entry=("", "x")))
    with pytest.raises(RunnerError):
        argv(config=config)


def test_nul_in_entry() -> None:
    config = make_config(run=settings(entry=("tool", "a\x00b")))
    with pytest.raises(RunnerError):
        argv(config=config)


@pytest.mark.parametrize(
    "memory", ["", "8", "8G", "0g", "8g\n", "-1g", "8 g", "1234567m", "15m", "257g", "999999g"]
)
def test_bad_memory(memory: str) -> None:
    config = make_config(run=settings(memory=memory))
    with pytest.raises(RunnerError):
        argv(config=config)


@pytest.mark.parametrize("pids", [0, 15, 4097, 65536, -1, True, "64"])
def test_bad_pids(pids: int) -> None:
    config = make_config(run=settings(pids=pids))
    with pytest.raises(RunnerError):
        argv(config=config)


def test_error_never_echoes_path() -> None:
    with pytest.raises(RunnerError) as info:
        argv(RunPaths(code="/srv/zq7secret:x", data="/srv/x/d", out="/srv/x/o"))
    assert "zq7secret" not in str(info.value)


@pytest.mark.parametrize(
    "paths",
    [
        RunPaths(code="/srv/x/code", data="/srv/x/CODE", out="/srv/x/out"),
        RunPaths(code="/srv/x/code", data="/srv/x/data", out="/SRV/X/Data/out"),
        RunPaths(code="/Srv/X", data="/srv/x/data", out="/srv/out"),
    ],
)
def test_paths_overlap_ignoring_case(paths: RunPaths) -> None:
    with pytest.raises(RunnerError, match="paths_overlap"):
        argv(paths)


def test_paths_differing_beyond_case_allowed() -> None:
    assert argv(RunPaths(code="/srv/x/Code", data="/srv/x/datA", out="/srv/x/OUT"))


@pytest.mark.parametrize("memory", ["16m", "256m", "256g"])
def test_swap_equals_memory(memory: str) -> None:
    config = make_config(run=settings(memory=memory))
    result = argv(config=config)
    assert f"--memory={memory}" in result
    assert f"--memory-swap={memory}" in result


@pytest.mark.parametrize("pids", [16, 4096])
def test_pids_bounds_allowed(pids: int) -> None:
    assert f"--pids-limit={pids}" in argv(config=make_config(run=settings(pids=pids)))


# --- limits added to the command -------------------------------------------------------------


@pytest.mark.parametrize(
    "cpus",
    [
        "",
        "0",
        "0.0",
        "0.00",
        "2.",
        ".5",
        "1.234",
        "1000",
        "64.01",
        "999.99",
        "02",
        "-1",
        "2 ",
        2,
        True,
    ],
)
def test_bad_cpus(cpus: object) -> None:
    with pytest.raises(RunnerError, match="bad_cpus"):
        argv(config=make_config(run=settings(cpus=cpus)))


@pytest.mark.parametrize("cpus", ["0.01", "0.5", "1", "16", "64", "64.00"])
def test_cpus_in_argv(cpus: str) -> None:
    assert f"--cpus={cpus}" in argv(config=make_config(run=settings(cpus=cpus)))


@pytest.mark.parametrize("limit", [0, -1, 1, 9, 86401, 604800, True, 1.5, "60"])
def test_bad_time_limit(limit: object) -> None:
    with pytest.raises(RunnerError, match="bad_time_limit"):
        argv(config=make_config(run=settings(time_limit=limit)))


@pytest.mark.parametrize("limit", [10, 86400])
def test_time_limit_in_argv(limit: int) -> None:
    assert f"--timeout={limit}" in argv(config=make_config(run=settings(time_limit=limit)))


@pytest.mark.parametrize(
    "size", ["", "8", "8M", "0m", "1t", "1234567k", "1023", "1025m", "2g", 64, None]
)
def test_bad_output_size(size: object) -> None:
    with pytest.raises(RunnerError, match="bad_output_size"):
        argv(config=make_config(run=settings(output_size=size)))


@pytest.mark.parametrize("entries", [0, 15, 100001, True, 16.0, "64"])
def test_bad_output_entries(entries: object) -> None:
    with pytest.raises(RunnerError, match="bad_output_entries"):
        argv(config=make_config(run=settings(output_entries=entries)))


@pytest.mark.parametrize("entries", [16, 100000])
def test_output_entries_bounds_accepted(entries: int) -> None:
    argv(config=make_config(run=settings(output_entries=entries)))


@pytest.mark.parametrize("size", ["", "8", "0k", "2m", "1025k", "65m", "1g", 1024])
def test_bad_log_size(size: object) -> None:
    with pytest.raises(RunnerError, match="bad_log_size"):
        argv(config=make_config(run=settings(log_size=size)))


@pytest.mark.parametrize(
    "name", ["", "airlock-run-0123", "airlock-run-0123456789ABCDEF", "x", NAME + "\n", 1]
)
def test_bad_name(name: object) -> None:
    with pytest.raises(RunnerError, match="bad_name"):
        argv(name=name)  # type: ignore[arg-type]


def test_log_driver_is_passthrough_and_only_once() -> None:
    result = argv()
    assert [a for a in result if a.startswith("--log-driver")] == ["--log-driver=passthrough"]
