from __future__ import annotations

import json
import socket
from pathlib import Path

import pytest
from conftest import ModelFixture

from decision_bench.server import (
    Endpoint,
    ServerError,
    ServerSettings,
    running_server,
    server_argv,
    server_environment,
    unix_sockets_available,
)
from decision_bench.sheet import VerifyError, folder_build_files


def settings(model: Path, **kw: object) -> ServerSettings:
    return ServerSettings(model=model, context=1024, batch=512, ubatch=256, **kw)  # type: ignore[arg-type]


def test_argv_fixes_every_setting(tmp_path: Path) -> None:
    argv = server_argv(
        ["llama-server"],
        settings(
            tmp_path / "m.gguf",
            gpu_layers=0,
            threads=2,
            cache_prompt=False,
            reasoning_off=True,
            extra_flags=("--flash-attn", "on"),
        ),
        Endpoint(port=4321),
    )
    joined = " ".join(argv)
    for part in (
        "-c 1024",
        "-b 512",
        "-ub 256",
        "-np 1",
        "-s 42",
        "--offline",
        "--no-webui",
        "--no-repack",
        "--metrics",
        "-lv 4",  # the library's load messages (layers offloaded) reach the log
        "--host 127.0.0.1 --port 4321",
        "-ngl 0",
        "-t 2",
        "--no-cache-prompt",
        "--reasoning off",
        "--flash-attn on",
    ):
        assert part in joined
    socket_argv = server_argv(
        ["x"], settings(tmp_path / "m.gguf"), Endpoint(socket_path="/run/s.sock")
    )
    assert socket_argv[socket_argv.index("--host") + 1] == "/run/s.sock"
    assert "--port" not in socket_argv
    assert "-ngl" not in socket_argv
    assert "--no-cache-prompt" not in socket_argv


@pytest.mark.parametrize("use_socket", [False, *([True] if unix_sockets_available() else [])])
def test_starts_reports_build_and_stops(
    fake_command: list[str], native_model: ModelFixture, tmp_path: Path, use_socket: bool
) -> None:
    with running_server(
        fake_command,
        settings(native_model.path),
        tmp_path / "log.txt",
        use_socket=use_socket,
        start_timeout=30,
    ) as server:
        assert server.build_info == "b13559-6a72ead8"
        assert server.output_modalities == ["decisions"]
        assert server.n_vocab == 512
        assert server.endpoint.describe() == ("Unix socket" if use_socket else "127.0.0.1 (TCP)")
        status, _ = server.client.call("GET", "/health")
        assert status == 200
        client = server.client
    with pytest.raises(ServerError):
        client.call("GET", "/health", timeout=2)


def test_the_server_is_stopped_when_the_body_fails(
    fake_command: list[str], native_model: ModelFixture, tmp_path: Path
) -> None:
    holder = {}
    with (
        pytest.raises(RuntimeError),
        running_server(
            fake_command,
            settings(native_model.path),
            tmp_path / "log.txt",
            use_socket=False,
            start_timeout=30,
        ) as server,
    ):
        holder["client"] = server.client
        raise RuntimeError("boom")
    with pytest.raises(ServerError):
        holder["client"].call("GET", "/health", timeout=2)


def test_a_crash_while_starting_is_reported_with_the_log(
    fake_command: list[str],
    native_model: ModelFixture,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("FAKE_CRASH", "1")
    with (
        pytest.raises(ServerError, match="crashing as asked"),
        running_server(
            fake_command,
            settings(native_model.path),
            tmp_path / "log.txt",
            use_socket=False,
            start_timeout=30,
        ),
    ):
        pass


def test_the_server_runs_in_its_own_folder_without_llama_variables(
    fake_command: list[str],
    native_model: ModelFixture,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    env_log = tmp_path / "env.json"
    monkeypatch.setenv("FAKE_ENV_LOG", str(env_log))
    monkeypatch.setenv("LLAMA_ARG_N_GPU_LAYERS", "99")  # would fill in --gpu-layers
    monkeypatch.setenv("GGML_BACKEND_PATH", str(tmp_path / "other.dll"))  # one more backend
    monkeypatch.chdir(tmp_path)
    with running_server(
        fake_command, settings(native_model.path), tmp_path / "log.txt", use_socket=False
    ):
        pass
    seen = json.loads(env_log.read_text())
    assert seen["variables"] == []
    assert Path(seen["cwd"]).resolve() == Path(fake_command[-1]).resolve().parent
    assert server_environment({"PATH": "p", "llama_x": "1", "GGML_VK_X": "1"}) == {"PATH": "p"}


def test_a_relative_program_path_still_starts_the_server(
    fake_command: list[str],
    native_model: ModelFixture,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The server runs in the program's folder; a relative path must still find the program."""
    script = Path(fake_command[-1]).resolve()
    monkeypatch.chdir(script.parent.parent)
    relative = [*fake_command[:-1], str(Path(script.parent.name) / script.name)]
    with running_server(
        relative, settings(native_model.path), tmp_path / "log.txt", use_socket=False
    ) as server:
        assert Path(server.argv[len(fake_command) - 1]).is_absolute()


def test_a_library_link_out_of_the_program_folder_is_refused(tmp_path: Path) -> None:
    folder, outside = tmp_path / "llama", tmp_path / "elsewhere"
    folder.mkdir()
    outside.mkdir()
    (folder / "llama-server").write_bytes(b"program")
    (outside / "libggml-vulkan.so").write_bytes(b"foreign")
    (folder / "libggml.so.0").write_bytes(b"library")
    try:
        (folder / "libggml.so").symlink_to(folder / "libggml.so.0")
    except OSError:
        pytest.skip("this machine does not allow symbolic links")
    assert set(folder_build_files(folder / "llama-server")) == {"llama-server", "libggml.so.0"}
    # a link to a file in the folder that is not fingerprinted (not named like a library)
    (folder / "payload.bin").write_bytes(b"unhashed")
    (folder / "libggml-cpu.so").symlink_to(folder / "payload.bin")
    with pytest.raises(VerifyError) as err:
        folder_build_files(folder / "llama-server")
    assert err.value.code == "server_link_outside"
    (folder / "libggml-cpu.so").unlink()
    # a link out of the folder
    (folder / "libggml-vulkan.so").symlink_to(outside / "libggml-vulkan.so")
    with pytest.raises(VerifyError) as err:
        folder_build_files(folder / "llama-server")
    assert err.value.code == "server_link_outside"


def test_a_server_that_never_gets_healthy_times_out_and_is_stopped(
    fake_command: list[str],
    native_model: ModelFixture,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("FAKE_HANG", "1")
    argv_log = tmp_path / "argv.json"
    monkeypatch.setenv("FAKE_ARGV_LOG", str(argv_log))
    with (
        pytest.raises(ServerError, match="not healthy"),
        running_server(
            fake_command,
            settings(native_model.path),
            tmp_path / "log.txt",
            use_socket=False,
            start_timeout=3,
        ),
    ):
        pass
    argv = json.loads(argv_log.read_text())
    port = int(argv[argv.index("--port") + 1])
    # nothing listens there any more
    with socket.socket() as probe, pytest.raises(OSError):
        probe.settimeout(2)
        probe.connect(("127.0.0.1", port))


def test_a_missing_program_is_a_server_error(native_model: ModelFixture, tmp_path: Path) -> None:
    with (
        pytest.raises(ServerError, match="could not be started"),
        running_server(
            [str(tmp_path / "no-such-program")],
            settings(native_model.path),
            tmp_path / "log.txt",
            use_socket=False,
        ),
    ):
        pass
