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
    unix_sockets_available,
)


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
