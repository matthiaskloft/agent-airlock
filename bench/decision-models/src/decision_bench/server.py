"""Start one llama-server for one model file as a child process, talk to it, always stop it.

The server listens on localhost only: on a Unix socket where the platform has them (Linux,
macOS), otherwise on 127.0.0.1 at a free port. Its settings are fixed: context, batch sizes,
one slot, seed, offline, web interface off, weight repacking off. Its own output goes to a log file.
"""

from __future__ import annotations

import contextlib
import http.client
import json
import os
import signal
import socket
import subprocess
import tempfile
import time
from collections.abc import Iterator, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


class ServerError(Exception):
    """The server could not be started, did not answer, or answered with an error."""

    def __init__(self, message: str, status: int | None = None) -> None:
        super().__init__(message)
        self.status = status


@dataclass(frozen=True)
class ServerSettings:
    model: Path
    context: int
    batch: int
    ubatch: int
    seed: int = 42
    gpu_layers: int | None = None  # None: the build's default
    threads: int | None = None  # None: the build's default
    cache_prompt: bool = True
    reasoning_off: bool = False
    # The server's cross-request prompt cache in MiB. This build keeps it off for decision
    # models unless it is given (its log: "prompt cache disabled by default").
    cache_ram_mib: int | None = None
    extra_flags: tuple[str, ...] = ()


@dataclass(frozen=True)
class Endpoint:
    socket_path: str | None = None
    port: int | None = None

    def host_args(self) -> list[str]:
        if self.socket_path is not None:
            return ["--host", self.socket_path]
        assert self.port is not None
        return ["--host", "127.0.0.1", "--port", str(self.port)]

    def describe(self) -> str:
        return "Unix socket" if self.socket_path is not None else "127.0.0.1 (TCP)"


LOG_VERBOSITY = 4
REQUEST_TIMEOUT = 300  # seconds for one request, unless the run is given another


def server_argv(command: Sequence[str], settings: ServerSettings, endpoint: Endpoint) -> list[str]:
    argv = [
        *command,
        "-m",
        str(settings.model.resolve()),  # absolute: the server runs in its own folder
        *endpoint.host_args(),
        "-c",
        str(settings.context),
        "-b",
        str(settings.batch),
        "-ub",
        str(settings.ubatch),
        "-np",
        "1",
        "-s",
        str(settings.seed),
        "--offline",
        "--no-webui",
        # Weight repacking off for every model on every machine. With it on, the pinned build
        # gave answers that drift between requests on processors with Intel AMX (measured on
        # CI, see the README); off, they repeat exactly. Fixed here, not a sheet flag: it changes
        # only the memory layout the processor reads the weights from, never the model.
        "--no-repack",
        "--metrics",
        # llama.cpp writes the library's own messages (among them "offloaded N/M layers to
        # GPU" and the buffer size per device) at its trace level 4; the default 3 hides them
        # (common/log.cpp maps the library's INFO to TRACE). Only for the person reading the log.
        "-lv",
        str(LOG_VERBOSITY),
        # The log as JSON lines. Besides the messages (kept for the person reading the log), the
        # server then writes typed events; at a clean stop, the event "fit_memory_breakdown"
        # gives the memory each device holds for the model (common/fit.cpp,
        # common_memory_breakdown_print, called last in tools/server/server.cpp at b13559). That
        # is where the model ran, read as structured output, never from message text.
        "--log-jsonl",
    ]
    if settings.gpu_layers is not None:
        argv += ["-ngl", str(settings.gpu_layers)]
    if settings.threads is not None:
        argv += ["-t", str(settings.threads)]
    if not settings.cache_prompt:
        argv.append("--no-cache-prompt")
    if settings.cache_ram_mib is not None:
        argv += ["--cache-ram", str(settings.cache_ram_mib)]
    if settings.reasoning_off:
        argv += ["--reasoning", "off"]
    argv += list(settings.extra_flags)
    return argv


# Environment variables the pinned build reads besides its command line: LLAMA_ARG_* fill in
# every argument not given (common/arg.cpp, set_env), and GGML_BACKEND_PATH loads one more
# backend library from anywhere (ggml/src/ggml-backend-reg.cpp). None of them reaches the server.
_DROPPED_ENV_PREFIXES = ("LLAMA_", "GGML_")


def server_environment(environ: dict[str, str] | None = None) -> dict[str, str]:
    """The environment the server starts with: this one, without LLAMA_* and GGML_* variables."""
    source = dict(os.environ) if environ is None else environ
    return {k: v for k, v in source.items() if not k.upper().startswith(_DROPPED_ENV_PREFIXES)}


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        probe.bind(("127.0.0.1", 0))
        port: int = probe.getsockname()[1]
        return port


def unix_sockets_available() -> bool:
    return hasattr(socket, "AF_UNIX") and os.name == "posix"


class _UnixConnection(http.client.HTTPConnection):
    def __init__(self, path: str, timeout: float) -> None:
        super().__init__("localhost", timeout=timeout)
        self._path = path

    def connect(self) -> None:
        family = getattr(socket, "AF_UNIX")  # noqa: B009 - absent on Windows, never used there
        sock = socket.socket(family, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        sock.connect(self._path)
        self.sock = sock


class DuplicateKeyError(ValueError):
    """An object in the server's answer names one key twice (JSON allows it; we refuse)."""


def _unique_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise DuplicateKeyError(f"the answer names the key {key!r} twice")
        out[key] = value
    return out


@dataclass
class Client:
    endpoint: Endpoint
    timeout: float = REQUEST_TIMEOUT
    requests: int = field(default=0)

    def _connection(self, timeout: float) -> http.client.HTTPConnection:
        if self.endpoint.socket_path is not None:
            return _UnixConnection(self.endpoint.socket_path, timeout)
        assert self.endpoint.port is not None
        return http.client.HTTPConnection("127.0.0.1", self.endpoint.port, timeout=timeout)

    def call(
        self, method: str, path: str, body: Any = None, timeout: float | None = None
    ) -> tuple[int, Any]:
        """Return (status, parsed JSON). A body that is not JSON is an error."""
        conn = self._connection(self.timeout if timeout is None else timeout)
        try:
            payload = None if body is None else json.dumps(body).encode("utf-8")
            headers = {"Content-Type": "application/json"} if payload is not None else {}
            conn.request(method, path, body=payload, headers=headers)
            response = conn.getresponse()
            raw = response.read()
            status = response.status
        except (OSError, http.client.HTTPException) as err:
            raise ServerError(f"{method} {path}: no answer ({type(err).__name__})") from err
        finally:
            conn.close()
        self.requests += 1
        try:
            return status, (
                json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_keys) if raw else None
            )
        except (UnicodeDecodeError, json.JSONDecodeError) as err:
            raise ServerError(f"{method} {path}: the answer is not JSON", status) from err
        except DuplicateKeyError as err:
            raise ServerError(f"{method} {path}: {err}", status) from err

    def prompt_tokens(self) -> tuple[int, int]:
        """(prompt tokens processed, prompt tokens taken from the cache) since the start.

        Read from the server's own counters (`/metrics`, Prometheus text: one "name value"
        line per counter), not from its log.
        """
        conn = self._connection(30.0)
        try:
            conn.request("GET", "/metrics")
            response = conn.getresponse()
            text = response.read().decode("utf-8", errors="replace")
            status = response.status
        except (OSError, http.client.HTTPException) as err:
            raise ServerError(f"GET /metrics: no answer ({type(err).__name__})") from err
        finally:
            conn.close()
        if status != 200:
            raise ServerError(f"GET /metrics: status {status}", status)
        values: dict[str, float] = {}
        for line in text.splitlines():
            parts = line.split()
            if len(parts) == 2 and parts[0].startswith("llamacpp:"):
                try:
                    values[parts[0]] = float(parts[1])
                except ValueError:
                    continue
        names = ("llamacpp:prompt_tokens_total", "llamacpp:prompt_tokens_cached_total")
        if not all(name in values for name in names):
            raise ServerError("GET /metrics: the prompt token counters are missing")
        return int(values[names[0]]), int(values[names[1]])

    def post(self, path: str, body: Any) -> Any:
        status, data = self.call("POST", path, body)
        if status != 200:
            raise ServerError(f"POST {path}: status {status}: {_error_text(data)}", status)
        return data

    def get(self, path: str) -> Any:
        status, data = self.call("GET", path)
        if status != 200:
            raise ServerError(f"GET {path}: status {status}: {_error_text(data)}", status)
        return data


def _error_text(data: Any) -> str:
    if isinstance(data, dict) and isinstance(data.get("error"), dict):
        message = data["error"].get("message")
        if isinstance(message, str):
            return message[:300]
    return "(no message)"


@dataclass(frozen=True)
class RunningServer:
    client: Client
    argv: tuple[str, ...]
    endpoint: Endpoint
    build_info: str
    model_info: dict[str, Any]
    log_path: Path
    process: subprocess.Popen[bytes] | None = None

    def alive(self) -> bool:
        """Whether the server program still runs and answers its health check."""
        if self.process is not None and self.process.poll() is not None:
            return False
        try:
            status, _ = self.client.call("GET", "/health", timeout=10)
        except ServerError:
            return False
        return status == 200

    # Set when the server has stopped: where the model's weights were, or why that is not known.
    placement: dict[str, Any] = field(
        default_factory=lambda: {"shown": False, "reason": "the server has not stopped yet"}
    )

    @property
    def output_modalities(self) -> list[str]:
        arch = self.model_info.get("architecture")
        if isinstance(arch, dict):
            values = arch.get("output_modalities")
            if isinstance(values, list):
                return [str(v) for v in values]
        return []

    @property
    def n_vocab(self) -> int:
        meta = self.model_info.get("meta")
        if isinstance(meta, dict) and isinstance(meta.get("n_vocab"), int):
            value: int = meta["n_vocab"]
            return value
        raise ServerError("the server does not report the size of the vocabulary")


def _log_tail(path: Path, lines: int = 15) -> str:
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return "(no log)"
    return "\n".join(text.splitlines()[-lines:])


# On Windows the server is started in a process group of its own, so that CTRL_BREAK reaches it
# alone; llama-server treats it as an interrupt and stops cleanly (tools/server/server.cpp).
_NEW_GROUP = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)


def _stop(process: subprocess.Popen[bytes]) -> bool:
    """Stop the server; True only if it stopped cleanly on our request (exit code 0).

    A clean stop is what makes llama-server write its final memory breakdown. If the
    interrupt cannot be sent or is not obeyed in time, the server is killed and the stop is
    not clean.
    """
    if process.poll() is not None:
        return False  # it stopped by itself: whatever it wrote last is not a clean stop
    try:
        if os.name == "nt":
            process.send_signal(getattr(signal, "CTRL_BREAK_EVENT"))  # noqa: B009 - Windows only
        else:
            process.terminate()  # SIGTERM, an interrupt for llama-server
        process.wait(timeout=30)
        return process.returncode == 0
    except (OSError, ValueError, subprocess.TimeoutExpired):
        pass
    if process.poll() is None:
        process.kill()
        process.wait(timeout=15)
    return False


def read_placement(log_path: Path, clean_stop: bool, after: int = 0) -> dict[str, Any]:
    """Where the model's weights were, from the server's last "fit_memory_breakdown" event.

    Only after a clean stop, and only events written after byte `after` of the log (where the
    log ended when the server first answered /health): the same event is also written while
    the server sizes the model at its start, as a plan, and that plan must never count. Sizes
    are in MiB, as the server gives them.
    """
    if not clean_stop:
        return {"shown": False, "reason": "the server did not stop cleanly on request"}
    last: Any = None
    try:
        with log_path.open("rb") as log:
            log.seek(after)
            for raw in log:
                try:
                    event = json.loads(raw)
                except ValueError:
                    continue
                if isinstance(event, dict) and event.get("type") == "fit_memory_breakdown":
                    last = event.get("data")
    except OSError as err:
        return {"shown": False, "reason": f"the server log could not be read ({err.strerror})"}
    rows = last.get("rows") if isinstance(last, dict) else None
    if not isinstance(rows, list) or last.get("unit") != "MiB":
        return {
            "shown": False,
            "reason": "the server wrote no memory breakdown after it started answering",
        }
    devices: list[dict[str, Any]] = []
    host_model = 0
    for row in rows:
        if not isinstance(row, dict):
            return {"shown": False, "reason": "the memory breakdown has a malformed row"}
        model = row.get("model")
        if isinstance(model, bool) or not isinstance(model, int) or model < 0:
            return {"shown": False, "reason": "the memory breakdown has a malformed row"}
        if row.get("kind") == "device":
            devices.append(
                {
                    "name": str(row.get("name", "")),
                    "description": str(row.get("description", "")),
                    "model_mib": model,
                }
            )
        else:  # "host" and other buffer types live in the computer's main memory
            host_model += model
    device_model = sum(d["model_mib"] for d in devices)
    total = device_model + host_model
    return {
        "shown": True,
        "devices": devices,
        "device_model_mib": device_model,
        "host_model_mib": host_model,
        "share_on_devices": device_model / total if total else 0.0,
    }


@contextlib.contextmanager
def running_server(
    command: Sequence[str],
    settings: ServerSettings,
    log_path: Path,
    *,
    start_timeout: float = 300.0,
    use_socket: bool | None = None,
) -> Iterator[RunningServer]:
    """Start the server, wait until it is healthy, yield it, and stop it on every way out."""
    if use_socket is None:
        use_socket = unix_sockets_available()
    with contextlib.ExitStack() as stack:
        if use_socket:
            # A short folder of its own: socket paths are limited to about 100 bytes.
            folder = stack.enter_context(tempfile.TemporaryDirectory(prefix="dbench-"))
            endpoint = Endpoint(socket_path=os.path.join(folder, "server.sock"))
        else:
            endpoint = Endpoint(port=free_port())
        # the program by its full path: the server runs in the program's folder, where a
        # relative path given on the command line would no longer lead to it
        program = Path(command[-1]).resolve()
        command = [*command[:-1], str(program)]
        argv = server_argv(command, settings, endpoint)
        log_path.parent.mkdir(parents=True, exist_ok=True)
        log = stack.enter_context(log_path.open("wb"))
        try:
            process = subprocess.Popen(
                argv,
                stdin=subprocess.DEVNULL,
                stdout=log,
                stderr=subprocess.STDOUT,
                creationflags=_NEW_GROUP,
                # The program's own folder: the build loads backend libraries from its folder and
                # from the current one (ggml-backend-reg.cpp at b13559), and only the files in its
                # folder are fingerprinted.
                cwd=program.parent,
                env=server_environment(),
            )
        except OSError as err:
            raise ServerError(f"the server program could not be started ({err.strerror})") from err
        holder: list[RunningServer] = []
        healthy_at: list[int] = []

        def stop() -> None:
            clean = _stop(process)
            log.flush()
            if holder and healthy_at:
                # the dataclass is frozen; its placement dict is filled in place
                holder[0].placement.clear()
                holder[0].placement.update(read_placement(log_path, clean, healthy_at[0]))

        stack.callback(stop)

        client = Client(endpoint)
        deadline = time.monotonic() + start_timeout
        while True:
            if process.poll() is not None:
                raise ServerError(
                    f"the server stopped while starting (exit code "
                    f"{process.returncode}); last lines of its log:\n"
                    f"{_log_tail(log_path)}"
                )
            try:
                status, _ = client.call("GET", "/health", timeout=5)
                if status == 200:
                    healthy_at.append(log_path.stat().st_size)
                    break
            except ServerError:
                pass
            if time.monotonic() > deadline:
                raise ServerError(
                    f"the server was not healthy after {start_timeout:.0f} s; "
                    f"last lines of its log:\n{_log_tail(log_path)}"
                )
            time.sleep(0.25)

        props = client.get("/props")
        build = props.get("build_info") if isinstance(props, dict) else None
        if not isinstance(build, str) or not build:
            raise ServerError("the server does not report its build (/props build_info)")
        models = client.get("/v1/models")
        model_info = _first_model(models)
        running = RunningServer(client, tuple(argv), endpoint, build, model_info, log_path, process)
        holder.append(running)
        yield running


def _first_model(models: Any) -> dict[str, Any]:
    if isinstance(models, dict) and isinstance(models.get("data"), list) and models["data"]:
        first = models["data"][0]
        if isinstance(first, dict):
            return first
    raise ServerError("the server does not describe its model (/v1/models)")
