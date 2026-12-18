"""The container command of a run (docs/formats.md, section 7). Pure: nothing is started."""

from __future__ import annotations

import re
from dataclasses import dataclass

from agent_airlock.config import MEMORY_PATTERN, Config

_DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
_MEMORY = re.compile(MEMORY_PATTERN)
_PIDS_MIN = 16
_PIDS_MAX = 65536


class RunnerError(Exception):
    """The command cannot be built. The message is a fixed code, never a value."""


@dataclass(frozen=True)
class RunPaths:
    code: str
    data: str
    out: str


def _check_path(path: str) -> None:
    if type(path) is not str:
        raise RunnerError("bad_path")
    if not path.startswith("/") or path == "/":
        raise RunnerError("bad_path")
    # Printable ASCII only: refuses control characters, NUL and non-ASCII text.
    if any(not (0x20 <= ord(ch) <= 0x7E) for ch in path):
        raise RunnerError("bad_path")
    if ":" in path or "," in path:
        raise RunnerError("bad_path")
    # No empty, "." or ".." segment: the path must already be in canonical form.
    for segment in path[1:].split("/"):
        if segment in ("", ".", ".."):
            raise RunnerError("bad_path")


def _overlap(a: str, b: str) -> bool:
    # A Windows-backed mount ignores case: compare in ASCII lower case (paths are ASCII).
    a, b = a.lower(), b.lower()
    return a == b or b.startswith(a + "/") or a.startswith(b + "/")


def podman_argv(config: Config, paths: RunPaths, image_digest: str) -> list[str]:
    """Build the podman command line. Raises RunnerError."""
    if type(image_digest) is not str or _DIGEST.fullmatch(image_digest) is None:
        raise RunnerError("bad_digest")
    if image_digest not in config.image_digests:
        raise RunnerError("digest_not_approved")

    for path in (paths.code, paths.data, paths.out):
        _check_path(path)
    if (
        _overlap(paths.code, paths.data)
        or _overlap(paths.code, paths.out)
        or _overlap(paths.data, paths.out)
    ):
        raise RunnerError("paths_overlap")

    run = config.run
    if type(run.memory) is not str or _MEMORY.fullmatch(run.memory) is None:
        raise RunnerError("bad_memory")
    if type(run.pids) is not int or not _PIDS_MIN <= run.pids <= _PIDS_MAX:
        raise RunnerError("bad_pids")
    entry = tuple(run.entry)
    if len(entry) == 0 or any(type(item) is not str for item in entry):
        raise RunnerError("bad_entry")
    if entry[0] == "" or any("\x00" in item for item in entry):
        raise RunnerError("bad_entry")

    return [
        "podman",
        "run",
        "--rm",
        "--network=none",
        "--read-only",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges",
        # Rootless podman maps the host user to root inside the container. This maps it to
        # the unprivileged container user instead, so that user can read the mounted folders
        # and write /out without the folders being opened to others on the host.
        "--userns=keep-id:uid=65534,gid=65534",
        "--user=65534:65534",
        "--tmpfs=/tmp:rw,noexec,nosuid,size=1g",
        f"--memory={run.memory}",
        # Equal to --memory: no swap on top of the memory limit.
        f"--memory-swap={run.memory}",
        f"--pids-limit={run.pids}",
        "--env=HOME=/tmp",
        "--workdir=/code",
        f"--volume={paths.code}:/code:ro",
        f"--volume={paths.data}:/data:ro",
        f"--volume={paths.out}:/out:rw",
        "--pull=never",
        # Podman otherwise copies the host's proxy variables into the container.
        "--http-proxy=false",
        image_digest,
        *entry,
    ]
