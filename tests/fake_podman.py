"""A stand-in for `podman` in the unit tests of the runner; driven by environment variables.

FAKE_PODMAN_INFO: the JSON printed by `info` (default: a host where every limit holds).
FAKE_PODMAN_LOG: a file each call appends its arguments to.
FAKE_PODMAN_RM_CODE: the exit code of `rm`.
FAKE_PODMAN_MODE: what `run` does: ok, fail, spew, timeout, hang, write.
"""

import json
import os
import sys
import time
from pathlib import Path

GOOD_INFO = {
    "host": {
        "cgroupVersion": "v2",
        "cgroupControllers": ["cpu", "memory", "pids"],
        "security": {"rootless": True},
    },
    "version": {"Version": "4.9.3"},
}


def option(args: list[str], prefix: str) -> str:
    return next(a[len(prefix) :] for a in args if a.startswith(prefix))


def main() -> int:
    args = sys.argv[1:]
    log = os.environ.get("FAKE_PODMAN_LOG")
    if log:
        with open(log, "a", encoding="utf-8") as handle:
            handle.write(" ".join(args) + "\n")
    if args[0] == "info":
        sys.stdout.write(os.environ.get("FAKE_PODMAN_INFO") or json.dumps(GOOD_INFO))
        return 0
    if args[0] == "rm":
        return int(os.environ.get("FAKE_PODMAN_RM_CODE", "0"))
    mode = os.environ.get("FAKE_PODMAN_MODE", "ok")
    if mode == "ok":
        sys.stdout.write("hello\n")
        sys.stderr.write("note\n")
        return 0
    if mode == "fail":
        return 3
    if mode == "spew":
        sys.stdout.write("o" * 300000)
        sys.stderr.write("e" * 300000)
        return 0
    if mode == "timeout":
        # podman --timeout: the container is killed after the limit; podman exits non-zero.
        time.sleep(int(option(args, "--timeout=")) + 0.2)
        return 137
    if mode == "hang":
        time.sleep(600)
        return 0
    if mode == "write":
        volume = next(a for a in args if a.startswith("--volume=") and a.endswith(":/out:rw"))
        out = volume[len("--volume=") : -len(":/out:rw")]
        Path(out, "result.txt").write_bytes(b"x" * int(os.environ["FAKE_PODMAN_SIZE"]))
        return 0
    return 99


if __name__ == "__main__":
    sys.exit(main())
