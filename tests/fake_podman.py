"""A stand-in for `podman` in the unit tests of the runner; driven by environment variables.

FAKE_PODMAN_INFO: the JSON printed by `info` (default: a host where every limit holds).
FAKE_PODMAN_LOG: a file each call appends its arguments to.
FAKE_PODMAN_RM_CODE: the exit code of `rm`; FAKE_PODMAN_RM_MODE=hang makes it hang.
FAKE_PODMAN_EXISTS_CODE: the exit code of `container exists` (default 1: no such container).
FAKE_PODMAN_PS: what `ps` prints (default: nothing, no container).
FAKE_PODMAN_PS_FILE: a file of container names `ps` prints; `rm` takes its name out of it.
FAKE_PODMAN_MODE: what `run` does: ok, fail, spew, timeout, hang, write, hostile, deep, code,
export.
In mode export: FAKE_PODMAN_EXPORT and FAKE_PODMAN_STEP, if set, are files copied to
/out/export.tsv and /out/step.txt; FAKE_PODMAN_SAY is a file printed to stdout and stderr; the
files under /data are logged; the exit code is FAKE_PODMAN_CODE (default 0).
FAKE_PODMAN_CODE: the exit code of `run` in mode code.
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
        "memTotal": 16 * 1024**3,
        "cpus": 8,
    },
    "version": {"Version": "4.9.3"},
}


def option(args: list[str], prefix: str) -> str:
    return next(a[len(prefix) :] for a in args if a.startswith(prefix))


def out_folder(args: list[str]) -> str:
    volume = next(a for a in args if a.startswith("--volume=") and a.endswith(":/out:rw"))
    return volume[len("--volume=") : -len(":/out:rw")]


def make_deep(top: str, depth: int) -> None:
    """Folders nested `depth` deep with long names: far longer than a path may be."""
    fd = os.open(top, os.O_RDONLY)
    for _ in range(depth):
        os.mkdir("d" * 200, dir_fd=fd)
        child = os.open("d" * 200, os.O_RDONLY, dir_fd=fd)
        os.close(fd)
        fd = child
    os.close(os.open("file", os.O_WRONLY | os.O_CREAT, 0o600, dir_fd=fd))
    os.close(fd)


def export_run(args: list[str], log: str | None) -> int:
    data = next(a for a in args if a.startswith("--volume=") and a.endswith(":/data:ro"))
    top = Path(data[len("--volume=") : -len(":/data:ro")])
    if log:
        with open(log, "a", encoding="utf-8") as handle:
            for found in sorted(p for p in top.rglob("*") if p.is_file()):
                handle.write(f"data {found.relative_to(top).as_posix()} {found.read_text()}\n")
    out = Path(out_folder(args))
    for variable, name in (("FAKE_PODMAN_EXPORT", "export.tsv"), ("FAKE_PODMAN_STEP", "step.txt")):
        source = os.environ.get(variable)
        if source:
            (out / name).write_bytes(Path(source).read_bytes())
    say = os.environ.get("FAKE_PODMAN_SAY")
    if say:
        sys.stdout.buffer.write(Path(say).read_bytes())
        sys.stderr.buffer.write(Path(say).read_bytes())
    return int(os.environ.get("FAKE_PODMAN_CODE", "0"))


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
        if os.environ.get("FAKE_PODMAN_RM_MODE") == "hang":
            time.sleep(600)
        listed = os.environ.get("FAKE_PODMAN_PS_FILE")
        if listed:
            names = Path(listed).read_text(encoding="utf-8").split()
            left = [name for name in names if name != args[-1]]
            Path(listed).write_text("\n".join(left), encoding="utf-8")
        return int(os.environ.get("FAKE_PODMAN_RM_CODE", "0"))
    if args[:2] == ["container", "exists"]:
        return int(os.environ.get("FAKE_PODMAN_EXISTS_CODE", "1"))
    if args[0] == "ps":
        listed = os.environ.get("FAKE_PODMAN_PS_FILE")
        if listed:
            sys.stdout.write(Path(listed).read_text(encoding="utf-8"))
            return 0
        sys.stdout.write(os.environ.get("FAKE_PODMAN_PS", ""))
        return 0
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
    if mode == "early":
        # conmon's timer fired a little before the limit on the kit's clock.
        time.sleep(max(int(option(args, "--timeout=")) - 0.5, 0))
        return 255
    if mode == "hang":
        time.sleep(600)
        return 0
    if mode == "write":
        volume = next(a for a in args if a.startswith("--volume=") and a.endswith(":/out:rw"))
        out = volume[len("--volume=") : -len(":/out:rw")]
        Path(out, "result.txt").write_bytes(b"x" * int(os.environ["FAKE_PODMAN_SIZE"]))
        return 0
    if mode == "export":
        return export_run(args, log)
    if mode == "code":
        Path(out_folder(args), "left.txt").write_bytes(b"x")
        return int(os.environ["FAKE_PODMAN_CODE"])
    if mode == "hostile":
        # What a container can do to the folder it owns: no permissions on folders and root.
        root = Path(out_folder(args))
        (root / "a" / "b").mkdir(parents=True)
        (root / "a" / "b" / "file").write_bytes(b"x")
        (root / "a" / "b").chmod(0)
        (root / "a").chmod(0)
        root.chmod(0)
        return 0
    if mode == "deep":
        make_deep(out_folder(args), int(os.environ.get("FAKE_PODMAN_DEPTH", "1200")))
        return 0
    return 99


if __name__ == "__main__":
    sys.exit(main())
