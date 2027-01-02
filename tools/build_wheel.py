"""Build the kit's wheel so that the same source gives the same bytes on Linux and Windows.

Run it from a clean checkout:

    uv run --no-project --python 3.13 tools/build_wheel.py --out-dir dist

It fixes what would otherwise differ from one build to the next: the Python that compresses the
files, the build tools and their versions (`build-constraints.txt`, checked by hash), the time
stamp in the wheel, and the one byte per file in which a zip records which system made it.
It prints the SHA-256 of the wheel.

Standard library only.
"""

from __future__ import annotations

import argparse
import hashlib
import os
import struct
import subprocess
import sys
from collections.abc import Sequence
from pathlib import Path

PYTHON = "3.13.12"
# The time hatchling writes by default, set here so that a value from outside cannot change it.
SOURCE_DATE_EPOCH = "1580601600"

_END_RECORD = struct.Struct("<4s4H2LH")
_CENTRAL_HEADER_SIZE = 46
_UNIX = 3


def mark_as_unix(data: bytes) -> bytes:
    """Return the zip with "made on Unix" in every entry of its directory; nothing else changes.

    Python's zip writer records 0 on Windows and 3 elsewhere. Only a zip as the build writes it
    is accepted (no comment, no second disk, no zip64).
    """
    if len(data) < _END_RECORD.size:
        raise ValueError("not a zip file")
    signature, disk, start_disk, here, count, size, offset, comment = _END_RECORD.unpack(
        data[-_END_RECORD.size :]
    )
    end = len(data) - _END_RECORD.size
    if signature != b"PK\x05\x06" or (disk, start_disk, comment) != (0, 0, 0) or here != count:
        raise ValueError("not a zip file as the build writes it")
    if count == 0xFFFF or offset + size != end:
        raise ValueError("not a zip file as the build writes it")
    result = bytearray(data)
    position = offset
    for _ in range(count):
        header = data[position : position + _CENTRAL_HEADER_SIZE]
        if len(header) != _CENTRAL_HEADER_SIZE or header[:4] != b"PK\x01\x02":
            raise ValueError("damaged zip directory")
        result[position + 5] = _UNIX
        name, extra, note = struct.unpack("<3H", header[28:34])
        position += _CENTRAL_HEADER_SIZE + name + extra + note
    if position != end:
        raise ValueError("damaged zip directory")
    return bytes(result)


def build(root: Path, out_dir: Path) -> Path:
    """Build the wheel of the checkout at `root` into `out_dir`, which must hold no wheel yet."""
    if list(out_dir.glob("*.whl")):
        raise ValueError(f"{out_dir} already holds a wheel")
    command = [
        os.environ.get("UV", "uv"),  # `uv run` names itself here
        "build",
        "--wheel",
        "--python",
        PYTHON,
        "--managed-python",
        "--build-constraint",
        str(root / "tools" / "build-constraints.txt"),
        "--require-hashes",
        "--no-cache",
        "--out-dir",
        str(out_dir),
        str(root),
    ]
    subprocess.run(command, check=True, env={**os.environ, "SOURCE_DATE_EPOCH": SOURCE_DATE_EPOCH})
    [wheel] = out_dir.glob("*.whl")
    wheel.write_bytes(mark_as_unix(wheel.read_bytes()))
    return wheel


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0] if __doc__ else None)
    parser.add_argument("--out-dir", type=Path, default=Path("dist"))
    args = parser.parse_args(argv)
    try:
        wheel = build(Path(__file__).resolve().parents[1], args.out_dir.resolve())
    except (OSError, ValueError, subprocess.CalledProcessError) as err:
        print(f"build_wheel: {err}", file=sys.stderr)
        return 1
    print(f"{hashlib.sha256(wheel.read_bytes()).hexdigest()}  {wheel.name}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
