"""Read the metadata of a GGUF file (header only, no tensors), with the standard library.

Used to see what a model file says about itself: its architecture and, for a native decision
model, `<architecture>.decision.type` and any version key. Arrays (such as the token list) are
skipped and reported by their length only.
"""

from __future__ import annotations

import struct
from pathlib import Path
from typing import BinaryIO

MAGIC = b"GGUF"
MAX_KEYS = 100_000
MAX_STRING = 64 << 20  # a chat template can be long; anything larger is not a header

# value type -> struct format (scalars)
_SCALARS: dict[int, str] = {
    0: "<B",
    1: "<b",
    2: "<H",
    3: "<h",
    4: "<I",
    5: "<i",
    6: "<f",
    7: "<?",
    10: "<Q",
    11: "<q",
    12: "<d",
}
_STRING = 8
_ARRAY = 9

Value = int | float | bool | str


class GGUFError(Exception):
    """The file is not a GGUF file this reader understands."""


def _read(handle: BinaryIO, size: int) -> bytes:
    data = handle.read(size)
    if len(data) != size:
        raise GGUFError("the file ends inside its header")
    return data


def _u32(handle: BinaryIO) -> int:
    value: int = struct.unpack("<I", _read(handle, 4))[0]
    return value


def _u64(handle: BinaryIO) -> int:
    value: int = struct.unpack("<Q", _read(handle, 8))[0]
    return value


def _string(handle: BinaryIO) -> str:
    length = _u64(handle)
    if length > MAX_STRING:
        raise GGUFError("a header string is implausibly long")
    return _read(handle, length).decode("utf-8", errors="replace")


def _skip_string(handle: BinaryIO) -> None:
    length = _u64(handle)
    if length > MAX_STRING:
        raise GGUFError("a header string is implausibly long")
    handle.seek(length, 1)


def _scalar(handle: BinaryIO, kind: int) -> Value:
    fmt = _SCALARS[kind]
    value: Value = struct.unpack(fmt, _read(handle, struct.calcsize(fmt)))[0]
    return value


def _value(handle: BinaryIO, kind: int) -> Value:
    if kind == _STRING:
        return _string(handle)
    if kind in _SCALARS:
        return _scalar(handle, kind)
    if kind == _ARRAY:
        item_kind = _u32(handle)
        count = _u64(handle)
        if item_kind == _STRING:
            for _ in range(count):
                _skip_string(handle)
        elif item_kind in _SCALARS:
            handle.seek(count * struct.calcsize(_SCALARS[item_kind]), 1)
        else:
            raise GGUFError(f"array of unsupported type {item_kind}")
        return f"<array of {count}>"
    raise GGUFError(f"unsupported value type {kind}")


def read_metadata(path: Path) -> dict[str, Value]:
    try:
        with path.open("rb") as handle:
            if _read(handle, 4) != MAGIC:
                raise GGUFError("not a GGUF file")
            version = _u32(handle)
            if version not in (2, 3):
                raise GGUFError(f"GGUF version {version} is not supported")
            _u64(handle)  # tensor count
            n_keys = _u64(handle)
            if n_keys > MAX_KEYS:
                raise GGUFError("implausible number of metadata keys")
            meta: dict[str, Value] = {}
            for _ in range(n_keys):
                key = _string(handle)
                meta[key] = _value(handle, _u32(handle))
            return meta
    except OSError as err:
        raise GGUFError("the file cannot be read") from err


MAX_TENSORS = 1_000_000


def read_tensor_names(path: Path) -> list[str]:
    """The names of the tensors a GGUF file (or one part of a split file) holds, in order.

    Reads only the start of the file (metadata and tensor descriptions), never the weights.
    """
    try:
        with path.open("rb") as handle:
            if _read(handle, 4) != MAGIC:
                raise GGUFError("not a GGUF file")
            if _u32(handle) not in (2, 3):
                raise GGUFError("GGUF version is not supported")
            n_tensors = _u64(handle)
            n_keys = _u64(handle)
            if n_keys > MAX_KEYS or n_tensors > MAX_TENSORS:
                raise GGUFError("implausible number of keys or tensors")
            for _ in range(n_keys):
                _skip_string(handle)
                _value(handle, _u32(handle))
            names = []
            for _ in range(n_tensors):
                names.append(_string(handle))
                n_dims = _u32(handle)
                if n_dims > 8:
                    raise GGUFError("implausible tensor shape")
                _read(handle, 8 * n_dims + 4 + 8)  # dimensions, type, offset
            return names
    except OSError as err:
        raise GGUFError("the file cannot be read") from err


def write_metadata(path: Path, meta: dict[str, Value]) -> None:
    """Write a GGUF file with this metadata and no tensors (for tests)."""

    def string(text: str) -> bytes:
        data = text.encode("utf-8")
        return struct.pack("<Q", len(data)) + data

    out = bytearray(MAGIC + struct.pack("<IQQ", 3, 0, len(meta)))
    for key, value in meta.items():
        out += string(key)
        if isinstance(value, bool):
            out += struct.pack("<I?", 7, value)
        elif isinstance(value, int):
            out += struct.pack("<Iq", 11, value)
        elif isinstance(value, float):
            out += struct.pack("<Id", 12, value)
        else:
            out += struct.pack("<I", _STRING) + string(value)
    path.write_bytes(bytes(out))
