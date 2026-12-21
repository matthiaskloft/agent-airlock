"""Model sheets and the pinned runtime: reading, validating, and checking a local file.

A model sheet (design, section 6.11) names one model file exactly: repository, commit, file
name, size and SHA-256, with its quantisation, licence, kind, protocol, server settings and the
build it was verified with. A file may be used only when its size and hash are the sheet's and,
for a native decision model, when the pinned build implements the sheet's protocol.

The tool never downloads a file. `download_url` gives the commit-pinned address for the owner.
"""

from __future__ import annotations

import hashlib
import re
import tarfile
import tomllib
import zipfile
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

from decision_bench import gguf

Kind = Literal["native", "ordinary"]

_HEX40 = re.compile(r"[0-9a-f]{40}")
_HEX64 = re.compile(r"[0-9a-f]{64}")
_REPO = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*/[A-Za-z0-9][A-Za-z0-9._-]*")
_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*")
_ASSET = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*\.(?:zip|tar\.gz)")
_SERVER_FILE = re.compile(r"(?:[A-Za-z0-9][A-Za-z0-9._-]*/)*llama-server(?:\.exe)?")
# The only server flags a sheet may add, each with the values it may take (None: no value).
# An allowlist: anything else (other files, addresses, network options, or a flag the tool sets
# itself, such as the model, host, context or seed) is refused.
_CACHE_TYPES = frozenset({"f16", "bf16", "q8_0"})
ALLOWED_FLAGS: dict[str, frozenset[str] | None] = {
    "-fa": frozenset({"on", "off", "auto"}),
    "--flash-attn": frozenset({"on", "off", "auto"}),
    "-ctk": _CACHE_TYPES,
    "--cache-type-k": _CACHE_TYPES,
    "-ctv": _CACHE_TYPES,
    "--cache-type-v": _CACHE_TYPES,
    "--no-mmap": None,
    "--mlock": None,
    "--swa-full": None,
}


def check_flags(flags: object, where: str) -> tuple[str, ...]:
    """Return the flags if every one is allowed with an allowed value; refuse otherwise."""
    if not isinstance(flags, list) or not all(isinstance(f, str) for f in flags):
        raise SheetError(f"{where}: flags must be a list of words")
    items = list(flags)
    i = 0
    while i < len(items):
        flag = items[i]
        if flag not in ALLOWED_FLAGS:
            raise SheetError(f"{where}: flag {flag!r} is not allowed in a sheet")
        values = ALLOWED_FLAGS[flag]
        if values is not None:
            if i + 1 >= len(items) or items[i + 1] not in values:
                raise SheetError(f"{where}: flag {flag} needs one of {sorted(values)}")
            i += 1
        i += 1
    return tuple(items)


class SheetError(Exception):
    """A sheet or runtime file is malformed. The message names the field."""


class VerifyError(Exception):
    """A local file does not match its sheet, or its protocol is not supported. Refused."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


@dataclass(frozen=True)
class Protocol:
    decision_type: str
    stored_version: str
    implemented_version: str


@dataclass(frozen=True)
class ServerSpec:
    context: int
    context_measured: bool
    batch: int
    ubatch: int
    flags: tuple[str, ...]


@dataclass(frozen=True)
class ExtraFile:
    """A further part of a split GGUF file. It must lie in the same folder as the first part,
    which names it (llama.cpp finds the parts by name); each is checked by size and hash."""

    file: str
    size: int
    sha256: str


@dataclass(frozen=True)
class ModelSheet:
    name: str
    repository: str
    commit: str
    file: str
    size: int
    sha256: str
    quantisation: str
    licence: str
    licence_source: str
    kind: Kind
    test_only: bool
    # what the licence allows (decision 13): see LICENCE_USES
    licence_use: str
    note: str
    protocol: Protocol | None
    server: ServerSpec
    verified_build: str
    verified_date: str
    # further parts of a split file, in order (empty for a file in one part)
    extra_files: tuple[ExtraFile, ...] = ()

    @property
    def download_url(self) -> str:
        return self.url_of(self.file)

    def url_of(self, name: str) -> str:
        return f"https://huggingface.co/{self.repository}/resolve/{self.commit}/{name}"

    @property
    def total_size(self) -> int:
        return self.size + sum(e.size for e in self.extra_files)


@dataclass(frozen=True)
class Asset:
    use: str
    name: str
    size: int
    sha256: str
    graphics: bool  # the build can put layers on a graphics chip
    server_file: str  # the llama-server program inside the archive
    # one SHA-256 over the program and the libraries next to it ("" while not yet pinned)
    build_fingerprint: str


@dataclass(frozen=True)
class Runtime:
    project: str
    tag: str
    commit: str
    decision_types: frozenset[str]
    assets: tuple[Asset, ...]

    def asset_url(self, asset: Asset) -> str:
        return f"https://github.com/{self.project}/releases/download/{self.tag}/{asset.name}"

    def asset_named(self, name: str) -> Asset:
        for asset in self.assets:
            if asset.name == name:
                return asset
        raise VerifyError("unknown_asset", f"{name} is not an asset of the pinned build")

    def asset_for_build(self, fingerprint: str) -> Asset | None:
        """The pinned archive whose program and libraries have this fingerprint, if any."""
        for asset in self.assets:
            if asset.build_fingerprint and asset.build_fingerprint == fingerprint:
                return asset
        return None

    @property
    def builds_pinned(self) -> bool:
        return any(asset.build_fingerprint for asset in self.assets)


# --- field readers ---------------------------------------------------------------------------


def _take(table: Mapping[str, Any], where: str, allowed: set[str]) -> None:
    unknown = sorted(set(table) - allowed)
    if unknown:
        raise SheetError(f"{where}: unknown field(s) {', '.join(unknown)}")


def _str(
    table: Mapping[str, Any],
    key: str,
    where: str,
    pattern: re.Pattern[str] | None = None,
    *,
    empty: bool = False,
) -> str:
    if key not in table:
        raise SheetError(f"{where}: field {key} is missing")
    value = table[key]
    if not isinstance(value, str):
        raise SheetError(f"{where}: field {key} must be text")
    if not value and not empty:
        raise SheetError(f"{where}: field {key} is empty")
    if value and pattern is not None and not pattern.fullmatch(value):
        raise SheetError(f"{where}: field {key} has an invalid form")
    return value


def _int(table: Mapping[str, Any], key: str, where: str, low: int, high: int) -> int:
    value = table.get(key)
    if not isinstance(value, int) or isinstance(value, bool):
        raise SheetError(f"{where}: field {key} must be a whole number")
    if not low <= value <= high:
        raise SheetError(f"{where}: field {key} must be from {low} to {high}")
    return value


def _bool(table: Mapping[str, Any], key: str, where: str) -> bool:
    value = table.get(key)
    if not isinstance(value, bool):
        raise SheetError(f"{where}: field {key} must be true or false")
    return value


def _table(table: Mapping[str, Any], key: str, where: str) -> Mapping[str, Any]:
    value = table.get(key)
    if not isinstance(value, dict):
        raise SheetError(f"{where}: section [{key}] is missing")
    return value


def _load_toml(path: Path) -> dict[str, Any]:
    try:
        with path.open("rb") as handle:
            return tomllib.load(handle)
    except OSError as err:
        raise SheetError(f"{path.name}: cannot be read") from err
    except tomllib.TOMLDecodeError as err:
        raise SheetError(f"{path.name}: not valid TOML ({err})") from err


# --- sheets ----------------------------------------------------------------------------------

_SHEET_FIELDS = {
    "schema",
    "name",
    "repository",
    "commit",
    "file",
    "size",
    "sha256",
    "quantisation",
    "licence",
    "licence_source",
    "kind",
    "test_only",
    "licence_use",
    "note",
    "protocol",
    "server",
    "verified_with",
    "extra_files",
}

# The file of a sheet may sit in a folder of its repository (split files often do); the local
# copy is named by the last part only.
_REPO_FILE = re.compile(r"(?:[A-Za-z0-9][A-Za-z0-9._-]*/)?[A-Za-z0-9][A-Za-z0-9._-]*\.gguf")


def _extra_files(data: Mapping[str, Any], where: str) -> tuple[ExtraFile, ...]:
    raw = data.get("extra_files", [])
    if not isinstance(raw, list) or not all(isinstance(e, dict) for e in raw):
        raise SheetError(f"{where}: extra_files must be a list of tables")
    out = []
    for n, entry in enumerate(raw, start=1):
        w = f"{where} extra_files[{n}]"
        _take(entry, w, {"file", "size", "sha256"})
        out.append(
            ExtraFile(
                file=_str(entry, "file", w, _REPO_FILE),
                size=_int(entry, "size", w, 1, 1 << 42),
                sha256=_str(entry, "sha256", w, _HEX64),
            )
        )
    return tuple(out)


def local_name(repo_file: str) -> str:
    """The name of the downloaded copy of a file of the repository."""
    return repo_file.rsplit("/", 1)[-1]


def parse_sheet(data: Mapping[str, Any], where: str = "sheet") -> ModelSheet:
    _take(data, where, _SHEET_FIELDS)
    if data.get("schema") != 1:
        raise SheetError(f"{where}: schema must be 1")
    kind = _str(data, "kind", where)
    if kind not in ("native", "ordinary"):
        raise SheetError(f"{where}: kind must be native or ordinary")

    protocol: Protocol | None = None
    if kind == "native":
        table = _table(data, "protocol", where)
        _take(
            table, f"{where} [protocol]", {"decision_type", "stored_version", "implemented_version"}
        )
        protocol = Protocol(
            decision_type=_str(table, "decision_type", f"{where} [protocol]", _NAME),
            stored_version=_str(table, "stored_version", f"{where} [protocol]", _NAME, empty=True),
            implemented_version=_str(
                table, "implemented_version", f"{where} [protocol]", _NAME, empty=True
            ),
        )
    elif "protocol" in data:
        raise SheetError(f"{where}: an ordinary model has no [protocol] section")

    server = _table(data, "server", where)
    _take(server, f"{where} [server]", {"context", "context_measured", "batch", "ubatch", "flags"})
    flags = check_flags(server.get("flags"), f"{where} [server]")
    spec = ServerSpec(
        context=_int(server, "context", f"{where} [server]", 256, 1_048_576),
        context_measured=_bool(server, "context_measured", f"{where} [server]"),
        batch=_int(server, "batch", f"{where} [server]", 32, 1_048_576),
        ubatch=_int(server, "ubatch", f"{where} [server]", 32, 1_048_576),
        flags=flags,
    )
    if spec.ubatch > spec.batch:
        raise SheetError(f"{where} [server]: ubatch may not be larger than batch")

    verified = _table(data, "verified_with", where)
    _take(verified, f"{where} [verified_with]", {"build", "date"})

    return ModelSheet(
        name=_str(data, "name", where, _NAME),
        repository=_str(data, "repository", where, _REPO),
        commit=_str(data, "commit", where, _HEX40),
        file=_str(data, "file", where, _REPO_FILE),
        size=_int(data, "size", where, 1, 1 << 42),
        sha256=_str(data, "sha256", where, _HEX64),
        quantisation=_str(data, "quantisation", where, _NAME),
        licence=_str(data, "licence", where),
        licence_source=_str(data, "licence_source", where),
        kind="native" if kind == "native" else "ordinary",
        test_only=_bool(data, "test_only", where),
        licence_use=_licence_use(data, where),
        note=_str(data, "note", where, empty=True),
        protocol=protocol,
        server=spec,
        verified_build=_str(verified, "build", f"{where} [verified_with]", empty=True),
        verified_date=_str(verified, "date", f"{where} [verified_with]", empty=True),
        extra_files=_split_names(
            _str(data, "file", where, _REPO_FILE), _extra_files(data, where), where
        ),
    )


def _split_names(first: str, extras: tuple[ExtraFile, ...], where: str) -> tuple[ExtraFile, ...]:
    """Refuse further parts that are not the files llama-server will load.

    The pinned build derives every part's name from the first part's: "<prefix>-%05d-of-%05d.gguf"
    (src/llama-model-loader.cpp, llama_get_list_splits, at b13559). A part named otherwise would
    be hashed while the server loads another file.
    """
    if not extras:
        return extras
    count = 1 + len(extras)
    name = local_name(first)
    suffix = f"-00001-of-{count:05d}.gguf"
    if not name.endswith(suffix):
        raise SheetError(f"{where}: a file in {count} parts must be named <prefix>{suffix}")
    prefix = name[: -len(suffix)]
    for number, extra in enumerate(extras, start=2):
        wanted = f"{prefix}-{number:05d}-of-{count:05d}.gguf"
        if local_name(extra.file) != wanted:
            raise SheetError(
                f"{where}: extra_files[{number - 1}] must be {wanted}, the name llama-server "
                "derives from the first part"
            )
    return extras


# Design decision 13: every model with a stated licence may be measured; only one whose licence
# text was read and is permissive may be recommended.
LICENCE_USES = {
    "permissive": "the licence text was read and is permissive; it may be recommended",
    "comparison": "its licence does not allow recommending it; measured for comparison only",
    "unread": "no licence text could be read; measured, not recommended until it is read",
}


def _licence_use(data: Mapping[str, Any], where: str) -> str:
    value = _str(data, "licence_use", where)
    if value not in LICENCE_USES:
        raise SheetError(f"{where}: licence_use must be one of {', '.join(LICENCE_USES)}")
    return value


def load_sheet(path: Path) -> ModelSheet:
    return parse_sheet(_load_toml(path), path.name)


# --- runtime ---------------------------------------------------------------------------------


def parse_runtime(data: Mapping[str, Any], where: str = "runtime") -> Runtime:
    _take(data, where, {"schema", "project", "tag", "commit", "decision_types", "asset"})
    if data.get("schema") != 1:
        raise SheetError(f"{where}: schema must be 1")
    types = data.get("decision_types")
    if (
        not isinstance(types, list)
        or not types
        or not all(isinstance(t, str) and _NAME.fullmatch(t) for t in types)
    ):
        raise SheetError(f"{where}: decision_types must be a list of names")
    raw_assets = data.get("asset")
    if not isinstance(raw_assets, list) or not raw_assets:
        raise SheetError(f"{where}: at least one [[asset]] is needed")
    assets: list[Asset] = []
    for index, item in enumerate(raw_assets, start=1):
        if not isinstance(item, dict):
            raise SheetError(f"{where}: asset {index} must be a table")
        at = f"{where} asset {index}"
        _take(
            item,
            at,
            {"use", "name", "size", "sha256", "graphics", "server_file", "build_fingerprint"},
        )
        assets.append(
            Asset(
                use=_str(item, "use", at),
                name=_str(item, "name", at, _ASSET),
                size=_int(item, "size", at, 1, 1 << 34),
                sha256=_str(item, "sha256", at, _HEX64),
                graphics=_bool(item, "graphics", at),
                server_file=_str(item, "server_file", at, _SERVER_FILE),
                build_fingerprint=_str(item, "build_fingerprint", at, _HEX64, empty=True),
            )
        )
    return Runtime(
        project=_str(data, "project", where, _REPO),
        tag=_str(data, "tag", where, re.compile(r"b[0-9]+")),
        commit=_str(data, "commit", where, _HEX40),
        decision_types=frozenset(types),
        assets=tuple(assets),
    )


def load_runtime(path: Path) -> Runtime:
    return parse_runtime(_load_toml(path), path.name)


# --- checking a local file -------------------------------------------------------------------


def sha256_of(path: Path, chunk: int = 1 << 20) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while block := handle.read(chunk):
            digest.update(block)
    return digest.hexdigest()


@dataclass(frozen=True)
class FileCheck:
    """What was checked about a local model file, all of it passed (else VerifyError)."""

    size: int
    sha256: str
    architecture: str
    decision_type: str  # "" for a model that stores none
    version_keys: dict[str, str]  # metadata keys under <arch>.decision. that name a version


def check_size_and_hash(path: Path, size: int, sha256: str) -> None:
    try:
        actual_size = path.stat().st_size
    except OSError as err:
        raise VerifyError("file_missing", f"{path.name} cannot be read") from err
    if actual_size != size:
        raise VerifyError(
            "size_differs", f"{path.name} has {actual_size} bytes, the sheet says {size}"
        )
    actual = sha256_of(path)
    if actual != sha256:
        raise VerifyError(
            "hash_differs", f"{path.name} has SHA-256 {actual}, the sheet says {sha256}"
        )


def require_verified(sheet: ModelSheet, runtime: Runtime) -> None:
    """Refuse a sheet whose `verified_with` is not the pinned build (design 6.10).

    For every use of a model beyond the verification itself: the checks (`check`, `compare`,
    `prompt-variants`) are how a sheet gets `verified_with`, so they do not ask for it; the
    benchmark and the review layer must.
    """
    tag, _, commit = sheet.verified_build.partition("-")
    if not (tag == runtime.tag and len(commit) >= 7 and runtime.commit.startswith(commit)):
        raise VerifyError(
            "not_verified",
            f"the sheet {sheet.name} is not verified with the pinned build "
            f"{runtime.tag}-{runtime.commit[:8]} (verified_with build: "
            f"{sheet.verified_build or 'none'}); run `decision-bench check` until every check "
            "passes and fill in [verified_with]",
        )


def verify_model_file(sheet: ModelSheet, path: Path, runtime: Runtime) -> FileCheck:
    """Refuse unless the file is the sheet's and the pinned build implements its protocol.

    Order: size (cheap), hash, then the file's own metadata against the sheet and the build.
    """
    if path.name != local_name(sheet.file):
        raise VerifyError(
            "name_differs", f"the file is named {path.name}, the sheet says {sheet.file}"
        )
    check_size_and_hash(path, sheet.size, sheet.sha256)
    for number, extra in enumerate(sheet.extra_files, start=1):
        # llama.cpp reads the further parts from the folder of the first one, by name
        part = path.parent / local_name(extra.file)
        check_size_and_hash(part, extra.size, extra.sha256)
        _check_part(part, number, 1 + len(sheet.extra_files))
    return check_metadata(sheet, path, runtime, path.stat().st_size)


def _split(meta: dict[str, gguf.Value], name: str) -> tuple[int, int]:
    """(split.no, split.count) of a file: (0, 1) for a file that is not split."""
    number, count = meta.get("split.no", 0), meta.get("split.count", 1)
    for key, value in (("split.no", number), ("split.count", count)):
        if isinstance(value, bool) or not isinstance(value, int):
            raise VerifyError("parts_differ", f"{name} has a malformed {key}")
    assert isinstance(number, int) and isinstance(count, int)
    return number, count


def _check_part(path: Path, number: int, count: int) -> None:
    """A further part must say it is that part of that many (its own split.no, split.count)."""
    try:
        meta = gguf.read_metadata(path)
    except gguf.GGUFError as err:
        raise VerifyError("not_gguf", f"{path.name}: {err}") from err
    if _split(meta, path.name) != (number, count):
        raise VerifyError(
            "parts_differ",
            f"{path.name} says it is part {_split(meta, path.name)[0] + 1} of "
            f"{_split(meta, path.name)[1]}; the sheet names it part {number + 1} of {count}",
        )


def check_metadata(sheet: ModelSheet, path: Path, runtime: Runtime, size: int) -> FileCheck:
    """Refuse unless the file's stored metadata matches the sheet and the pinned build.

    Reads only the metadata at the start of the file, so the first part of a file is enough
    (`verify-header`). Size and hash are checked by verify_model_file, not here.
    """
    try:
        meta = gguf.read_metadata(path)
    except gguf.GGUFError as err:
        raise VerifyError("not_gguf", f"{path.name}: {err}") from err
    arch = meta.get("general.architecture")
    if not isinstance(arch, str) or not arch:
        raise VerifyError("not_gguf", f"{path.name} has no general.architecture")
    # The file's own count of parts must equal the parts the sheet names: llama.cpp loads as
    # many parts as the first one says, and a part the sheet does not name would not be hashed.
    number, count = _split(meta, path.name)
    parts = 1 + len(sheet.extra_files)
    if (number, count) != (0, parts):
        raise VerifyError(
            "parts_differ",
            f"{path.name} says it is part {number + 1} of {count}; the sheet names "
            f"{parts} part(s) with this file first",
        )
    prefix = f"{arch}.decision."
    stored_type = meta.get(prefix + "type")
    decision_type = stored_type if isinstance(stored_type, str) else ""
    version_keys = {
        key: str(value)
        for key, value in meta.items()
        if key.startswith(prefix) and "version" in key[len(prefix) :]
    }

    if sheet.kind == "ordinary":
        if decision_type:
            raise VerifyError(
                "kind_differs",
                f"{path.name} is a native decision model "
                f"({decision_type}); the sheet says ordinary",
            )
        return FileCheck(size, sheet.sha256, arch, "", version_keys)

    protocol = sheet.protocol
    assert protocol is not None  # parse_sheet guarantees it for a native sheet
    if not decision_type:
        raise VerifyError(
            "kind_differs", f"{path.name} stores no decision type; the sheet says native"
        )
    if decision_type != protocol.decision_type:
        raise VerifyError(
            "protocol_differs",
            f"{path.name} stores decision type "
            f"{decision_type}; the sheet says {protocol.decision_type}",
        )
    if decision_type not in runtime.decision_types:
        raise VerifyError(
            "protocol_unsupported",
            f"build {runtime.tag} does not implement decision type {decision_type}",
        )
    if protocol.stored_version != protocol.implemented_version:
        raise VerifyError(
            "protocol_unsupported",
            f"the file's protocol version "
            f"{protocol.stored_version or '(none)'} is not the version "
            f"{protocol.implemented_version or '(none)'} that build "
            f"{runtime.tag} implements for {decision_type}",
        )
    for key, value in version_keys.items():
        if value != protocol.stored_version:
            raise VerifyError(
                "protocol_differs",
                f"{path.name} stores {key} = {value}; the "
                f"sheet says {protocol.stored_version or '(none)'}",
            )
    return FileCheck(size, sheet.sha256, arch, decision_type, version_keys)


# The files of a build that decide what it runs: the program and the shared libraries next to
# it. On Windows the program is the same file in the processor and the Vulkan archives; the
# backend is a library (ggml-vulkan.dll), so the program's hash alone cannot tell them apart.
_LIBRARY = re.compile(r".+\.(?:dll|dylib|so)(?:\.[0-9]+)*")


def build_fingerprint_of(files: Mapping[str, str]) -> str:
    """One SHA-256 over the names and hashes of a build's program and libraries."""
    lines = "".join(f"{name} {sha}\n" for name, sha in sorted(files.items()))
    return hashlib.sha256(lines.encode()).hexdigest()


def _is_build_file(name: str, program: str) -> bool:
    return name == program or _LIBRARY.fullmatch(name) is not None


def folder_build_files(program: Path) -> dict[str, str]:
    """{file name: SHA-256} of the program and the libraries in its folder.

    Links are skipped, as in the release archives (the Linux ones link a library's short names
    to its file); a link must point to one of the hashed files in the same folder. Any other
    link (out of the folder, or to a file not named like a build file) is refused: the
    program would load code that no fingerprint covers.
    """
    folder = program.parent.resolve()
    files: dict[str, str] = {}
    links: dict[str, Path] = {}
    for item in sorted(program.parent.iterdir()):
        if not _is_build_file(item.name, program.name):
            continue
        if item.is_symlink():
            links[item.name] = item.resolve()
        elif item.is_file():
            files[item.name] = sha256_of(item)
    for name, target in links.items():
        # the link's target must itself be one of the hashed files: a target in the folder
        # that is not named like a build file would be loaded without being fingerprinted
        if target.parent != folder or target.name not in files:
            raise VerifyError(
                "server_link_outside",
                f"{name} in the program's folder links to a file that is not one of the "
                "fingerprinted files next to the program",
            )
    return files


def _hash_stream(fh: Any) -> str:
    digest = hashlib.sha256()
    for chunk in iter(lambda: fh.read(1 << 20), b""):
        digest.update(chunk)
    return digest.hexdigest()


def build_files_in_archive(archive: Path, asset: Asset) -> tuple[str, dict[str, str]]:
    """(program path, {file name: SHA-256}) of the program and the libraries in its folder,
    read from a release archive without unpacking anything to disk. Links are skipped, as on
    disk. Exactly one regular file must be named like the asset's `server_file`.
    """
    wanted = asset.server_file.rsplit("/", 1)[-1]
    files: dict[str, str] = {}
    if asset.name.endswith(".zip"):
        with zipfile.ZipFile(archive) as zf:
            infos = [i for i in zf.infolist() if not i.is_dir()]
            found = [i for i in infos if i.filename.rsplit("/", 1)[-1] == wanted]
            if len(found) != 1:
                raise VerifyError("server_missing", f"{len(found)} files named {wanted}")
            folder = found[0].filename.rpartition("/")[0]
            for info in infos:
                where, _, name = info.filename.rpartition("/")
                if where == folder and _is_build_file(name, wanted):
                    with zf.open(info) as fh:
                        files[name] = _hash_stream(fh)
            return found[0].filename, files
    with tarfile.open(archive, "r:gz") as tf:
        members = [m for m in tf.getmembers() if m.isfile()]
        named = [m for m in members if m.name.rsplit("/", 1)[-1] == wanted]
        if len(named) != 1:
            raise VerifyError("server_missing", f"{len(named)} files named {wanted}")
        folder = named[0].name.rpartition("/")[0]
        for member in members:
            where, _, name = member.name.rpartition("/")
            if where == folder and _is_build_file(name, wanted):
                fh2 = tf.extractfile(member)
                if fh2 is None:
                    raise VerifyError("server_missing", f"{name} cannot be read")
                with fh2:
                    files[name] = _hash_stream(fh2)
        return named[0].name, files
