"""The project's file and the invented data of a preview, taken from a commit
(docs/formats.md, section 12.7).

They are read from git's objects on the owner's side: nothing is checked out or written to disk,
and no filter, attribute or hook of the repository takes part. The repository is written by an
agent and untrusted. Only plain files and folders are taken, each object is checked against its
ID (`code.Objects`), and the limits are applied before content is held.

`read` raises code.CodeError (the repository), CommittedError (a path or the project's file) or
standin.StandinError (what is in the stand-in folder).
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from pathlib import Path

from agent_airlock import code, standin
from agent_airlock.config import MAX_CONFIG_BYTES

# The most files of the stand-in folder named on the screen.
MAX_SHOWN = 20

REASONS: dict[str, str] = {
    "bad_path": "not a path inside a commit: plain names separated by /, no / at either end",
    "missing": "the commit has nothing at this path",
    "link": "there is a link at this path or on the way to it",
    "submodule": "there is a submodule at this path or on the way to it",
    "mode_not_allowed": "there is something at this path with a mode other than a plain file's",
    "case_collision": "a name on this path has a neighbour that differs only in case",
    "not_a_file": "this path is not a file",
    "not_a_folder": "this path is not a folder",
    "file_too_large": "the file is too large",
}


class CommittedError(Exception):
    """The message is a code of REASONS. `what` says which of the two paths was concerned."""

    def __init__(self, reason: str, what: str) -> None:
        super().__init__(reason)
        self.what = what


@dataclass(frozen=True)
class Taken:
    """What was taken from `commit`. `standin` is the stream a preview sends, or None if only
    the project's file was asked for (`approve`)."""

    commit: str
    project_path: str
    project: bytes
    standin_path: str | None
    standin: bytes | None
    files: tuple[tuple[str, int], ...]  # of the stand-in folder: (path inside it, size)


def _find(objects: code.Objects, path: str, what: str) -> tuple[str, str]:
    """The mode and ID of what lies at `path` of the commit."""
    if code.listed_problem([path]) is not None:
        raise CommittedError("bad_path", what)
    mode, oid = code.TREE_MODE, objects.root()
    for part in path.split("/"):
        if mode != code.TREE_MODE:
            raise CommittedError("missing", what)
        tree = objects.trees([oid])[oid]
        wanted = part.encode("ascii")
        if wanted not in tree:
            raise CommittedError("missing", what)
        if sum(name.lower() == wanted.lower() for name in tree) > 1:
            raise CommittedError("case_collision", what)
        mode, oid = tree[wanted]
        if mode == code.LINK_MODE:
            raise CommittedError("link", what)
        if mode == code.SUBMODULE_MODE:
            raise CommittedError("submodule", what)
        if mode not in (code.TREE_MODE, code.FILE_MODE, code.EXECUTABLE_MODE):
            raise CommittedError("mode_not_allowed", what)
    return mode, oid


def _project(objects: code.Objects, path: str) -> bytes:
    mode, oid = _find(objects, path, "project's file")
    if mode == code.TREE_MODE:
        raise CommittedError("not_a_file", "project's file")
    sizes = objects.sizes([oid], "blob")
    if sizes[oid] > MAX_CONFIG_BYTES:
        raise CommittedError("file_too_large", "project's file")
    return objects.read(sizes, "blob")[oid]


def _list_folder(objects: code.Objects, top: str) -> list[tuple[str, str]]:
    """Every file below the tree `top` as (relative path, ID). Only trees are read."""
    files: list[tuple[str, str]] = []
    entries = 0
    level = [("", top)]
    while level:
        trees = objects.trees([oid for _, oid in level])
        below: list[tuple[str, str]] = []
        for prefix, folder in level:
            for raw, (mode, oid) in trees[folder].items():
                entries += 1
                if entries > standin.MAX_ENTRIES:
                    raise standin.StandinError("too_many_files")
                name = raw.decode("ascii", errors="replace")
                path = prefix + name
                if not code.plain_name(name) or len(path) > code.MAX_PATH_CHARS:
                    raise standin.StandinError("name_not_allowed")
                if mode == code.LINK_MODE:
                    raise standin.StandinError("link")
                if mode == code.TREE_MODE:
                    below.append((path + "/", oid))
                elif mode in (code.FILE_MODE, code.EXECUTABLE_MODE):
                    files.append((path, oid))
                    if len(files) > standin.MAX_FILES:
                        raise standin.StandinError("too_many_files")
                else:  # a submodule, or an unusual mode
                    raise standin.StandinError("not_regular")
        level = below
    return files


def _data(objects: code.Objects, path: str) -> list[tuple[str, bytes]]:
    mode, top = _find(objects, path, "stand-in folder")
    if mode != code.TREE_MODE:
        raise CommittedError("not_a_folder", "stand-in folder")
    files = _list_folder(objects, top)
    if not files:
        raise standin.StandinError("empty")
    sizes = objects.sizes([oid for _, oid in files], "blob")
    # By path, not by object: the same content under two names is written twice.
    total = 0
    for _, oid in files:
        if sizes[oid] > standin.MAX_FILE_BYTES:
            raise standin.StandinError("file_too_large")
        total += sizes[oid]
    if total > standin.MAX_BYTES:
        raise standin.StandinError("too_large")
    content = objects.read(sizes, "blob")
    return [(name, content[oid]) for name, oid in files]


def read(repository: Path, commit: str, project_path: str, standin_path: str | None) -> Taken:
    """The project's file and, if a path is given, the stand-in data of `commit`."""
    objects = code.Objects(repository, commit)
    project = _project(objects, project_path)
    if standin_path is None:
        return Taken(commit, project_path, project, None, None, ())
    found = sorted(_data(objects, standin_path))
    stream = standin.stream_of(found)
    sizes = tuple((name, len(data)) for name, data in found)
    return Taken(commit, project_path, project, standin_path, stream, sizes)


def lines(taken: Taken) -> list[str]:
    """What was taken, to show under a heading of the kit. The paths are checked plain names."""
    digest = hashlib.sha256(taken.project).hexdigest()
    shown = [
        f"project's file {taken.project_path}: {len(taken.project)} bytes",
        f"sha256 {digest}",
    ]
    if taken.standin is not None:
        total = sum(size for _, size in taken.files)
        shown += [
            f"stand-in folder {taken.standin_path}: {len(taken.files)} file(s), {total} bytes",
            f"sha256 {standin.digest(taken.standin)}",
        ]
        shown += [
            f"{taken.standin_path}/{name}: {size} bytes" for name, size in taken.files[:MAX_SHOWN]
        ]
        if len(taken.files) > MAX_SHOWN:
            shown.append(f"and {len(taken.files) - MAX_SHOWN} more file(s)")
    return shown


__all__ = ["REASONS", "CommittedError", "Taken", "lines", "read"]
