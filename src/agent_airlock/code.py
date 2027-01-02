"""The code of a run: from a commit ID to a folder that holds it (docs/formats.md, section 11).

`pack` turns one commit of a project's repository into a byte stream (a git pack of the commit,
its trees and its files). `code_folder`, on the runner host, checks the stream with git's strict
object checks and writes the listed files itself from git's objects, read-only.

The repository that is packed is written by an agent and untrusted: every git call here is one
that runs nothing the repository or its configuration names (section 11.2).
"""

from __future__ import annotations

import contextlib
import hashlib
import importlib
import os
import re
import secrets
import shutil
import stat
import subprocess
import threading
import time
import zlib
from collections.abc import Iterator, Sequence
from pathlib import Path
from typing import Any, BinaryIO

MIB = 1024 * 1024
MAX_STREAM_BYTES = 64 * MIB
MAX_UNPACKED_BYTES = 256 * MIB
MAX_OBJECTS = 20000
MAX_TREE_ENTRIES = 100000  # over all trees of the commit
MAX_FILES = 5000
MAX_ENTRIES = 10000  # files and folders written
MAX_FILE_BYTES = 16 * MIB
MAX_CODE_BYTES = 64 * MIB
MAX_PATH_CHARS = 200
MAX_LISTED = 100
# All trees read on the owner's side by one `Objects` (section 12.7).
MAX_READ_TREE_BYTES = 8 * MIB
# The oldest git that reads GIT_CONFIG_GLOBAL; an older one would read the caller's settings.
MIN_GIT = (2, 32)
GIT_TIMEOUT = 300
_LOCK_WAIT = 30.0

_GIT_VERSION = re.compile(rb"git version ([0-9]{1,4})\.([0-9]{1,4})\.")
_COMMIT = re.compile(r"[0-9a-f]{40}")
# The work folders: of the code of a run, and of the data of a preview.
_FOLDER = re.compile(r"airlock-(?:code|data)-[0-9a-f]{16}")
_PLAIN = re.compile(r'(?:(?![\\/:*?"<>|])[\x20-\x7e])+')
_GIT_SHORT = re.compile(r"git~[0-9]+")
_DEVICES = frozenset(
    {"con", "prn", "aux", "nul", "conin$", "conout$"}
    | {f"{name}{digit}" for name in ("com", "lpt") for digit in "0123456789"}
)

TREE_MODE = "40000"
FILE_MODE = "100644"
EXECUTABLE_MODE = "100755"
LINK_MODE = "120000"
SUBMODULE_MODE = "160000"

REASONS: dict[str, str] = {
    "bad_commit": "a commit is named by its 40 lower-case hex digits",
    "git_not_found": "git was not found on PATH",
    "git_failed": "git could not read the repository",
    "git_too_old": "git is older than 2.32",
    "alternates": "the repository takes objects from elsewhere (alternates)",
    "partial_clone": "the repository is a partial clone",
    "object_format": "the repository does not use SHA-1",
    "not_a_commit": "there is no commit with this ID",
    "incomplete": "something the commit needs is missing",
    "object_mismatch": "an object of the repository does not have the ID it is stored under",
    "too_large": "the commit or the stream is above a size limit",
    "pack_refused": "the stream is not a pack git accepts",
    "commit_missing": "the stream does not hold the requested commit",
    "extra_objects": "the stream holds objects the commit does not need",
    "listed_not_allowed": "an entry of the list is not a plain relative path",
    "listed_overlap": "two entries of the list are the same or lie inside one another",
    "listed_missing": "a listed path is not in the commit",
    "link": "there is a link inside a listed path or on the way to it",
    "submodule": "there is a submodule inside a listed path or on the way to it",
    "mode_not_allowed": "a file has a mode other than plain or executable",
    "name_not_allowed": "a name inside a listed path is not plain",
    "case_collision": "two paths differ only in case",
    "too_many_files": "the listed paths hold too many files or folders",
    "file_too_large": "a file inside a listed path is too large",
    "code_too_large": "the listed paths hold too much in all",
    "bad_parent": "the folder for code folders is missing, not a folder or open to others",
    "busy": "another call holds the folder for code folders",
    "write_failed": "the code folder could not be written",
    "cleanup_failed": "a code folder could not be removed",
}


class CodeError(Exception):
    """The message is a code of REASONS. `entry` is the position (from 1) of the entry of the
    list that was concerned, or None. No name from the repository is ever part of it."""

    def __init__(self, code: str, entry: int | None = None) -> None:
        super().__init__(code)
        self.entry = entry


# --- names and the list of paths -----------------------------------------------------------


def plain_name(name: str) -> bool:
    """A name the kit writes: the rules of docs/formats.md, section 11.3, step 5."""
    if _PLAIN.fullmatch(name) is None or name in (".", ".."):
        return False
    if name[0] == " " or name[-1] in " .":
        return False
    low = name.lower()
    if low == ".git" or _GIT_SHORT.fullmatch(low) is not None:
        return False
    return low.partition(".")[0].rstrip(" ") not in _DEVICES


def listed_problem(listed: Sequence[str]) -> str | None:
    """The code of what is wrong with the list of paths, or None. Used for `[run] code` and again
    where the paths are written."""
    if not 0 < len(listed) <= MAX_LISTED:
        return "listed_not_allowed"
    seen: list[str] = []
    for item in listed:
        if type(item) is not str or len(item) > MAX_PATH_CHARS:
            return "listed_not_allowed"
        if not all(plain_name(part) for part in item.split("/")):
            return "listed_not_allowed"
        low = item.lower() + "/"
        if any(low.startswith(other) or other.startswith(low) for other in seen):
            return "listed_overlap"
        seen.append(low)
    return None


# --- git -----------------------------------------------------------------------------------


def _inside(path: Path, top: Path) -> bool:
    return path == top or top in path.parents


def find_git(avoid: Path | None = None) -> str:
    """The full path of git, links followed, from the absolute folders of PATH. A git that lies
    inside `avoid`, or is reached through it, is skipped.

    Never a bare name: on Windows that would also start a `git.exe` in the current folder."""
    name = "git.exe" if os.name == "nt" else "git"
    top = None if avoid is None else avoid.resolve()
    for folder in os.environ.get("PATH", "").split(os.pathsep):
        if not os.path.isabs(folder):
            continue
        candidate = Path(folder) / name
        if not candidate.is_file() or not os.access(candidate, os.X_OK):
            continue
        resolved = candidate.resolve()
        # Also a link inside `avoid` that points outside: whoever writes there can point it anew.
        if top is not None and (
            _inside(resolved, top) or any(above.resolve() == top for above in candidate.parents)
        ):
            continue
        return str(resolved)
    raise CodeError("git_not_found")


def git_environment() -> dict[str, str]:
    """The environment of every git call: no setting of the caller's, no system or global
    configuration, no replace refs, grafts, lazy fetching or transport."""
    env = {k: v for k, v in os.environ.items() if not k.upper().startswith("GIT_")}
    env.update(
        GIT_CONFIG_NOSYSTEM="1",
        GIT_CONFIG_GLOBAL=os.devnull,
        GIT_ATTR_NOSYSTEM="1",
        GIT_NO_REPLACE_OBJECTS="1",
        GIT_GRAFT_FILE=os.devnull,
        GIT_NO_LAZY_FETCH="1",
        GIT_ALLOW_PROTOCOL="none",
        GIT_TERMINAL_PROMPT="0",
        GIT_OPTIONAL_LOCKS="0",
    )
    return env


def _argv(git: str, folder: Path, args: Sequence[str]) -> list[str]:
    argv = [git, "--no-pager", "-c", "core.fsmonitor=false", "-c", f"core.hooksPath={os.devnull}"]
    return [*argv, "-C", str(folder), *args]


def _git(
    git: str,
    folder: Path,
    *args: str,
    input_bytes: bytes | None = None,
    stdin: BinaryIO | None = None,
) -> tuple[int, bytes]:
    """Run git in `folder`; return the exit code and standard output. Messages are not read."""
    argv = _argv(git, folder, args)
    feed: dict[str, Any] = {"input": input_bytes or b""} if stdin is None else {"stdin": stdin}
    try:
        done = subprocess.run(
            argv,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            env=git_environment(),
            timeout=GIT_TIMEOUT,
            check=False,
            **feed,
        )
    except (OSError, subprocess.TimeoutExpired):
        raise CodeError("git_failed") from None
    return done.returncode, done.stdout


def _ok(git: str, folder: Path, *args: str, input_bytes: bytes | None = None) -> bytes:
    code, out = _git(git, folder, *args, input_bytes=input_bytes)
    if code != 0:
        raise CodeError("git_failed")
    return out


def _ok_capped(git: str, folder: Path, *args: str, input_bytes: bytes, limit: int) -> bytes:
    """As `_ok`, for output whose size the repository decides: at most `limit` bytes are taken.
    git is ended if it writes more (`object_mismatch`) or runs longer than GIT_TIMEOUT."""
    try:
        process = subprocess.Popen(
            _argv(git, folder, args),
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            env=git_environment(),
        )
    except OSError:
        raise CodeError("git_failed") from None
    assert process.stdin is not None and process.stdout is not None
    stdin, stdout = process.stdin, process.stdout

    def feed() -> None:
        # From a thread: git may fill its output before it has read all of its input.
        with contextlib.suppress(OSError):
            stdin.write(input_bytes)
        with contextlib.suppress(OSError):
            stdin.close()

    expired = threading.Event()

    def expire() -> None:
        expired.set()
        process.kill()

    writer = threading.Thread(target=feed, daemon=True)
    timer = threading.Timer(GIT_TIMEOUT, expire)
    try:
        writer.start()
        timer.start()
        parts: list[bytes] = []
        left = limit + 1
        while left > 0 and (part := stdout.read(min(left, MIB))):
            parts.append(part)
            left -= len(part)
        if left <= 0:
            raise CodeError("object_mismatch")
        if process.wait() != 0 or expired.is_set():
            raise CodeError("git_failed")
        return b"".join(parts)
    except OSError:
        raise CodeError("git_failed") from None
    finally:
        timer.cancel()
        if process.poll() is None:
            process.kill()
        # Closed before waiting: a git started by a wrapper stops when it can no longer write.
        stdout.close()
        process.wait()
        writer.join()


def git_new_enough(stdout: bytes) -> bool:
    """`git version` or `git --version` shows MIN_GIT or newer."""
    found = _GIT_VERSION.match(stdout)
    return found is not None and (int(found[1]), int(found[2])) >= MIN_GIT


def _require_git_version(git: str, folder: Path) -> None:
    if not git_new_enough(_ok(git, folder, "version")):
        raise CodeError("git_too_old")


# --- packing -------------------------------------------------------------------------------


def _work_tree(repository: Path) -> Path:
    """The nearest folder at or above `repository` that has a `.git`, else `repository`."""
    for folder in (repository, *repository.parents):
        if os.path.lexists(folder / ".git"):
            return folder
    return repository


def _open_commit(repository: Path, commit: str) -> tuple[str, Path]:
    """git and the resolved folder of a repository that may be read (section 11.2) and holds
    `commit`. Raises CodeError."""
    if type(commit) is not str or _COMMIT.fullmatch(commit) is None:
        raise CodeError("bad_commit")
    repository = repository.resolve()
    if not repository.is_dir():
        raise CodeError("git_failed")
    git = find_git(avoid=_work_tree(repository))
    _require_git_version(git, repository)

    common = os.fsdecode(_ok(git, repository, "rev-parse", "--git-common-dir").rstrip(b"\r\n"))
    objects = repository / common / "objects"
    for name in ("alternates", "http-alternates"):
        if os.path.lexists(objects / "info" / name):
            raise CodeError("alternates")
    found, _ = _git(
        git,
        repository,
        "config",
        "--name-only",
        "--get-regexp",
        r"^(extensions\.partialclone|remote\..*\.(promisor|partialclonefilter))$",
    )
    if found != 1:  # 1: no such setting
        raise CodeError("partial_clone" if found == 0 else "git_failed")
    if _ok(git, repository, "rev-parse", "--show-object-format").strip() != b"sha1":
        raise CodeError("object_format")

    code, kind = _git(git, repository, "cat-file", "-t", commit)
    if code != 0 or kind.strip() != b"commit":
        raise CodeError("not_a_commit")
    return git, repository


def pack(repository: Path, commit: str) -> bytes:
    """The stream of `commit`: the commit, its trees and its files. Raises CodeError."""
    git, repository = _open_commit(repository, commit)
    code, listing = _git(
        git, repository, "rev-list", "--objects", "--no-object-names", "--no-walk", commit
    )
    if code != 0:
        raise CodeError("incomplete")
    ids = listing.split()
    if len(ids) > MAX_OBJECTS:
        raise CodeError("too_large")
    wanted = b"".join(oid + b"\n" for oid in ids)
    sizes = _ok(git, repository, "cat-file", "--batch-check=%(objectsize)", input_bytes=wanted)
    total = 0
    for line in sizes.splitlines():
        if not line.isdigit():  # "<id> missing"
            raise CodeError("incomplete")
        total += int(line)
    if total > MAX_UNPACKED_BYTES:
        raise CodeError("too_large")
    code, stream = _git(
        git,
        repository,
        "pack-objects",
        "--stdout",
        "-q",
        "--window=0",
        "--depth=0",
        "--no-reuse-delta",
        input_bytes=wanted,
    )
    if code != 0:
        raise CodeError("incomplete")
    if len(stream) > MAX_STREAM_BYTES:
        raise CodeError("too_large")
    return stream


# --- reading single objects of a commit ----------------------------------------------------


def _object_id(kind: str, data: bytes) -> str:
    return hashlib.sha1(b"%s %d\0%s" % (kind.encode("ascii"), len(data), data)).hexdigest()


class Objects:
    """Single objects of one commit, read on the owner's side without unpacking anything.

    git does not check content against its ID when it reads, so every object is hashed here:
    from the requested commit ID down, each is exactly the one its parent names."""

    def __init__(self, repository: Path, commit: str) -> None:
        self._git, self._repository = _open_commit(repository, commit)
        self.commit = commit
        self._tree_bytes = 0

    def sizes(self, oids: Sequence[str], kind: str) -> dict[str, int]:
        """The size of each object, from its header: no content is read. Raises CodeError if
        one is missing or not a `kind`."""
        wanted = list(dict.fromkeys(oids))
        out = _ok(
            self._git,
            self._repository,
            "cat-file",
            "--batch-check=%(objecttype) %(objectsize)",
            input_bytes="".join(oid + "\n" for oid in wanted).encode("ascii"),
        )
        lines = out.splitlines()
        if len(lines) != len(wanted):
            raise CodeError("git_failed")
        found: dict[str, int] = {}
        for oid, line in zip(wanted, lines, strict=True):
            name, _, size = line.partition(b" ")
            if name != kind.encode("ascii") or not size.isdigit():
                raise CodeError("incomplete")
            found[oid] = int(size)
        return found

    def read(self, sizes: dict[str, int], kind: str) -> dict[str, bytes]:
        """The content of the objects `sizes` names, each checked against its ID. The caller has
        checked the sizes against its limits; a header may understate its content, so git's
        output is taken only up to what the sizes add up to."""
        headers = {oid: f"{oid} {kind} {size}\n".encode("ascii") for oid, size in sizes.items()}
        out = _ok_capped(
            self._git,
            self._repository,
            "cat-file",
            "--batch",
            input_bytes="".join(oid + "\n" for oid in sizes).encode("ascii"),
            limit=sum(len(headers[oid]) + size + 1 for oid, size in sizes.items()),
        )
        found: dict[str, bytes] = {}
        at = 0
        for oid, size in sizes.items():
            header = headers[oid]
            start = at + len(header)
            data = out[start : start + size]
            if out[at:start] != header or len(data) != size:
                raise CodeError("git_failed")
            if _object_id(kind, data) != oid:
                raise CodeError("object_mismatch")
            found[oid] = data
            at = start + size + 1
        return found

    def root(self) -> str:
        """The ID of the commit's tree."""
        sizes = self.sizes([self.commit], "commit")
        if sizes[self.commit] > MIB:
            raise CodeError("too_large")
        first = self.read(sizes, "commit")[self.commit].split(b"\n", 1)[0]
        root = first[5:].decode("ascii", errors="replace")
        if not first.startswith(b"tree ") or _COMMIT.fullmatch(root) is None:
            raise CodeError("incomplete")
        return root

    def trees(self, oids: Sequence[str]) -> dict[str, Tree]:
        """The entries of these trees."""
        sizes = self.sizes(oids, "tree")
        self._tree_bytes += sum(sizes.values())
        if self._tree_bytes > MAX_READ_TREE_BYTES:
            raise CodeError("too_large")
        found = self.read(sizes, "tree")
        return {oid: _tree_entries(data, MAX_TREE_ENTRIES) for oid, data in found.items()}


# --- receiving -----------------------------------------------------------------------------


def read_stream(stream: BinaryIO, limit: int = MAX_STREAM_BYTES) -> bytes:
    """All bytes of `stream`, refused above `limit`: never more than one byte beyond it is read."""
    parts: list[bytes] = []
    left = limit + 1
    while left > 0:
        part = stream.read(min(left, MIB))
        if not part:
            return b"".join(parts)
        parts.append(part)
        left -= len(part)
    raise CodeError("too_large")


def inspect_pack(data: bytes) -> int:
    """The number of objects of a pack, after checking its structure and sizes before git sees it:
    only commits, trees and files, no delta; no object and no sum above the limit; nothing after
    the last object but the 20 bytes of the checksum. Raises CodeError."""
    if len(data) > MAX_STREAM_BYTES:
        raise CodeError("too_large")
    end = len(data) - 20
    if end < 12 or data[:4] != b"PACK" or int.from_bytes(data[4:8], "big") not in (2, 3):
        raise CodeError("pack_refused")
    count = int.from_bytes(data[8:12], "big")
    if count > MAX_OBJECTS:
        raise CodeError("too_large")
    at = 12
    total = 0
    for _ in range(count):
        if at >= end:
            raise CodeError("pack_refused")
        byte = data[at]
        at += 1
        kind, size, shift = (byte >> 4) & 7, byte & 15, 4
        while byte & 0x80:
            if at >= end or shift > 40:
                raise CodeError("pack_refused")
            byte = data[at]
            at += 1
            size |= (byte & 0x7F) << shift
            shift += 7
        if kind not in (1, 2, 3):  # commit, tree, blob
            raise CodeError("pack_refused")
        total += size
        if total > MAX_UNPACKED_BYTES:
            raise CodeError("too_large")
        at = _skip_compressed(data, at, end, size)
    if at != end:
        raise CodeError("pack_refused")
    return count


def _skip_compressed(data: bytes, at: int, end: int, size: int) -> int:
    """Where the zlib stream at `at` ends; it must give exactly `size` bytes."""
    inflate = zlib.decompressobj()
    got = 0
    pending = b""
    while not inflate.eof:
        if not pending:
            pending = data[at : min(at + 65536, end)]
            at += len(pending)
        # With no input left there may still be output held back by the limit of one call.
        try:
            out = inflate.decompress(pending, min(size + 1 - got, MIB))
        except zlib.error:
            raise CodeError("pack_refused") from None
        got += len(out)
        if got > size or (not out and not pending and not inflate.eof):
            raise CodeError("pack_refused")
        pending = inflate.unconsumed_tail
    if got != size:
        raise CodeError("pack_refused")
    # At the end `unused_data` holds all that was not read; `unconsumed_tail` may repeat it.
    return at - len(inflate.unused_data)


def _import(git: str, data: bytes, commit: str, work: Path) -> dict[str, tuple[str, bytes]]:
    """Import the pack into a new repository under `work` and return its objects, by ID."""
    count = inspect_pack(data)
    _require_git_version(git, work)
    repo = work / "repo"
    _ok(git, work, "init", "-q", "--bare", "--template=", "--object-format=sha1", "repo")
    # The parents of the commit are not sent; this tells git that they are meant to be absent.
    (repo / "shallow").write_bytes(commit.encode("ascii") + b"\n")
    incoming = work / "incoming.pack"
    incoming.write_bytes(data)
    with incoming.open("rb") as stdin:
        # From a file, git also refuses bytes after the pack.
        code, _ = _git(git, repo, "index-pack", "--strict", "--threads=1", "--stdin", stdin=stdin)
    if code != 0:
        raise CodeError("pack_refused")
    out = _ok(git, repo, "cat-file", "--batch", "--batch-all-objects")
    objects: dict[str, tuple[str, bytes]] = {}
    at = 0
    while at < len(out):
        line_end = out.index(b"\n", at)
        oid, kind, size = out[at:line_end].decode("ascii").split(" ")
        start = line_end + 1
        objects[oid] = (kind, out[start : start + int(size)])
        at = start + int(size) + 1
    if len(objects) != count:
        raise CodeError("pack_refused")
    return objects


# A tree: name -> (mode, ID), in the order of the object.
Tree = dict[bytes, tuple[str, str]]


def _tree_entries(data: bytes, most: int) -> Tree:
    """The entries of a raw tree object, refused above `most` of them."""
    found: Tree = {}
    at = 0
    while at < len(data):
        space = data.find(b" ", at)
        nul = data.find(b"\0", space + 1)
        if space < 0 or nul < 0 or nul + 21 > len(data):
            raise CodeError("pack_refused")
        name = data[space + 1 : nul]
        if name in found:
            raise CodeError("pack_refused")
        if len(found) >= most:
            raise CodeError("too_large")
        mode = data[at:space].decode("ascii", errors="replace")
        found[name] = (mode, data[nul + 1 : nul + 21].hex())
        at = nul + 21
    return found


def _closure(objects: dict[str, tuple[str, bytes]], commit: str) -> tuple[str, dict[str, Tree]]:
    """Check that the objects are exactly what `commit` reaches. Return the ID of its tree and
    every tree, read once here, with no more than MAX_TREE_ENTRIES entries in all."""
    if objects.get(commit, ("", b""))[0] != "commit":
        raise CodeError("commit_missing")
    first = objects[commit][1].split(b"\n", 1)[0]
    if not first.startswith(b"tree "):
        raise CodeError("pack_refused")
    root = first[5:].decode("ascii", errors="replace")
    seen = {commit}
    trees: dict[str, Tree] = {}
    left = MAX_TREE_ENTRIES
    todo = [(root, "tree")]
    while todo:
        oid, kind = todo.pop()
        if oid not in objects or objects[oid][0] != kind:
            raise CodeError("incomplete")
        if oid in seen:
            continue
        seen.add(oid)
        if kind == "tree":
            trees[oid] = _tree_entries(objects[oid][1], left)
            left -= len(trees[oid])
            for mode, child in trees[oid].values():
                if mode != SUBMODULE_MODE:
                    todo.append((child, "tree" if mode == TREE_MODE else "blob"))
    if len(seen) != len(objects):
        raise CodeError("extra_objects")
    return root, trees


def _refuse_mode(mode: str, entry: int) -> None:
    if mode == LINK_MODE:
        raise CodeError("link", entry)
    if mode == SUBMODULE_MODE:
        raise CodeError("submodule", entry)
    if mode not in (TREE_MODE, FILE_MODE, EXECUTABLE_MODE):
        raise CodeError("mode_not_allowed", entry)


def _plan(
    objects: dict[str, tuple[str, bytes]],
    trees: dict[str, Tree],
    root: str,
    listed: Sequence[str],
) -> list[tuple[str, str, str]]:
    """What to write, parents before what is in them: (relative path, mode, ID). Nothing is
    written before all of it has been checked."""
    plan: list[tuple[str, str, str]] = []
    spellings: dict[str, str] = {}  # lower case -> as written
    files = 0
    total = 0

    def add(path: str, mode: str, oid: str, entry: int) -> None:
        nonlocal files, total
        known = spellings.get(path.lower())
        if known is not None:
            if known != path:
                raise CodeError("case_collision", entry)
            return  # a folder two entries share
        spellings[path.lower()] = path
        if len(path) > MAX_PATH_CHARS:
            raise CodeError("name_not_allowed", entry)
        if len(spellings) > MAX_ENTRIES:
            raise CodeError("too_many_files", entry)
        if mode != TREE_MODE:
            files += 1
            size = len(objects[oid][1])
            total += size
            if files > MAX_FILES:
                raise CodeError("too_many_files", entry)
            if size > MAX_FILE_BYTES:
                raise CodeError("file_too_large", entry)
            if total > MAX_CODE_BYTES:
                raise CodeError("code_too_large", entry)
        plan.append((path, mode, oid))

    for number, item in enumerate(listed, start=1):
        mode, oid = TREE_MODE, root
        parts = item.split("/")
        for depth, part in enumerate(parts, start=1):
            if mode != TREE_MODE:
                raise CodeError("listed_missing", number)
            below = trees[oid].get(part.encode("ascii"))
            if below is None:
                raise CodeError("listed_missing", number)
            mode, oid = below
            _refuse_mode(mode, number)
            add("/".join(parts[:depth]), mode, oid, number)
        todo = [(item, oid)] if mode == TREE_MODE else []
        while todo:
            folder, tree = todo.pop()
            for raw, (child_mode, child) in trees[tree].items():
                _refuse_mode(child_mode, number)
                name = raw.decode("ascii", errors="replace")
                if not plain_name(name):
                    raise CodeError("name_not_allowed", number)
                path = f"{folder}/{name}"
                add(path, child_mode, child, number)
                if child_mode == TREE_MODE:
                    todo.append((path, child))
    return plan


def _write(
    target: Path, objects: dict[str, tuple[str, bytes]], plan: list[tuple[str, str, str]]
) -> None:
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    flags |= getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        os.mkdir(target, 0o700)
        folders = [target]
        for path, mode, oid in plan:
            place = target.joinpath(*path.split("/"))
            if mode == TREE_MODE:
                os.mkdir(place, 0o700)
                folders.append(place)
                continue
            with open(os.open(place, flags, 0o600), "wb") as out:
                out.write(objects[oid][1])
            os.chmod(place, 0o500 if mode == EXECUTABLE_MODE else 0o400)
        for folder in reversed(folders):
            os.chmod(folder, 0o500)
    except OSError:
        raise CodeError("write_failed") from None


# --- work folders, their locks and their removal -------------------------------------------


def _try_lock(path: Path) -> int | None:
    """Lock the file at `path`, creating it; None if someone holds it. The system drops the lock
    when the process ends, also when it is killed."""
    flags = os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    fd = os.open(path, flags, 0o600)
    try:
        if os.name == "nt":
            msvcrt: Any = importlib.import_module("msvcrt")
            msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
        else:
            fcntl: Any = importlib.import_module("fcntl")
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        os.close(fd)
        return None
    return fd


@contextlib.contextmanager
def _parent_lock(parent: Path) -> Iterator[None]:
    """Held while a work folder is made or removed, so that none is taken for a leftover in the
    moment before its own lock is held."""
    until = time.monotonic() + _LOCK_WAIT
    try:
        while (fd := _try_lock(parent / ".lock")) is None:
            if time.monotonic() > until:
                raise CodeError("busy")
            time.sleep(0.05)
    except OSError:
        raise CodeError("bad_parent") from None
    try:
        yield
    finally:
        os.close(fd)


def _check_parent(parent: Path) -> None:
    try:
        info = os.lstat(parent)
    except OSError:
        raise CodeError("bad_parent") from None
    if not stat.S_ISDIR(info.st_mode):
        raise CodeError("bad_parent")
    getuid = getattr(os, "getuid", None)
    if getuid is not None and (info.st_uid != getuid() or info.st_mode & 0o022):
        raise CodeError("bad_parent")


def is_link(path: str | Path) -> bool:
    """A symbolic link, or on Windows any reparse point: a junction is one, and `os.path.islink`
    does not see it."""
    info = os.lstat(path)
    reparse = getattr(info, "st_file_attributes", 0) & 0x400  # FILE_ATTRIBUTE_REPARSE_POINT
    return stat.S_ISLNK(info.st_mode) or bool(reparse)


def _remove(folder: Path) -> None:
    """Remove a work folder, read-only parts included. No link is followed."""
    try:
        for current, folders, files in os.walk(folder):
            # A folder must be writable for its content to be removed; Windows also refuses to
            # remove a read-only file.
            os.chmod(current, 0o700)
            # Not entered and not changed; rmtree removes the link itself.
            folders[:] = [n for n in folders if not is_link(os.path.join(current, n))]
            for name in (*folders, *files):
                path = os.path.join(current, name)
                if os.name == "nt" and not is_link(path):
                    os.chmod(path, 0o700)
        shutil.rmtree(folder)
    except OSError:
        raise CodeError("cleanup_failed") from None


def _sweep(parent: Path) -> int:
    removed = 0
    try:
        folders = [
            found
            for found in sorted(parent.iterdir())
            if _FOLDER.fullmatch(found.name) is not None and not is_link(found) and found.is_dir()
        ]
    except OSError:
        raise CodeError("cleanup_failed") from None
    for found in folders:
        try:
            fd = _try_lock(found / "lock")
        except OSError:
            # A folder the interrupted call had already made read-only, or not its own.
            raise CodeError("cleanup_failed") from None
        if fd is None:
            continue  # in use
        os.close(fd)
        _remove(found)
        removed += 1
    return removed


def remove_leftovers(parent: Path) -> int:
    """Remove the work folders of interrupted calls under `parent`; return how many."""
    _check_parent(parent)
    with _parent_lock(parent):
        return _sweep(parent)


@contextlib.contextmanager
def work_folder(parent: Path, kind: str = "code") -> Iterator[Path]:
    """A new folder of this call's own under `parent`, `airlock-<kind>-<16 hex>`, removed when
    the block ends, also after an error; leftovers of interrupted calls are removed first."""
    _check_parent(parent)
    with _parent_lock(parent):
        _sweep(parent)
        work = parent / f"airlock-{kind}-{secrets.token_hex(8)}"
        try:
            os.mkdir(work, 0o700)
            fd = _try_lock(work / "lock")
        except OSError:
            raise CodeError("write_failed") from None
        if fd is None:
            raise CodeError("busy")
    try:
        yield work
    except BaseException as error:
        try:
            _discard_work(parent, work, fd)
        except CodeError as also:
            error.add_note(f"the {kind} folder was not removed: {also}")
        raise
    _discard_work(parent, work, fd)


def _discard_work(parent: Path, work: Path, fd: int) -> None:
    """Remove the work folder and give up its lock. If the parent's lock cannot be had, the
    folder stays, unlocked, and a later call removes it as a leftover."""
    held = True
    try:
        with _parent_lock(parent):
            os.close(fd)  # Windows does not remove an open file
            held = False
            _remove(work)
    finally:
        if held:
            os.close(fd)


@contextlib.contextmanager
def code_folder(data: bytes, commit: str, listed: Sequence[str], parent: Path) -> Iterator[Path]:
    """Check the stream and give a folder with the listed files of `commit`, read-only; it is
    removed again when the block ends. Raises CodeError. `parent` is the caller's own folder for
    such folders (section 11.3)."""
    if type(commit) is not str or _COMMIT.fullmatch(commit) is None:
        raise CodeError("bad_commit")
    problem = listed_problem(listed)
    if problem is not None:
        raise CodeError(problem)
    git = find_git()
    with work_folder(Path(os.path.abspath(parent))) as work:
        try:
            objects = _import(git, data, commit, work)
            _remove(work / "repo")
            (work / "incoming.pack").unlink()
        except OSError:
            raise CodeError("write_failed") from None
        root, trees = _closure(objects, commit)
        target = work / "code"
        _write(target, objects, _plan(objects, trees, root, listed))
        del objects, trees
        yield target


__all__ = [
    "REASONS",
    "CodeError",
    "Objects",
    "code_folder",
    "find_git",
    "git_environment",
    "git_new_enough",
    "inspect_pack",
    "is_link",
    "listed_problem",
    "pack",
    "plain_name",
    "read_stream",
    "remove_leftovers",
    "work_folder",
]
