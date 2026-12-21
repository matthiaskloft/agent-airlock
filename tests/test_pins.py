"""The owner's pins file: its format, and the refusal of a file another account could have
written. Every refusal has a test here that fails if its check is taken out."""

from __future__ import annotations

import os
import stat
import subprocess
import sys
from dataclasses import dataclass, replace
from pathlib import Path

import pytest

from agent_airlock import pins
from agent_airlock.pins import Ace, ImagePin, KitPin, Pins, PinsError, Security

SHA = "ab" * 32
URL = "https://images.example.org/releases/invented-linux_1.0.tar.xz"
SUMS = "https://images.example.org/releases/SHA256SUMS"
WHEEL = "agent_airlock-0.0.0-py3-none-any.whl"
IMAGE = f'[image.invented-linux]\nurl = "{URL}"\nsha256 = "{SHA}"\nchecksums = "{SUMS}"\n'
KIT = f'[kit.lab-kit]\nwheel = "{WHEEL}"\nsha256 = "{SHA}"\n'
GOOD = (IMAGE + "\n" + KIT).encode()


def code_of(data: bytes) -> str:
    with pytest.raises(PinsError) as err:
        pins.parse_pins(data)
    return str(err.value)


# --- the format ------------------------------------------------------------------------------


def test_entries_are_read() -> None:
    parsed = pins.parse_pins(GOOD)
    assert parsed == Pins(
        (ImagePin("invented-linux", URL, SHA, SUMS),), (KitPin("lab-kit", WHEEL, SHA),)
    )
    assert parsed.image("invented-linux") == parsed.images[0]
    assert parsed.kit("lab-kit") == parsed.kits[0]


def test_an_entry_that_is_not_there_is_none() -> None:
    parsed = pins.parse_pins(GOOD)
    assert parsed.image("other") is None and parsed.image(None) is None
    assert parsed.kit("invented-linux") is None and parsed.kit(None) is None


def test_an_empty_file_pins_nothing() -> None:
    assert pins.parse_pins(b"") == Pins()


@pytest.mark.parametrize(
    "text",
    [
        IMAGE.replace(URL, "http://images.example.org/a.tar"),
        IMAGE.replace(URL, "https://user@example.org/a.tar"),
        IMAGE.replace(URL, "https://images.example.org/a.tar?x=1"),
        IMAGE.replace(URL, "https://images.example.org/%USERNAME%/a.tar"),
        IMAGE.replace(URL, "file:///c/a.tar"),
        IMAGE.replace(SUMS, "http://images.example.org/SHA256SUMS"),
        IMAGE.replace(SUMS, "https://images.example.org/a b"),
        IMAGE.replace(SHA, "0123"),
        IMAGE.replace(SHA, SHA.upper()),
        IMAGE.replace("invented-linux", "Invented"),
        IMAGE.replace("invented-linux", '"a b"'),
        IMAGE + 'extra = "x"\n',
        IMAGE.replace(f'checksums = "{SUMS}"\n', ""),
        IMAGE.replace(f'"{SHA}"', "1"),
        KIT.replace(WHEEL, "../agent_airlock-0.0.0-py3-none-any.whl"),
        KIT.replace(WHEEL, "other-0.0.0-py3-none-any.whl"),
        KIT.replace(SHA, "x" * 64),
        KIT + 'url = "https://images.example.org/a.whl"\n',
        'image = "invented-linux"\n',
        "[image]\ninvented-linux = 1\n",
        '[other]\nx = "y"\n',
        "[image.a\n",
    ],
)
def test_a_file_that_is_not_valid_is_refused(text: str) -> None:
    assert code_of(text.encode()) == "not_valid"


def test_bytes_that_are_not_text_are_refused() -> None:
    assert code_of(b"\xff\xfe[image]\n") == "not_valid"


def test_too_many_entries_are_refused() -> None:
    many = "".join(KIT.replace("lab-kit", f"kit-{n}") for n in range(pins.MAX_ENTRIES + 1))
    assert code_of(many.encode()) == "not_valid"
    pins.parse_pins("".join(KIT.replace("lab-kit", f"k{n}") for n in range(32)).encode())


def test_a_file_that_is_too_large_is_refused_before_it_is_parsed() -> None:
    assert code_of(b"#" * (pins.MAX_PINS_BYTES + 1)) == "too_large"


def test_every_code_has_a_text() -> None:
    assert pins.reason("others_can_write") != pins.reason("no_such_code")
    assert all(text and "\n" not in text for text in pins.REASONS.values())


# --- Linux: who owns it and who may write, judged from what lstat and fstat saw --------------


@dataclass(frozen=True)
class St:
    st_mode: int
    st_uid: int = 0


FOLDER = St(stat.S_IFDIR | 0o755)
FILE = St(stat.S_IFREG | 0o644)


def test_roots_file_in_roots_folders_is_trusted() -> None:
    assert pins.posix_problem([FOLDER, FOLDER, FOLDER], FILE) is None


@pytest.mark.parametrize(
    ("file", "code"),
    [
        (replace(FILE, st_uid=1000), "owner_is_not_root"),
        (St(stat.S_IFREG | 0o664), "others_can_write"),  # the group, or a named user's entry
        (St(stat.S_IFREG | 0o646), "others_can_write"),
        (St(stat.S_IFLNK | 0o777), "not_a_regular_file"),
        (St(stat.S_IFDIR | 0o755), "not_a_regular_file"),
        (St(stat.S_IFIFO | 0o644), "not_a_regular_file"),
    ],
)
def test_a_file_another_account_could_have_written_is_refused(file: St, code: str) -> None:
    assert pins.posix_problem([FOLDER, FOLDER], file) == code


@pytest.mark.parametrize(
    ("folder", "code"),
    [
        (replace(FOLDER, st_uid=1000), "folder_owner_is_not_root"),
        (St(stat.S_IFDIR | 0o775), "folder_others_can_write"),
        (St(stat.S_IFDIR | 0o1777), "folder_others_can_write"),  # sticky does not help here
        (St(stat.S_IFLNK | 0o777), "folder_is_not_a_plain_folder"),
    ],
)
@pytest.mark.parametrize("depth", [0, 1, 2])
def test_a_loose_folder_anywhere_above_is_refused(folder: St, code: str, depth: int) -> None:
    """The location alone proves nothing: whoever may write a folder above the file can put
    another file in its place."""
    chain = [FOLDER, FOLDER, FOLDER]
    chain[depth] = folder
    assert pins.posix_problem(chain, FILE) == code


def test_folders_above() -> None:
    assert pins.folders_above("/etc/agent-airlock/pins.toml") == ["/", "/etc", "/etc/agent-airlock"]
    assert pins.folders_above("/t/x/a/pins.toml", "/t/x") == ["/t/x", "/t/x/a"]


posix_only = pytest.mark.skipif(sys.platform == "win32", reason="POSIX owners and modes")


def own(tmp_path: Path) -> tuple[Path, str, int]:
    """A pins file in a folder, both this user's alone: the test's stand-in for root's."""
    top = tmp_path / "top"
    folder = top / "agent-airlock"
    folder.mkdir(parents=True)
    top.chmod(0o755)
    folder.chmod(0o755)
    path = folder / "pins.toml"
    path.write_bytes(GOOD)
    path.chmod(0o644)
    return path, str(top), os.getuid()  # type: ignore[attr-defined,unused-ignore]


def posix_code(path: Path, top: str, owner: int) -> str:
    with pytest.raises(PinsError) as err:
        pins.read_posix(str(path), owner=owner, top=top)
    return str(err.value)


@posix_only
def test_real_files_the_owners_alone_are_read(tmp_path: Path) -> None:
    path, top, uid = own(tmp_path)
    assert pins.read_posix(str(path), owner=uid, top=top) == GOOD


@posix_only
def test_real_files_another_users_file_is_refused(tmp_path: Path) -> None:
    """The file is this user's, and the expected owner is another: exactly the case of a pins
    file an agent's account wrote where root's is expected."""
    path, top, uid = own(tmp_path)
    assert posix_code(path, top, uid + 1) == "folder_owner_is_not_root"


@posix_only
@pytest.mark.parametrize("mode", [0o664, 0o646, 0o666])
def test_real_files_a_writable_file_is_refused(tmp_path: Path, mode: int) -> None:
    path, top, uid = own(tmp_path)
    path.chmod(mode)
    assert posix_code(path, top, uid) == "others_can_write"


@posix_only
@pytest.mark.parametrize("which", ["top", "folder"])
def test_real_files_a_writable_folder_is_refused(tmp_path: Path, which: str) -> None:
    path, top, uid = own(tmp_path)
    (path.parent if which == "folder" else Path(top)).chmod(0o777)
    assert posix_code(path, top, uid) == "folder_others_can_write"


@posix_only
def test_real_files_a_link_in_place_of_the_file_is_refused(tmp_path: Path) -> None:
    path, top, uid = own(tmp_path)
    other = tmp_path / "elsewhere.toml"
    other.write_bytes(GOOD)
    path.unlink()
    path.symlink_to(other)
    assert posix_code(path, top, uid) == "not_a_regular_file"


@posix_only
def test_real_files_a_link_in_place_of_the_folder_is_refused(tmp_path: Path) -> None:
    path, top, uid = own(tmp_path)
    moved = tmp_path / "moved"
    path.parent.rename(moved)
    path.parent.symlink_to(moved, target_is_directory=True)
    assert posix_code(path, top, uid) == "folder_is_not_a_plain_folder"


@posix_only
def test_real_files_no_file_is_missing(tmp_path: Path) -> None:
    path, top, uid = own(tmp_path)
    path.unlink()
    assert posix_code(path, top, uid) == "missing"
    path.parent.rmdir()
    assert posix_code(path, top, uid) == "missing"


@posix_only
def test_real_files_too_large(tmp_path: Path) -> None:
    path, top, uid = own(tmp_path)
    path.write_bytes(b"#" * (pins.MAX_PINS_BYTES + 1))
    assert posix_code(path, top, uid) == "too_large"


@posix_only
def test_place_problem_looks_at_the_folders_that_exist(tmp_path: Path) -> None:
    path, top, uid = own(tmp_path)
    path.unlink()
    assert pins.place_problem(str(path), owner=uid, top=top) is None
    path.parent.chmod(0o775)
    assert pins.place_problem(str(path), owner=uid, top=top) == "folder_others_can_write"
    path.parent.rmdir()
    assert pins.place_problem(str(path), owner=uid, top=top) is None  # not there yet
    assert pins.place_problem(str(path), owner=uid + 1, top=top) == "folder_owner_is_not_root"


@posix_only
def test_write_attempt_is_refused_where_the_user_may_not_write(tmp_path: Path) -> None:
    if os.geteuid() == 0:  # type: ignore[attr-defined,unused-ignore]
        pytest.skip("root opens every file")
    path, _, _ = own(tmp_path)
    assert pins.write_attempt(str(path)) == "opened"  # the user's own file: the counter-test
    assert path.read_bytes() == GOOD  # nothing was written
    path.chmod(0o444)
    assert pins.write_attempt(str(path)) == "refused"


# --- Windows: the owner and the access list, judged from the security descriptor --------------

ADMINS = "S-1-5-32-544"
SYSTEM = "S-1-5-18"
USERS = "S-1-5-32-545"
SOMEONE = "S-1-5-21-1111111111-2222222222-3333333333-1001"  # an invented account
FULL = 0x001F01FF
READ = 0x001200A9
MODIFY = 0x001301BF
OWN_ACES = (Ace(0, 0, FULL, ADMINS), Ace(0, 0, FULL, SYSTEM), Ace(0, 0, READ, USERS))
WIN_FILE = Security(ADMINS, OWN_ACES, directory=False, reparse=False)
WIN_FOLDER = Security(ADMINS, OWN_ACES, directory=True, reparse=False)
# The program-data folder as Windows makes it: SYSTEM's; users may create in it, and what they
# create is theirs (the inherit-only entry for the creating owner), but they may not delete or
# replace what others made.
WIN_PARENT = Security(
    SYSTEM,
    (
        Ace(0, 0x03, FULL, SYSTEM),
        Ace(0, 0x03, FULL, ADMINS),
        Ace(0, 0x0B, 0x10000000, "S-1-3-0"),
        Ace(0, 0x03, READ, USERS),
        Ace(0, 0x02, 0x00000116, USERS),
    ),
    directory=True,
    reparse=False,
)


def test_the_administrators_file_and_folder_are_trusted() -> None:
    assert pins.windows_problem(WIN_FILE, "file") is None
    assert pins.windows_problem(WIN_FOLDER, "folder") is None
    assert pins.windows_problem(replace(WIN_FILE, owner=SYSTEM), "file") is None
    assert pins.windows_problem(WIN_PARENT, "parent") is None


@pytest.mark.parametrize("role", ["file", "folder"])
@pytest.mark.parametrize("owner", [SOMEONE, USERS, "S-1-1-0", ""])
def test_an_owner_who_is_not_the_administrator_is_refused(role: str, owner: str) -> None:
    """An owner may always rewrite the access list, whatever it says now."""
    sec = replace(WIN_FILE if role == "file" else WIN_FOLDER, owner=owner)
    want = "owner_is_not_administrators"
    assert pins.windows_problem(sec, role) == (want if role == "file" else "folder_" + want)


@pytest.mark.parametrize("role", ["file", "folder"])
@pytest.mark.parametrize(
    "mask",
    [
        MODIFY,
        FULL,
        READ | 0x2,  # write data
        READ | 0x4,  # append
        READ | 0x10,  # write extended attributes
        READ | 0x40,  # delete a child
        READ | 0x100,  # write attributes
        READ | 0x00010000,  # delete
        READ | 0x00040000,  # change the access list
        READ | 0x00080000,  # take ownership
        0x40000000,  # generic write
        0x10000000,  # generic all
        0x02000000,  # maximum allowed
    ],
)
@pytest.mark.parametrize("sid", [USERS, SOMEONE, "S-1-1-0", "S-1-5-11"])
def test_any_right_beyond_reading_for_another_account_is_refused(
    role: str, mask: int, sid: str
) -> None:
    base = WIN_FILE if role == "file" else WIN_FOLDER
    sec = replace(base, aces=(*OWN_ACES, Ace(0, 0, mask, sid)))
    want = "others_can_write"
    assert pins.windows_problem(sec, role) == (want if role == "file" else "folder_" + want)


def test_an_inherit_only_entry_on_the_folder_is_refused_too() -> None:
    """It gives the right on whatever is made in the folder next."""
    sec = replace(WIN_FOLDER, aces=(*OWN_ACES, Ace(0, 0x0B, MODIFY, SOMEONE)))
    assert pins.windows_problem(sec, "folder") == "folder_others_can_write"


def test_reading_and_denying_entries_change_nothing() -> None:
    more = (Ace(0, 0, 0x80000000 | 0x20000000, "S-1-5-11"), Ace(1, 0, FULL, SOMEONE))
    assert pins.windows_problem(replace(WIN_FILE, aces=(*OWN_ACES, *more)), "file") is None


@pytest.mark.parametrize("role", ["file", "folder", "parent"])
def test_no_access_list_is_refused(role: str) -> None:
    base = {"file": WIN_FILE, "folder": WIN_FOLDER, "parent": WIN_PARENT}[role]
    assert pins.windows_problem(replace(base, aces=None), role) == "no_access_list"


@pytest.mark.parametrize("role", ["file", "folder", "parent"])
@pytest.mark.parametrize("kind", [2, 5, 9, 11, 17])
def test_an_entry_of_an_unknown_kind_is_refused(role: str, kind: int) -> None:
    base = {"file": WIN_FILE, "folder": WIN_FOLDER, "parent": WIN_PARENT}[role]
    assert base.aces is not None
    sec = replace(base, aces=(*base.aces, Ace(kind, 0, 0, "")))
    assert pins.windows_problem(sec, role) == "access_list_not_understood"


def test_a_link_or_the_wrong_kind_of_thing_is_refused() -> None:
    assert pins.windows_problem(replace(WIN_FILE, reparse=True), "file") == "not_a_regular_file"
    assert pins.windows_problem(WIN_FOLDER, "file") == "not_a_regular_file"
    plain = "folder_is_not_a_plain_folder"
    assert pins.windows_problem(replace(WIN_FOLDER, reparse=True), "folder") == plain
    assert pins.windows_problem(WIN_FILE, "folder") == plain
    assert pins.windows_problem(replace(WIN_PARENT, reparse=True), "parent") == plain


@pytest.mark.parametrize(
    "sec",
    [
        replace(WIN_PARENT, owner=SOMEONE),
        replace(WIN_PARENT, aces=(*OWN_ACES, Ace(0, 0x03, READ | 0x40, USERS))),
        replace(WIN_PARENT, aces=(*OWN_ACES, Ace(0, 0x03, MODIFY, USERS))),
        replace(WIN_PARENT, aces=(*OWN_ACES, Ace(0, 0, 0x00040000, SOMEONE))),
        replace(WIN_PARENT, aces=(*OWN_ACES, Ace(0, 0, 0x10000000, "S-1-1-0"))),
    ],
)
def test_a_folder_above_that_lets_others_replace_the_pins_folder_is_refused(
    sec: Security,
) -> None:
    assert pins.windows_problem(sec, "parent") == "parent_lets_others_replace"


def test_trusted_installer_may_own_the_folder_above_but_not_the_pins() -> None:
    owned = replace(WIN_PARENT, owner=pins.TRUSTED_INSTALLER)
    assert pins.windows_problem(owned, "parent") is None
    assert pins.windows_problem(replace(WIN_FILE, owner=pins.TRUSTED_INSTALLER), "file") == (
        "owner_is_not_administrators"
    )


# --- Windows for real: the descriptor read from files this test makes -------------------------

windows_only = pytest.mark.skipif(sys.platform != "win32", reason="Windows access lists")


def elevated() -> bool:
    import ctypes

    return bool(ctypes.windll.shell32.IsUserAnAdmin())  # type: ignore[attr-defined,unused-ignore]


@windows_only
def test_windows_names_its_program_data_folder() -> None:
    from agent_airlock.hosts import windows_pins

    folder = windows_pins.program_data()
    assert len(folder) > 3 and folder[1:3] == ":\\" and not folder.endswith("\\")
    assert windows_pins.pins_path() == folder + "\\agent-airlock\\pins.toml"
    # Windows' own folder passes the check of the folder above.
    assert pins.windows_problem(windows_pins.security_of(folder), "parent") is None


@windows_only
def test_windows_a_file_in_a_users_folder_is_refused(tmp_path: Path) -> None:
    """An ordinary file where a user may write: refused for its owner or for its access list,
    whichever this machine's session gives it."""
    from agent_airlock.hosts import windows_pins

    (tmp_path / "pins.toml").write_bytes(GOOD)
    sec = windows_pins.security_of(str(tmp_path / "pins.toml"))
    assert sec.aces and not sec.directory and not sec.reparse
    assert pins.windows_problem(sec, "file") in ("owner_is_not_administrators", "others_can_write")
    with pytest.raises(PinsError) as err:
        windows_pins.read_at(str(tmp_path), None)
    assert str(err.value).startswith("folder_")
    with pytest.raises(PinsError) as err:
        windows_pins.read_at(str(tmp_path / "none"), None)
    assert str(err.value) == "missing"


@windows_only
def test_windows_creating_needs_an_elevated_window(tmp_path: Path) -> None:
    from agent_airlock.hosts import windows_pins

    if elevated():
        pytest.skip("elevated: the next test creates the file for real")
    folder = tmp_path / "agent-airlock"
    with pytest.raises(PinsError) as err:
        windows_pins.create_at(str(folder), GOOD)
    assert str(err.value) == "not_elevated"
    assert not folder.exists()  # nothing was left behind


@windows_only
def test_windows_created_file_is_trusted_until_another_account_may_write(
    tmp_path: Path,
) -> None:
    """For real, where the session is elevated (GitHub's Windows machine): the file is born the
    administrator's alone and is read; once Users may modify it, it is refused."""
    from agent_airlock.hosts import windows_pins

    if not elevated():
        pytest.skip("needs an elevated session; CI's Windows machine has one")
    folder = str(tmp_path / "agent-airlock")
    windows_pins.create_at(folder, GOOD)
    assert windows_pins.read_at(folder, None) == GOOD
    for path, role in ((folder, "folder"), (folder + "\\pins.toml", "file")):
        sec = windows_pins.security_of(path)
        assert sec.owner == ADMINS and pins.windows_problem(sec, role) is None
    with pytest.raises(PinsError) as err:
        windows_pins.create_at(folder, b"other")
    assert str(err.value) == "exists"
    assert windows_pins.read_at(folder, None) == GOOD  # not overwritten
    # The counter-test: the group of all ordinary users gets the right to modify the file.
    grant = ["icacls.exe", folder + "\\pins.toml", "/grant", f"*{USERS}:(M)"]
    assert subprocess.run(grant, capture_output=True, check=False).returncode == 0
    with pytest.raises(PinsError) as err:
        windows_pins.read_at(folder, None)
    assert str(err.value) == "others_can_write"
    # And the same on the folder: a new file could be put in the place of the pins file.
    folder2 = str(tmp_path / "second")
    windows_pins.create_at(folder2, GOOD)
    grant = ["icacls.exe", folder2, "/grant", f"*{USERS}:(M)"]
    assert subprocess.run(grant, capture_output=True, check=False).returncode == 0
    with pytest.raises(PinsError) as err:
        windows_pins.read_at(folder2, None)
    assert str(err.value) == "folder_others_can_write"
