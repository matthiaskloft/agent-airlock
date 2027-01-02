# The runner host: the Linux half of install

> **An installation made before the settings were split into two files must be made again.** It is
> not changed in place: remove it (section 7), move your values
> ([formats.md](formats.md#13-coming-from-one-single-airlocktoml)) and provision again. Keep the
> ledger file if it holds entries you need.

For the owner of the machine. **An agent never runs `provision`, `install` or `selftest`.**
Once installed: previewing scripts that arrive through Git is in
[preview-from-git.md](preview-from-git.md).

The kit, the ledger and the output area live on the runner host. On a Windows host that is the
runner instance `airlock-runner-offline`, and the Windows half of `install` runs this Linux half
inside it ([install-windows.md](install-windows.md)). On a plain Linux machine the owner runs it
directly with `airlock provision`. The code is the same (`hosts/linux_install.py`): only the way a
command reaches the host differs. Locally a command runs as root through `sudo -n` (or directly
when run as root). In a WSL instance it runs through `wsl.exe -d <instance> -u root --exec
/usr/bin/env PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin`, which starts it
without the instance's shell and with a fixed search path (a command started by `--exec` does
not find `/usr/sbin` programs such as `useradd` otherwise; observed on WSL 3.0.5).

## 1 What it sets up

| What | Where | Owner, mode |
|---|---|---|
| the runner user | `[hosts.linux] user` in the owner's settings (on Windows `[hosts.windows] runner_user`) | uid above 0, own group |
| sub-ids for rootless Podman | `/etc/subuid`, `/etc/subgid` | a range of 65536 that is the user's own |
| Podman 4.3 or newer, `uidmap`, `dbus-user-session`, `python3-venv`, git 2.32 or newer | Debian packages | root |
| cgroup v2 controllers `cpu memory pids` delegated to every user's systemd manager | `/etc/systemd/system/user@.service.d/agent-airlock-delegate.conf` | root, 0644 |
| the user's systemd manager runs without a login | `/var/lib/systemd/linger/<user>` | root |
| the output area: a tmpfs with `size=` and `nr_inodes=` | mount unit `/etc/systemd/system/srv-airlock-out.mount`, mounted at `/srv/airlock/out` | the user, 0700 |
| the kit, installed from the pinned wheel only | `/opt/airlock/wheels/<wheel>`, virtual environment `/opt/airlock/venv` (after `update`: `/opt/airlock/venv-<first 16 hex of the wheel's SHA-256>`) | root, not writable by the user |
| the owner's settings and pins | `/etc/agent-airlock/owner.toml`, `/etc/agent-airlock/pins.toml` (on a plain Linux machine you create them; into a runner instance install copies them) | root, 0644 |
| the launcher | `/usr/local/bin/airlock` | root, 0755 |
| the ledger folder, and in it the shapes to approve, the project files sent from Windows and the settings of each approval, and the folders for the code of runs and the stand-in data of previews | `/var/lib/airlock`, and in it `shapes`, `projects`, `approved`, `code`, `data` | the user, 0700 |
| the record of the installed kit, written last | `/etc/airlock/kit.sha256` | root, 0644 |

What this means for the zones:

- The runner user can run the kit but cannot change it, the owner's settings or the launcher.
  It can write only the output area and the ledger folder. Every file and folder provisioning
  writes gets its owner and mode explicitly (`install -d -m`, `chown`, `chmod` right after each
  `dd`), never from the umask of the calling root process. No file of the kit is writable by
  others at any time, whatever root's umask is: each command that creates one runs under a umask
  set for it (`dd` under `077`, `venv` and `pip` under `022`), and the venv's folder is closed to
  everyone but root (mode 0700) while it is filled. Before the kit is recorded as installed,
  nothing in `/opt/airlock` may be writable by others. `doctor` checks
  owner and mode of each file and folder (`install_files_owned`, below), and the real-host CI
  job proves it finds a loosened systemd drop-in (a world-writable drop-in would be root at the
  next start of the user manager).
- The output area is capped by the kernel: its size is the owner's `output_size` rounded down
  to whole pages (a tmpfs rounds up), and its inode count is `output_entries`. A tmpfs reports
  both exactly, as the runner's `check_output_area` reads them with `statvfs`. It is emptied
  when the host stops, so an unexported run is lost rather than kept.
- On a Windows host, the agent instance gets none of this: install mounts nothing of the
  runner instance into it, and no test shows more than that. WSL itself shares `/mnt/wsl`
  between all instances (writable by every user: a channel between them), WSLg's sockets, and
  one network namespace (a listener on `localhost` in one instance is reachable from the others);
  see [install-windows.md](install-windows.md), Known limits.
  **Caveat:** all WSL 2 instances share one virtual machine and kernel. Their disks appear as
  block devices to root in any instance. The separation therefore holds only while the agent
  user has no way to root. `doctor`'s `agent_user_no_sudo` checks part of that: no privileged
  group, and no `sudo` or one that needs a password. It does not check `su`, set-uid programs,
  `pkexec` or a `NOPASSWD` rule for one other command.

## 2 Prerequisites

- A Debian-family distribution started by systemd, with cgroup v2 mounted at `/sys/fs/cgroup`.
  Ubuntu 24.04 qualifies: its Podman is 4.9. Ubuntu 22.04 does not, because its Podman is 3.4.
  On WSL, the Windows half writes `[boot] systemd=true`.
- The kit's wheel, pinned in **your pins file**, `/etc/agent-airlock/pins.toml`, which only
  root may write. The owner's settings (below) only name the entry (`kit = "my-kit"` in
  `[hosts]`). Build the wheel with
  `uv build --wheel`, take its hash with `sha256sum`, and write a draft anywhere:

```toml
[kit.my-kit]
wheel = "agent_airlock-0.1.0-py3-none-any.whl"    # agent_airlock-<version>-py3-none-any.whl
sha256 = "<64 lower-case hex digits>"
```

  Then create the file, as root or as a user who may use `sudo` without a prompt:

```sh
airlock pins --from pins-draft.toml
airlock pins --from pins-draft.toml --apply
```

  The first command shows the place, the content, the hashes and the four commands it would
  run, and changes nothing. The second asks you to type `pins.toml` and runs them: the folder
  is root's with mode 0755, the file root's with mode 0644. It never overwrites; to change a
  pin, root edits the file. `provision`, `doctor` and `selftest` read the file only if it and
  every folder above it are root's and writable by no one else
  ([formats.md](formats.md#11-the-owners-pins-file)). Otherwise `provision` prints
  `refused: pins: <reason>` and does nothing. On a Windows host you create the pins file on
  Windows instead ([install-windows.md](install-windows.md)), and the Windows half installs a
  copy at this path inside the runner instance.

- **Your settings file**, `/etc/agent-airlock/owner.toml`, under the same rules as the pins file:
  the disclosure rules, the approved images, the runner user, and the most a project may ask for
  ([formats.md](formats.md#12-the-owners-settings-file)). The project's `airlock.toml`, which an
  agent may edit, holds none of these. Copy `templates/owner.toml`, fill it in, and create it:

```sh
airlock settings --from owner-draft.toml --by me
airlock settings --from owner-draft.toml --by me --apply
```

  The first shows every value and changes nothing; the second asks you to type `owner.toml`. The
  same command changes the settings later (section 6, Changing the settings). Without this file
  every command but `pins` and `settings` refuses.

- The limits of a run (`docs/formats.md`, section 7). `output_size` and
  `output_entries` cap the output area; `memory` and `cpus` must be at most three quarters of
  what the runner host has, which the runner checks at every run and the self-test with it (the
  self-test uses the owner's maximums).

Provisioning makes no network access of its own. `apt-get` does: the package lists and
packages come from the distribution's archive, and their versions are not pinned. The kit comes
only from the pinned wheel (`pip install --no-index --no-deps`), checked with `sha256sum` after
it is copied in.

## 3 Dry run and apply

```sh
airlock provision --wheel ./agent_airlock-0.1.0-py3-none-any.whl
airlock provision --apply --wheel ./agent_airlock-0.1.0-py3-none-any.whl
```

The dry run reads the host and prints every command and every file in order, changing
nothing. `--apply` prints phase A and asks you to type the runner user's name; anything else
stops it before the first change. Every refusal is decided before the first change, in the
dry run as in `--apply`, also when the runner user does not exist yet (then every file the
plan would write is read first, and a unit or launcher that exists without its user is
refused). After phase A it reads the host again, prints phase B with
the user's real uid and runs it. Then it runs the doctor of section 5; it succeeds only if
every check is `ok`. Exit codes: 0 done, 1 refused, 2 a step could not run.

Read-only checks before anything is planned, each refusing on failure:
`test -d /run/systemd/system` (systemd is the init system),
`test -f /sys/fs/cgroup/cgroup.controllers` (cgroup v2), `test -x /usr/bin/apt-get`.

### Phase A

`<root>` is `sudo -n` locally, or `wsl.exe -d <instance> -u root --exec /usr/bin/env PATH=<fixed>`.

| # | Command | When |
|---|---|---|
| 1 | `<root> useradd --create-home --user-group --shell /bin/sh <user>` | the user does not exist (on Windows the Windows half made it) |
| 2 | `<root> env DEBIAN_FRONTEND=noninteractive apt-get update` | a package of row 3 is not installed |
| 3 | `<root> env DEBIAN_FRONTEND=noninteractive apt-get install --yes --no-install-recommends podman uidmap dbus-user-session python3-venv git` | a package is not installed |
| 4 | `<root> podman --version`, which must show 4.3 or newer | always |
| 4b | `<root> git --version`, which must show 2.32 or newer | always |
| 5 | `<root> usermod --add-subuids <first>-<last> <user>`, only if `grep -q -e ^<user>: /etc/subuid` exits 1 | the user has no sub-uids |
| 6 | the same with `--add-subgids` and `/etc/subgid` | the user has no sub-gids |
| 7 | `<root> install -d -m 0755 -o root -g root /etc/systemd/system/user@.service.d`, only if `test -d` on it exits 1 | the drop-in is absent |
| 8 | `<root> dd of=/etc/systemd/system/user@.service.d/agent-airlock-delegate.conf conv=excl status=none` (file on standard input) | the drop-in is absent |
| 9 | `<root> systemctl daemon-reload` | after 8 |
| 10 | `<root> loginctl enable-linger <user>`, only if `test -f /var/lib/systemd/linger/<user>` exits 1 | not lingering yet |
| 11 | `<root> python3 -I -c <script> strip system /usr/bin/newuidmap /usr/bin/newgidmap`: removes every set-uid and set-gid bit and file capability of a system account, but on the two programs rootless Podman needs | only in the runner instance of a Windows host, on every run; never on a plain Linux machine, whose `sudo` and `su` are yours |

Sub-ids: `<first>` is the first multiple of 65536 after every range in both files (at least
100000). An existing range of the user is kept only if it is the user's only one, holds at least
65536 ids and overlaps no other user's; otherwise provisioning refuses and changes nothing. A
shared range would let another user's containers and the runner's share ids.

### Phase B

| # | Command | When |
|---|---|---|
| 1 | `<root> dd of=/etc/systemd/system/srv-airlock-out.mount conv=excl status=none` | the unit is absent |
| 2 | `<root> systemctl daemon-reload` | after 1 |
| 3 | `<root> systemctl enable --now srv-airlock-out.mount` | always |
| 4 | `<root> install -d -m 0755 -o root -g root /opt/airlock/wheels` | the kit is not installed |
| 5 | `<root> dd of=/opt/airlock/wheels/<wheel> conv=excl status=none` (the wheel) | the wheel is absent |
| 6 | `<root> sha256sum --check --strict --quiet -` (the pin line on standard input) | the kit is not installed |
| 7 | `<root> rm -rf /opt/airlock/venv` (what a stopped run left), `install -d -m 0700 -o root -g root /opt/airlock/venv`, `python3 -I -m venv /opt/airlock/venv` | the kit is not installed |
| 8 | `<root> /opt/airlock/venv/bin/python -I -m pip install --no-index --no-deps --no-cache-dir /opt/airlock/wheels/<wheel>`, then `chmod -R go-w /opt/airlock/venv` and `chmod 0755 /opt/airlock/venv` | the kit is not installed |
| 9 | `<root> install -d -m 0700 -o root -g root /etc/agent-airlock` (only if `test -d` exits 1), `chown root:root` and `chmod 0700` on the folder, then for `pins.toml` and `owner.toml` in it `dd of=<file> conv=excl`, `chown root:root`, `chmod 0644`, and last `chmod 0755` on the folder (closed to others while a file is written) | the file is absent. That is the case inside the runner instance of a Windows host; on a plain Linux machine both are there, because they were read from there |
| 10 | `<root> dd of=/usr/local/bin/airlock conv=excl`, then `<root> chmod 0755 /usr/local/bin/airlock` | the launcher is absent |
| 11 | `<root> install -d -m 0700 -o <user> -g <user> /var/lib/airlock`, only if `test -d /var/lib/airlock` exits 1; then, **as the runner user**, `mkdir -m 0700` for `shapes`, `projects`, `approved`, `code` and `data` in it, each only if `test -d` on it exits 1. After each of the six, a `find` that follows no link must show a folder of the user's with mode 0700, or the step fails. Root creates and changes nothing inside a folder of the runner user's. A folder that is there already and does not fit is refused before the first change | |
| 12 | `<root> find /opt/airlock ...` must print nothing (no file others can write) | the kit is not installed |
| 13 | `<root> dd of=/etc/airlock/kit.sha256 conv=excl status=none` | the kit is not installed |

Each `dd` above, and `venv` and `pip`, run under a umask of their own, set by a few lines of
Python (`python3 -I -c ... <umask> <command>`, no shell).

### Never overwritten

Every file is first checked at plan time. If it is absent it is written. If it holds exactly
the bytes provisioning would write it is kept. Anything else (other content, unreadable)
refuses the whole provisioning before the first change. `dd conv=excl` opens with `O_EXCL`,
so a file that appeared after the plan makes its step fail (exit 2) and stay untouched. An
installed kit with a different pin is refused; `update` replaces it (section 6). An
installed kit with a file that is not root's alone (the `find` of `kit_installed`) is refused
too, never repaired: the runner user could have changed it, and the pin covers only the wheel.

Running provisioning again is safe: it writes nothing that exists. The one thing it removes is
`/opt/airlock/venv` when no kit is recorded (what a stopped run left there), and only if that is
a folder of root's; the dry run says so. It runs `apt-get` only if a
package of phase A is not installed, and may then upgrade the ones it names.

**A machine provisioned before the runner host needed git, or before the `data` folder,** gets
them from a newer checkout of the kit: update the checkout and run the two commands of section
3 from there, as `uv run airlock ...` (the installed launcher runs the old kit), with the pins
file and the wheel you provisioned with (an installed kit with another pin is refused). `uv run
airlock doctor` from the checkout shows `install_files_owned` as `missing` before (the folder
`/var/lib/airlock/code` or `/var/lib/airlock/data`), and `git_version` too if the machine had
no git; `apt-get` runs only then. The installed kit stays the one you have, so a command that
the installed kit does not know, such as `preview`, stays unavailable until `airlock update`
has replaced it (section 6; `update` makes missing folders and installs missing packages itself,
so it does not need this step first). No run may be in progress; run `selftest` again
afterwards.

### Files it writes

```ini
# /etc/systemd/system/user@.service.d/agent-airlock-delegate.conf
[Service]
Delegate=cpu memory pids
```

```ini
# /etc/systemd/system/srv-airlock-out.mount
[Unit]
Description=agent-airlock output area

[Mount]
What=tmpfs
Where=/srv/airlock/out
Type=tmpfs
Options=size=<bytes>,nr_inodes=<entries>,mode=0700,uid=<uid>,gid=<gid>,nosuid,nodev,noexec

[Install]
WantedBy=multi-user.target
```

```sh
#!/bin/sh
# /usr/local/bin/airlock
uid=$(/usr/bin/id -u)
home=$(/usr/bin/getent passwd "$uid" | /usr/bin/cut -d: -f6)
exec /usr/bin/env -i PATH=<fixed> HOME="$home" LANG=C.UTF-8 \
  XDG_RUNTIME_DIR="/run/user/$uid" /opt/airlock/venv/bin/airlock "$@"
```

`--config` names the project's file, for `shape`, `approve` and `check`. The owner's settings have
one fixed place, which no argument changes, and the project's file may only stay within them. The
launcher starts the kit in a clean environment: no variable of the caller's (such as
`PYTHONPATH` or `XDG_CONFIG_HOME`) reaches the kit or Podman. On GitHub's Ubuntu machine,
`sudo` passed on the caller's `XDG_CONFIG_HOME`, and Podman then read another user's
configuration. `XDG_RUNTIME_DIR` is set because a command started by `wsl.exe --exec` has no login
session, and rootless Podman needs the runtime folder that lingering keeps.

## 4 The launcher on Windows

On Windows `airlock` is the launcher. It runs `install`, `doctor` and `selftest` there. It
forwards `shape`, `approve`, `check`, `ledger-verify` and `clear` into the runner instance, as the
runner user, with a fixed ledger and a fixed folder for shapes that the caller cannot replace
([formats.md](formats.md), section 9.1):

```text
wsl.exe -d <runner instance> -u <runner user> --exec /usr/bin/env PATH=<fixed> /usr/local/bin/airlock <subcommand> <args>
```

The arguments are passed as a list and never through a shell. An argument with any character
other than letters, digits and `. _ / : = + -` is refused. Paths are paths inside the runner
instance. Exit codes 0, 1 and 2 are passed on; anything else (wsl.exe's own failures, such as
4294967295) becomes 2. A broker that lets the agent request runs is a later piece. It will call
the same launcher; the agent instance itself can write none of the kit, the ledger or the
output area.

## 5 Doctor of the runner host

`airlock doctor` on Linux, and on Windows as the `runner_` checks of the Windows doctor. It
issues only read commands.

| Check | `ok` when |
|---|---|
| `systemd_running` | `/run/systemd/system` exists |
| `user_exists` | `id -u <user>` is a number above 0 |
| `podman_version` | `podman --version` shows 4.3 or newer |
| `git_version` | `git --version` shows 2.32 or newer |
| `subids` | the user has one range of at least 65536 in each of `/etc/subuid` and `/etc/subgid`, overlapping no other entry |
| `linger` | `/var/lib/systemd/linger/<user>` exists |
| `runtime_dir` | `/run/user/<uid>` is a folder of the user with mode 700: the user's systemd manager keeps it while it lingers. Rootless Podman keeps its state there, and the runner takes its run lock (`agent-airlock-run.lock`) in it; the launcher sets `XDG_RUNTIME_DIR` to it |
| `cgroup_delegated` | `cgroup.controllers` of `user@<uid>.service` lists `cpu`, `memory` and `pids` |
| `podman_rootless` | `podman info` as the user, in a clean environment started in `/` (`env -i -C /` with only the search path, `HOME` from `getent passwd` and `XDG_RUNTIME_DIR`; Podman changes into the current folder, which the user may not enter), shows rootless, cgroup v2, the cgroup manager `systemd` (each container's scope is made under the user's systemd manager) and the controllers `cpu`, `memory`, `pids` |
| `output_area` | `stat -f` shows blocks × block size above 0 and at most `output_size`, inodes above 0 and at most `output_entries`; the folder belongs to the user, mode 700, and is empty |
| `install_files_owned` | each file and folder provisioning writes has exactly its owner and mode: the delegate drop-in folder `0755` and file `0644`, the output unit `0644`, `/opt/airlock` and its `wheels` folder `0755`, the wheel `0644`, `/etc/airlock` `0755`, the pin in it `0644`, `/etc/agent-airlock` `0755` and the pins file and the owner's settings in it `0644`, the launcher `0755` (all `root:root`); every folder these lie in, up to `/`, is root's and writable by root alone ("A folder is refused", section 6); and the ledger folder `/var/lib/airlock` with its folders `shapes`, `projects`, `approved`, `code` and `data` the runner user's, `0700` |
| `pins_owner_only` | (printed by `airlock doctor` after the checks above; the kit reads it itself, without `sudo`) `/etc/agent-airlock/pins.toml` is a regular file, root's, not writable by group or others, and so is every folder from `/` down to its own. `missing` means there is none. With `wrong`, a `note` line gives the reason. Without trusted pins `kit_installed` has nothing to compare with and is not `ok` either |
| `owner_settings_owner_only` | (printed there too) the same for `/etc/agent-airlock/owner.toml`, which must also be valid. If it is not `ok`, `doctor` prints only this line and the reason: it does not know which host to check |
| `owner_settings_change_finished` | (printed there too) the ledger holds no change of the owner's settings that was begun and not finished ([formats.md](formats.md#14-changing-the-owners-settings-airlock-settings)); `missing` if the installed kit cannot be asked |
| `kit_installed` | `/etc/airlock/kit.sha256` is the pin, the launcher is exactly the one above, the wheel still has the pinned hash, and `find /opt/airlock /etc/airlock /usr/local/bin/airlock ( ! -user root -o ( ! -type l -perm /022 ) ) -print -quit` prints nothing (every file of the kit is root's and writable by root alone; a symbolic link's own mode means nothing, so a link is checked for its owner and its target: `find` never follows links, so a link must be relative without `..` (it stays in the kit, which the same `find` checks) or absolute into `/usr` (the system's Python); any other link is reported. The full expression is `linux.find_loose()`), and the entry point the launcher runs (`/opt/airlock/venv/bin/airlock`, or the one in the folder `update` made for the pinned wheel), is there and executable (a file test; nothing of the kit is run). With the pin in place but the entry point missing, provisioning refuses (never repaired in place). The venv's contents are not compared with the wheel: a file changed by root inside the venv is not found |

## 6 Self-test of the runner host

`airlock selftest --image sha256:<64 hex>` runs on the runner host as the runner user,
through the launcher (`sudo -u <user> -H /usr/local/bin/airlock selftest --image ...`, with the
user's `XDG_RUNTIME_DIR`), and checks the host of `[hosts.linux] user`. On Windows the launcher
forwards it, after the agent instance's checks. The Linux product checks run the same code
(`selftest.runner_selftest`).

The image must be in the runner user's own Podman store, and its ID in `[image] digests`
of the owner's settings (from the start, or added later with `airlock settings`). An owner
pins the image ID, then after provisioning pulls the image by its manifest digest as the
runner user, and compares:

```sh
sudo -u <user> -H env XDG_RUNTIME_DIR=/run/user/$(id -u <user>) podman pull docker.io/library/busybox@sha256:<manifest digest>
sudo -u <user> -H env XDG_RUNTIME_DIR=/run/user/$(id -u <user>) podman image inspect --format '{{.Id}}' docker.io/library/busybox@sha256:<manifest digest>
```

The second line must print the ID pinned in `[image] digests` (without `sha256:`). The image
ID is the digest of the image's configuration, which the registry's manifest names, so it is
known before the pull. On Windows the same two commands run as `wsl.exe -d <runner instance> -u
<runner user> --exec env XDG_RUNTIME_DIR=/run/user/<uid> podman ...`. CI pins busybox 1.37.0
for linux/amd64 this way (`.github/runner_ci.py`).

| Check | `ok` when |
|---|---|
| `runner_host` | every doctor check of section 5 is `ok`; a `wrong` one is `failed`, a `missing` one `not_run` |
| `runner_output_area_capped` | the runner's own `check_output_area` accepts `/srv/airlock/out` with the owner's `output_size` and `output_entries` (empty, capped size and inode count, neither reported as zero) |
| `runner_run_container` | the runner's own `run_container` (with `check_podman`, `check_no_run` and the run lock) runs a container with the owner's maximums as limits, invented code and an empty data folder; the run finishes with exit 0, its output passes `check_output`, and the output area is emptied again afterwards. Any refusal of the runner is `failed` |
| `runner_code_of_commit` | the places of `/var/lib/airlock/code` and `/var/lib/airlock/data` pass the check of [formats.md](formats.md#91-the-fixed-ledger-and-what-is-kept-beside-it); an invented commit, made in a temporary folder, is packed, checked and written there ([formats.md](formats.md#11-the-code-of-a-run)); a container started with the runner's command reads the listed file at `/code`, sees no other, and reads an invented stand-in file, written to `/var/lib/airlock/data` as a preview writes it, at `/data`; the code and data folders are gone afterwards. `not_run` without a git new enough or if the container does not run. The commit is packed on the runner host itself, so no stream from Windows is tried |
| `runner_limits_enforced` | inside that container, the fixed script reads its own cgroup: `memory.max` is `memory` in bytes, `memory.swap.max` is 0, `pids.max` is `pids`, and `cpu.max` is `<cpus × 100000> 100000`; anything else is `failed` |
| `runner_pins_owner_only` | the pins file passes the check of `pins_owner_only`, and the calling user's attempt to open it for writing is refused (nothing is written either way). Run as root, the attempt is left out and the reason says so. No pins file is `not_run` |
| `runner_owner_settings_owner_only` | the same for `/etc/agent-airlock/owner.toml` |
| `container_*`, `selftest_cleanup`, `gate_*`, `secret_not_in_kit_output`, `ledger_verifies` | as in [install-windows.md](install-windows.md#5-self-test), with the container started on this host |

After an interruption, `airlock clear` (as the runner user, through the launcher) removes left
containers of runs and empties the output area: see
[install-windows.md](install-windows.md#8-after-an-interruption-clearing-a-stuck-state). What a
fully green self-test proves and what it does not:
[install-windows.md](install-windows.md#9-what-a-fully-green-self-test-proves-and-what-it-does-not).

### Changing the settings

Edit your draft and run `airlock settings --from <draft> --by <name>`, then with `--apply`. It shows
old and new values, asks you to type `owner.toml`, records the change in the ledger and replaces the
file in one step. The runner user, `output_size`, `output_entries` and the names of the pins entries
cannot be changed this way: the installation was made from them, so they need a new one
([formats.md](formats.md#14-changing-the-owners-settings-airlock-settings)).

### Updating the installed kit: `airlock update`

This replaces the kit and keeps the ledger, kept shapes, project files, approvals, the container
images and the output area ([formats.md](formats.md#101-updating-an-installed-kit-airlock-update)).
Run it from a checkout of version 0.1.0 or later (`uv run airlock ...`: the installed launcher runs
the old kit), as the person who provisioned. No run or preview may be in progress. The wheel
must be built from that checkout.

```sh
git pull
uv build --wheel --out-dir dist
sha256sum dist/agent_airlock-0.1.0-py3-none-any.whl
sudo nano /etc/agent-airlock/pins.toml    # wheel and sha256 of the entry your settings name
uv run airlock update --wheel dist/agent_airlock-0.1.0-py3-none-any.whl
uv run airlock update --apply --wheel dist/agent_airlock-0.1.0-py3-none-any.whl
uv run airlock doctor
```

Then run the self-test (section 6, above). The second `update` asks you to type the installed and the new version, such as `0.0.0 0.1.0`.

**If it fails.** A refusal says what to do and leaves the installed kit as it was. After a stop
part-way, run the same `update --apply` again: it finishes; until then `doctor` shows
`kit_installed` as `wrong` and `/usr/local/bin/airlock` refuses. If `doctor` is not all ok after
the switch, the old environment is still in `/opt/airlock`: fix what it names and run `update
--apply` again. To go back to an older kit (0.1.0 or later only), check out its commit, restore
its pin and add `--allow-older`. The ledger, approvals and project files stay; a project file
without `code` in `[run]` needs it added, and an approval made without it or without a vault label
cannot start a run.

**A folder is refused** (`... is not a folder of root's that only root can write to`). `provision`
and `update` write files as root and, before the first change and in the dry run, check `/`, `/etc`,
`/etc/systemd`, `/etc/systemd/system`, `user@.service.d` in it, `/etc/agent-airlock`,
`/etc/airlock`, `/usr`, `/usr/local`, `/usr/local/bin`, `/opt`, `/opt/airlock`,
`/opt/airlock/wheels`, `/home`, `/srv`, `/srv/airlock`, `/srv/airlock-vault`, `/var` and `/var/lib`: each that exists must be a real folder, root's, that neither its group nor
others may write to. So a `/home` that is a link, or that its group or others may write to,
is refused; a home folder that lies elsewhere is not covered by this entry. `doctor` checks the
same and reports it as `install_files_owned` `wrong`, with
a `note` line naming the folder. Some systems ship one otherwise (older
Debian: `/usr/local` as `root:staff` with mode 2775). Find out first why it is so, since someone who
could write there could have changed what lies below; then, for the folder the message names:

```sh
sudo chown root <folder>
sudo chmod go-w <folder>
```

A group that could install there without `sudo` no longer can. A link in place of one of these
folders is not supported: there has to be a real folder (a disk can be mounted at that place; not
tested). Then run the command again. On a Windows host: [install-windows.md](install-windows.md).

## 7 Removal (by hand; there is no command)

On a Windows host remove the runner instance ([install-windows.md](install-windows.md)). On a
plain Linux machine, as root, in this order:

```sh
systemctl disable --now srv-airlock-out.mount
rm /etc/systemd/system/srv-airlock-out.mount /etc/systemd/system/user@.service.d/agent-airlock-delegate.conf
systemctl daemon-reload
loginctl disable-linger <user>
rm -r /opt/airlock /etc/airlock /usr/local/bin/airlock
```

`/etc/agent-airlock/pins.toml` is yours, not the installation's: keep it for the next
provisioning, or remove the folder if the machine is no longer a runner host.

`/var/lib/airlock` holds the ledger: keep it, or remove it once nothing in it is needed. Remove
the user (`userdel -r <user>`) only if it was made for this.
