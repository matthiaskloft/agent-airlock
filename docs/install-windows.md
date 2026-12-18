# Install and self-test on a Windows host

For the owner of the machine. **An agent never runs `install` or `selftest`.** Read the whole
page, and [install-linux.md](install-linux.md), before the first `--apply`.

`install` has two halves. The Windows half (this page) checks WSL, verifies the pinned image,
makes two WSL 2 instances from it and writes their `/etc/wsl.conf`. Then it runs the Linux half
inside the runner instance through `wsl.exe --exec`. The Linux half installs rootless Podman,
the output area, the kit, its configuration and the launcher there
([install-linux.md](install-linux.md)).

| Instance | Default name | Holds |
|---|---|---|
| agent zone | `airlock-agents-nodata` | the agent's work; no data, no Windows drives, no Windows programs, no kit |
| runner | `airlock-runner-offline` | the kit, the ledger, the output area and rootless Podman; systemd runs; the run container has no network, the instance has network during install and between runs |

On Windows itself only `install`, `doctor` and the launcher remain. `airlock shape`, `check` and
`ledger-verify` run inside the runner instance ([install-linux.md](install-linux.md#4-the-launcher-on-windows)).
The names, the two users and the image come from `[hosts.windows]` in the project's
`airlock.toml`.

## 1 Prerequisites

- WSL 2.0.0 or later (`wsl.exe --version`). `install` refuses older or unreadable versions.
- No instance with either name, unless it was made by `install` and is intact (section 6).
- The kit's wheel pinned in `[hosts.kit]`, and `[run] output_size` and `output_entries`
  ([install-linux.md](install-linux.md#2-prerequisites)).
- A Linux root file system image (a `.tar` or `.tar.gz`, as `wsl.exe --import` takes it) of a
  Debian-family distribution that runs systemd and has Podman 4.3 or newer in its archive, for
  example Ubuntu 24.04. Its source and SHA-256 are pinned in the configuration:

```toml
[hosts.windows.image]
name = "invented-linux"                                  # [a-z0-9][a-z0-9._-]{0,63}
url = "https://images.example.org/invented-linux.tar"    # https, no query, no user part
sha256 = "<64 lower-case hex digits>"
```

Without this table `install` refuses to create anything. Choose the image and its hash
yourself, from the distribution's own release page. The kit's CI uses Canonical's Ubuntu 24.04
WSL root file system of 2024-04-23, but that is not a recommendation.

## 2 Download the image yourself

`install` never downloads anything (the kit makes no network access). Download the file named
in `url` into a folder of your choice, then compare its hash with the pin. Without
`--image-file` the dry run prints this download line with the pinned url; the url may hold only
letters, digits and `. _ ~ / : + -`, so the line means the same in `cmd.exe` and PowerShell:

```powershell
curl.exe --fail --location --output image.tar https://images.example.org/invented-linux.tar
```

```powershell
(Get-FileHash image.tar -Algorithm SHA256).Hash.ToLower()
```

`install` checks the hash again when it plans and once more right before each import, and
refuses a file that does not match.

## 3 Dry run

```powershell
uv run airlock install --image-file C:\Airlock\image.tar --wheel C:\Airlock\agent_airlock-0.1.0-py3-none-any.whl
```

The dry run reads the host (`wsl.exe --version`, `wsl.exe --list --quiet`, and for instances
that already exist their marker file and `doctor`), then prints every command it would run and
every file it would write, in order. It changes nothing. Starting a command in a stopped instance
starts that instance; that is the one change a read can cause, as with `doctor`.

Without `--image-file` the dry run also prints the download command of section 2. It then
prints the Linux half. For a runner instance that does not exist yet, that plan is only a
preview: nothing in the instance can be read, so before it runs it is planned again from the
instance's own answers.

Instances are stored under `%LOCALAPPDATA%\agent-airlock\wsl\<name>`; `--instances-dir` chooses
another folder. Only plain absolute paths are accepted (drive letter, letters, digits, space,
`_ . ( ) -`; no segment starting or ending with a dot or space). A folder that already exists
for an instance is refused, never overwritten. A missing instances folder is made first,
with any missing parent: `wsl.exe --import` makes the instance's own folder but fails with
`Wsl/ERROR_PATH_NOT_FOUND` when the parent is missing (observed on WSL 3.0.5).

## 4 Apply

```powershell
uv run airlock install --apply --image-file C:\Airlock\image.tar --wheel C:\Airlock\agent_airlock-0.1.0-py3-none-any.whl
```

It prints the plan again and asks you to type both instance names, separated by one space
(for example `airlock-agents-nodata airlock-runner-offline`). Anything else, or no input, stops
it before the first change.

Commands it runs, in this order, for the agent instance and then the runner instance
(`<name>`, `<user>`, `<folder>` and `<image>` from the configuration and the flags). Every value
is checked against a strict pattern first. Every command is an argument list; on Windows it is
started without a shell, and inside an instance with `wsl.exe ... --exec`, which runs it without
the instance's shell. Below, `--exec <command>` is short for `--exec /usr/bin/env
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin <command>`: a command started
by `--exec` does not find `/usr/sbin` programs otherwise (observed on WSL 3.0.5), and a fixed
search path never depends on the instance. (With `wsl.exe ... -- <command>` the rest of the line would be handed to
the instance's default shell, which would expand `$`, quotes and globs.)

| # | Command | Instance |
|---|---|---|
| 0 | make the instances folder (by install itself, no command) | if missing |
| 1 | `wsl.exe --import <name> <folder>\<name> <image> --version 2` | both |
| 2 | `wsl.exe -d <name> -u root --exec useradd --create-home --user-group --shell /bin/sh <user>` | both |
| 2a | the counter-test of the launch probe (below); never stops install | agent |
| 3 | `wsl.exe -d <name> -u root --exec tee /etc/wsl.conf` (file below on standard input) | both |
| 4 | `wsl.exe -d <name> -u root --exec tee /etc/agent-airlock-instance` (marker below) | both |
| 5 | `wsl.exe --terminate <name>` (so that `wsl.conf` applies at the next start, with systemd in the runner) | both |

**Counter-test (step 2a).** In the new agent instance, before its `wsl.conf` is written, interop
is still on (a new instance starts with the image's defaults; `wsl.conf` applies only at the
next start). Install starts the launch probe there as the agent user, exactly as the self-test
does later (see section 5), and expects it to start. It writes the result to
`/etc/agent-airlock-probe` in the agent instance (`dd conv=excl`, root's, readable by all):
`counter_test <started|refused_vsock|refused_no_handler|not_run> sha256=<probe's SHA-256>`.
The step never stops install, whatever it finds, so the instance is locked down exactly as
before: `wsl.conf` and the restart follow. Without a verified probe (section 5) install is
refused before the first change. A kept agent instance gets no counter-test: it cannot be
repeated once interop is off.

Then comes the Linux half, every command as `wsl.exe -d <runner> -u root --exec <command>`,
phase A and then phase B of [install-linux.md](install-linux.md#3-dry-run-and-apply). The
agent instance gets none of it. Last it runs `doctor` with the checks of both halves; install
succeeds only if every check is `ok`.

Files it writes, inside each instance:

```ini
# /etc/wsl.conf
# Written by agent-airlock install. Changing it can undo the isolation.
[boot]                (runner instance only)
systemd = true        (runner instance only)

[automount]
enabled = false
mountFsTab = false

[interop]
enabled = false
appendWindowsPath = false

[user]
default = <user>
```

```text
# /etc/agent-airlock-instance
agent-airlock install
instance=<name>
role=agent            (or role=runner)
```

If a step fails, install stops, removes nothing and exits with code 2. The instance may then be
partly made; a new install refuses it (it has no marker or is not intact). Install then prints,
for exactly the instances it touched, the removal commands of section 7; it never runs them.
Remove them by hand and run install again. The same lines are printed when the final `doctor`
is not all `ok`, and when a later install refuses an existing instance.

The runner instance starts systemd: the output area is a systemd mount unit, and rootless
Podman needs the user's systemd manager for cgroup delegation. With systemd, `/etc/fstab` is read
by systemd itself whatever `mountFsTab` says. `mountFsTab` stays `false`, nothing is put in
`/etc/fstab`, and `doctor` checks that no drive is mounted in either instance by reading
`/proc/mounts`, which covers any mount. `doctor` checks `[boot] systemd = true` for the runner
(`runner_systemd_on`), and automount and interop off for both instances.

`doctor` counts a user with no `sudo` on its `PATH` as having no sudo (a minimal image often has
none); where `sudo` exists, `sudo -n true` must exit 1 as before.

Exit codes: 0 done (or dry run printed), 1 refused, 2 a step could not run.

## 5 Self-test

```powershell
uv run airlock selftest --image sha256:<64 hex>
```

On Windows the self-test has two parts. The agent instance's checks run from Windows. Then the
launcher forwards `selftest` into the runner instance, where everything about the runner runs:
its doctor, the runner's own host checks, the container, gate and ledger checks
([install-linux.md](install-linux.md#6-self-test-of-the-runner-host)). The exit code is 1 if
either part has a `failed` check, 0 only if both are all `ok`, 2 otherwise.

The image must be one of `[image] digests`, present in the runner instance's Podman for the
runner user (`--pull=never`), and contain `sh`, `cat`, `printf`, `grep`, `id` and `wget` (a
small one such as BusyBox does). Each check prints one of three outcomes, its name and a
reason:

- `ok`: the probe ran and observed the protected state. Nothing else is ever `ok`.
- `failed`: the probe ran and observed the protection missing.
- `not_run`: the probe could not run (a command that did not start, timed out or printed
  something unexpected). Never `ok`.

Exit code 0 only if every check is `ok`; 1 if any check `failed`; 2 if none failed but one is
`not_run`.

| Check | `ok` when |
|---|---|
| `agent_no_windows_drives` | `doctor` finds automount off and no drive mounted in the agent instance, and the agent user's own attempts fail: a fixed script run as the agent user finds no folder `/mnt/<letter>` it can list anything in, and its `mount -t drvfs C: <new folder>` leaves that folder no mount point (`mountpoint -q`). Visible or mounted is `failed`; a missing `mount`, `mountpoint` or `mktemp`, or any other answer, is `not_run` |
| `agent_no_windows_programs` | `doctor` finds interop off in `wsl.conf`, and the agent user's start of the launch probe is refused (below). Started is `failed`; anything but the two known refusals is `not_run` |
| `agent_programs_counter_test` | `/etc/agent-airlock-probe` shows that at install, before lockdown, the same probe (same SHA-256) started as the agent user in this instance. Missing (an instance made before this check) or for another `whoami.exe` (Windows updated it) is `not_run`; a probe that did not start at install is `failed`, because then a refusal proves nothing |
| `agent_probe_cleanup` | the probe's folder in the agent instance was removed (`rm -rf` exits 0) |
| `container_no_network` | inside the run container (the exact `runner.podman_argv` command, in the runner instance): `/proc/net/dev` lists only `lo`, `/proc/net/route` has no route, and `wget` to `192.0.2.1` fails |
| `container_unprivileged` | the process is uid and gid 65534, `CapEff` and `CapPrm` are all zero, `NoNewPrivs` is 1 |
| `container_secret_export` | a container reads an invented secret planted in `/data` and writes it into `/out/export.tsv`, and the export read back holds the secret |
| `selftest_cleanup` | afterwards `test -e` on the temporary folder exits exactly 1 (absent); exit 0 is `failed`, anything else `not_run` |
| `gate_refuses_bad_export` | the gate refuses an invented export with an unmasked count of 1 |
| `gate_accepts_good_export` | the gate accepts an invented export under the project's own rules and matches it to its shape |
| `secret_not_in_refusal_or_ledger` | the export with the secret, written in the data zone, is refused, and the secret appears neither in the refusal text (produced by the command line's own printing function) nor in the ledger |
| `ledger_verifies` | a temporary ledger with the self-test's entries verifies, and a changed line is detected |

**The launch probe.** It is the host's own `%SystemRoot%\System32\whoami.exe` (harmless: it
prints the user's name). Before use it must be a PE file of at most 1 MiB whose Authenticode
signature (embedded or catalog) is `Valid` and from Microsoft Corporation, checked with
`%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe -NoProfile -NonInteractive
-Command "Get-AuthenticodeSignature ..."`; the file is read before and after that check and
both reads must agree. `SystemRoot` must be a plain `X:\folder`. The bytes reach the agent
instance only through standard input, no drive is mounted for it: as root, `mktemp -d
/tmp/airlock-probe.XXXXXXXXXX`, `dd of=<folder>/whoami.exe conv=excl`, `chmod 0755` on folder
and file, and `sha256sum` must show the same SHA-256. The agent user then starts it with
`wsl.exe -d <agent> -u <agent user> --exec <folder>/whoami.exe` (120 s at most; no `env` in
between, because glibc's `execvp` would run a file without a binfmt handler as a shell
script). Last, root removes the folder.

How a launch is judged, from what real WSL 2 showed (WSL 3.0.5, kernel 6.18):

- **refused, interop off** (observed): exit 1, nothing on standard output, and on standard
  error `<3>WSL (<pid> - ) ERROR: UtilAcceptVsock:<line>: accept4 failed 110`. The kernel's
  `WSLInterop` handler is still enabled, so WSL's `/init` runs as the interpreter and waits
  for the Windows side, which never connects (110 is ETIMEDOUT); it took 10 s. Only this exact
  form counts.
- The whole standard error must be that one record. It is a log record of WSL's own `/init`
  (ASCII, never translated, not `wsl.exe`'s UTF-16 output), read only for its fixed shape and
  the errno 110 in it. A kernel with no handler at all would fail with ENOEXEC, which WSL
  reports only as prose (`Exec format error`) that depends on the language: it is not read,
  and such a launch is `not_run`.
- **started**: exit 0; `whoami.exe` prints `<machine>\<user>` (observed in the counter-test:
  1 s).
- anything else, a timeout included: `not_run`.

Before the checks the self-test prints `info` lines, which are not checks: the drive script's
answer, the launch's verdict, exit code and duration with the last lines of its standard
error, and the state of the kernel's `WSLInterop` binfmt handler. That handler is kernel-wide
and stays enabled with interop off (observed), so it decides nothing.

The rows from `container_no_network` on run inside the runner instance. The secret is a fresh
random string of letters for each run (invented, never real data). All files are made in
temporary folders in the runner instance (`/tmp/airlock-selftest.*`, and one for the ledger)
and removed at the end, also when a check fails.

## 6 Running install twice

Install is safe to run again. For each instance that already exists, it reads
`/etc/agent-airlock-instance`. The instance is kept only if the marker matches exactly and
`doctor` finds it intact: every agent check for the agent instance, and every check of the
Windows half for the runner instance. Otherwise the whole install is refused before any change.
In a kept runner instance the Linux half runs again and changes only what is missing, so a
Linux half that failed can be finished by running install again. An
instance whose name differs only in case is refused as well (WSL ignores case). Install never
unregisters, overwrites or removes anything.

## 7 Removal (by hand; there is no command)

Removal destroys the instance and everything in it. There is no undo. Check the name twice.

```powershell
wsl.exe --list --verbose
```

```powershell
wsl.exe --unregister airlock-agents-nodata
```

```powershell
wsl.exe --unregister airlock-runner-offline
```

`--unregister` deletes the instance's virtual disk. Then delete the instance's folder under
`%LOCALAPPDATA%\agent-airlock\wsl\` (or your `--instances-dir`) if it is still there, and the
downloaded image if you no longer need it.

## What was tested and what was not

Unit tests with a fake host (`tests/test_windows_install.py`, `tests/test_linux_install.py`,
`tests/test_selftest.py`, `tests/test_cli_install.py`, `tests/test_host_command.py`,
`tests/test_hosts_windows.py`) cover:

- the dry run of both halves, and that no changing command runs without `--apply` and the
  typed confirmation;
- every step's exact argument list and order, and that the Linux half runs only in the runner
  instance, after systemd is on (a simulated Linux follows every command);
- every refusal before the first change, a file or image that changes after the plan, stopping
  at the first failing step, and running install again;
- the doctors and both parts of the self-test, including that a probe that does not start gives
  `not_run`, never `ok`;
- the launcher's forwarding, its argument filter and exit codes;
- on Windows (CI), that every argument list survives `list2cmdline` and `CommandLineToArgvW`.

Real hosts (CI):

- **Linux** (`runner-host-linux`, GitHub's Ubuntu machine): the Linux half in apply mode, run
  twice; doctor; the runner user's boundaries (kit, config and launcher not writable; output
  area and ledger writable; the launcher refuses a second `--config`); the self-test as the
  runner user with real rootless Podman.
- **Windows trial** (`wsl-trial`, GitHub's Windows machine, WSL 3.0.5, kernel 6.18): WSL 2
  works there. Observed: `--import` makes the instance's own folder but needs its parent (exit
  4294967295, `Wsl/ERROR_PATH_NOT_FOUND`). `--exec` passes every argument unchanged, while `--`
  hands them to a shell that changes them. A command named without a path is not found in
  `/usr/sbin` (`execvpe(useradd) failed`), hence the fixed search path. When the command after `--exec` cannot start,
  `wsl.exe` exits **1** (not 127), the same as a command that exits 1, so no check may read exit
  1 as success; the only one that does is `sudo -n true`, and only after a fixed probe has shown
  that `sudo` exists. With interop off in `wsl.conf` (automount off did apply), `binfmt_misc` is
  mounted and the `WSLInterop` handler is still **enabled**.
- **Windows half** (`windows-install`, same machine): install in apply mode from a pinned
  Ubuntu 24.04 image with the counter-test, doctor, and both parts of the self-test. The job
  must pass in full: no check is tolerated. Observed: the counter-test started `whoami.exe` as
  the agent user before lockdown (exit 0, 1 s); after lockdown the same file was refused with
  `UtilAcceptVsock ... accept4 failed 110` (exit 1, 10 s); the agent user's
  `mount -t drvfs C:` exited 32 and left no mount; the `WSLInterop` handler was enabled. There,
  Windows PowerShell started from PowerShell 7 could not autoload
  `Get-AuthenticodeSignature` (it inherits PowerShell 7's `PSModulePath`), so the signature
  check imports the security module by its absolute path.

Not tested:

- That `wsl.exe` splits its own command line by the rules of `CommandLineToArgvW`: observed for
  the trial's arguments only.
- Upgrading the kit in place (refused today).

Known limits:

- The runner instance has network during install (`apt-get`) and between runs; only the run
  container has none. All WSL 2 instances share one virtual machine and kernel, and root in any
  instance can reach the others' disks: the agent user must have no way to root.
- Package versions installed by `apt-get` are not pinned; the image and the kit are.
- Between the last hash check and `wsl.exe --import` the file could in principle be swapped by
  something else running as you.
