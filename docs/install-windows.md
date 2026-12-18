# Install and self-test on a Windows host

For the owner of the machine. **An agent never runs `install` or `selftest`.** Both commands are
written and tested against a fake host; neither has been run against a real WSL instance yet
(see [What was tested](#what-was-tested-and-what-was-not)). Read the whole page before the first
`--apply`.

`install` makes two WSL 2 instances from one pinned image:

| Instance | Default name | Holds |
|---|---|---|
| agent zone | `airlock-agents-nodata` | the agent's work; no data, no Windows drives, no Windows programs |
| runner | `airlock-runner-offline` | rootless Podman for runs; no network inside a run |

The names, the two users and the image come from `[hosts.windows]` in the project's
`airlock.toml`.

## 1 Prerequisites

- WSL 2.0.0 or later (`wsl.exe --version`). `install` refuses older or unreadable versions.
- No instance with either name, unless it was made by `install` and is intact (section 6).
- A Linux root file system image (a `.tar`, as `wsl.exe --import` takes it) of a distribution
  that uses `apt-get` (the Debian family), with `useradd`, `usermod`, `tee` and `grep`. Its
  source and SHA-256 are pinned in the configuration:

```toml
[hosts.windows.image]
name = "invented-linux"                                  # [a-z0-9][a-z0-9._-]{0,63}
url = "https://images.example.org/invented-linux.tar"    # https, no query, no user part
sha256 = "<64 lower-case hex digits>"
```

Without this table `install` refuses to create anything. Choose the image and its hash
yourself, from the distribution's own release page; the kit does not suggest one.

## 2 Download the image yourself

`install` never downloads anything (the kit makes no network access). Download the file named
in `url`, then compare its hash with the pin:

```powershell
curl.exe --fail --location --output C:\Airlock\image.tar https://images.example.org/invented-linux.tar
```

```powershell
(Get-FileHash C:\Airlock\image.tar -Algorithm SHA256).Hash.ToLower()
```

`install` checks the hash again when it plans and once more right before each import, and
refuses a file that does not match.

## 3 Dry run

```powershell
uv run airlock install --image-file C:\Airlock\image.tar
```

The dry run reads the host (`wsl.exe --version`, `wsl.exe --list --quiet`, and for instances
that already exist their marker file and `doctor`), then prints every command it would run and
every file it would write, in order. It changes nothing. Starting a command in a stopped instance
starts that instance; that is the one change a read can cause, as with `doctor`.

Without `--image-file` the dry run also prints the download command of section 2.

Instances are stored under `%LOCALAPPDATA%\agent-airlock\wsl\<name>`; `--instances-dir` chooses
another folder. Only plain absolute paths are accepted (drive letter, letters, digits, space,
`_ . ( ) -`; no segment starting or ending with a dot or space). A folder that already exists
for an instance is refused, never overwritten.

## 4 Apply

```powershell
uv run airlock install --apply --image-file C:\Airlock\image.tar
```

It prints the plan again and asks you to type both instance names, separated by one space
(for example `airlock-agents-nodata airlock-runner-offline`). Anything else, or no input, stops
it before the first change.

Commands it runs, in this order, for the agent instance and then the runner instance
(`<name>`, `<user>`, `<folder>` and `<image>` from the configuration and the flags; every value
is checked against a strict pattern first, and every command is an argument list, never a shell
string):

| # | Command | Instance |
|---|---|---|
| 1 | `wsl.exe --import <name> <folder>\<name> <image> --version 2` | both |
| 2 | `wsl.exe -d <name> -u root -- useradd --create-home --user-group --shell /bin/sh <user>` | both |
| 3 | `wsl.exe -d <name> -u root -- env DEBIAN_FRONTEND=noninteractive apt-get update` | runner |
| 4 | `wsl.exe -d <name> -u root -- env DEBIAN_FRONTEND=noninteractive apt-get install --yes --no-install-recommends podman uidmap` | runner |
| 5 | `wsl.exe -d <name> -u root -- usermod --add-subuids 100000-165535 --add-subgids 100000-165535 <user>`, only if `grep -q -e ^<user>: /etc/subuid` exits with a code other than 0 | runner |
| 6 | `wsl.exe -d <name> -u root -- tee /etc/wsl.conf` (file below on standard input) | both |
| 7 | `wsl.exe -d <name> -u root -- tee /etc/agent-airlock-instance` (marker below) | both |
| 8 | `wsl.exe --terminate <name>` (so that `wsl.conf` applies at the next start) | both |

Then it runs `doctor`; install succeeds only if every check is `ok`.

Files it writes, inside each instance:

```ini
# /etc/wsl.conf
# Written by agent-airlock install. Changing it can undo the isolation.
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
partly made; a new install refuses it (it has no marker or is not intact). Remove it by hand
(section 7) and run install again.

Exit codes: 0 done (or dry run printed), 1 refused, 2 a step could not run.

## 5 Self-test

```powershell
uv run airlock selftest --image sha256:<64 hex>
```

The image must be one of `[image] digests`, present in the runner instance's Podman (`--pull=never`)
and contain `sh`, `cat`, `printf`, `grep`, `id` and `wget` (a small one such as BusyBox does).
Each check prints `ok` or `failed`, its name and a reason. A check that cannot be made fails.
Exit code 0 only if every check is `ok`.

| Check | `ok` when |
|---|---|
| `agent_no_windows_drives` | `doctor` finds automount off and no drive mounted in the agent instance |
| `agent_no_windows_programs` | as the agent user, `true` runs; `doctor` finds interop off in `wsl.conf`; `cmd.exe /c exit 0` and `powershell.exe ... exit 0` both fail; and every `WSLInterop*` entry in `/proc/sys/fs/binfmt_misc` reads `disabled` |
| `container_no_network` | inside the run container (the exact `runner.podman_argv` command, in the runner instance): `/proc/net/dev` lists only `lo`, `/proc/net/route` has no route, and `wget` to `192.0.2.1` fails |
| `container_unprivileged` | the process is uid and gid 65534, `CapEff` and `CapPrm` are all zero, `NoNewPrivs` is 1 |
| `container_secret_export` | a container reads an invented secret planted in `/data` and writes it into `/out/export.tsv` |
| `selftest_cleanup` | the temporary folder in the runner instance is gone afterwards |
| `gate_refuses_bad_export` | the gate refuses an invented export with an unmasked count of 1 |
| `gate_accepts_good_export` | the gate accepts an invented export under the project's own rules and matches it to its shape |
| `secret_not_in_refusal_or_ledger` | the export with the secret, written in the data zone, is refused, and the secret appears neither in the refusal text nor in the ledger |
| `ledger_verifies` | a temporary ledger with the self-test's entries verifies, and a changed line is detected |

The secret is a fresh random string of letters for each run (invented, never real data). All
files are made in a temporary folder (`/tmp/airlock-selftest.*` in the runner instance, a
temporary folder on Windows for the ledger) and removed at the end, also when a check fails.

## 6 Running install twice

Install is safe to run again. For each instance that already exists, it reads
`/etc/agent-airlock-instance`; the instance is kept only if the marker matches exactly and every
`doctor` check for its role is `ok`. Otherwise the whole install is refused before any change. An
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

Tested (unit tests with a fake host, `tests/test_windows_install.py`, `tests/test_selftest.py`,
`tests/test_cli_install.py`):

- the dry-run output and that no changing command runs without `--apply` and the typed
  confirmation;
- every step's exact argument list and order, the skip of the sub-id step, stopping at the first
  failing step, an image that changes between plan and import;
- every refusal: unpinned or mismatching image, bad paths and names, missing, old or unreadable
  WSL, existing instances without marker, with a wrong marker or not intact, a case-only name
  clash, an existing folder;
- that the written `wsl.conf` passes the real `doctor` parser;
- the self-test logic for every check, including the ways each can fail.

Product checks (real producer, real consumer; CI, `tests/product/test_selftest_podman.py`): the
container, gate and ledger checks of `selftest` with real rootless Podman on Linux, without WSL.
They also show that the network and privilege checks fail for a container that has a network or
runs as root.

Not tested:

- **Neither command has run against a real WSL instance.** `wsl.exe --import`, `--terminate`,
  `useradd`, `apt-get`, Podman inside WSL and the agent instance checks are known only from
  documentation.
- The `/proc/mounts` drive check (type `drvfs`, or `9p` with `aname=drvfs`) has not been checked
  against a real instance.
- Whether `wsl.exe --import` creates a missing target folder (documentation says so).
- Whether rootless Podman works in the runner instance without systemd (no `[boot] systemd`
  is written); `doctor` reports `runner_podman_rootless` either way.
- What `doctor` reports for `*_user_no_sudo` when the image has no `sudo` at all
  (`wsl.exe` then fails to start the command; its exit code is not established).
- What `wsl.exe` returns when `cmd.exe` cannot be found inside the instance; any non-zero code
  counts as "not started".
- The only real output observed: on WSL 2.6.3 with no instances, `wsl.exe --list --quiet` exits 0
  with empty output, and `wsl.exe --version` prints UTF-16 without a byte order mark, with a
  label in the user's language before the number.

Known limits:

- The runner instance has network during install (`apt-get`) and between runs; only the run
  container has none. All WSL 2 instances share one virtual machine and kernel.
- Package versions installed by `apt-get` are not pinned; the image is.
- Between the last hash check and `wsl.exe --import` the file could in principle be swapped by
  something else running as you.
