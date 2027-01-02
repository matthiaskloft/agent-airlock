# Install and self-test on a Windows host

> **An installation made before the settings were split into two files must be made again.** It is
> not changed in place: remove both instances (section 7), move your values
> ([formats.md](formats.md#13-coming-from-one-single-airlocktoml)) and install again. Keep the
> ledger file if it holds entries you need.

For the owner of the machine. **An agent never runs `install` or `selftest`.** Read the whole
page, and [install-linux.md](install-linux.md), before the first `--apply`.

`install` has two halves. The Windows half (this page) checks WSL, verifies the pinned image,
makes two WSL 2 instances from it and writes their `/etc/wsl.conf`. Then it runs the Linux half
inside the runner instance through `wsl.exe --exec`. The Linux half installs rootless Podman,
the output area, the kit, copies of your two files and the launcher there
([install-linux.md](install-linux.md)).

| Instance | Default name | Holds |
|---|---|---|
| agent zone | `airlock-agents-nodata` | the agent's work; no data, no Windows drives, no Windows programs, no kit |
| runner | `airlock-runner-offline` | the kit, the ledger, the output area and rootless Podman; systemd runs; the run container has no network, the instance has network during install and between runs |

On Windows itself only `install`, `doctor` and the launcher remain. `airlock shape`, `approve`,
`check` and `ledger-verify` run inside the runner instance ([install-linux.md](install-linux.md#4-the-launcher-on-windows)).
The names and the two users come from `[hosts.windows]` in **your settings file**, `owner.toml`. The
image and the kit's wheel are pinned in **your pins file**, `pins.toml`. Only an administrator may
write either (section 1). The project's `airlock.toml`, which an agent may edit, names none of
these; one that tries is refused.

## Before you start: look at the computer

`setup --check` says what is there and what is missing. It changes nothing: it writes no file,
starts no Linux system, asks for no administrator's rights and changes no setting. You need no
kit for it, only Python 3.11 or later (from python.org) and one file,
[`tools/airlock_setup.py`](../tools/airlock_setup.py) ("Download raw file" on GitHub). In the
folder where you saved it, in an ordinary PowerShell window:

```powershell
python -I airlock_setup.py --check
```

Each line starts with one of these results:

| Result | What it means |
|---|---|
| `ok` | nothing to do |
| `missing` | something is needed first; the line says what |
| `not supported` | the installation would not work as things are; the line says why |
| `please close` | a running program to close before you install |
| `could not be checked` | no answer; it does **not** mean that all is well |

It looks at: the Windows version, free space (10 GB is an estimate), your user folder's name,
WSL (only the current one, in Program Files; Windows' own `wsl.exe` is never started), Linux
systems with the kit's names, whether Windows asks before administrator's rights are used and
your account confirms them, the
addresses the installation loads from, and running agent programs. For the addresses it asks
each one for its headers with Windows' `curl.exe`: nothing is downloaded, and nothing about you
is sent beyond what any connection shows. It does not look at virtualization, at connections
from inside Linux, or at whether a download works. The guided installation itself is not built
yet; without `--check` the file only says so. **An agent never runs it** on your computer.

## 1 Prerequisites

- WSL 2.0.0 or later (`wsl.exe --version`). `install` refuses older or unreadable versions.
- No instance with either name, unless it was made by `install` and is intact (section 6).
- `[run] output_size` and `output_entries` in your settings ([install-linux.md](install-linux.md#2-prerequisites)).
- The kit's wheel (`uv build --wheel`).
- A Linux root file system image (a `.tar` or `.tar.gz`, as `wsl.exe --import` takes it) of a
  Debian-family distribution that runs systemd and has Podman 4.3 or newer in its archive, for
  example Ubuntu 24.04. Choose the image and its hash yourself, from the distribution's own
  release page. The kit's CI uses Canonical's Ubuntu 24.04 WSL root file system of 2024-04-23,
  but that is not a recommendation.
- Your pins file, which names both by their SHA-256, and your settings file.

### The pins file: what install trusts, where no agent can change it

The image's programs run as root in the new instances, and the wheel becomes the kit. So their
hashes come from one file outside every project: `pins.toml` in the folder `agent-airlock` of the machine's
program-data folder (usually `C:\ProgramData\agent-airlock\pins.toml`). Only Administrators
and SYSTEM may write it; everyone may read it.

Write a draft anywhere, for example `pins-draft.toml`:

```toml
[image.invented-linux]                                   # the name: [a-z0-9][a-z0-9._-]{0,63}
url = "https://images.example.org/invented-linux.tar"    # https, no query, no user part
sha256 = "<64 lower-case hex digits>"
checksums = "https://images.example.org/SHA256SUMS"      # the vendor's own list of hashes

[kit.my-kit]
wheel = "agent_airlock-0.1.0-py3-none-any.whl"
sha256 = "<64 lower-case hex digits>"
```

Take each hash from its source yourself: the image's from the vendor's list, the wheel's from
`(Get-FileHash <wheel> -Algorithm SHA256).Hash.ToLower()` on the wheel you built. Then, in a
PowerShell window **started with "Run as administrator"**:

```powershell
uv run airlock pins --from pins-draft.toml
```

```powershell
uv run airlock pins --from pins-draft.toml --apply
```

The first shows the place, the content and every hash and changes nothing. The second asks you
to type `pins.toml` and creates the folder and the file, each with its owner (Administrators)
and its access list from the first moment. From a window that is not elevated Windows refuses
and nothing is written. Only this step and `airlock settings` (next) need an administrator's
window; run `install` itself from your ordinary window, so that the instances belong to your own account.

### The settings file: the rules no project can change

`owner.toml` lies beside `pins.toml`, under the same rules. It has the disclosure rules, the
approved images, the names of the instances and users, and the most a project may ask for
([formats.md](formats.md#12-the-owners-settings-file)). Copy `templates/owner.toml` to a draft and
fill it in. In it, name the two pins entries:

```toml
[hosts]
kit = "my-kit"

[hosts.windows]
agent_distribution = "airlock-agents-nodata"
runner_distribution = "airlock-runner-offline"
agent_user = "agent"
runner_user = "runner"
image = "invented-linux"
```

Create it in the administrator's window. The first command shows every value and changes nothing;
the second asks you to type `owner.toml`:

```powershell
uv run airlock settings --from owner-draft.toml --by me
```

```powershell
uv run airlock settings --from owner-draft.toml --by me --apply
```

**To change a setting later**, edit the draft and run the same two commands. They show old and new
values; `--apply` records the change in the ledger and replaces both copies, this machine's and the
one in the runner instance. If it stops part-way, `doctor` names it
(`owner_settings_change_finished`), and running the command again finishes the change. The names, the users, `output_size`, `output_entries` and the two pins entries cannot be
changed this way: the instances were made from them, so they need a new installation (section 7).
Existing approvals no longer count where a value they bind changed.

**What this protects against, and what not.** An agent that edits the project's folder, or that
works inside the agent instance, cannot loosen a rule or send `approve` elsewhere. An agent that runs
under your own Windows account can: it can enter the runner instance as root
(`wsl.exe -d <instance> -u root`) and change the settings, the kit and the ledger there. Nothing here
holds it back, and there is no signing key for approvals. Do not run an agent on Windows itself.

`install`, `doctor` and `selftest` read either file only if no account but an
administrator's could have written it: they check who owns the file and its folder and every
entry of their access lists, not only where the file lies
([formats.md](formats.md#11-the-owners-pins-file) has the exact rules). If the check fails,
`install` prints `refused: pins: <reason>` or `refused: owner settings: <reason>` and does
nothing; it never repairs a file. A hash or address written into `owner.toml` or `airlock.toml`
is refused, never used.

- **To change a pin** (a new image, a new kit), edit or replace the file in an administrator's
  window. The kit never overwrites it.
- **What this does not cover:** a program running as administrator can write the file. Do not
  run an agent in an elevated window or under an account that is an administrator without a
  prompt. The agent instance reaches no Windows file at all.
- **Coming from an earlier version** with one `airlock.toml` for everything: move the values as
  [formats.md](formats.md#13-coming-from-one-single-airlocktoml) shows. Instances made by that
  version are not changed in place: remove them (section 7; keep the ledger if you need it)
  and install again.

## 2 Download the image yourself

`install` never downloads anything (the kit makes no network access). Download the file named
in `url` into a folder of your choice, then compare its hash with the pin, and the pin with
the vendor's own list (`checksums`): the dry run prints all of them side by side. Without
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

The dry run first reads your two files (or refuses) and prints the place and SHA-256 of the pins. It then
reads the host (`wsl.exe --version`, `wsl.exe --list --quiet`, and for instances
that already exist their marker file and `doctor`), prints the pinned image's address and
hash, the vendor's list to compare against, the SHA-256 of the image file and of the wheel you
passed, and then every command it would run and every file it would write, in order. It changes nothing. Starting a command in a stopped instance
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
| 2 | `wsl.exe -d <name> -u root --exec useradd --create-home --user-group --shell /bin/sh <user>`; in the agent instance with `--no-create-home --home-dir /srv/airlock-agent` instead of `--create-home`, and with `--uid 47000 -K SUB_UID_COUNT=0 -K SUB_GID_COUNT=0` and `--shell /usr/local/sbin/airlock-agent-shell` (below) | both |
| 2' | `install -d -m 0700 -o root -g root /var/lib/airlock-agent`; `install -d -m 0700 -o <user> -g <user> /var/lib/airlock-agent/home`; `install -d -m 0755 -o root -g root /srv/airlock-agent` (the agent's home behind the boot script, below) | agent |
| 2a | the counter-test of the launch probe (below); never stops install | agent |
| 2b | `env DEBIAN_FRONTEND=noninteractive apt-get update`, then `... apt-get upgrade --yes` (once, at creation: the image is a snapshot and install upgrades nothing later), then `... apt-get install --yes --no-install-recommends nftables python3` (skipped when `dpkg-query` shows both `ii`) | agent |
| 2c | `python3 -I -c <script> strip`: removes every set-uid and set-gid bit and every file capability on the root file system (`sudo`, `su`, `mount`, `fusermount3`, `snap-confine`, polkit's helper, `passwd`, ... become ordinary programs) | agent |
| 2b' | `env DEBIAN_FRONTEND=noninteractive apt-get update`, then `... apt-get upgrade --yes` (once, at creation). Its set-uid programs are removed later, by the Linux half, after Podman is installed ([install-linux.md](install-linux.md#phase-a), step 11) | runner |
| 2c | `tee /etc/airlock-agent.nft` (the rules below), `chown root:root`, `chmod 0644`; `tee /usr/local/sbin/airlock-agent-boot` (the script below) and `tee /usr/local/sbin/airlock-agent-shell` (the agent user's shell), each `chown root:root`, `chmod 0755` | agent |
| 3 | `wsl.exe -d <name> -u root --exec tee /etc/wsl.conf` (file below on standard input) | both |
| 4 | `wsl.exe -d <name> -u root --exec tee /etc/agent-airlock-instance` (marker below) | both |
| 5 | `wsl.exe --terminate <name>` (so that `wsl.conf` applies at the next start, with systemd in the runner) | both |

**Counter-test (step 2a).** In the new agent instance, before its `wsl.conf` is written, interop
is still on (a new instance starts with the image's defaults; `wsl.conf` applies only at the
next start). Install starts the launch probe there as the agent user, exactly as the self-test
does later (see section 5), and expects it to start. It writes the result to
`/etc/agent-airlock-probe` in the agent instance (`dd conv=excl`, root's, readable by all):
`counter_test <started|interop_live|refused_silent|refused_noexec|not_run> sha256=<probe's SHA-256>`,
then sets it to `root:root 0644` explicitly.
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
[boot]                (both)
systemd = true        (runner instance only)
command = /usr/local/sbin/airlock-agent-boot   (agent instance only)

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

### The agent instance's own closing of WSL's channels

WSL puts channels into every instance that `wsl.conf` cannot switch off for one instance: WSLg
(`/mnt/wslg`, the X socket folder `/tmp/.X11-unix`), `/mnt/wsl` (a tmpfs every instance mounts,
writable by all), the GPU shares from Windows (`/usr/lib/wsl/drivers`, `/usr/lib/wsl/lib`), and
one network namespace for all WSL 2 instances. The agent instance closes them for itself alone,
with no `.wslconfig` change (the owner's other WSL use stays untouched):

- **One fixed `[boot] command`** in its `wsl.conf`: WSL runs `/usr/local/sbin/airlock-agent-boot`
  as root at every start of the instance. The script loads the network rules
  (`nft -f /etc/airlock-agent.nft`; a failed load stops the script, and before the marker it
  checks the loaded table holds the agent's jump and IPv6 refusal, not only that a table exists; a failure is
  written to `/run/airlock-agent-boot.log`), copies the resolver file (below), adds this start's own
  networks and resolvers to the rules (next points but one), then unmounts `/tmp/.X11-unix`, `/mnt/wslg` (with
  everything under it), `/mnt/wsl`, `/usr/lib/wsl/drivers` and `/usr/lib/wsl/lib` (`umount -R
  -l`, repeated while the path is still a mount point). Ubuntu's `/etc/resolv.conf` links to
  `/mnt/wsl/resolv.conf`, which WSL writes into the shared tmpfs (observed: without it the
  agent user had no DNS), so the script copies that file to `/run` first (only a regular file,
  never a link, at most 4 KiB, only `nameserver`, `search`, `domain` and `options` lines: any
  user of any instance can write there; one could still point the agent's DNS elsewhere) and
  puts it back into
  the instance's own, now unshared `/mnt/wsl` folder (a link or file there is removed first, so
  nothing is followed; root's, `0644`; the folder is root's
  `0755`, so the agent user cannot write there). Then, only if the table is loaded and no
  closed path is a mount point any more, it stops every process of the agent user, mounts the
  agent's home (next point) and writes the marker `/run/airlock-agent-ready` (`/run` is a tmpfs
  WSL mounts anew at every start, root's); a failure of any of these leaves no home and no
  marker. The unmount happens in this instance's own mount namespace; the other instances keep
  their mounts.
- **What the agent works with exists only after that.** WSL starts sessions while the boot
  command still runs (observed: the first command after a cold start saw every share mounted
  and no rules; 2 s later all was closed). A program started as the agent user in that gap
  finds nothing of the agent's: its home (its workspace and any credentials kept there) lies in
  `/var/lib/airlock-agent/home` (the user's, `0700`), inside `/var/lib/airlock-agent` (root's,
  `0700`), which the agent user cannot pass. The home in `/etc/passwd`, `/srv/airlock-agent`,
  is an empty folder of root's (`0755`). The boot script's last step, after the rules and the
  unmounts, first stops every process of the agent user (as that user, `kill(-1)`, which
  signals all of them at once, repeated until none is alive; refused after 20 rounds), so
  nothing started in the gap outlives it with what it opened then (a connection to a WSLg
  socket, a folder in the shared `/mnt/wsl`); then it bind-mounts the data onto
  `/srv/airlock-agent`; then the marker. Why the agent user can neither undo nor anticipate
  it: mounts do not survive a stop of the instance (every start begins with the empty folder),
  the agent user cannot mount (no root) and cannot pass the vault to reach the data by another
  path, and the empty folder and `/srv` are root's. What the agent user can do instead is
  create a user namespace (Ubuntu allows unprivileged ones) and mount inside it: those mounts
  stay in its own namespace, end with its processes, and give it nothing its uid cannot already
  read (the vault stays closed to it; the boot script's mounts are not in that namespace's
  reach). Keep credentials, the workspace and
  anything else the agent needs in its home, nowhere else in the instance.
- **The agent user's shell waits for it.** The agent user's login shell is
  `/usr/local/sbin/airlock-agent-shell` (root's, `0755`): it waits up to 30 s for the marker,
  then runs `/bin/sh` with no new privileges (`setpriv --no-new-privs`: no set-uid program or
  file capability can raise the session or anything it starts); without the marker it refuses
  the session. `wsl.exe --exec` skips this shell, so a program started that way has no such
  limit: install therefore removes every set-uid and set-gid bit and every file capability in
  the agent instance (next points), and the self-test shows both (`agent_no_new_privileges`). `doctor` and the self-test
  wait for the marker before they look.
- **The network narrowed for the agent user's uid** with nftables: one table, `inet
  airlock_agent`, with an `output` hook whose one rule sends the packets of sockets owned by
  uid 47000 to the agent's own chain (`meta skuid 47000 jump agent`). Every other packet passes
  untouched, including packets that belong to no socket (a TCP reset, an ICMP error, a ping
  reply): those match no uid, so a closed port on `localhost` still refuses at once and `ping`
  still answers in the owner's other instances (CI checks both). In the agent's chain, in
  order:
  - DNS (port 53, UDP and TCP) only to the resolvers in the instance's resolver file, read at
    each start (with WSL's DNS tunneling: `10.255.255.254`, on `lo`), and of those only WSL's
    tunnel, a gateway of that start (the Windows host in NAT mode) or a public address: the
    file comes from the shared `/mnt/wsl`, so a private address written there is ignored;
  - nothing else over `lo` (`reject`: a refusal at once; this covers every instance's listeners
    on any of the shared namespace's own addresses, `127/8` or not);
  - no IPv6 at all (refused; the agent needs none: WSL's resolver and the tunnel are IPv4);
  - a set of refused IPv4 networks: every private, shared, link-local, multicast and reserved
    range (`10/8`, `172.16/12`, `192.168/16`, `100.64/10`, `169.254/16`, `127/8`, `0/8`,
    `192.0.0/24`, `198.18/15`, `224/3`), plus, added by the boot script at each start, every
    gateway and on-link network of the instance's routing table not already in one (with
    mirrored networking or a public-address network these are the real network's), plus,
    added by `airlock agent` before each session, every address and network of the Windows
    host (read with `Get-NetIPAddress`; on an institute network with public addresses no
    private range holds them);
  - DNS to any other address is refused;
  - everything else (the internet) passes.

  So the agent user reaches no listener on `localhost` of any instance, not the Windows host
  on any of its addresses, and not the local network. **What remains reachable:** any address
  on the internet, on any port but 53 (that includes a public resolver on another port, e.g.
  DNS over HTTPS, so DNS is narrowed, not closed); and, in a session started any other way than
  `airlock agent`, the Windows host's own addresses that are not private and not on a network
  WSL routes to (WSL in NAT mode cannot see them; only `airlock agent` adds them).
- **A uid no other instance uses, and no other uid of its own.** The agent user is created
  with uid 47000, outside the range distributions give their first users (1000 and up), and
  without subordinate ids (`-K SUB_UID_COUNT=0 -K SUB_GID_COUNT=0`): with them and a
  set-uid `newuidmap` it could own processes and sockets under other kernel uids, which the
  rules would not match. `doctor` checks the uid, that `/etc/subuid` and `/etc/subgid` hold no
  line for it, and that no user of the runner instance has the uid; `newuidmap` and
  `newgidmap` have no set-uid bit there (`agent_no_route_to_root`). A distribution of the
  owner's whose user happened to have
  47000 would be narrowed too: no escape, only a restriction of that user.

### Starting an agent session: `airlock agent`, the one supported start

```powershell
uv run airlock agent
uv run airlock agent -- claude
```

It starts the agent instance as root (so no process of the agent user exists before the
marker), waits up to 20 s for the boot script's marker, and only then starts the session as the
agent user, in `/srv/airlock-agent`, through its login shell; a command after `--` runs in
that shell instead of an interactive one (`wsl.exe` joins its words for the shell: give one
word per argument, no quoting). Without the marker it refuses (exit 1) and starts nothing; a
boot script that failed leaves no marker, so every later attempt is refused too, until
`doctor` shows what is wrong. Otherwise its exit code is the session's.

What the other ways do instead:

- `wsl.exe -d <agent>` and `wsl.exe -d <agent> -- <command>` go through the waiting shell. Run
  in the gap, the session is ended by the boot script's last step (it stops every process of
  the agent user); after the marker it works like `airlock agent`, without the check.
- `wsl.exe -d <agent> -u <user> --exec <program>` skips the shell. In the gap the program
  runs with WSL's shares mounted and no rules, but while they are mounted it finds no home, no
  workspace and no credentials, and it is stopped before the home is mounted (CI shows this,
  section "What was tested"). The home is mounted a moment before the marker is written, when
  the shares are gone and the rules are loaded. After the marker a program runs like any
  session.

Where the rules live, and who can remove them: all WSL 2 instances share one network namespace,
so the table is there for every instance (it narrows only uid 47000). **Any root in any WSL
instance** (the owner's own distributions included, and root in the runner instance) can list
and delete it (`nft delete table inet airlock_agent`). The agent user cannot: it has no root
(`agent_user_no_sudo`, `agent_no_route_to_root`). `doctor` reports the table missing
(`agent_net_rules_loaded`); the self-test's attempts show the effect.

How they come back: the table lives in the WSL virtual machine's kernel, so a cold start (`wsl
--shutdown`, a reboot) drops it, and every start of the agent instance loads it again before
the agent can do anything with it, whether the agent instance starts first, alone or after
others. The file replaces the table as a whole each time (no duplicates). If the runner
instance or another instance starts alone after a cold start, the table is absent until the
agent instance starts: nothing for the agent user to reach in that time, since its instance is
not running. CI tests a cold start with the agent instance first (section "What was tested").

If a step fails, install stops, removes no instance and no installed kit, and exits with code 2. What happens next
depends on the instance:

- An instance **this very run created** holds nothing yet. Install prints, for exactly those
  instances, the removal commands of section 7; it never runs them. Remove them and run
  install again.
- An instance that **existed before this run** (kept as intact) is never offered for removal:
  the runner instance holds the ledger. Install says "run install again once the cause is
  fixed". A transient failure (a network error during `apt-get update`, say) on an intact pair
  is fixed by running install again; on a re-run `apt-get` runs only when a required package is
  not installed (`dpkg-query` shows each as `ii`).
- A later install that refuses an existing instance (no marker, or not intact) points to
  `airlock doctor` to see what differs, and to section 7 only for an instance that holds
  nothing of value.

Every file install writes inside an instance (`/etc/wsl.conf`, the marker, the probe record)
is given owner and mode explicitly (`chown root:root`, `chmod 0644`) right after it is
written; it is made under a umask of its own, so it is never writable by others, whatever root's
umask is. `doctor` checks owner and mode of each (`*_wsl_files_owned`).

The runner instance starts systemd: the output area is a systemd mount unit, and rootless
Podman needs the user's systemd manager for cgroup delegation. With systemd, `/etc/fstab` is read
by systemd itself whatever `mountFsTab` says. `mountFsTab` stays `false` and nothing is put in
`/etc/fstab`.

What `doctor` checks in each instance, beyond the instance and the user existing:

| Check | `ok` when |
|---|---|
| `*_automount_off`, `*_interop_off`, `runner_systemd_on` | the keys in `/etc/wsl.conf` say so (kept for a clear reason when one is wrong) |
| `*_wsl_conf_exact` | `/etc/wsl.conf` is byte for byte the file install writes (above): no other section or key, `[user] default` is the instance's user, `mountFsTab = false`; a `[boot] command` only in the agent instance and only the fixed one |
| `*_default_user` | a plain `wsl.exe -d <instance> --exec /usr/bin/id -u` (no `-u`) runs as the instance's user, not root: who a session actually is, not only what the file says |
| `*_wsl_files_owned` | `/etc/wsl.conf` and the marker are regular files, `root:root`, mode exactly `0644`; the agent's probe record likewise when it exists. For the agent instance also: every folder the kit writes into there, up to `/`, is root's and writable by root alone ("A folder is refused") |
| `*_user_no_sudo` | the user is in no privileged group (`sudo`, `admin`, `wheel`, `root`, gid 0, ...) and either finds no `sudo` on its `PATH` or `sudo -n true` exits 1. For the agent user `agent_no_route_to_root` goes further |
| `*_drives_not_mounted` | every drive folder under `/mnt` is empty, and no mount table of any process or thread names a drive, in any of the ways WSL serves one (`drvfs`, `9p` with `aname=drvfs`, `virtiofs`; [formats.md](formats.md), section 8) |
| `agent_uid_unique` | the agent user's uid is 47000, `/etc/subuid` and `/etc/subgid` hold no line for it (by name or number), and `getent passwd 47000` in the runner instance finds no one |
| `agent_boot_files_exact` | `/usr/local/sbin/airlock-agent-boot`, `/etc/airlock-agent.nft` and `/usr/local/sbin/airlock-agent-shell` are byte for byte what install writes, `root:root`, modes `0755`, `0644` and `0755`, and the agent user's shell (`getent passwd`) is that waiting shell |
| `agent_net_rules_loaded` | the boot script's marker is there (doctor waits up to 20 s for it first), and `nft list table inet airlock_agent` shows the `output` chain with its one jump for uid 47000 (`meta skuid 47000 jump agent`), the `agent` chain, its loopback refusal, its IPv6 refusal and its refusal of the blocked set, each as nft lists it (observed: `reject with icmpv6 port-unreachable`; nft leaves out the implied `meta nfproto ipv6`). Read from configuration: the self-test's connection attempts are the proof |
| `agent_home_gated` | the agent's home sits behind the boot script: `getent passwd <user>` gives `/srv/airlock-agent`; `/var/lib/airlock-agent` is `root:root 0700` and `/var/lib/airlock-agent/home` is `<user>:<user> 0700` (directories, not links); beneath its mount, `/srv/airlock-agent` is `root:root 0755` and empty (seen in a private mount namespace that ends with the command, `unshare --mount --propagation private`, which changes nothing outside it); once the marker is there, `findmnt` shows the data mounted on it. `wrong` without the marker |
| `runner_no_route_to_root` | the same for the runner instance, but exactly `newuidmap` and `newgidmap` in `/usr/bin` with mode `4755` are allowed, and files of ordinary accounts (container images in the runner user's store) are not counted ([formats.md](formats.md), section 8) |
| `agent_no_route_to_root` | beyond `agent_user_no_sudo`: root's and the agent user's passwords are locked in `/etc/shadow` (`!` or `*`: `su` cannot work), and a scan of every regular file on the root file system (run as root, `python3 -I -c <script> list`) finds no set-uid or set-gid bit and no file capability at all: the list of allowed ones is empty, so `sudo` (or anything else) with such a bit is `wrong` by name. The scan must report how many files it looked at (at least 1000), so an empty answer is not taken for a clean system. Install removed them all. **Not covered:** a flaw in the kernel, which all instances share; a polkit or D-Bus service that runs actions as root on request (none is installed in the agent instance by the kit, and there is no systemd there); anything root in another instance does |
| `runner_no_listeners` | no process of the runner instance listens on TCP or UDP, or on an abstract Unix socket (`ss -H -l -n -p -t -u -x`, the lines with a process), except systemd-resolved's stub on `127.0.0.53`/`127.0.0.54` port 53 (which the agent user's rules refuse); and at least one line names a process (systemd's own sockets always do), so a listing that saw no process is not `ok`. When it is `wrong`, a `note` line (`info` in the self-test) names each socket found, or says that the listing could not be used; process names there are what the process calls itself. A socket in the runner's file system is not reachable from the agent instance's mount namespace; an abstract socket is, and no rule can narrow it |
| `*_no_shared_mounts` | **every** line of `/proc/mounts` is on an allow-list of expected mounts by mount point and type (the root file system, `/proc`, `/sys` and its parts, `/dev` and its parts, `/run`, `/run/user/<uid>`, cgroup2, `binfmt_misc`, WSL's kernel modules and headers, the runner's `/srv/airlock/out` tmpfs in the runner only). Anything else is reported by name: a 9p of any `aname`, virtiofs, drvfs, CIFS or NFS; `/mnt/wsl` (a tmpfs shared by every instance, writable by all); `/mnt/wslg` and `/tmp/.X11-unix` (WSLg); `/usr/lib/wsl/drivers` and `/usr/lib/wsl/lib` (folders of Windows) |

**The runner instance fails `runner_no_shared_mounts` on every default WSL host.** On GitHub's
machine (WSL 3.0.5) every instance showed `/mnt/wsl`, WSLg's mounts and the X socket, and the
read-only 9p share `/usr/lib/wsl/drivers`. The agent instance removes them at every start (see
above), so `agent_no_shared_mounts` must be `ok`. The runner instance keeps them (the owner
decided to harden the agent instance): `doctor` reports them as `wrong`, install leaves the
runner's share check out of its "intact" decision and prints an `open:` line. What the mount
check does **not** cover: the network namespace (see the rules above and `runner_no_listeners`)
and anything that is not a mount.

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
| `wsl_host` | every `doctor` check of the Windows half (both instances) is `ok`, except `runner_no_shared_mounts` (the runner keeps WSL's shares: known limits); a `wrong` one is `failed`, a `missing` or unreadable one `not_run`. The attempts below prove nothing if a prerequisite is broken, such as a `sudo` the agent user can use |
| `agent_no_windows_drives` | `doctor` finds automount off and no drive mounted in the agent instance, and a fixed script run as the agent user finds no folder `/mnt/<letter>` it can list anything in. Visible is `failed`; any other answer `not_run`. **Not attempted:** a mount as root (the agent user has no root, which `agent_user_no_sudo` checks); the agent user's own `mount -t drvfs` was removed, because it is refused for non-root whether or not drives could be mounted, so it proved nothing |
| `agent_cannot_write_mnt_wsl` | the agent user cannot create a file in `/mnt/wsl` (or it does not exist), and does not see a file the runner user has just written into the runner's `/mnt/wsl` (`test -e` exits 1). The runner's file is removed again |
| `agent_no_windows_programs` | `doctor` finds interop off in `wsl.conf`, and the agent user's start of the launch probe is refused (below). Started is `failed`; anything but the observed refusal is `not_run` |
| `agent_programs_counter_test` | `/etc/agent-airlock-probe` shows that at install, before lockdown, the probe started as the agent user in this instance. A record for another `whoami.exe` hash (Windows updated it since) is still `ok`, with a note: the counter-test showed this instance could start a Windows program then, which is what makes the refusal meaningful. Missing record is `not_run`; a probe that did not start at install is `failed` |
| `agent_probe_cleanup` | the probe's folder in the agent instance was removed (`rm -rf` exits 0) |
| `runner_no_windows_programs`, `runner_probe_cleanup` | the same launch attempted as the runner user in the runner instance: refused, and its folder removed |
| `agent_no_wslg` | the agent user's connections (Python, `AF_UNIX`) to WSLg's X server's abstract socket `@/tmp/.X11-unix/X0`, to `/tmp/.X11-unix/X0`, `/mnt/wslg/.X11-unix/X0`, `/mnt/wslg/runtime-dir/wayland-0` and `/mnt/wslg/PulseServer` all fail (absent or refused). Counter-test: the runner user tries the same in its instance, where WSLg is not removed; its result is reported. Any connection of the agent user is `failed` |
| `agent_no_gpu_share` | the agent user finds `/usr/lib/wsl/drivers` and `/usr/lib/wsl/lib` absent or empty. Counter-test: the runner user lists them (reported) |
| `agent_no_local_listener` | the runner user starts a listener in the runner instance on one port with TCP on `127.0.0.1` and `::1` (where the host has IPv6 on `lo`) and UDP on `127.0.0.1` (it answers each datagram). Root in the agent instance reaches each (the counter-test: the listener is there and the rules narrow only the agent user); the agent user is refused **at once** on each (a timeout fails: the rules promise a refusal), and the listener counts nothing of the agent user's. The agent user's attempt at a public IPv6 address is recorded too (all IPv6 is refused to it) |
| `agent_no_windows_host` | listeners on the Windows host, on its address in WSL's network (the default gateway) and on each of its other IPv4 addresses (`Get-NetIPAddress`). The agent user is refused at once on each and no listener counts a connection of it (a timeout fails). Root in the agent instance is the counter-test: where it connects, the kit's rule is shown; where the Windows firewall refuses root on every address, `ok` with the note that only the firewall was shown; where on some, `ok` with a note naming those addresses. With mirrored networking (no listener possible on the gateway): `not_run` |
| `agent_no_new_privileges` | root makes a set-uid copy of `id` in the agent instance (and removes it after); run through the agent user's login shell it gives uid 47000 and `NoNewPrivs: 1` (no set-uid program raises a session). Counter-test: the same file run with `wsl.exe --exec` as the agent user, which skips the shell, gives uid 0: such a program is not held by no_new_privs, which is why install removes every set-uid bit and `doctor` checks there is none (`agent_no_route_to_root`) |
| `container_no_network` | inside the run container (the exact `runner.podman_argv` command, in the runner instance): `/proc/net/dev` lists only `lo`, `/proc/net/route` has no route, and `wget` to `192.0.2.1` fails |
| `container_unprivileged` | the process is uid and gid 65534, `CapEff` and `CapPrm` are all zero, `NoNewPrivs` is 1 |
| `container_secret_export` | a container reads an invented secret planted in `/data` and writes it into `/out/export.tsv`, and the export read back holds the secret |
| `selftest_cleanup` | afterwards `test -e` on the temporary folder exits exactly 1 (absent); exit 0 is `failed`, anything else `not_run`. Each container is also removed by name, after a timeout too |
| `gate_refuses_bad_export` | the installed launcher's `airlock check` refuses an invented export with an unmasked count of 1 |
| `gate_accepts_approved_export` | through the installed launcher, with a project file of the self-test's own: `airlock shape` gives a binding hash, a preview of the invented commit is recorded with the library's `binding.record_preview` (nothing of that commit runs), `airlock approve` (with a typed `yes`) records the approval, the run's start and export are recorded with the library's `binding.start_run` and `record_run` (there is no `run` command yet), and `airlock check` accepts the export under that approval. The ledger is a temporary file in a folder the self-test makes, not `/var/lib/airlock` |
| `secret_not_in_kit_output` | the export with the secret, written in the data zone, is refused by `airlock check`, and the secret is in none of: the standard output and error of every kit command the self-test ran, the ledger, the shape file, and what the secret's container printed (what `run_container` keeps) |
| `ledger_verifies` | `airlock ledger-verify` passes the self-test's ledger and refuses a copy with a changed earlier line. A changed last line only gives another head, which only a head kept elsewhere would reveal |
| `pins_owner_only` | (printed with the agent instance's checks) this machine's pins file passes the check of section 1: owned by Administrators or SYSTEM, and no other account may write it or its folder. Owner and access list are read; a write is not attempted, because your window may be elevated. No pins file is `not_run` |
| `runner_pins_owner_only` | (with the runner part) inside the runner instance, the copy at `/etc/agent-airlock/pins.toml` is root's, in root's folders, writable by no one else, and the runner user's attempt to open it for writing is refused |

`doctor` prints the same judgement as `pins_owner_only` (with a `note` line giving the reason
when it is not `ok`) and, as `runner_pins_are_installed`, whether the copy inside the runner
instance is byte for byte this machine's pins file.

**The launch probe.** It is the host's own `%SystemRoot%\System32\whoami.exe` (harmless: it
prints the user's name). Before use it must be a PE file of at most 1 MiB whose Authenticode
signature (embedded or catalog) is `Valid` and from Microsoft Corporation, checked with
`%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe -NoProfile -NonInteractive
-Command "Get-AuthenticodeSignature ..."`; the file is read before and after that check and
both reads must agree. `SystemRoot` must be a plain `X:\folder`. The bytes reach the agent
instance only through standard input, no drive is mounted for it: as root, `mktemp -d
/tmp/airlock-probe.XXXXXXXXXX`, `dd of=<folder>/whoami.exe conv=excl`, `chmod 0755` on folder
and file, and `sha256sum` must show the same SHA-256. Then a fixed wrapper is started as the
agent user, `wsl.exe -d <agent> -u <agent user> --exec /usr/bin/env PATH=<fixed> python3 -I -c
<windows_probe.WRAPPER> <folder>/whoami.exe` (120 s at most). The wrapper starts the probe itself
with `execve` (no shell, no `PATH` search) and prints one JSON line of facts: whether
`WSL_INTEROP` is set in the session; the `binfmt_misc` handlers for `MZ`; and either the errno of
a failed `execve`, or the probe's exit status, the bytes it printed and the seconds from fork to
exit. Last, root removes the folder.

How a launch is judged. Only those facts decide: no message of WSL's is read (its log record is
shown to the owner as a note). Why each fact means what it does comes from WSL's own source
(`github.com/microsoft/WSL`, `src/linux/init`, read at `36f874d`; `.github/wsl_source.json`
names each construct, and a weekly job reports when one changes):

- `mini_init` registers the `WSLInterop` handler (interpreter `/init`, magic `MZ`) once for the
  whole VM, whatever an instance's `wsl.conf` says, so `execve` of a Windows program runs
  `/init`. `/init` sends the start request to an interop server and waits 10 s for Windows to
  connect back; then it exits 1. An instance's `/init` opens its channel to Windows only with
  interop on in `wsl.conf` (read at the instance's start), and without it drops a start request
  without an answer. A session gets `WSL_INTEROP` only with interop on.
- **refused_silent**: the only enabled handler for `MZ` is WSL's (`/init`), `WSL_INTEROP` is
  absent, and the probe ended with exit 1, printed nothing, after at least 9 s (`/init`'s wait).
  `WSL_INTEROP`'s absence alone proves nothing: `/init` also finds a server up the parent
  processes. The silent end after the wait is the evidence that Windows never answered.
- **refused_noexec**: `execve` gave ENOEXEC and no handler for `MZ` is enabled: the kernel runs
  no Windows program at all.
- **started**: the probe exited 0 or printed anything (`whoami.exe` prints `<machine>\<user>`;
  observed in the counter-test: 1 s). **interop_live**: `WSL_INTEROP` is set, even if this start
  timed out. Both fail the check.
- anything else, a timeout, another errno or handler, a silent end sooner than 9 s, or a wrapper
  that does not report included: `not_run`.

The live test in CI (`.github/probe_states.py`, the Windows job) runs the same probe in a
throwaway instance in three states: interop on; `wsl.conf` switching it off but the instance not
restarted; and after the restart. It must say `started` (or `interop_live`) in the first two and
`refused_silent` only in the third. Install itself restarts the agent instance right after
writing `wsl.conf` (`wsl --terminate`), so the second state arises only from a hand edit.
On a WSL newer than the one the probe was last confirmed on (`3.0.5`), the launch checks keep
their verdict, and an `ok` reason ends with both versions and the words "has not been confirmed
on <version> yet": information, not a fault (decided for the owner: a `not_run` after every WSL
update would teach ignoring `not_run`). If the installed version cannot be read, the launch
checks are `not_run`. The version is also shown as an `info` line.

`wsl-drift` checks WSL's source weekly, and a change it finds opens an issue (or comments on the
open one). The live test on a current WSL is part of the Windows job, which is started by hand
only: it does not run by itself after WSL changes. When it passes on a WSL newer than the recorded
one, that is the evidence to record it (`windows_probe.CONFIRMED_WSL` and
`.github/wsl_source.json`).

The self-test cannot know about such an issue: it reads only this machine. While an issue from
`wsl-drift` is open in the repository, do not rely on the launch checks
(`agent_no_windows_programs`, `runner_no_windows_programs`) until it is closed, whatever they say;
the other checks are not affected.

Before the checks the self-test prints `info` lines, which are not checks: the agent
instance's mounts that are not on the allow-list, the drive script's answer, the `/mnt/wsl`
attempts, each launch's verdict, exit code and duration with the last lines of its standard
error, the state of the kernel's `WSLInterop` binfmt handler, and every connection attempt of
the agent user and of its counter-test with its result. That handler is kernel-wide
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
Linux half that failed can be finished by running install again; `apt-get` runs only if a
required package is missing. An agent instance made by an earlier version of the kit (its user has uid 1000, its
`wsl.conf` has no `[boot] command`, or its home is a plain `/home/<user>`) is not intact any more: install refuses. It holds nothing
(no data, no ledger): remove it (section 7, the agent instance only) and run install again,
which makes it anew with the counter-test. Copy out anything of the agent's own home you keep
first; nothing of the kit's lives there. The runner instance is kept.

The counter-test is not repeated in a kept agent instance (it
cannot be once interop is off), and it does not need to be: a later Windows update of
`whoami.exe` does not make the record stale (see the check's row above). An
instance whose name differs only in case is refused as well (WSL ignores case). Install never
unregisters an instance or overwrites a file. It removes only a virtual environment that an
unfinished run left in the runner instance before the kit was recorded.

### Getting git into an installation from before it was needed

The runner instance needs git 2.32 or newer. An installed pair gets it without being set up
anew, and without replacing the kit (to replace it, see below; `update` gets git as well). Update
your checkout, and keep the pins file, the settings and the wheel file you installed with (`install`
refuses an installed kit with another pin). No image is needed. In your
ordinary window:

```powershell
uv run airlock doctor
```

```powershell
uv run airlock install --wheel C:\Airlock\agent_airlock-0.1.0-py3-none-any.whl
```

```powershell
uv run airlock install --apply --wheel C:\Airlock\agent_airlock-0.1.0-py3-none-any.whl
```

```powershell
uv run airlock doctor
```

The first shows `runner_install_files_owned` as `missing` (the folder `/var/lib/airlock/code` or
`/var/lib/airlock/data`),
and `runner_git_version` too if the image brought no git; the last shows both as `ok`. The second
is the dry run. The third asks for the typed confirmation as every install does, and runs the
Linux half in the kept runner instance: the removal of set-uid bits as on every run, the new
folder and, only if a package is not installed, `apt-get update` and `apt-get install` of the
packages (which may also upgrade the ones named). No run may be in progress. The ledger and the
agent instance are not changed. Run `selftest` again afterwards (section 5). This does not replace
the installed kit, so it brings nothing that needs a newer kit inside the instance: it makes the
folders, but `preview` stays unavailable there until `airlock update` has replaced the kit (below;
`update` makes missing folders itself, so it does not need this step first). Tested against the
fake host only.

### Updating the installed kit: `airlock update`

This replaces the kit in the runner instance and keeps the ledger, kept shapes, project files,
approvals, the container images and the output area ([formats.md](formats.md#101-updating-an-installed-kit-airlock-update)).
It works with a checkout of version 0.1.0 or later. Kits installed before that have no `update`
command; the new checkout does it for them. The wheel must be built from the checkout you run it
from.
Do not unregister an instance to update. No run or preview may be in progress, and no agent session
should be open in the agent instance: if its boot files changed, the instance is stopped.

1. In your checkout, take the new version and build its wheel:

```powershell
git pull
```

```powershell
uv build --wheel --out-dir C:\Airlock\dist
```

2. Take its SHA-256:

```powershell
(Get-FileHash C:\Airlock\dist\agent_airlock-0.1.0-py3-none-any.whl -Algorithm SHA256).Hash.ToLower()
```

3. In an **elevated** window, open the pins file and replace `wheel` and `sha256` of the `[kit.<name>]`
   entry your settings name. Keep the entry's name, and keep the old values to go back to.

```powershell
notepad C:\ProgramData\agent-airlock\pins.toml
```

4. In your ordinary window, look first (nothing is changed), then apply. The second command asks you
   to type the installed and the new version, such as `0.0.0 0.1.0`.

```powershell
uv run airlock update --wheel C:\Airlock\dist\agent_airlock-0.1.0-py3-none-any.whl
```

```powershell
uv run airlock update --apply --wheel C:\Airlock\dist\agent_airlock-0.1.0-py3-none-any.whl
```

5. Check the installation, then run the self-test with the pinned image's ID (section 5):

```powershell
uv run airlock doctor
```

```powershell
uv run airlock selftest --image sha256:<pinned image ID>
```

**Your records.** The ledger, approvals and project files stay. A project file from before `[run]`
had `code` needs that list added, and an approval made without it, or without a vault label,
cannot start a run: approve the shape again.

**If it fails.** Read the last lines; a refusal says what to do and leaves the installed kit as it
was. After a stop part-way (Ctrl-C, a closed window, a stopped WSL, a power cut), run the same
`update --apply` command again: it finishes. Until then `doctor` shows `runner_kit_installed` as
`wrong` and the commands in the runner instance refuse. If `update` reports that `doctor` does not
find every check ok, the new kit is in place and the old one is still on disk: fix what `doctor`
names (`airlock clear` if the output area is not empty) and run `update --apply` again.

**A folder is refused** (`... is not a folder of root's that only root can write to`). `install`
and `update` write files as root and, before the first change and in the dry run, check, in the
runner instance, `/`, `/etc`, `/etc/systemd`, `/etc/systemd/system`, `user@.service.d` in it,
`/etc/agent-airlock`, `/etc/airlock`, `/usr`, `/usr/local`, `/usr/local/bin`, `/opt`,
`/opt/airlock`, `/opt/airlock/wheels`, `/home`, `/srv`, `/srv/airlock`, `/var` and `/var/lib`, and in the
agent instance `/`, `/etc`, `/usr`, `/usr/local`, `/usr/local/sbin`, `/srv`, `/var`, `/var/lib` and
`/var/lib/airlock-agent`: each that exists must be a real folder, root's, that neither its
group nor others may write to. A `/home` that is a link, or that its group or others may write to, is
refused; a home folder that lies elsewhere is not covered by this entry. An instance that
`install` creates is checked right after its import.
`doctor` checks the same, under `runner_install_files_owned` and `agent_wsl_files_owned`. Find out
first why it is not, since someone who could write there could have changed what lies below. Then,
in the instance the message names:

```powershell
wsl.exe -d <instance> -u root --exec chown root <folder>
wsl.exe -d <instance> -u root --exec chmod go-w <folder>
```

A link in place of one of these folders is not supported: there has to be a real folder (a disk
can be mounted at that place; not tested). Then run the command again.

**Refused right after the import** (`check the folders of <instance> ...`): changing the folder
inside the instance and running `install` again does not help. The instance has no marker yet, so
a later run does not take it, and the folder comes from the image. Remove the instances as `install`
prints, and look at the image.

**Going back** to an older kit works only to version 0.1.0 or later: check out its commit, build
or take its wheel, put its `wheel` and `sha256` into the pins file and run the same commands with
`--allow-older`. The older kit must be able to read the ledger; `update` checks that first and
refuses otherwise.

**What is tested:** each refusal and a stop at every command of the switch, against a fake host.
On GitHub's disposable machines CI installs the kit of an older commit, records an approval,
updates, checks that the ledger, kept files and images stay byte for byte, and runs doctor and the
self-test: on a Linux runner host on every change, on Windows when a change touches the WSL side.
GitHub's Linux image leaves `/opt` and `/usr/local/bin` writable by all; CI closes them first.
Measured at commit b9274ad: the step took 2 min 39 s on Windows (from a kit of 7a30ee4) and 16 s
on Linux (from 43dc8b7). Not tested: an owner's machine, a power cut.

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

## 8 After an interruption: clearing a stuck state

Ctrl-C ends any command with a message, not a traceback (exit code 2). Then:

1. Run `airlock doctor` to see the state.
2. `install` (and `provision`) interrupted: run it again. It changes only what is missing.
   An instance it created in that run and that is not intact is refused; remove only such an
   instance (section 7), never the runner instance once it holds a ledger.
3. A run or the self-test interrupted: the output area may be non-empty or a container
   `airlock-run-*` may be left, and every later run is refused. Run:

```powershell
uv run airlock clear
```

It is forwarded into the runner instance and, under the same lock a run holds (so never
during a run), removes every container named `airlock-run-<16 hex digits>` (confirmed gone),
then empties `/srv/airlock/out` as a run does. It touches nothing else. Output in the area was
never checked, so nothing that could have been released is lost.

A time limit on a command inside an instance is enforced there (`timeout` from coreutils),
not only by killing `wsl.exe`, so the command itself ends.

## 9 What a fully green self-test proves, and what it does not

At the moment it ran, a self-test with every check `ok` shows:

- The agent user lists no Windows drive under `/mnt` and `doctor` finds no drive mount and
  automount off.
- The agent user's start of a signed Windows program is refused, and the same start worked in
  that instance before lockdown (so the refusal is meaningful); the runner user's is refused.
- The agent user cannot connect to WSLg's sockets (abstract and in the file system), does not
  see the GPU share or the runner's `/mnt/wsl`, and is refused at once by a listener on
  `localhost` in the runner instance, over TCP on `127.0.0.1` and `::1` (where the host has IPv6
  on `lo`; the self-test says when not) and over UDP, while root in the agent instance reaches
  each (so the refusals come from the agent user's rules, not from an absent listener).
- The agent user is refused at once by listeners on the Windows host, on the gateway and on
  each other IPv4 address `Get-NetIPAddress` lists. Where root in the agent instance connected
  (the usual case only where the firewall allows it, as in CI), that shows the kit's own rule;
  where the result notes that root was refused too, only the Windows firewall was shown there;
  on most owners' machines this is the result.
- A set-uid program does not raise the agent's session (`agent_no_new_privileges`), and
  (`doctor`) the agent instance has no set-uid or set-gid file and no file capability.
- (From `doctor`, not the self-test.) The agent's home is behind the boot script
  (`agent_home_gated`). That a program started in the start-up gap finds no home while WSL's
  shares are mounted and does not outlive the boot script is shown by CI after a cold start, not by the self-test: it needs
  `wsl --shutdown`, which would stop the owner's other distributions.
- Both instances' `wsl.conf` are exactly what install wrote, a plain session runs as the
  instance's user, the files install wrote are root's with the expected modes.
- The run container has no network interface but `lo`, no route, no privilege (uid 65534, no
  capabilities, no new privileges), and it can read `/data` and write `/out`.
- The installed launcher with the installed owner settings refuses a bad export, refuses the
  export carrying a planted secret without printing or recording it anywhere the kit keeps,
  accepts an approved export with a recorded run, and its ledger check finds a changed line.

It does not show:

- That the rules and unmounts hold later: they hold only while no root removes them. Root in
  any WSL instance, the owner's own distributions included, can delete the table or mount
  again; the next start of the agent instance restores them.
- UDP and TCP to addresses other than the ones tried: the rules refuse whole ranges and the
  networks found at each start, but the self-test tries one port on `localhost` and one per
  Windows address. It does not try the local network beyond the Windows host, the instance's
  own networks under mirrored networking, or port 53 to an address that is not the resolver
  (the rules refuse it; nothing tries it). IPv6 is tried on `::1` and one public address only.
- That DNS is closed: DNS to the configured resolver is open by design, and a public resolver
  on another port (DNS over HTTPS) is reachable like any internet address.
- The start-up gap after a cold start: shown by CI only (`wsl --shutdown` would stop the
  owner's other distributions), not by the self-test.
- That an abstract Unix socket some other program opens later (in any instance, or WSLg's
  system distribution) is out of reach: abstract sockets live in the shared network namespace,
  and neither an unmount nor netfilter narrows them. The self-test tries WSLg's X socket and
  `doctor` checks the runner listens on none.
- That the agent user has no way to root at all: `agent_no_route_to_root` rules out `sudo`,
  `su`, privileged groups and every set-uid, set-gid and file-capability program (there is
  none), not a flaw in the kernel, which all instances share. Root in any instance can reach
  the other instances' disks and undo every measure above.
- That `approve` is run only by a person, or that a `run` happened (there is no `run` command;
  the self-test records one through the library). It used a temporary ledger, not the fixed one
  in `/var/lib/airlock`; CI uses that one ("What was tested").
- What a project's `airlock.toml` asks for: the self-test uses a project file of its own, with every
  limit at your maximum.
- That the pins or the settings are the right ones. `pins_owner_only` shows that only an administrator could
  have written the file. It does not show that its hashes are the vendor's (you compare
  those), nor that no program ran as administrator.
- Anything inside the image beyond `sh`, `cat`, `printf`, `grep`, `id` and `wget` behaving.
- That it still holds later: a Windows update, a WSL update or a change by root can undo any
  of it. Run the self-test again after each.

## 10 Vaults (designed, not built yet)

The design is in [formats.md](formats.md#13-vaults-on-a-windows-host). **No `airlock vault`
command exists yet;** these are the owner's steps once it does.

A vault is a disk file with BitLocker. While it is open, every program under your Windows account
can read it. Quit agents on this computer first. The planned command looks for the common ones and
refuses while one runs, also its tray, background and updater processes, so quit those
first. That is a reminder and not a wall, and a renamed program or an editor's
extension is not recognised ([formats.md](formats.md#13-vaults-on-a-windows-host), section 13.8).

Ending the runner instance (`wsl.exe --terminate`), `wsl.exe --shutdown` and a restart empty
the output area. Release or clear an output before any of the steps below that do one of them.

**Once per computer**

1. Update the installed kit (`airlock update`, section 6), then end the runner instance once so
   that its new boot unit takes effect (this empties the output area).
2. Turn off WSL's swap. Open `.wslconfig` in your user folder, add the two lines below, save, and
   run `wsl.exe --shutdown`. This changes every WSL distribution you have, ends what runs in
   them and empties the output area. The kit never edits this file.

   ```ini
   [wsl2]
   swap=0
   ```

3. Encrypt your Windows drive too, if it is not: memory can be written to it.

**Once per vault**

4. Draw an ID:

   ```powershell
   [guid]::NewGuid().ToString("N")
   ```

5. Add the vault to your settings draft and apply it (section 1). `simulated = true` only for
   invented data; try everything first with such a disk. The marker file of the next step repeats
   the value, and the check for agent programs is off only if both say that the data are invented.

   ```toml
   [vault.rehearsal]
   file = 'D:\vaults\rehearsal.vhdx'
   id = "<the 32 digits>"
   folder = "data"
   simulated = true
   ```

6. Make the marker file in a folder of your choice:

   ```powershell
   uv run airlock vault marker rehearsal C:\Airlock
   ```

7. Prepare the disk with Windows' own tools. A new one: in Disk Management, *Action*,
   *Create VHD* (VHDX, dynamically expanding), initialise it (GPT), make one NTFS volume, turn on
   BitLocker with a password and keep the recovery key somewhere else. An existing encrypted disk
   file is opened as you usually do. Then:
   - leave **automatic unlocking off**;
   - copy `airlock-vault.txt` to the top of the disk, and the data into their folder;
   - restrict the top of the disk to your own account, Administrators and SYSTEM (*Properties*,
     *Security*, *Advanced*: remove every other entry, and apply to what is inside). Without
     this, other accounts of the computer can read an open vault;
   - eject the disk. Keep the file out of folders that a cloud service synchronises.

8. In a window **started as administrator**, look first, then install the helper. The dry run
   prints the SHA-256 of the script. What is installed runs as administrator, so use a checkout
   you trust. Repeat this after every change of a vault and every update of the kit.

   ```powershell
   uv run airlock vault setup
   ```

   ```powershell
   uv run airlock vault setup --apply
   ```

9. In your ordinary window, try it. Windows asks for administrator rights once, and the new
   window asks for the disk's password once. It must end with `vault rehearsal closed`. Type the
   password only into a window that your own `airlock` command has just opened.

   ```powershell
   uv run airlock vault try rehearsal
   ```

**If a command refuses with `instance_unreachable`**, WSL did not answer your ordinary window,
for instance because an administrator's window had started it. Close what uses WSL, run
`wsl.exe --shutdown` (this ends what runs in every distribution and empties the output area),
and try again from an ordinary
window.

**If a command says a vault is open or not closed**, run:

```powershell
uv run airlock vault close rehearsal
```

If that fails too: close every window that shows the drive, run
`wsl.exe --terminate airlock-runner-offline` (only if that does not help,
`wsl.exe --shutdown`; both empty the output area), then in an administrator's PowerShell
`Dismount-DiskImage -ImagePath <the disk file>`, and check that
`Get-DiskImage -ImagePath <the disk file>` shows `Attached` as `False`. Otherwise **Restart**
the computer. "Shut down" is not a restart where Windows' fast startup is on.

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
- **The pins file on Linux** (same job, before provisioning). An account without any
  privilege, made there, stands for an agent's account. Each case below is refused with its
  own code, after that account really wrote or replaced the file:
  - the account's own file at the right place, with valid content and mode 0644
    (`owner_is_not_root`);
  - root's file, writable by others (`others_can_write`);
  - root's file in a folder others may write (`folder_others_can_write`);
  - a link in the file's place (`not_a_regular_file`), and no file at all (`missing`).

  Then `airlock pins`. The dry run and a wrong confirmation create nothing. `--apply` creates
  root's file, `provision` trusts it, a second run keeps it, and another draft is refused. The
  account's attempts to append to the file, to create a file beside it and to remove it all
  fail. After provisioning, the self-test's `runner_pins_owner_only` passes with the runner
  user's refused attempt, and doctor reports the file as `wrong` once others may write it.
- **The pins file on Windows** (`windows-install`, before install; `.github/pins_ci.py`). The
  same, with a local account that is a member of Users only. The test logs it on and acts as
  it for single file operations. Refused:
  - no file, and a folder and file made the ordinary way at the right place;
  - a freshly created file that the account was given the right to modify, and then wrote
    (`others_can_write`);
  - a freshly created file in a folder the account was given full access to, after it
    replaced the file (`folder_others_can_write`);
  - a file that the account owns (`owner_is_not_administrators`).

  With the file as `airlock pins --apply` creates it (in CI's elevated session), `install`
  trusts it, and Windows refuses the account's append, its replacement and its creation of a
  file beside it. After install, doctor finds a changed copy in the runner instance
  (`runner_pins_are_installed`). The unit tests on the same machine create the file in a
  temporary folder and read its real owner and access list.
  **Not tested on a real machine:** `airlock pins --apply` from a window that is not elevated
  (CI has none; a unit test on a developer's machine showed `not_elevated` and nothing
  written), the elevation prompt itself, a machine joined to a domain, and a program-data
  folder that an administrator has changed.
- **Approve and the set-uid cleanup** (`.github/approve_ci.py`, in the Windows half's job,
  after the self-test has run containers in the cleaned runner instance): with the owner's
  commands on Windows, `approve` records nothing for `no`, an empty answer or `y`, and records
  the approval in the fixed ledger for a typed `yes`; `check` accepts the export only once a run
  is recorded; a start with another vault label and a second start on the used approval are refused and write nothing. A ledger, an output or a shape path of the caller's is refused. An ordinary
  account in the runner instance can neither read nor write the ledger or a kept shape.
  Counter-tests: with the folder opened to all, that account writes into it and replaces the
  ledger, and `approve`, `check` and `ledger-verify` refuse, each time by name. With only the
  ledger file opened to all, the three commands refuse too; that the account could then write it
  is not shown, because the closed folder still kept it out. After the cleanup only `newuidmap` and `newgidmap` are set-uid. With a
  set-uid copy of `id` put back, the ordinary account is root through it, and doctor finds it
  (`runner_no_route_to_root`).
- **The owner's settings** (the same script, and `.github/pins_ci.py` for this machine's copies): an
  ordinary account and the runner user can neither change nor replace the copy in the runner
  instance. Counter-test: once it is opened to all, the ordinary account does change it, and
  `approve`, `check` and `ledger-verify` refuse. `approve` refuses a project file that names the
  agent instance or holds an owner's key, and nothing appears in the agent instance or the ledger.
  An approval stops counting after a change of the project's file, and after one of the owner's
  settings made with `airlock settings --apply`.
- **Windows trial** (`wsl-trial`, GitHub's Windows machine, WSL 3.0.5, kernel 6.18): WSL 2
  works there. Observed: `--import` makes the instance's own folder but needs its parent (exit
  4294967295, `Wsl/ERROR_PATH_NOT_FOUND`). `--exec` passes every argument unchanged, while `--`
  hands them to a shell that changes them. A command named without a path is not found in
  `/usr/sbin` (`execvpe(useradd) failed`), hence the fixed search path. When the command after `--exec` cannot start,
  `wsl.exe` exits **1** (not 127), the same as a command that exits 1, so no check may read exit
  1 as success; the only one that does is `sudo -n true`, and only after a fixed probe has shown
  that `sudo` exists. With interop off in `wsl.conf` (automount off did apply), `binfmt_misc` is
  mounted and the `WSLInterop` handler is still **enabled**.
- **Windows half** (`windows-install`, same machine; about 20 minutes, started by hand only): exactly the owner's commands:
  `airlock install --apply` from a pinned Ubuntu 24.04 image (with the counter-test), the
  pinned test image pulled into the runner user's store by its manifest digest, `airlock
  doctor` and `airlock selftest --image <pin>` (agent part from Windows, runner part forwarded
  through the launcher). Every check must be `ok` except exactly `runner_no_shared_mounts` (the runner keeps WSL's
  shares), which must be found. The same doctor and self-test run again after a cold start of
  the WSL virtual machine (`wsl --shutdown`) with the agent instance started first and alone,
  and an information step records whether WSL mounts its shares again later, whether root in
  the agent instance can still reach the shared `/mnt/wsl` (PID 1's mount namespace, any
  process's view), and what `.wslconfig` `[wsl2] gpuSupport=false` does. Observed (WSL 3.0.5):
  the first command right after a start races the boot command (shares mounted, no rules); 2 s
  and 15 s later every share is gone and the rules are loaded, also after the runner instance
  starts; WSL does not mount them again while the instance runs (a later "mounted" was the
  instance stopping idle and starting again, the same race); root in the agent instance does
  not see `/mnt/wsl` any more (PID 1 shares its mount namespace, no process's `mountinfo` has
  it, `/proc/1/root/mnt/wsl` is empty); `gpuSupport=false` exists and removes
  `/usr/lib/wsl/drivers` and `/usr/lib/wsl/lib` for **every** instance (WSLg stays), so a global
  switch exists but the per-instance unmount is used instead. `wsl.exe` drops an empty
  argument.
  The start-up gap (`.github/gap_probe.py`, after `wsl --shutdown`): a dummy credentials file
  is planted in the agent's home; from the first moment one long-lived program and four
  threads of short programs run as the agent user with `wsl.exe --exec` for 25 s. Each short
  program reads the shares, then the home, then the marker. The boot script mounts the home a
  moment before it writes the marker, so a look without the marker may see the home, but it
  fails if a share was still mounted when it began. The long-lived program must never see the
  home. Observed (with an earlier order of reads, which counted any early sight of the home):
  303 looks, 10 before the marker, every one of them with WSL's shares still mounted and no
  home and no credentials; the long-lived program saw nothing in its 11 looks and was killed
  (`SIGKILL`) by the boot script; every look after the marker found the credentials and no
  share; the rules were loaded. Counter-test: a throwaway copy of the agent instance
  (`wsl --export`, `--import`) whose home lies directly at `/srv/airlock-agent`, as without
  the measure: its early looks saw the credentials (all 314 were without marker there, as its
  boot script stops at the missing mount, by design). Its evidence is therefore the credentials
  seen without the gate, not a marker: it shows that the gated run's empty looks come from the
  gate and not from a look that could not see the home at all. `airlock agent -- id -u` right after
  `wsl --shutdown` waited and gave `47000`, in `/srv/airlock-agent`; doctor afterwards: all
  `ok` but `runner_no_shared_mounts`, including `agent_home_gated`. Observed there: both share checks `wrong` for
  `/mnt/wsl`, WSLg and `/usr/lib/wsl`; the agent user wrote into `/mnt/wsl` (mode `1777`); the
  runner user's launch refused like the agent's; root's umask `0022`. Observed: the counter-test started `whoami.exe` as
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

- The launch probe could report a refusal although a Windows program can start if WSL kept
  interop live but ended the probe silently after its 10 s wait without `WSL_INTEROP`, as it
  would if `/init` had interop on but the session's flag were off, or if Windows took
  longer than 10 s. On a WSL newer than the confirmed one this is checked only by the live
  test, which is started by hand.

- The agent instance's closing of WSL's channels (section 4) holds only while no root undoes
  it: root in **any** WSL instance (the runner's, the owner's own distributions) can delete the
  rule table, which all instances share, and root in the agent instance could mount again. The
  agent user must have no way to root (`agent_no_route_to_root`; what it does not cover is in
  its row).
- **Abstract Unix sockets** are shared by all instances (they belong to the network namespace)
  and no measure inside WSL narrows them: no mount, no netfilter rule. The runner listens on
  none (`runner_no_listeners`); the self-test tries WSLg's X server's. A program of the owner's
  in another distribution that opens one is reachable from the agent instance.
- **One kernel** for all WSL 2 instances (and WSLg's system distribution): a kernel flaw
  reachable by the agent user reaches everything. The runner instance keeps WSL's shares
  (`/mnt/wsl`, WSLg, the GPU share) and its network.
- **Agent sessions on Windows are outside every wall.** Any program under the owner's
  Windows account can enter any WSL instance as root (`wsl.exe -d <name> -u root`). An agent
  running on Windows (a desktop or terminal client, a coding agent) is therefore outside all of
  the measures above. Such sessions must be closed while the vault is open. Planned with the
  vault (section 10): the kit refuses to open a vault while a listed agent program runs, as a
  reminder. Open question, to be tested later: how a desktop or terminal client on Windows drives
  an agent whose processes live in the hardened agent instance.
- **The start-up gap is not closed, only emptied.** For about 2 s after each start of the agent
  instance, a program started as the agent user with `wsl.exe --exec` (or a `wsl.exe -d`
  session) runs with WSL's shares mounted and no rules: it can use the open network and the
  shares. It finds nothing of the agent's to use them with (no home, no workspace, no
  credentials) and is stopped before the home is mounted. The agent itself is never running
  then (`airlock agent` starts it only after the marker), and only someone on the Windows side,
  who has all of this anyway, can start a program there. What such a program could leave behind
  outside the home (a file in `/tmp`, say) stays there and the agent could read it later.
- The agent user reaches the internet (outbound, any public address) and DNS. That is what was
  asked for its tools; it is also a way out for anything it can read, which is why the agent
  instance holds no data.
- The stronger option, set aside for now (not planned work): the agent room as its own Hyper-V
  virtual machine instead of a WSL instance. It removes these channels by construction: its own
  kernel, its own network, no folder shared with the runner instance or Windows. Measures inside
  WSL can only narrow them, and some (abstract sockets in the shared network namespace) cannot be
  closed there at all.
- The runner instance has network during install (`apt-get`) and between runs; only the run
  container has none. All WSL 2 instances share one virtual machine and kernel, and root in any
  instance can reach the others' disks: the agent user must have no way to root.
- The output area is a tmpfs: when WSL stops the runner instance (idle, `--terminate`, a
  reboot) its content is gone. See the pull request for what CI observed.
- `install` does not update your settings in the runner instance: with another file on Windows it
  refuses, and `doctor` shows `runner_owner_settings_are_installed` as `wrong`. `airlock settings`
  changes both.
- `runs_per_day` is shown and bound by an approval but not enforced: there is no `airlock run`, so
  nothing counts.
- **An approval proves that someone at the owner's account answered `yes`, not that it was the
  owner.** Nothing stops an agent running under the owner's Windows account from typing the
  `yes` itself, or from entering the runner instance as root and rewriting the ledger or the
  settings there. Only the
  agent instance is walled off from both. Do not run an agent on Windows itself while approvals
  matter. A separate signing identity for the approver is planned, not built
  ([formats.md](formats.md), section 9.1).
- Package versions installed by `apt-get` are not pinned; the image and the kit are. Both
  instances are upgraded once, at their creation; nothing upgrades them later (a later security
  fix needs a new instance or an upgrade by hand).
- The runner instance keeps two set-uid programs, `newuidmap` and `newgidmap`, because rootless
  Podman needs them: a flaw in one of them would be a way to root there. Installing or upgrading
  packages by hand can bring others back; `doctor` finds them (`runner_no_route_to_root`), and
  running install again removes them.
- Between the last hash check and `wsl.exe --import` the file could in principle be swapped by
  something else running as you.
