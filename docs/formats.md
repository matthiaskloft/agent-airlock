# Formats and interfaces

The files that cross the gate, and the Python interfaces that read them. This document is the
specification: code and tests follow it, and a difference between them is a bug in the code.

General rules for every reader in this document:

- **Fail closed.** Anything not described here is refused. A reader never repairs, trims or
  guesses.
- **Bytes first.** Files are read as bytes and checked before any decoding. Results name a
  position (line number, field) and a code from a fixed list; they never repeat a value from the
  file.
- **No model, no network.**
- **Regular files only, read within a limit** (module `agent_airlock.files`,
  `read_limited(path, limit)`, raising `ReadError` with one of `absent`, `unreadable`,
  `not_regular`, `too_large`). The command line reads the configuration, export, shape and ledger
  files only this way: the path is checked with `lstat` and must be a regular file, not a
  symbolic link; it is opened with `O_NOFOLLOW` and `O_NONBLOCK` where the platform has them, so
  that a pipe cannot block; the open handle is checked with `fstat` (a regular file, the same file
  as at `lstat`, size within the limit); and at most the limit plus one byte is read, so that a
  file that grows meanwhile is still refused.
- **Exit codes of `airlock`.** 0: passed. 1: refused, the input was read and does not pass.
  2: could not run (bad arguments, a configuration that is refused, a file that cannot be read or
  written). No content of a file a command reads ends a command in a traceback; every such case
  is 1 or 2 with a one-line message.

## 1 Settings: the owner's file and the project's

The settings lie in two files, because an agent may edit the project's. Nothing written there can
loosen a protection or send `approve` somewhere else.

| Who sets it | What | Where |
|---|---|---|
| The owner, one fixed value | the disclosure rules `count_mask_below`, `n_base`, `count_base`, `estimate_digits`; `runs_per_day`; `output_size`, `output_entries`; the approved image digests; the names of the instances and users; the names of the pins entries | `owner.toml` (section 1.2) |
| The owner sets a maximum, the project a value at or below it | `max_lines`, `memory`, `pids`, `cpus`, `time_limit`, `log_size` | `[maximum]` in `owner.toml`, the value in `airlock.toml` |
| The project | `name`, `entry`, `steps`, `code` | `airlock.toml` |

The disclosure rules are fixed values and not ranges: the same number exported under two rounding
bases narrows down the true value.

The **project's file**, `airlock.toml`:

```toml
[project]
name = "example"                      # [a-z0-9][a-z0-9_-]{0,39}; a label, shown, not bound

[export]
max_lines = 2000                      # data lines, 1 to 100000

[run]
entry = ["quarto", "render", "analysis.qmd"]   # command inside the container, non-empty
steps = ["read", "prepare", "analyse", "export"]  # fixed list for failure reports
code = ["analysis.qmd", "R"]          # files and folders of the repository a run sees (section 11)
memory = "2g"                         # [1-9][0-9]{0,5}[mg], 16m to 256g; no swap on top
pids = 128                            # 16 to 4096
cpus = "2"                            # 0.01 to 64, at most two decimals (a string)
time_limit = 1800                     # wall-clock seconds, 10 to 86400
log_size = "1m"                       # [1-9][0-9]{0,5}[kmg], 1k to 1m; bytes kept of stdout and of stderr each
```

Every key is required. Each of the six limits must also be at or below the owner's maximum. The
amounts are compared, not the texts (`"2048m"` is not above `"2g"`). A value above the maximum is
refused (`run.pids is above the owner's maximum`), never lowered silently. A key or table that is
the owner's is refused, also with the owner's own value, with a message that names every such key
and says that it belongs in `owner.toml`. It is never ignored.

`code` is a non-empty list of at most 100 paths, relative to the repository's top folder, with
`/` between the parts. Every part is a plain name (section 11.3). No entry is listed twice, and
none lies inside another, compared without regard to case. It has no default: a file without it
is refused (`missing key in [run]: code`), so that no run ever sees the whole repository because
nothing was said. An approval binds the list (section 9).

Both files are read with `tomllib`. Unknown keys and tables are refused. A file above
`MAX_CONFIG_BYTES` (64 KiB) is refused before it is parsed; a parse that fails in any way,
including deep nesting (`RecursionError`) and an integer literal too long to convert
(`ValueError`), is a `ConfigError`. A project's file that is refused ends the command with
`configuration: <reason>` and exit code 2. The owner's file ends it with
`refused: owner settings: <code>: <reason>` and exit code 1.

Only `shape`, `approve` and `check` read the project's file (`--config`, by default `airlock.toml`
in the current folder). `install`, `provision`, `doctor`, `selftest`, `agent` and `clear` use the
owner's file alone; the self-test's own container runs with every limit at its maximum.
`ledger-verify` needs the owner's file too: on Windows it names the instance the ledger is in.

`templates/owner.toml` and `templates/airlock.toml` are commented starting points with suggested
values; advice on choosing them is in `docs/disclosure-settings.md`. The ranges in this section and
in 1.2 are not policy; they only make sure that no protection can be switched off (module constants
`MIN_COUNT_MASK_BELOW`, `MIN_N_BASE`, `MIN_COUNT_BASE`, `MIN_ESTIMATE_DIGITS`,
`MAX_ESTIMATE_DIGITS`, `MIN_LINES`, `MAX_LINES`, `MAX_BASE` in `agent_airlock.config`).

Both files together give the **effective settings**: the dataclass `Config` below. The gate and the
runner apply them, and an approval binds them (section 9).

The settings are shown where a person approves. `settings_text(rules)` is the one line

```text
settings: count_mask_below=<v> count_base=<v> n_base=<v> estimate_digits=<v> max_lines=<v>
```

with the values as decimal integers, and `settings_hash(rules)` is the SHA-256, in lower-case hex,
of that line followed by one line feed. `airlock shape`, `airlock approve` and `airlock check` print
the settings line and then `settings <hash>`. `airlock approve` records the settings hash in the
ledger, and `airlock check` refuses an export whose run, or whose configuration at the time of the
check, has another one (section 9).

Interface, module `agent_airlock.config`:

```python
class ConfigError(Exception): ...

@dataclass(frozen=True)
class ExportRules:
    max_lines: int; estimate_digits: int; n_base: int; count_base: int; count_mask_below: int
    # no defaults: code cannot build rules without stating every value

@dataclass(frozen=True)
class RunSettings:
    entry: tuple[str, ...]; steps: tuple[str, ...]; code: tuple[str, ...]; memory: str
    pids: int; cpus: str; time_limit: int; output_size: str; output_entries: int
    log_size: str
    # no defaults: code cannot build settings without stating every limit

@dataclass(frozen=True)
class WindowsHost:
    agent_distribution: str; runner_distribution: str; agent_user: str; runner_user: str
    image: str | None = None                    # the name of a pins entry
    # defaults for code only: in the owner's file the four names are required

@dataclass(frozen=True)
class LinuxHost:
    user: str = "runner"

@dataclass(frozen=True)
class Maximum:
    max_lines: int; memory: str; pids: int; cpus: str; time_limit: int; log_size: str

@dataclass(frozen=True)
class OwnerSettings:
    count_mask_below: int; n_base: int; count_base: int; estimate_digits: int; runs_per_day: int
    output_size: str; output_entries: int; maximum: Maximum; image_digests: tuple[str, ...]
    windows: WindowsHost | None; linux: LinuxHost | None; kit: str | None  # None: no such table

@dataclass(frozen=True)
class Config:                                   # the effective settings
    name: str; export: ExportRules; runs_per_day: int; run: RunSettings
    image_digests: tuple[str, ...]; windows: WindowsHost | None   # None: no such table
    linux: LinuxHost | None = None; kit: str | None = None   # kit: the name of a pins entry
    def windows_host(self) -> WindowsHost: ...  # raises ConfigError without the table
    def linux_host(self) -> LinuxHost: ...

def parse_owner(text: str) -> OwnerSettings: ...                 # raises ConfigError
def parse_config(text: str, owner: OwnerSettings) -> Config: ... # the project's file; likewise
def load_config(path: Path, owner: OwnerSettings) -> Config: ...
def owner_config(owner: OwnerSettings) -> Config: ...  # without a project, limits at the maximum
def project_text(config: Config) -> str: ...    # its project part, written as an airlock.toml
def settings_text(rules: ExportRules) -> str: ...
def settings_hash(rules: ExportRules) -> str: ...
def size_bytes(text: str) -> int: ...           # "64m" -> 67108864; k, m, g are powers of 1024
def cpu_hundredths(text: object) -> int | None: ...  # "0.5" -> 50; None if not CPUS_PATTERN
def limit_problem(run: RunSettings) -> str | None: ...  # first [run] limit out of range
```

The ranges of `[run]` are module constants too (`MIN_MEMORY_BYTES`, `MAX_MEMORY_BYTES`,
`MIN_PIDS`, `MAX_PIDS`, `MIN_CPU_HUNDREDTHS`, `MAX_CPU_HUNDREDTHS`, `MIN_TIME_LIMIT`,
`MAX_TIME_LIMIT`, `MIN_OUTPUT_BYTES`, `MAX_OUTPUT_BYTES`, `MIN_LOG_BYTES`, `MAX_LOG_BYTES`, and
the patterns `MEMORY_PATTERN`, `CPUS_PATTERN`, `SIZE_PATTERN`). Like the export ranges they are not
policy. The upper bounds make sure that no limit is set so high that it is switched off in
effect: 256 GiB of memory, 4096 processes, 64 CPUs, one day, 1 GiB of output and 1 MiB of kept
messages per stream. The runner also refuses memory or CPUs above what the host has.
`limit_problem` is the one check used by both the configuration and the runner.

### 1.1 The owner's pins file

The distribution image the instances are made from and the wheel of the kit are pinned by
their SHA-256 in one file per host, outside every project, that only the administrator may
write. `install`, `provision`, `doctor` and `selftest` read pins nowhere else.

| Host | The file | May write |
|---|---|---|
| Windows | `pins.toml` in the folder `agent-airlock` of the machine's program-data folder (usually `C:\ProgramData\agent-airlock\pins.toml`). The folder is asked from Windows' known-folder table, not from an environment variable | Administrators and SYSTEM |
| Linux, and inside the runner instance of a Windows host | `/etc/agent-airlock/pins.toml` | root |

```toml
[image.invented-linux]                # any number of entries; the name: [a-z0-9][a-z0-9._-]{0,63}
url = "https://images.example.org/invented-linux.tar"   # https, lower-case host, no query
sha256 = "<64 lower-case hex>"
checksums = "https://images.example.org/SHA256SUMS"     # the vendor's own list of hashes

[kit."kit-0.1.0"]
wheel = "agent_airlock-0.1.0-py3-none-any.whl"          # agent_airlock-<version>-py3-none-any.whl
sha256 = "<64 lower-case hex>"
```

UTF-8, at most 64 KiB, at most 32 entries of each kind. Only the tables `image` and `kit`; in
every entry each key is required and no other is allowed. `url` and `checksums` match
`https://[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?(?::[1-9][0-9]{0,4})?/[A-Za-z0-9._~/+-]{1,1000}`,
`wheel` matches `agent_airlock-[0-9][0-9A-Za-z.+]{0,40}-py3-none-any[.]whl` (no path part).
`checksums` is never fetched: the dry run of `install` prints it beside the pinned hash, for
the owner to compare.

**The file is read only if no other account could have written it.** Its place alone proves
nothing, so the kit looks at who owns it and who may write it:

- Linux: the file is opened once, without following a link; it must be a regular file, root's,
  not writable by group or others (a POSIX access list that lets a named user write shows in
  the group bits and is refused with them). Every folder from `/` down to its own must be a
  folder (not a link), root's, and not writable by group or others. What is judged is the
  opened file, and its bytes are read through the same descriptor.
- Windows: the file is opened once (a link is opened itself, not followed) and its owner and
  access list are read from that handle, as are its bytes. The file and its folder must be
  owned by Administrators (`S-1-5-32-544`) or SYSTEM (`S-1-5-18`); an owner can always rewrite
  the access list, whatever it says now. Every allowing entry for any other account may hold
  only read, list and traverse rights; any other right (write, append, delete, change the
  access list or the owner, a generic write or all) refuses the file. A missing access list
  (everyone may do everything) and an entry of a kind other than allow or deny are refused.
  The program-data folder itself must be owned by SYSTEM, Administrators or TrustedInstaller
  and give no other account a right to delete or replace what is in it; that every user may
  create new things beside the pins folder there is how Windows makes it, and changes nothing
  in the pins folder.

A refusal is one fixed code (`missing`, `owner_is_not_root`, `others_can_write`,
`folder_others_can_write`, `owner_is_not_administrators`, ... : `pins.REASONS` has each with
its text). `install` and `provision` then print `refused: pins: <code>: <text> (<path>)` before
they read anything else of the host, and exit 1.

Not checked: that the pins are right (the owner compares them with the vendor's list); what an
administrator, root, or a program running as one of them wrote; on Windows, folders above the
program-data folder, and whether the account that runs an agent is an administrator (then
nothing here holds it back: run agents under an ordinary account, or inside the agent
instance, which reaches no Windows file at all).

**Creating it** is the owner's step before `install` or `provision`, as administrator:

```text
airlock pins --from <draft.toml>            a dry run: shows the place, the content, the hashes
airlock pins --from <draft.toml> --apply    creates it after the typed confirmation `pins.toml`
```

On Windows the folder and the file are created with their owner and access list in the same
call (owner Administrators; full access for Administrators and SYSTEM, read for Users; nothing
inherited): there is no moment at which either is open to another account. From a window that
is not elevated Windows refuses, and nothing is written. On Linux the command runs
`install -d -m 0700 -o root -g root /etc/agent-airlock` (if the folder is missing), `chown
root:root` and `chmod 0700` on the folder, `dd of=/etc/agent-airlock/pins.toml conv=excl`,
`chown root:root` and `chmod 0644` on the file, and last `chmod 0755` on the folder, as root or
through `sudo -n`. The folder is closed to every other account while the file is written, so
that none can open the file before its owner and mode are set. If a step fails in between, the
folder stays closed and the pins are refused as unreadable. The command never
overwrites or repairs: a file with exactly the draft's bytes is kept, any other is refused.
To change a pin, the administrator edits or replaces the file by hand. On a Windows host the
Windows half installs a copy of the file inside the runner instance, where the kit's doctor and
self-test read it under the Linux rules.

**Reported** by `doctor` as `pins_owner_only` (`ok`, `missing`, or `wrong` with a `note` line
giving the code) and, on Windows, `runner_pins_are_installed` (the copy in the runner instance
is byte for byte this machine's file). The self-test reports `pins_owner_only` on Windows
(owner and access list are read; no write is attempted, because the owner's window may be
elevated) and `runner_pins_owner_only` on the runner host, where the calling user also tries
to open the file for writing and must be refused.

**Migration** from a configuration that pinned in `airlock.toml` (then go on with section 1.3):

1. Move the values into a draft of the pins file: `[hosts.windows.image]` `name`, `url` and
   `sha256` become `[image.<name>]` with `url`, `sha256` and a new `checksums`;
   `[hosts.kit]` `wheel` and `sha256` become `[kit.<a name you choose>]`.
2. In `owner.toml` (section 1.2) replace the two tables by `image = "<name>"` inside `[hosts.windows]` and
   `kit = "<name>"` inside `[hosts]`.
3. Run `airlock pins --from <draft> --apply` as administrator, then `install` or `provision`.

An installation made before the pins moved holds the old configuration and an older kit, and
neither is changed in place: remove it (the install guides, Removal) and install again. Keep
the ledger folder if it holds entries you need.

Interface, module `agent_airlock.pins`:

```python
class PinsError(Exception): ...                # the message is a fixed code

@dataclass(frozen=True)
class ImagePin:
    name: str; url: str; sha256: str; checksums: str

@dataclass(frozen=True)
class KitPin:
    name: str; wheel: str; sha256: str

@dataclass(frozen=True)
class Pins:
    images: tuple[ImagePin, ...] = (); kits: tuple[KitPin, ...] = ()
    def image(self, name: str | None) -> ImagePin | None: ...
    def kit(self, name: str | None) -> KitPin | None: ...

def parse_pins(data: bytes) -> Pins: ...       # raises PinsError
def trusted_path(name: str = FILE_NAME) -> str: ...   # where this host's file lies
def read_trusted(name: str = FILE_NAME) -> bytes: ... # only if trusted; raises PinsError
def posix_problem(folders, file, *, owner=0) -> str | None: ...       # the Linux judgement
def windows_problem(security: Security, role: str) -> str | None: ... # the Windows judgement
```

### 1.2 The owner's settings file

`owner.toml` lies beside `pins.toml`: in the folder `agent-airlock` of the machine's program-data
folder on Windows, in `/etc/agent-airlock` on Linux and inside the runner instance. The same rules
hold: **it is read only if no other account could have written it** (section 1.1: owner, mode or
access list, every folder above, no link), and a refusal is one of the same codes. It is a file of
its own because the two live differently: the kit never overwrites the pins, while these settings
are meant to be changed on an installed host.

```toml
[export]
count_mask_below = 10                 # counts from 1 to this minus 1 must be masked, 2 to 1000000
n_base = 10                           # n must be a multiple of this, 1 to 1000000
count_base = 1                        # exact counts must be a multiple of this, 1 to 1000000
estimate_digits = 4                   # significant digits, 1 to 8

[limits]
runs_per_day = 0                      # 0 = no limit; shown and bound, not enforced yet

[run]
output_size = "16m"                   # [1-9][0-9]{0,5}[kmg], 1k to 1g; most bytes written to /out
output_entries = 4096                 # 16 to 100000; most files and folders in /out

[maximum]                             # the most a project may set; the ranges of section 1
max_lines = 2000
memory = "2g"
pids = 128
cpus = "2"
time_limit = 1800
log_size = "1m"

[image]
digests = ["sha256:<64 hex>"]         # approved images; may be empty, then no run passes

[hosts]
kit = "kit-0.1.0"                     # optional; names a [kit.<name>] entry of the pins file;
                                      # install and provision refuse without it

[hosts.windows]
agent_distribution = "airlock-agents-nodata"
runner_distribution = "airlock-runner-offline"
agent_user = "agent"
runner_user = "runner"
image = "invented-linux"              # optional; names an [image.<name>] entry of the pins file;
                                      # `install` refuses to create without it

[hosts.linux]                         # the runner user of `airlock provision`
user = "runner"
```

Every table and every key is required, except the two names of pins entries and one host table:
the file needs `[hosts.windows]` on a Windows host (its runner instance reads a copy of the same
file) and `[hosts.linux]` on a plain Linux machine. The other may be left out; if it is there it is
validated like the rest. **Nothing has a built-in replacement:** without a file that is there, trusted and valid, every command but `pins`
and `settings` refuses. `count_mask_below` must be a multiple of `count_base` and of `n_base`, so
that a count at or above it cannot round to a number below it. The two distribution names must
differ also when case is ignored (WSL ignores it), and no user may be `root`. `kit` and `image` are
names matching `[a-z0-9][a-z0-9._-]{0,63}`; a table `[hosts.kit]` or `[hosts.windows.image]` (the
form before the pins moved) is refused. So is a table not listed here. Settings of the review layer,
once built, belong in this file as further tables of the owner's.

**On Windows there are two copies**, this machine's and the one install puts into the runner
instance. The launcher takes the names of the instance and the user from this machine's file and
from nowhere else. The gate inside applies the copy there. `doctor` compares them byte for byte
(`runner_owner_settings_are_installed`), and the launcher prints a `note` when they differ.

**Reported** by `doctor` as `owner_settings_owner_only`, and by the self-test as
`owner_settings_owner_only` (Windows) and `runner_owner_settings_owner_only` (the runner host),
like the pins file (section 1.1). `doctor` also asks the ledger whether a change was begun and not
finished (`owner_settings_change_finished`, section 1.4).

Interface, module `agent_airlock.owner`: `state() -> OwnerState` (`status` is `ok`, `missing` or
`wrong`; it holds settings only with `ok`), `parse(data)`, `values(settings)`, `changed(old, new)`
and `tied(name)`.

### 1.3 Coming from one single `airlock.toml`

An `airlock.toml` from before the split holds the owner's keys too. It is refused, and the message
names them. Then:

1. Copy `templates/owner.toml` to a draft. Move into it, from the old file: `[export]` without
   `max_lines`, `[limits]`, `output_size` and `output_entries` of `[run]`, `[image]` and all
   `[hosts...]` tables. Only the table of your platform is needed.
2. In the draft's `[maximum]`, set the most any project may ask for; the old values are a start.
3. Delete what you moved from `airlock.toml`. What stays: `[project]`, `max_lines` in `[export]`,
   and `entry`, `steps`, `memory`, `pids`, `cpus`, `time_limit`, `log_size` in `[run]`.
4. Run `airlock settings --from <draft> --by <name>`, then the same with `--apply`, as
   administrator.
5. An installation made by an earlier version is not changed in place: remove it (the install
   guides, Removal) and install again. Keep the ledger file if it holds entries you need; it is
   read unchanged (section 6).

### 1.4 Changing the owner's settings: `airlock settings`

```text
airlock settings --from <draft.toml> --by <name>            a dry run: old and new values
airlock settings --from <draft.toml> --by <name> --apply    after the typed confirmation `owner.toml`
```

Run by the owner, on Windows from a window started as administrator. The draft is the whole new
file. The first use creates the file, before `install` or `provision`; until there is an
installation there is no ledger, and nothing is recorded. On an installed host the command changes the settings in this order:

1. It reads both copies. It refuses if either is not trusted or not valid, if it cannot tell
   whether there is an installation, or if a value changes that **the installation was made
   from**: the instance names and users, `output_size`, `output_entries`, and the names of the pins
   entries (`hosts.kit`, `hosts.windows.image`). Those need a new installation.
2. It shows every value that changes, old and new. Only `owner.toml`, typed, goes on.
3. It verifies the ledger. On Windows it writes the new file beside the old one, where a window
   that is not elevated fails. A Windows file that is missing while the runner host has one is
   written the same way, so it appears only in step 5.
4. It records in the ledger that the change is **`begun`** (purpose `settings`, section 6). This is
   refused unless the file in force there is the one that was shown.
5. It replaces the runner host's copy in one step (a rename), then the Windows file in one step.
   The new file has its owner and mode or access list, and is on disk, before it takes the place.
6. It records that the change is **`done`**. The runner host looks at the file in force there; the
   caller does not say how the change ended. Its folder is written to disk first.

**If it stops**, each file is one whole file, the old or the new, and the gate uses the runner
host's:

| Stopped after | In force at the gate | Windows file | Ledger | `doctor` |
|---|---|---|---|---|
| step 4 | old | old | `begun` | `owner_settings_change_finished` is `wrong` |
| the runner host's copy | new | old | `begun` | the same, and `runner_owner_settings_are_installed` is `wrong` |
| the Windows file | new | new | `begun` | `owner_settings_change_finished` is `wrong` |

`begun` alone never says that a change took effect. Running the same command again finishes it and
adds `done`, not a second `begun`. To give the change up after step 4, run the command with the
settings now in force: the ledger then says `dropped`. A different change may also follow at once: the
open one is closed first, `done` or `dropped` by the file in force, and then the new one is begun.
Only if someone has put a third file there by hand does the open entry stay `begun`: the kit cannot
say how that change ended. A file with exactly the draft's bytes on both
sides is kept, and only an open entry is closed, without a question.

An approval binds values, not the moment. After a change of a bound value `check` refuses with
`<part>_differs`. If the owner sets the old value again, the approval holds again. A change of a
maximum alone ends no approval, but a project's file above the new maximum is refused.

What the entry shows is that someone who could act as the runner user recorded it, not who did
(section 9.1). A change made by hand, as administrator, is not recorded, and the ledger does not
notice it.

## 2 Export: `export.tsv`

The only result file that can leave. One value per line. The gate checks the form of values, not
their disclosure risk; every value in an approved cell is chosen by the code that wrote the file.

Bytes:

- Only the bytes `0x20` to `0x7E`, tab (`0x09`) and line feed (`0x0A`). No carriage return, no
  byte order mark.
- Every line ends with a line feed, including the last. No empty lines.
- At most 300 bytes per line, line feed not counted. At most `max_lines` data lines; at least one.
- At most `(max_lines + 1) * 301` bytes in all. A larger file is refused with `too_large` (line 0)
  before it is split into lines; the command line checks the size with `stat` and never loads a
  larger file.

Lines:

- The first line is exactly `table<TAB>row<TAB>column<TAB>kind<TAB>value`.
- Every other line has exactly five fields separated by single tabs.
- `table`, `row`, `column`: `[A-Za-z0-9][A-Za-z0-9_.-]{0,63}`.
- `kind`: one of `count`, `n`, `estimate`, `label`. There is no kind for run times; they are
  reported as `estimate`.
- The triple (`table`, `row`, `column`) is unique in the file.

Values. Each kind allows exactly one spelling per value, so that the choice of spelling cannot
carry information:

| Kind | Allowed |
|---|---|
| `count` | the word `masked`; or `0`; or `[1-9][0-9]{0,8}` with a value of at least `count_mask_below` that is a multiple of `count_base` (`count_base` 1: exact counts). Counts from 1 to `count_mask_below - 1` have no number spelling: they are written as `masked`, never rounded up into a number |
| `n` | the same rule as `count`, with `n_base` in place of `count_base`: the word `masked`; or `0`; or `[1-9][0-9]{0,8}` with a value of at least `count_mask_below` that is a multiple of `n_base`. A sample size from 1 to `count_mask_below - 1` is written as `masked` |
| `estimate` | `NA`, or scientific notation with exactly `estimate_digits` significant digits: an optional `-`, one digit `1` to `9`, a `.` and `estimate_digits - 1` digits (the `.` is left out when `estimate_digits` is 1), `e`, a sign `+` or `-`, and exactly two digits. Zero is written with the digit `0`, zeros after the point, `e+00` and no minus sign. `e-00` is not allowed. Examples for 4 digits: `1.234e-02`, `-9.870e+01`, `0.000e+00` |
| `label` | `[A-Za-z0-9][A-Za-z0-9_. :-]{0,63}`, no space at the end, no two spaces in a row |

Projects that write the export from R use `writers/r/airlock_export.R`. `formatC` alone is not
enough: it writes `-0.000e+00` for a negative zero and three exponent digits for very small numbers.
`airlock_count(x, mask_below, base)` writes `masked` for 1 to `mask_below - 1`, `0` for 0, and
for `mask_below` and above the nearest multiple of `base`, halves rounded up.

Interface, module `agent_airlock.export`:

```python
KINDS = ("count", "n", "estimate", "label")

@dataclass(frozen=True)
class Cell:
    line: int            # 1-based line number in the file (header is line 1)
    table: str; row: str; column: str; kind: str; value: str

@dataclass(frozen=True)
class Finding:
    line: int            # 0 for findings about the whole file
    code: str            # one of FINDING_CODES
    field: str           # "", "table", "row", "column", "kind" or "value"

FINDING_CODES = (
    "bad_byte", "no_final_newline", "empty_line", "line_too_long", "bad_header",
    "too_many_lines", "no_data", "field_count", "bad_name", "bad_kind", "duplicate_cell",
    "bad_value", "too_large",
    # used by shape.compare:
    "shape_length", "shape_cell", "shape_label",
)

def parse_export(data: bytes, rules: ExportRules) -> tuple[tuple[Cell, ...], tuple[Finding, ...]]: ...
```

`parse_export` returns every finding it can make, in line order; a file that is too large or has
too many lines gets only that one finding and is not read further. If there is any finding, the
tuple of cells is empty: a file is accepted whole or not at all. `bad_value` covers every value
that its kind does not allow, including a count that `count_allowed` refuses.

## 3 Shape

The shape of an export is what a person approves on stand-in data: which cells exist, in which
order, of which kind, and the text of every label.

- Shape file: the same format as `export.tsv`, with an empty `value` field for every kind except
  `label`. Its bytes are canonical: `shape_bytes` always produces the same bytes for the same shape.
- The shape's identity is the SHA-256 of those bytes, in lower-case hex.

Interface, module `agent_airlock.shape`:

```python
def shape_bytes(cells: Sequence[Cell]) -> bytes: ...
def shape_hash(cells: Sequence[Cell]) -> str: ...
def parse_shape(data: bytes) -> tuple[tuple[Cell, ...], tuple[Finding, ...]]: ...
def compare(export: Sequence[Cell], approved: Sequence[Cell]) -> tuple[Finding, ...]: ...
```

`compare` reports `shape_length` (line 0) if the numbers of cells differ, and for each position
that differs `shape_cell` (table, row, column or kind differ; `field` names the first that does)
or `shape_label` (a label's text differs). An empty result means the export has the approved shape.
`parse_shape` applies the byte and line rules of section 2 with `MAX_SHAPE_LINES` (100000) as
`max_lines`, so its size limit is `MAX_SHAPE_BYTES = (MAX_SHAPE_LINES + 1) * 301`; a non-empty
value on a non-label line is `bad_value`.

`airlock shape` ends with the binding hash (section 9), which covers the shape hash.
`airlock approve <shape file> --binding-hash <64 lower-case hex> ...` refuses, before it writes,
if the binding hash of the shape file and the configuration differs from the given one: the
person types the hash that `airlock shape` showed, so a shape file or a configuration swapped in
between is refused. Which export passes is decided by the approval in the ledger (section 9), not
by a hash on the command line.

Rendering for people, module `agent_airlock.render`:

```python
def render_text(cells: Sequence[Cell]) -> str: ...
```

One block per table, in file order: the table name, then its rows and columns as an aligned text
table in order of first appearance. Every cell is shown with its kind, a colon and its value, so
that the person who approves sees which protection applies (masking applies to `count` only):
`count:20`, `count:masked`, `n:20`, `estimate:20000`, `estimate:NA`, `label:"text"`. Estimates
are shown in plain decimal notation. A cell of a shape that has no value (every kind but `label`)
is shown as its kind alone: `count`, `n`, `estimate`. Grid positions without a cell are empty. A
table with more than four grid positions per cell is shown as a list instead, one line per cell
with row, column and the cell as above, so that a sparse table cannot grow into a huge grid.
Labels are shown in double quotes (`label:"NA"`, `label:"1.000"`, `label:"Group A"`), so that a
label cannot be taken for a number, for a missing estimate or for two cells. The output contains
only printable ASCII and line feeds.

`airlock shape` and `airlock check` print at most `MAX_FINDINGS_SHOWN` (20) findings, one line
each (`refused: line <n>: <code> (<field>)`), and then, if there are more, one line
`and <N> more`, so that the size of a refusal does not depend on the file. `airlock shape --out`
that cannot write its file ends with exit code 2 and one line. `airlock shape --keep` writes the
shape under its hash into the fixed folder instead (section 9.1).

## 4 Number rules

Module `agent_airlock.rules`:

```python
def count_allowed(value: str, mask_below: int, base: int) -> bool: ...
def n_allowed(value: str, mask_below: int, base: int) -> bool: ...
def estimate_allowed(value: str, digits: int) -> bool: ...
def label_allowed(value: str) -> bool: ...
def estimate_to_plain(value: str) -> str: ...     # for rendering; value already allowed
```

Each takes the raw field as a string and answers whether it is allowed. They never raise on
any input string. Zero passes as a number by the maintainer's decision: an empty group can be told
from a small one.

## 5 Request

Written by the agent, therefore untrusted. A JSON file of at most 1024 bytes holding one object
with exactly two keys, in canonical bytes: exactly

```json
{"commit":"<40 lower-case hex digits>","run":"<[a-z0-9][a-z0-9_-]{0,39}>"}
```

followed by exactly one line feed. No other whitespace, this key order, no escapes; any other
spelling of a valid request is refused with `not_canonical`. Duplicate keys, other keys, other
types, other JSON values or bytes outside ASCII are refused.
Nothing in a request is ever executed or used as part of a path without this check.

Module `agent_airlock.request`:

```python
class RequestError(Exception): ...        # its message is a code from a fixed list, never file content

@dataclass(frozen=True)
class Request:
    commit: str; run: str

def parse_request(data: bytes) -> Request: ...
```

## 6 Ledger

One line per file that crosses, in either direction, per approval, and per start and end of a
run, and per preview. A text file of JSON lines.

Each line is one JSON object, serialised canonically: keys sorted, separators `,` and `:`, ASCII
only, one line feed at the end. Fields, all required:

| Field | Content |
|---|---|
| `seq` | running number, from 1 |
| `time` | UTC, `YYYY-MM-DDTHH:MM:SSZ`; not earlier than the previous line's (`time_order`); equal is allowed |
| `direction` | `in`, `out` or `internal` |
| `purpose` | `code`, `request`, `shape`, `image`, `export`, `masked_log`, `form`, `selftest`, `approval`, `run_started`, `run`, `run_end`, `preview`, `settings`; an entry with purpose `export` and decision `approved` must have a file and its hash (`export_without_hash`) |
| `file` | file name without folder, `[A-Za-z0-9][A-Za-z0-9_.-]{0,127}`, or `""` |
| `size` | bytes, 0 to 2^53 |
| `sha256` | 64 lower-case hex digits, or `""` when there is no file |
| `commit` | 40 lower-case hex digits, or `""` |
| `image` | `sha256:<64 hex>`, or `""` |
| `decision` | `approved` or `refused` |
| `by` | `[a-z0-9][a-z0-9_-]{0,39}` |
| `prev` | SHA-256 (hex) of the bytes of the previous line including its line feed; 64 zeros in the first line |

Entries of approvals, runs and previews have more fields, and only they have them (any other set of keys is
`bad_keys`):

| Field | On | Content |
|---|---|---|
| `shape` | `approval`, `run_started`, `run`, `preview` | SHA-256 of the shape (section 9), 64 lower-case hex digits |
| `settings` | `approval`, `run_started`, `run`, `preview` | SHA-256 of the settings line (section 1) |
| `images` | `approval`, `run_started`, `run`, `preview` | SHA-256 of the image list (section 9) |
| `run` | `approval`, `run_started`, `run`, `preview` | SHA-256 of the run settings, all of `[run]` (section 9) |
| `limits` | `approval`, `run_started`, `run`, `preview` | SHA-256 of `[limits]` (section 9) |
| `vault` | `approval`, `run_started`, `run` | the label of the one vault the approval is for, `[a-z][a-z0-9-]{0,31}` (`bad_vault`) |
| `approval` | `run_started`, `run` | the `seq` of the approval claimed, an integer below the line's own `seq` |
| `standin` | `preview` | SHA-256 of the stand-in data stream (section 12.2), 64 lower-case hex digits (`bad_standin`) |
| `start` | `run`, `run_end` | the `seq` of the `run_started` entry the line ends, an integer below the line's own `seq` (`bad_start`) |
| `outcome` | `run_end` | why the run produced no record of an export, one of the list below (`bad_outcome`) |

A `preview` entry is written by `airlock preview` (section 12) after a run on stand-in data whose
export passed the gate. It names the commit, the one image that ran and the decision `approved`;
no file (`file` and `sha256` `""`, `size` 0), direction `internal`. No vault is involved.

A run is two lines. `run_started` is written, and synced to disk, before the container starts.
`run` (there is an export) or `run_end` (there is none) ends it. A start that no later line ends
is an **open run**. There is at most one, because no start is accepted while one is open.

The values of `outcome`. No text from the container, from a file or from an error message is ever
written:

| `outcome` | The run |
|---|---|
| `failed` | ended with a non-zero exit code |
| `timed_out` | exceeded its time limit |
| `output_refused` | left an output folder that did not pass the checks of section 7 |
| `could_not_run` | did not start or could not be cleaned up (any `RunnerError`) |
| `export_missing` | finished without an export |
| `export_refused` | wrote an export that does not pass the rules |
| `interrupted` | was stopped by the person, or the kit failed in between |
| `closed_by_person` | was found open and closed by a person, who does not say what happened |

A `run_started` or `run_end` entry names no file (`file` and `sha256` `""`, `size` 0), and its
direction is `internal`. A `run_started` has the commit and image of the run and the decision
`approved`: a refused start is not written. A `run_end` has no commit and no image and the decision
`refused`: nothing is released.

An entry with purpose `settings` records a change of the owner's settings (section 1.4). It has two
more fields, and only it has them: `previous`, the SHA-256 of the file replaced (`bad_previous`), and
`state`: `begun`, `done` or `dropped` (`bad_state`). `begun` is written before anything changes and
does not say that the change took effect. `done` and `dropped` must have the hashes and the size of
the last `settings` entry, which must be `begun` (`no_open_change`).
`file` is `owner.toml`, `size` and `sha256` are the new file's, the direction is `internal`, the
decision `approved`, and `commit` and `image` are empty. A ledger from before this purpose existed
is read unchanged and its lines are never rewritten; a kit from before it refuses a ledger that
holds such an entry.

Rules for the entries of approvals and runs, each with its code (`line <n>: <code>` from
`verify`, `<code>` from `append`):

| Code | When |
|---|---|
| `bad_binding` | one of `shape`, `settings`, `images`, `run`, `limits` is not 64 lower-case hex digits |
| `bad_direction` | the direction is not `internal` |
| `binding_without_commit` | `commit` is empty (`run_end` excepted, which must have none: `bad_commit`) |
| `bad_file`, `bad_image` | an approval, a start or an end names a file or a size other than 0; an approval or an end has an image |
| `run_without_export` | a run has no file: it names the bytes of the export it produced |
| `run_without_image` | a start or a run has no image: it names the one image that runs |
| `bad_decision` | a start is not `approved`, or an end is not `refused` |
| `bad_approval` | `approval` is not an integer from 0 to `seq - 1` (from 1 for a start) |
| `bad_approval_ref` | `approval` names a line that is not an approval |
| `duplicate_approval` | an approved approval has the same commit, hashes and vault label as an earlier approval that nothing has used yet, as after a retry of a write that had in fact reached the file |
| `run_open` | a start while another run is open |
| `approval_without_vault` | a start claims an approval that has no vault label (an entry written before labels existed) |
| one of `approval_refused`, `vault_differs`, `commit_differs`, `settings_differs`, `images_differs`, `run_differs`, `limits_differs`, `shape_differs`, `approval_used` | a start does not follow from the approval it claims (section 9, `bind_code`); the first that applies, in this order |
| `no_preview`, `image_not_previewed` | refused on writing only, not by `verify`: an approval without a preview, or a start on an image with none (below) |
| `no_open_run` | a `run` or `run_end` names another line than the open run |
| `start_differs` | a `run` differs from its start in the commit, image, approval, vault label, or the hash of the settings, image list, run settings or limits |
| `shape_differs` | a `run` is `approved`, but the shape of its export is not the approved one of its start |
| `run_decision` | a `run` is `refused`, but its shape is that of its start |

A start **uses up** its approval, whatever follows: a run that fails, times out, crashes or is
closed has used it. A refused start writes nothing and uses nothing up. The decision of a `run`
is not chosen by its writer: it is `approved` exactly when the export has the approved shape.

**An approval needs a preview.** `append` refuses an approval (`no_preview`) unless an earlier
`preview` line has the same commit, `shape`, `settings`, `images`, `run` and `limits`. This rule
is one of writing only: `verify` does not apply it, so approvals written before previews existed
still verify, can still start a run and keep their meaning. A ledger is never rewritten.

**A start needs a preview on its image.** If an approval had a preview when it was written,
`append` refuses a start under it (`image_not_previewed`) unless some `preview` line has the same
commit, `shape`, `settings`, `images`, `run` and `limits` and names the image of the start: with
two approved images, the one that runs is one that ran this commit. A preview written after the
approval counts. An approval from before previews is not held to this. This too is a rule of
writing only.

**Ledgers from before these fields.** They have approvals without `vault` and may have `run` lines
without `vault` and `start`. Both are read unchanged, under the rules they were written under: such
a run is `approved` exactly when it follows from the approval it claims, else `no_approval` (claims
none), the codes of `bind_code`, or `run_decision`; only an approved one uses an approval. `append`
writes neither form any more. An approval without a label cannot start a run
(`approval_without_vault`), and `check` passes no export of a run without a start.

**An older kit on a newer ledger** refuses the whole ledger at the first line with a new field or
purpose (`line <n>: bad_keys`), so it neither reads nor writes it: every command that uses the
ledger stops until the kit is updated.

Module `agent_airlock.ledger`:

```python
class LedgerError(Exception): ...

@dataclass(frozen=True)
class Entry: ...                       # the fields above
def open_run(entries: Sequence[Entry]) -> Entry | None: ...  # the start that no line has ended

def append(path: Path, *, direction: str, purpose: str, file: str, size: int, sha256: str,
           commit: str, image: str, decision: str, by: str, now: datetime | None = None,
           shape: str | None = None, settings: str | None = None, images: str | None = None,
           run: str | None = None, limits: str | None = None,
           approval: int | None = None, previous: str | None = None,
           state: str | None = None, vault: str | None = None, start: int | None = None,
           outcome: str | None = None, standin: str | None = None) -> Entry: ...
    # each of the arguments that default to None is given exactly for the purposes above;
    # previous, state: `settings` only
def open_change(entries: Sequence[Entry]) -> Entry | None: ...  # begun, not done or dropped
def verify(path: Path) -> tuple[Entry, ...]: ...     # raises LedgerError naming the first bad line
def verify_with_head(path: Path) -> tuple[tuple[Entry, ...], str]: ...  # both from one read
def bind_code(run: Entry, approval: Entry, used: Set[int]) -> str | None: ...  # section 9
def head(path: Path) -> str: ...                     # SHA-256 of the last line; 64 zeros if empty or absent
def file_sha256(path: Path) -> tuple[int, str]: ...  # size and hash of a file
```

`append` verifies the whole ledger first and refuses to write to one that does not verify. It
validates every field and raises only `LedgerError`, whatever the argument values or types; it
refuses a time earlier than the last line's, and an entry that would take the file above
`MAX_LEDGER_BYTES` (`would_exceed_limit`, nothing written), and applies the rules between lines
(time order, and the rules for approvals and runs above) as `verify` does.

One writer at a time: `append` holds an exclusive lock from before it reads the ledger until the
line is synced, so what the rules were checked against is what the line is added to. The lock is on
a file of its own beside the ledger, `<ledger name>.lock` (`flock`; on Windows a locked byte),
which is created if missing and never removed. It must be a regular file and not a link: that is
checked before it is opened and again on the open file, which must be the one checked, and it is
opened without blocking. On Linux the opening itself follows no link either (`O_NOFOLLOW`).
Windows has no such flag: there a link put in place between the check and the opening, where no
file was before, is followed (not tested). If another writer
holds it for `LOCK_SECONDS` (10) the append is refused (`locked`); if it cannot be opened or locked
at all, `lock_unavailable`. Nothing is written in either case. The system drops the lock when a
process ends, also when it is killed. Readers take no lock: one that reads in the middle of a
write can see an incomplete last line and refuses it, and works when tried again. The lock is
advisory: it does not stop a program that writes the file without asking for it.

Writing a line: `append` opens the file for appending (no symbolic link followed) and writes the
whole line with one call. If only part of it reaches the file it raises `torn_write`; if the line
was written but `fsync` fails it raises `written_not_synced`: the entry is then most likely in the
file and counts, and a retry of the same approval is refused (`duplicate_approval`), so run
`airlock ledger-verify` first. A last line without its line feed, as an interrupted write leaves,
makes `verify` refuse with `line <n>: torn_last_line`; every later command refuses the ledger until
a person looks at that line and removes it. Not handled yet: a crash that loses the folder entry
of a ledger created just before. A missing file is an empty ledger. The ledger is read
as described under "Regular files only", with a limit of `MAX_LEDGER_BYTES` (64 MiB); the read
codes are `LedgerError` messages, and `airlock ledger-verify` reports them with exit code 2.

What `verify` establishes: it detects a changed, removed, inserted or reordered line only as long
as the lines after it were not recomputed. Whoever can write the file can rewrite the whole chain
from the changed line on, or cut lines off the end, and the result verifies. Such a change is
detectable only against a head stored where the writer cannot reach it; this version does not yet
store one (`head` gives the value to store). For the approval binding this means: cutting off a
start entry frees the approval it used, and an appended approval verifies whoever wrote it
(section 9).

## 7 Runner command and run

**Where the kit runs (by design).** The kit runs *inside* the runner instance (on Windows: inside
the runner's WSL distribution), not on Windows driving podman through `wsl.exe`. The checks of the
host and of the output folder (`podman info`, `os.lstat`, `os.statvfs`, the clean-up) act on the
machine the kit runs on, and `RunPaths` are paths on that machine.

Module `agent_airlock.runner`. `podman_argv` is pure: it builds the container command and starts
nothing. `run_container` checks that every limit of that command holds on this host, refuses to
start otherwise, then starts and supervises the run.

```python
class RunnerError(Exception): ...

@dataclass(frozen=True)
class RunPaths:
    code: str; data: str; out: str     # absolute POSIX paths on the runner host

@dataclass(frozen=True)
class RunResult:
    outcome: str                       # one of OUTCOMES
    exit_code: int | None              # podman's; None when the kit killed podman
    stdout: bytes; stderr: bytes       # each at most log_size bytes
    stdout_truncated: bool; stderr_truncated: bool
    backstop: bool                     # the kit, not podman, ended the run
    name: str                          # the container name
    # every field but backstop and name is chosen by the code in the container: never to the agent

OUTCOMES = ("finished", "failed", "timed_out", "output_refused")

def podman_argv(config: Config, paths: RunPaths, image_digest: str, name: str) -> list[str]: ...
def run_container(config: Config, paths: RunPaths, image_digest: str,
                  *, podman: Sequence[str] = ("podman",)) -> RunResult: ...
def check_podman(podman: Sequence[str], run: RunSettings) -> None: ...
def check_no_run(podman: Sequence[str]) -> None: ...
def run_lock() -> ContextManager[None]: ...         # one run at a time, across processes
def check_output_area(out: Path, limit: int, entries: int) -> int: ...   # the folder's mode
def supervise(argv: Sequence[str], podman: Sequence[str], name: str,
              time_limit: int, log_bytes: int) -> RunResult: ...
def remove_container(podman: Sequence[str], name: str) -> None: ...
def restore_output_root(out: Path, mode: int) -> None: ...
def check_output(out: Path, limit: int, entries: int) -> None: ...
def clear_output(out: Path, entries: int) -> None: ...
def read_output(out: Path, name: str, config: Config, limit: int) -> bytes: ...
```

### The command

The result of `podman_argv` is, in this order: `podman`, `run`, `--rm`, `--name=<name>`,
`--log-driver=passthrough`, `--network=none`, `--read-only`, `--cap-drop=ALL`,
`--security-opt=no-new-privileges`, `--userns=keep-id:uid=65534,gid=65534`, `--user=65534:65534`,
`--tmpfs=/tmp:rw,noexec,nosuid,size=1g`, `--memory=<memory>`, `--memory-swap=<memory>`,
`--pids-limit=<pids>`, `--cpus=<cpus>`, `--timeout=<time_limit>`, `--env=HOME=/tmp`,
`--workdir=/code`, `--volume=<code>:/code:ro`, `--volume=<data>:/data:ro`,
`--volume=<out>:/out:rw`, `--pull=never`, `--http-proxy=false`, the image as `<image_digest>`
(podman accepts an image ID in this form), then the entry command. `--memory-swap` equals
`--memory`, so that no swap is added on top of the limit. `--http-proxy=false` keeps podman from
copying the host's proxy variables into the container. `name` is `airlock-run-<16 hex>`;
`run_container` draws it at random.

### The limits and how each is enforced

| Limit | Setting | Enforced by | Checked before the start |
|---|---|---|---|
| Memory, no swap | `memory` | `--memory`, `--memory-swap` (cgroup `memory.max`, `memory.swap.max`) | the `memory` controller is delegated; at most 3/4 of the host's memory |
| Processes | `pids` | `--pids-limit` (cgroup `pids.max`) | the `pids` controller is delegated |
| CPU | `cpus` | `--cpus` (cgroup `cpu.max`) | the `cpu` controller is delegated; at most 3/4 of the host's CPUs |
| Run time | `time_limit` | podman `--timeout` (conmon kills the container); the kit's backstop | — |
| Output size | `output_size` | the file system that holds the output folder; `check_output`; `read_output` | `check_output_area` |
| Output entries | `output_entries` | the inode count of that file system; `check_output`; `clear_output` | `check_output_area` |
| Messages | `log_size` | `--log-driver=passthrough`; the kit keeps at most `log_size` of each stream | — |

**Host check (`check_podman`, `check_no_run`).** Reads `podman info --format json` (at most
`INFO_LIMIT` bytes): podman 4.3 or later (`--userns=keep-id:uid=,gid=` arrived in 4.3.0,
`passthrough` in 4.0.0), rootless, cgroup v2, and `cpu`, `memory` and `pids` among the controllers
delegated to the user. A host without one of them is refused: without a delegated controller,
rootless podman cannot apply the matching limit, and the kit does not run unlimited. Delegating a
controller (systemd `Delegate=` for `user@.service`) is host setup, done by `install`, never by a
run. The JSON must also give the host's memory (`memTotal`) and CPUs (`cpus`); `memory` and `cpus`
may be at most three quarters (`HOST_SHARE`) of them (`memory_above_host`, `cpus_above_host`): a
limit equal to what the host has is no limit, and the rest keeps the host itself responsive. This
host bound is checked at run time on the runner, not when `airlock.toml` is read, so the same
approved config can be refused on another machine. What these checks establish is what podman
reports; that the kernel then holds each limit is shown by the product checks in CI.
`check_no_run` refuses to start while any container named `airlock-run-*` exists, running or not
(`podman ps --all --quiet --filter name=^airlock-run-`): a container left by an earlier run (its
kit was killed, or its removal failed) may still write to an output folder. So only one run at a
time per runner.

**One run at a time (`run_lock`).** Those checks alone would let two runs started together both
pass them before either container exists, and then share an output folder. `run_container`
therefore takes a runner-wide lock first: an exclusive, non-blocking `flock` on
`$XDG_RUNTIME_DIR/agent-airlock-run.lock` (the user's runtime folder, the same per-user scope as
rootless podman's containers; opened without following a link). It holds the lock from before
`check_no_run` and `check_output_area` until the output has been checked or emptied. A second run
meanwhile is refused (`other_run_present`); without a runtime folder or `flock` the kit refuses to
start (`run_lock_unavailable`). The kernel drops the lock when the process ends, also when it is
killed; a container it leaves behind is then caught by `check_no_run`.

**Run time.** Podman's `--timeout` is the first stop: conmon kills the container at the limit. If
podman has not ended `GRACE_SECONDS` (30) after the limit, the kit kills podman itself (the
backstop). A run that ended with a non-zero code (other than 125 to 127, below) at or after
`EARLY_SECONDS` (2) before the limit, or that the kit killed, is `timed_out`; its output folder is
emptied. The margin is needed because conmon may end the run before the kit's own clock reaches
the limit (seen in CI: a 3 s run ended by podman, exit 255, before the kit counted 3 s; probably
conmon's whole-second timer, not confirmed). So a run that fails on its own within 2 seconds of the
limit is also `timed_out`: this fails closed. `time_limit` is at least 10 seconds, so the window
never covers the whole run and `failed` stays reachable.

**Removal, and when the output folder is touched.** When the wait for podman ends (on its own, at
the backstop, or by an exception inside the kit such as Ctrl-C), the kit stops the podman client
if it still runs and removes the container by name (`remove_container`: `podman rm --force
--time=0 --ignore`, then `podman container exists`). The removal counts as confirmed only when
`container exists` answers 1 (no such container); the exit code of `rm` itself is not relied on,
because `rm --force` can race podman's own `--rm` removal and fail although the container is gone
(a race fixed in podman 4.4). Only after a confirmed removal does the kit touch the output folder
(restore its mode, check it, empty it). If the removal is not confirmed (`rm` or `container
exists` cannot be started, hangs, fails, or reports the container still there), the container may
still be running and changing the folder: the kit leaves it untouched and raises `cleanup_failed`.
Nothing in it may be read; the next run is refused (`other_run_present` while the container
exists, `output_area_not_empty` after) until a person has cleared it. An exception in the wait is
raised again after the removal was tried, and the folder is left untouched in that case too.

What is not covered: a kit killed outright (SIGKILL, or SIGTERM, whose default action ends Python
without running any clean-up) removes nothing; conmon's `--timeout` still ends the container at
the limit, and `check_no_run` refuses the next run while it exists.

**Podman's reserved exit codes.** Podman exits 125 when podman itself failed, 126 when the command
cannot be invoked and 127 when it was not found; otherwise it passes on the container's own exit
code. A container can also exit with 125, 126 or 127 itself (a shell exits 127 for a missing
command; hostile code can pick any). The kit cannot tell the two apart from the exit code, and
does not try: any of the three, unless the kit's backstop ended the run, is `RunnerError`
`reserved_exit_code` (could not run), tested before the time window above, and the output folder
is emptied once the removal is confirmed. The cost of a wrong guess is a report of "could not run"
instead of `failed`; no output is kept either way.

**A hostile output folder.** The container user maps to the host user who owns the output folder,
so a run can take the permissions away from `/out` and from folders in it, nest folders far past
the length of a path, and leave links, pipes, sockets and hard links. Therefore the kit records
the folder's permission bits before the run and restores them afterwards (`restore_output_root`);
`check_output` refuses (`output_refused`) any folder it cannot read and any path too long to walk;
and `clear_output` empties the tree:

- one open folder at a time, by names relative to it, so neither depth nor path length limits it;
- each folder is listed lazily and every entry handled is removed, so each entry is read once over
  the whole clean-up (linear in the number of entries, no list of names built), and it reads at
  most twice `output_entries` entries before it stops with `cleanup_failed`;
- links are removed, never followed; a folder's permissions are given back (`0700`) through a
  handle opened with `O_PATH | O_NOFOLLOW | O_DIRECTORY` and changed through `/proc/self/fd`, so
  the folder checked is the folder changed and a link is never followed (Linux only; elsewhere the
  clean-up refuses);
- the folder entered next must have the identity (device and inode) of the one whose permissions
  were given back, and each climb back up must arrive at the folder recorded on the way down;
  otherwise it stops with `cleanup_failed`, so it never acts outside the output folder.

These checks guard against a mistake, not against the container: by the time the clean-up runs the
container's removal is confirmed and nothing else changes the tree. The next run then finds an
empty folder.

**What output is kept.** `check_output` walks the output (iteratively, by `lstat`, no link
followed) and refuses it unless it holds only folders and regular files with one link each, none
with set-user-id, set-group-id or sticky bits or writable by group or others, at most
`output_size` bytes and at most `output_entries` entries in all; it stops at the first refusal, and
running out of memory is a refusal too. Then the outcome is `output_refused` and the folder is
emptied. The output of a run that ended `finished` or `failed` passed this check and stays; it may
be read only through `read_output`, which reads one file by name
(`[A-Za-z0-9][A-Za-z0-9._-]{0,63}`) with `files.read_limited` and the smaller of its `limit` and
`output_size`. The output of a `failed` run is for the data zone's own failure report, like its
messages; nothing reaches the agent zone but an export that passed the gate.

**Output size and entries.** Rootless podman cannot cap the size of a bound folder, and a tmpfs
inside the container is gone when the run ends. The caps therefore come from the host:
`check_output_area` refuses to start unless the output folder is an empty folder (not a link) on
a file system whose total size (`statvfs`: `f_blocks × f_frsize`) is at most `output_size` and
whose inode count (`f_files`) is at most `output_entries`, for example a tmpfs mounted for the run
with `size=` and `nr_inodes=`. A file system that reports no size or no inode count is refused
(`output_area_unbounded`): Linux reports 0 for a tmpfs without a size or inode limit and for a
ramfs, the unbounded cases. A tmpfs with only `size=` keeps the kernel's default inode count, far
above `output_entries`, and is refused as well. On a disk image use an empty folder inside it, not
the image's root: a freshly made ext4 file system has `lost+found` in its root, which the kit would
refuse as not empty (`statvfs` of any folder gives the whole file system). A write past either cap
then fails inside the container ("no space left").

A file system much smaller than `output_size` is accepted: the smaller of the two caps holds, and
`read_output` reads at most `output_size` whatever is on disk. Refusing it would only refuse a
stricter host.

Which is the real barrier: for the host's disk and inodes, the file system caps (the kernel
refuses the write). For what crosses to the gate, `read_limited`: whatever is on disk, the kit
never reads more than its limit, so a host whose file system check could be fooled still cannot
make the kit read more. The two checks of the kit (`check_output`, `read_output`) do not depend on
the file system caps, and `output_entries` bounds their time and memory as well.

**Messages.** With `--log-driver=passthrough` the container's stdout and stderr are the pipes of
the podman process the kit started: no conmon log file, nothing in journald, nothing that `podman
logs` could show later. (`--log-driver=none` also writes no log, but keeps conmon between the
container and the kit; passthrough has nothing in between.) Two threads read the pipes to their
end, keep the first `log_size` bytes of each and drop the rest, so a run that writes more is not
blocked and does not grow the kit's memory. Podman's own error messages arrive on the same stderr.
Passthrough needs a run that is attached (never `--detach`).

**What the result may be used for.** `RunResult.stdout` and `stderr` are the container's own
output, unchecked and unmasked: they may hold confidential data. `exit_code` and `outcome` are
chosen by the same code: it can exit with any code, or fail or run into the time limit on purpose,
and so pass on a few bits of what it read. All of them are confidential-side values, for the data
zone's own record (for example a failure report reduced to the fixed `steps` list), and must never
reach the agent zone unreduced; only an export that passed the gate does. `log_size` is at most
1 MiB per stream.

### Codes

`RunnerError`, with one of these messages. A `RunnerError` means the run was not started, could
not start, or its clean-up failed: for a command, exit code 2 (could not run).

| Code | When |
|---|---|
| `bad_digest` | `image_digest` is not a string `sha256:<64 lower-case hex>` |
| `digest_not_approved` | it is not in `config.image_digests` |
| `bad_name` | `name` is not `airlock-run-<16 lower-case hex>` |
| `bad_path` | a path is not a string, not absolute, is `/`, holds a byte outside printable ASCII, `:` or `,`, or an empty, `.` or `..` segment |
| `paths_overlap` | two of the three paths are equal or one lies inside another, also when compared ignoring ASCII case (a Windows-backed mount is case-insensitive) |
| `bad_memory` | `memory` does not match `config.MEMORY_PATTERN` or is outside 16 MiB to 256 GiB |
| `bad_pids` | `pids` is not an integer from 16 to 4096 |
| `bad_cpus` | `cpus` is not a string matching `config.CPUS_PATTERN` from 0.01 to 64 |
| `bad_time_limit` | `time_limit` is not an integer from 10 to 86400 |
| `bad_output_size` | `output_size` does not match `config.SIZE_PATTERN` or is outside 1 KiB to 1 GiB |
| `bad_output_entries` | `output_entries` is not an integer from 16 to 100000 |
| `bad_log_size` | `log_size` does not match it or is outside 1 KiB to 1 MiB |
| `bad_entry` | the entry is empty, holds a non-string, starts with an empty string or holds a NUL |
| `podman_unavailable` | podman cannot be started, fails, or its `info` is not the JSON described |
| `podman_hung` | `info` or `ps` took more than `PODMAN_CALL_SECONDS` |
| `podman_too_old` | podman is older than 4.3 |
| `not_rootless` | podman does not run rootless |
| `no_cgroup_v2` | the host does not use cgroup v2 |
| `controller_not_delegated` | `cpu`, `memory` or `pids` is not delegated to the user |
| `memory_above_host`, `cpus_above_host` | `memory` or `cpus` is above three quarters of what the host has |
| `other_run_present` | another run holds the run lock, or a container named `airlock-run-*` exists |
| `run_lock_unavailable` | no absolute `$XDG_RUNTIME_DIR`, no `flock`, or the lock file cannot be opened (for example it is a link) |
| `reserved_exit_code` | podman ended with 125, 126 or 127: podman or the container, which cannot be told apart |
| `output_area_missing`, `output_area_not_folder`, `output_area_not_empty`, `output_area_unreadable` | the output folder is absent, not a folder (or a link), not empty, or cannot be read |
| `output_area_unchecked` | the platform has no `statvfs` |
| `output_area_unbounded` | its file system reports no size or no inode count |
| `output_area_too_large` | its file system is larger than `output_size` |
| `output_area_too_many_entries` | its file system has more inodes than `output_entries` |
| `cleanup_failed` | the container's removal was not confirmed, or the output folder's permissions could not be restored or the folder not emptied; the folder may not be read and the next run is refused |
| `bad_output_name`, `output_<read code>` | `read_output`: a name that is not allowed, or a `ReadError` code of `read_limited` |

A `RunResult` is how a run that started ended, returned only after the container's removal was
confirmed. `finished`: exit code 0. `failed`: any other exit code except 125 to 127, before the
time window. `timed_out` and `output_refused` are refusals (for a command, exit code 1), each with
its own code, and leave the output folder empty. `check_output`'s own codes (`output_unreadable`,
`output_not_regular`, `output_bad_mode`, `output_too_large`, `output_too_many_entries`) are not
raised by `run_container`: they become the outcome `output_refused`.

### Not limited

- `/tmp` in the container is a tmpfs of a fixed 1 GiB; its pages count against the container's
  memory (cgroup v2 charges tmpfs pages to the writer), which is not tested.
- Disk and network bandwidth: the `io` controller is not required; there is no network.
- The time podman needs to set the container up counts against the kit's clock, not podman's.
- A kit killed outright removes nothing (see above).
- Tested only with a stand-in for podman: the backstop (the kit killing a hung podman), a removal
  that fails, hangs, cannot be started or races (`rm` failing for a container already gone), and
  Ctrl-C during the wait. Podman's own exit 127 for an entry missing from the image, and the
  container's own 125 to 127, are tested with real podman.
- The kit holds up to twice `log_size` of messages in memory, and up to `output_entries` folder
  paths while it checks the output.

## 8 Doctor (Windows host)

Module `agent_airlock.hosts.windows`. It issues only read commands. Running a command with
`wsl.exe -d <name>` starts that distribution if it is stopped; that is the one change it can
cause.

```python
@dataclass(frozen=True)
class CommandResult:
    returncode: int; stdout: bytes; stderr: bytes

Runner = Callable[[Sequence[str]], CommandResult]

@dataclass(frozen=True)
class Check:
    name: str        # from CHECK_NAMES
    status: str      # "ok", "missing" or "wrong"
    found: tuple[str, ...] = ()   # what was found, for a person; the kit never reads it

def doctor(windows: WindowsHost, run: Runner,
           expected: linux.Expected | None = None) -> tuple[Check, ...]: ...
# Without `expected`: the checks of CHECK_NAMES. With it, also the runner host's checks of
# agent_airlock.hosts.linux (LINUX_CHECK_NAMES), prefixed runner_: ALL_CHECK_NAMES.
# `vault open` is what runner_drives_not_mounted puts in `found`. runner_no_listeners fills it
# with each socket's kind and address and what `ss` says of its processes, or why the listing was
# not accepted. A process chooses its own name, so this is untrusted text: printable ASCII only
# (anything else as `?`), at most 200 characters each and 10 sockets, then the number left out.
# `airlock doctor` prints each as a `note` line and `airlock selftest` as an `info` line, behind
# the check's name.
def real_runner(argv: Sequence[str]) -> CommandResult: ...   # subprocess, 30 s timeout
def wait_ready(run: Runner, dist: str) -> bool: ...  # the agent's boot-script marker, as root
def agent_session(windows: WindowsHost, command: Sequence[str]) -> list[str]: ...
def host_interfaces(run: Runner, environ: Mapping[str, str]) -> list[IPv4Interface] | None: ...
def host_blocks(interfaces: Sequence[IPv4Interface]) -> list[str]: ...  # not in a private range
def start_agent(windows: WindowsHost, run: Runner, start: Callable[[list[str]], int],
                out: Callable[[str], None], command: Sequence[str] = (),
                environ: Mapping[str, str] | None = None) -> int: ...
# `airlock agent`: wait_ready, else AGENT_REFUSED and 1; the Windows host's addresses
# (host_interfaces, else ADDRESSES_REFUSED and 1) added to the agent's refused set as root
# (else BLOCK_REFUSED and 1); then start(agent_session(...)).
```

Checks, always all of them and in this order. A check that cannot be made is `missing` if the
thing it concerns is absent and `wrong` otherwise; never `ok`.

| Name | `ok` when |
|---|---|
| `wsl_installed` | `wsl.exe --version` exits 0 |
| `agent_distribution_exists` | the name is listed by `wsl.exe --list --quiet` |
| `agent_distribution_wsl2` | `wsl.exe --list --verbose` shows version 2 for it |
| `agent_automount_off` | `/etc/wsl.conf` there has `[automount] enabled = false` |
| `agent_interop_off` | it has `[interop] enabled = false` and `appendWindowsPath = false` |
| `agent_user_exists` | `id -u <agent_user>` exits 0 there and prints a decimal number above 0 (uid 0: `wrong`) |
| `agent_user_no_sudo` | the user exists with a uid above 0; `id -nG <agent_user>` exits 0 and names none of `root`, `sudo`, `admin`, `wheel`, `adm`, `docker`, `podman`, `lxd`, `incus`; `id -G <agent_user>` and `id -g <agent_user>` exit 0 and print decimal ids none of which is 0 (gid 0 is `wrong` whatever the group is called); and, as that user, `sh -c` with the fixed script `SUDO_PROBE` exits 0 and prints exactly `absent` (no `sudo` on the user's `PATH`: `ok`) or exactly `present`, and then `sudo -n true` exits 1; any other answer is `wrong` |
| `agent_drives_not_mounted` | `ls -A /mnt` exits 0, and for every entry that is a single ASCII letter `ls -A /mnt/<letter>` exits 0 with empty output; and the fixed script `MOUNT_TABLES_SCRIPT`, which prints the mount tables (`/proc/<pid>/task/<tid>/mounts`) of **every process and thread**, exits 0 with at least one line, sends lines that are alike once, sorted; two lines that are no table lines must be there, `complete` (written after the last table was read, sorted in with the rest) and, as the last line, `end` (written after the sort), and every other line has at least four space-separated fields, and no line is a drive: type `drvfs`; type `9p` with an option `aname=drvfs`; or type `virtiofs` anywhere but `/usr/lib/wsl/drivers` (such a line names no drive letter). Any other exit code, a missing `/mnt` or a non-empty drive folder is `wrong`. A table shows only what its own process can reach, so every one is read; a process that has gone is passed over, for one that is there and cannot be read the script prints a line that is no table line, which makes the check `wrong`, as does a listing that could not be sorted. The `9p` form was seen on a real instance; WSL's own 9p mounts, such as its driver folders, have other `aname` values and are not flagged |
| `runner_distribution_exists` | as above for the runner distribution |
| `runner_distribution_wsl2` | as above |
| `runner_automount_off` | as above, in the runner's `/etc/wsl.conf` |
| `runner_interop_off` | as above |
| `runner_systemd_on` | it has `[boot] systemd = true` (exactly lower-case `true`) |
| `runner_user_exists` | as above |
| `runner_user_no_sudo` | as above |
| `runner_no_route_to_root` | as `agent_no_route_to_root`, but exactly `/usr/bin/newuidmap` and `/usr/bin/newgidmap` with mode `4755` are allowed (rootless Podman cannot start a container without them), and a set-uid or set-gid file whose owner and group are both ids of 1000 or more, or a capability that holds only in a user namespace, is not counted (container images in the runner user's store hold such files). Not part of what install needs to keep an existing instance: the Linux half strips it on every run |
| `runner_drives_not_mounted` | as above, in the runner distribution, with one exception, the open vault: every drive line of every table is at `/srv/airlock-vault/disk` or `/data`, type `9p` with `aname=drvfs`, read-only, all of one drive letter, and `flock` on `/run/agent-airlock/vault.lock`, a file that is there, reports it held. Then `ok` with `vault open` in `found` |
| `runner_vault_parent_shared` | `findmnt -n -o PROPAGATION /srv/airlock-vault` prints exactly `shared`: the unit that `install` and `update` write is in force. `missing` if it is no mount point, as on an instance of an earlier kit until `airlock update`. Not part of what install needs to keep an existing instance |

Every command inside a distribution starts with `windows.wsl_exec(name, user)`:
`wsl.exe -d <name> -u <user> --exec /usr/bin/env PATH=<windows.FIXED_PATH>`.

With `expected`, the checks of the runner host follow, each prefixed `runner_`:
`systemd_running`, `podman_version`, `git_version`, `subids`, `linger`, `runtime_dir`, `cgroup_delegated`,
`podman_rootless`, `output_area`, `kit_installed`, `install_files_owned` (conditions in `docs/install-linux.md`, section 5). They are
`missing` without running anything if the runner distribution or its user is not `ok`.

Rules: `wsl.exe` prints UTF-16 little endian, sometimes with a byte order mark and null bytes;
decode it as such. Never read message texts: use exit codes, the distribution names, the last
column of `--list --verbose`, and the output of commands run inside a distribution (UTF-8).
Commands inside a distribution are run as `wsl.exe -d <name> -u <user> --exec <command...>` with
`root` as the user unless the table says otherwise; `--exec` runs the command without the
distribution's shell (with `--` the rest of the line would go to that shell). Every command is
passed as a list; no shell string is
built from configuration values. A drive letter taken from the output of `ls` is checked against
`[A-Za-z]` before use.

`/etc/wsl.conf` is first checked as raw bytes and text, and the setting is `wrong` if it holds a
byte other than printable ASCII, tab and line feed (a carriage return is allowed only right before
a line feed, for a file written on Windows); a line starts with whitespace followed by something
other than a comment or nothing; a key line uses `:` instead of `=`; a section line has text after
its `]`; a section name or key equals one of `automount`, `interop`, `enabled`,
`appendWindowsPath`, `boot`, `systemd` only when case is ignored; or a section `automount`,
`interop` or `boot`, or a key in one of them, occurs more than once. These rules refuse the differences between `configparser` and
WSL's parser that are known here; they do not prove that no other difference exists. Then it is
parsed with `configparser`; a value counts as false only if it is exactly lower-case `false` after
ASCII spaces and tabs are removed from both ends (`False`, `FALSE` are `wrong`).

What the checks establish, and what they do not:

- `agent_automount_off` and `agent_interop_off` read the file `/etc/wsl.conf`, not the state of
  a running instance; the file applies at the next start of the distribution.
- `*_user_no_sudo`: no `sudo` on the user's `PATH` says nothing about a `sudo` elsewhere (a
  set-uid program is not looked for). `sudo -n true` failing shows that this user cannot run sudo without a
  password. It does not rule out a restricted sudoers rule for some other command, `su` with a
  known password, or any other route to root (a set-uid program, a writable system file).
- `agent_drives_not_mounted` covers drives mounted at the time of the check.
- The runner distribution's network is not checked: it has network during install and
  between runs; only the run container has none.
- All WSL 2 distributions of a user share one virtual machine and one kernel; the doctor does not
  and cannot check the isolation between them.

## 9 Approval binding

Module `agent_airlock.binding`. `airlock check` passes an export only if the ledger holds a run
entry with exactly those bytes, that entry ends a start that followed from an approval nothing had
used before, and the settings in force at the check are still the approved ones.

**Precondition: the ledger path that `approve` and `check` use is fixed outside the agent's reach,
and the agent cannot run `approve`.** It is not enough that the agent cannot write *the* ledger.
`--ledger` is an argument, a missing file is an empty ledger, and `binding.approve` and
`binding.record_run` can be imported. So an agent can build a ledger of three lines (with `binding.start_run`) that verifies in its
own folder, and `check --ledger <that file>` passes. The project's file (`--config`) may be the
agent's: it can only stay within the owner's settings, and it is bound. The entries carry no secret and no signature. Whoever can
write the ledger file can append an approval that verifies, rewrite the chain from any line on, or
cut lines off the end. Cutting lines off the end also frees an approval that a start had used.
`airlock approve` does not check who runs it. Section 9.1 says how far the kit establishes the
precondition: the ledger has a fixed place, and the launcher on Windows uses no other. Who runs
`approve`, and where the ledger's head is stored, are not solved. Without the precondition,
`check` shows only that the ledger it was given is consistent.

### What is bound

An approval, a start and a run each carry six values and a vault label. The label says which one
vault the approval is for. It is a name the person types at `approve`; the kit has no list of
vaults and does not check that one of that name exists. It has no hash and is not part of the
binding hash. The commit is the ledger's `commit` field. The five
hashes are SHA-256, in lower-case hex, of these byte forms. Each form is ASCII with line feeds
only, built only from validated values, so the same input gives the same bytes on every platform:

| Value | Byte form |
|---|---|
| `shape` | `shape_bytes` of the cells (section 3): the header and one line per cell with table, row, column, kind, and the text of labels; no other values. This is what `render_text` shows the person, reduced to its structure. For a run, it is the shape of the export the run produced |
| `settings` | `settings_text` of `[export]` followed by one line feed (section 1) |
| `images` | the line `images`, then each digest of `[image] digests` in sorted (byte) order, each line ending in a line feed. The order in the file does not count |
| `run` | `run_bytes` of `[run]`: the line `run`, then one block per field of `RunSettings` in order of the field names. A text field is one line `<name> <text>`. An integer is `<name> <decimal>`. A list of texts is `<name> <count>`, then each text on its own line. Every line ends in a line feed. Texts are 1 to 4096 characters of printable ASCII, so none holds a line feed and the form reads back exactly. The fields are taken from the dataclass itself, so a field added to `[run]` is bound without a change to `run_bytes`; a field whose type has no form here is refused (`ValueError`), never left out. The form reads back exactly only because `parse_config` gives each field one fixed type |
| `limits` | `limits_bytes` of `[limits]`: the line `limits`, then `runs_per_day <decimal>`, each line ending in a line feed |

The five forms begin differently (`table`, `settings: `, `images`, `run`, `limits`), so one cannot
be taken for another. The forms are of the values as written, not of what they mean: `cpus = "2"`
and `cpus = "2.0"`, `memory = "2g"` and `memory = "2048m"`, or `output_size = "16m"` and
`output_size = "16384k"` set the same limit but hash differently. That can only give a false
`run_differs`, which fails closed; write each value the same way as when it was approved. For an approval, `settings`, `images` and `run` come from the configuration when the
approval is made; for a run, from the configuration the run was started with. Tests fail when a
field of `ExportRules` is missing from `settings_text`, or a field of `RunSettings` from
`run_bytes`.

### Commands and functions

```python
CODES = ("export_refused", "image_not_approved", "no_open_run", "not_recorded", "no_start",
         *ledger.BIND_CODES)

class BindingError(Exception): ...                   # its message is one of CODES

def images_bytes(digests: Sequence[str]) -> bytes: ...
def run_bytes(run: RunSettings) -> bytes: ...
def limits_bytes(runs_per_day: int) -> bytes: ...
def binding_of(config: Config, shape_hash: str, commit: str) -> Binding: ...
def binding_bytes(bound: Binding) -> bytes: ...
def binding_hash(bound: Binding) -> str: ...         # SHA-256 of binding_bytes
def approve(path: Path, config: Config, approved: Sequence[Cell], *, commit: str, vault: str,
            by: str, now: datetime | None = None) -> Entry: ...
def start_run(path: Path, config: Config, *, commit: str, image: str, vault: str, approval: int,
              by: str, now: datetime | None = None) -> Entry: ...
def record_run(path: Path, config: Config, data: bytes, *, file: str, start: int, by: str,
               now: datetime | None = None) -> Entry: ...
def end_run(path: Path, *, start: int, outcome: str, by: str,
            now: datetime | None = None) -> Entry: ...
def find_open_run(path: Path) -> Entry | None: ...
def check(entries: Sequence[Entry], config: Config, data: bytes, cells: Sequence[Cell]) -> Entry: ...
```

- `airlock shape <export>` shows everything an approval would bind. First the content, every
  line of it indented by two spaces: the shape as `render_text` shows it, then, after the line
  `an approval binds the shape above and:`, the settings line and the image list, run settings and
  limits in their byte forms. Then the kit's own lines, at column 0: a line saying that
  `runs_per_day` is recorded and not enforced, the project's name (indented) under a line saying
  that it is not bound, a line saying that `approve` accepts a commit only with a preview of it, then `shape <hash>`, `settings <hash>`, `images <hash>`,
  `run <hash>`, `limits <hash>`, and last `binding <hash>`. No value from a file (a cell, a name, an
  entry argument, a digest) is printed at column 0, so none can form or imitate one of these
  lines; the binding hash is always the last line. The binding hash is the SHA-256 of
  `binding_bytes`: the line `binding`, then `shape <hash>`, `settings <hash>`, `images <hash>`,
  `run <hash>` and `limits <hash>`, each line ending in a line feed. The commit is not part of it,
  because the person types the commit.
- `airlock approve <shape file> --binding-hash <hash> --commit <40 hex> --vault <label> --ledger <file>
  --by <name>`
  checks its arguments, parses the shape file and verifies the ledger. It then shows what it is
  about to approve, derived from the shape file and the configuration as they are at that moment:
  the same block as `shape`, then `commit <commit>`, `vault <label>`, then what changed since the last approval in
  this ledger (below). It refuses if the binding hash of what it
  shows is not the one given. Otherwise it asks `record this approval for vault <label>? type yes:` and reads one
  line from standard input; only `yes` counts, anything else ends with
  `not approved: nothing was written`. Before it asks, it refuses (`refused: ledger: no_preview`) if
  the ledger holds no preview of this commit and shape under these settings and images
  (section 6). So what is written is what `shape` showed for the bound
  tables (shape, `[export]`, `[image]`, `[run]`, `[limits]`), provided the person compared the
  binding hash; the project's name and `[hosts]` are not bound. It then appends an approval entry:
  direction `internal`, purpose `approval`, decision `approved`, no file, no image, the commit, the vault
  label and the five hashes, and prints `approval <seq>`. Exit code 2, with one line on stderr and no
  `refused:`: a malformed hash, commit, label or name, or a ledger that cannot be read or written (the
  messages of section 6). Exit code 1, with `refused: ...` on stdout: a shape file that is not
  valid, a binding hash that differs, no confirmation, or a ledger that does not verify or refuses
  the entry (`refused: ledger: <code>`, for example `duplicate_approval`).
  **Changes since the last approval.** `approve` marks each difference from the last approval entry:
  `- ` the value then, `+ ` the value now, one value per line and named, with the project's name,
  `entry`, `steps` and `code`; or `none`. The commit, the shape hash and the vault label are
  compared with the ledger entry itself. The settings are compared with a readable copy that `approve` keeps when it uses the
  fixed ledger (section 9.1). The copy is used only if each part has the hash the ledger holds for
  that approval, and if it names that approval (its number and time). It is written once the ledger has
  accepted the approval, so a refused one never replaces it; if the kit stops in between, or the copy
  cannot be written, the approval counts and the next one has no usable copy. The name has no hash, so a name altered in the copy would not be noticed. Without
  a usable copy the output says so and names the parts that differ by their hashes. It never says
  `none` for something it did not compare.
- `start_run`, `record_run`, `end_run` and `find_open_run` are what the planned `airlock run` is
  to call. Only the self-test calls any of them yet, on a temporary ledger, and there is no command
  for them: a run is to be recorded by the program that runs it.
  - `start_run`, **before** the container starts, refuses an image that is not in the configuration
    (`image_not_approved`) and appends the `run_started` entry with the hashes of the configuration
    it is given, the approved shape, and the image, commit, vault label and approval claimed. The
    ledger accepts it only if it follows from that approval and no run is open (section 6).
    **The container may be started only if `start_run` returned.** After `written_not_synced` the
    entry counts: the approval is used and the run is open.
  - `record_run`, when the run left an export, appends the `run` entry: the export's file name,
    size and hash, the shape computed from the export, and everything else copied from the start.
    The configuration must have the settings of the start (`settings_differs`), because the export
    is read by its rules; an export that does not pass them is not recorded (`export_refused`); a
    `start` that is not the open run is `no_open_run`. In these cases the run stays open, and the
    caller ends it with `end_run`.
  - `end_run`, when there is no export to record, appends the `run_end` entry with an outcome from
    the list of section 6.
  - **A run left open** (the kit was stopped, the machine went down) blocks every later start. A
    person looks and closes it with `end_run(..., outcome="closed_by_person")`; `find_open_run`
    finds it. The approval stays used. There is no command for this yet, as no command can leave a
    run open; `airlock run` is to bring it, and it must hold the runner's run lock (section 7)
    while it closes, so that a run that is still going is not closed.
- `airlock check <export> --ledger <file> [--shape <file>]` reads the export, applies the rules
  (section 2) and verifies the ledger. Then it refuses with `refused: binding: <code>`, giving the
  first code that applies, in this order:

| Code | When |
|---|---|
| `not_recorded` | no run entry has the SHA-256 of the export's bytes. If several have, the latest counts |
| `no_start` | the run entry has no start (written before starts existed; no command wrote runs then) |
| `shape_differs` | the run was recorded as refused: its export does not have the approved shape |
| `settings_differs`, `images_differs`, `run_differs`, `limits_differs`, `shape_differs` | the configuration now, or the shape of the export itself, differs from the approval's. The shape is computed from the export's bytes again, so a run entry that claims the approved shape for an export of another shape is refused |
| `image_not_approved` | the image the run names is not in `[image] digests` now. The ledger holds only the hash of the list; equal list hashes do not show that the run's image is on the list, so `check` tests it |

  That the run entry matches its start, and the start its approval (hashes, commit, vault label,
  one use), is checked by `verify` (section 6): a ledger where it does not is refused as a whole.
  `check` names the vault label of the run in its last line. It does not know which vault the
  export should come from: whoever reads it has to see that an export of a rehearsal vault is one.

  With `--shape`, the shape file is read and parsed before anything else; one that cannot be
  read or is not valid ends with exit code 2. A refusal `shape_differs` is then followed by the
  differences between the export and that shape file (section 3). Content `check` prints is
  indented as at `shape`. `check` writes nothing and may be repeated.

### Single use

A start under an approval that rests on a preview names an image on which a preview of this
commit, shape and settings is recorded (`image_not_previewed`, section 6); with one approved
image that is always so.

An approval is used by the first run **started** under it, whether that run succeeds, fails, times
out or crashes. A second start is refused (`approval_used`) and writes nothing. So a person
approves each real run. Reason: an approval is a person's look at one preview. If it could be
reused, any number of runs on the real data would go out under one look; the differences between
their exports, and also which tries passed and which failed, carry information that no single
export does. A refusal before the start entry uses nothing up. An approval for one vault label
never starts a run with another (`vault_differs`), so a rehearsal approval does not start a run on
the real vault.

### What the binding does not establish

- **That a person approved.** See the precondition above and section 9.1: whoever can start a
  program under the owner's account can approve, and there is no stored head. A passing `check`
  does not show that a person, let alone the owner, typed the `yes`.
- **The code.** `approve` accepts a commit only if a preview of it is in the ledger (section 12):
  its code was fetched by that ID and gave this shape on stand-in data. Nothing checks that the
  approver read the code, nor that a real run uses it: `check` compares only the commit of the run
  entry with that of the approval. Until a `run` command fetches the code by commit, the code that
  runs on real data is in practice outside the binding.
- **That a run happened.** There is no `airlock run`, and only the self-test records runs; the
  supervised run of section 7 does not write the ledger. A start or run entry
  says what ran only because whoever wrote it says so. `check` passing shows that the ledger is
  consistent, not that a run took place. In particular, nothing today binds:
  - which image digest was actually given to the runner;
  - which code was run, and whether it was the approved commit (the gate neither fetches nor
    compares code);
  - which folder was mounted as data;
  - the Podman command line and its flags (section 7), and the limits it was actually started
    with;
  - that the export's bytes came from that run's output folder;
  - that the vault mounted was the one the label names. There is no list of vaults yet: the label
    is a word, and keeping a rehearsal away from real data is the job of the future `run`.
- **What the images contain.** The image list names images by digest; the gate does not look
  inside them. That the image that ran has the content its digest stands for is up to the
  container engine.
- **The rest of the settings.** The approval binds the effective settings: `[export]`,
  `[image] digests`, all of `[run]` and `[limits]`, whichever file a value came from. It does not
  bind:
  - the project's name, a label. It is shown, and marked when it changed. Nothing else uses it: no
    path, container name, ledger entry or check. A test holds that.
  - `[hosts]`: which instances, users and pins entries the kit uses (section 8). Only the owner sets
    them. They describe the host, which the doctor checks each time.
  - `[maximum]`: it only decides which project files are accepted.
- **That runs per day are limited.** `runs_per_day` is shown and bound, and nothing enforces it:
  there is no `airlock run`, so nothing counts.
- **Who approved.** `--by` is a name, not an identity.
- **Expiry or withdrawal.** An approval does not expire with time, and it cannot be withdrawn yet.
- **That the record was made by a run.** `start_run` records what its caller says is about to run:
  the configuration it passes is taken as the one the run is started with.

### Open items

1. A signing identity of the approver's own, so that an approval shows who gave it, and a stored
   head of the ledger (section 9.1).
2. A `run` command that fetches the code by commit, runs it, and records the run itself; with it
   a command that closes an open run.
3. The vaults themselves: which labels exist and what each mounts.

### 9.1 The fixed ledger and what is kept beside it

Module `agent_airlock.zone`. On the runner host (the runner instance of a Windows host, or a Linux
machine) the ledger is `/var/lib/airlock/ledger.jsonl`, and shapes to approve are kept in
`/var/lib/airlock/shapes/<shape hash>.shape`. Beside them lie the project files sent from Windows
(`projects/<SHA-256>.toml`) and the settings of each approval in readable form
(`approved/<binding hash>.json`). Beside them are `code`, the parent of the folders a run's code is
written to (section 11.3; `zone.CODE_DIR`), and `data`, the same for the stand-in data of a
preview (section 12; `zone.DATA_DIR`). All these folders are the runner user's, mode `0700`;
install or provision makes them.
The first write to the ledger makes `ledger.jsonl.lock` beside it (section 6): empty, the runner
user's, mode `0600`, and never removed. The place check below does not look at it; its folder is
closed to others.

**On Windows** the launcher forwards `shape`, `approve`, `check`, `ledger-verify` and `clear` and
builds the forwarded command itself from the parsed arguments. It has no `--ledger` and no
`--out`, and a shape is named by its hash, never by a path:

| Typed on Windows | Run in the runner instance |
|---|---|
| `airlock shape <export>` | `shape <export> --keep` |
| `airlock approve <shape hash> --binding-hash <hash> --commit <id> --vault <label> --by <name>` | `approve <kept shape> ... --ledger <the fixed ledger>` |
| `airlock check <export> [--shape <shape hash>]` | `check <export> --ledger <the fixed ledger> [--shape <kept shape>]` |
| `airlock ledger-verify` | `ledger-verify <the fixed ledger>` |

**The project's file travels with the request.** For `shape`, `approve` and `check` the launcher
reads the project's `airlock.toml` (for `approve` and `preview` also out of a commit, section 12.7), checks it against this machine's owner settings, and sends its
bytes to the runner instance (`project-keep`, an internal command). The kit there checks them again,
against the owner settings installed there, keeps the file under its SHA-256 and answers with that
hash. The command then runs with `--config` naming the kept file, which is refused if it no longer
has that hash. So the instance, the user and the rules never come from the project's file.

What the person sees at `approve` comes from the gate: it reads the kept file once, checks those
bytes, shows the settings they give and records the hashes of the same settings. The launcher's own
check is only an early error message. If the project's file changes on Windows after it was sent, the
request is still about the bytes that were sent.

The typed `yes` goes through to the question asked inside. The export's path is still the
caller's: it is only read, and one that starts with `-` is refused. On Linux the commands keep
`--ledger` and `--out` (the self-test uses a temporary ledger); `shape --keep` is there too.

**The place is checked, not only named.** Whenever a command is given the fixed ledger, and
whenever one of these files is kept or a kept project file is read, the kit refuses (`refused: /var/lib/airlock: <code>: <reason>`, exit
code 1) unless every folder above is root's and writable by root alone, the folders are the
calling user's and closed to group and others, and the ledger, if there is one, is a regular file
of the calling user's, closed to group and others:

| Code | When |
|---|---|
| `missing`, `unreadable` | a folder does not exist, or something cannot be examined |
| `folder_is_not_a_plain_folder`, `folder_owner_is_not_root`, `folder_others_can_write` | a folder above |
| `own_folder_is_not_a_plain_folder`, `own_folder_is_not_yours`, `own_folder_open_to_others` | the ledger folder or a folder in it |
| `file_is_not_a_regular_file`, `file_is_not_yours`, `file_open_to_others` | the ledger, or the lock file of the code folders (`code/.lock`) |

The check sees the state now. It does not show that nobody wrote while the place was open. A
ledger given by another path is not checked: it is the caller's own affair.

**What an approval proves.** That someone who could start programs under the owner's account
answered `yes`. Not that it was the owner. In particular, on Windows:

- **Nothing stops an agent that runs under the owner's Windows account from typing the `yes`
  itself**, through a pipe or a terminal. It can also skip `approve` and enter the runner instance
  as root (`wsl.exe -d <instance> -u root`), where it can rewrite the ledger and the owner settings
  installed there. The split of the settings does not change this: it protects against edits in the
  project folder and against an agent inside its own instance. The fixed paths are
  no wall against such an agent; they prevent a wrong ledger by mistake, and they leave a caller
  of the launcher alone no way to name another one.
- What does hold is the wall around the agent instance: an agent that runs there, as intended, has
  no route into the runner instance or to Windows programs (`docs/install-windows.md`, sections 5
  and 9), so it reaches neither `approve` nor the ledger.
- `--by` is a name as typed. A signing identity of the approver's own, which would let `check`
  refuse an approval the owner did not sign, is not built.

```python
LEDGER_DIR: str; LEDGER_PATH: str; SHAPES_DIR: str; PROJECTS_DIR: str; APPROVED_DIR: str; CODE_DIR: str; DATA_DIR: str
REASONS: dict[str, str]                       # code -> reason
class ZoneError(Exception): ...               # the message is one of the codes
def shape_path(digest: str) -> str: ...       # and project_path, approved_path
def problem(above, own, file, *, uid: int, root: int = 0) -> str | None: ...   # lstat results
def check_place(path: str, *, uid: int, ...) -> None: ...                      # raises ZoneError
def is_ledger(path: Path) -> bool: ...
def check_ledger(path: Path) -> None: ...     # only if `path` is the fixed ledger
def keep(path: str, data: bytes) -> None: ...  # one of those paths; written whole, mode 0600
def check_kept(path: Path) -> None: ...        # before a kept project file is read
def check_code_dir(*, ...) -> None: ...        # CODE_DIR and its lock file; raises ZoneError
def check_data_dir(*, ...) -> None: ...        # the same for DATA_DIR
```

## 10 Install, provision and self-test

Run by the owner, never by an agent. The owner's guides, with every command, file and check,
are `docs/install-windows.md` (the Windows half) and `docs/install-linux.md` (the Linux half,
the launcher, the runner host's doctor and self-test); this section is the interface.

All host access goes through one interface, module `agent_airlock.hosts.command`:

```python
class Host(Protocol):
    def run(self, argv: list[str], *, stdin: bytes | None = None, timeout: int = 60) -> CommandResult: ...
    def exists(self, path: str) -> bool: ...
    def sha256(self, path: str) -> str | None: ...   # regular file only; None otherwise
    def make_folder(self, path: str) -> bool: ...    # only if nothing is at the path
    def read_bytes(self, path: str, limit: int) -> bytes | None: ...  # regular file of at
                                                     # most `limit` bytes; None otherwise

class RealHost: ...        # subprocess without a shell; a timeout, OSError or more than
                           # MAX_OUTPUT (8 MiB) on stdout or stderr gives code 127; sha256
                           # reads with the checks of read_limited (files.sha256_limited).
                           # A command inside an instance (after windows.wsl_exec's fixed
                           # `env PATH=...`) or behind `sudo -n` runs under coreutils'
                           # `timeout --kill-after=10 <limit>` (`command.bounded`), so the
                           # limit ends the command itself; its 124 or 137 gives code 127.
                           # Standard input is written by a thread, inside the time limit.
```

Module `agent_airlock.runner` also has `clear_stuck(out, entries)` (`airlock clear`): under
the run lock, removes every container named `airlock-run-<16 hex>` (each confirmed gone), then
gives the output folder mode 0700 back and empties it with `clear_output`.

Module `agent_airlock.hosts.windows` reads `/proc/mounts` through `unexpected_mounts(text,
extra)`, which returns `"<mount point> <type> (<what>)"` for every line not on
`EXPECTED_MOUNTS` / `EXPECTED_MOUNT_PATTERNS` (a backslash in a mount point is never expected);
`wsl_conf(default_user, systemd=)` is the exact file install writes and `*_wsl_conf_exact`
compares; `owned_probe(path, mode, kind, owner)` is the `find -maxdepth 0 -type k -user o
-group o -perm mode -print` both doctors use for owner and mode.

Module `agent_airlock.hosts.plan`: `Step` (a command with optional standard input, a condition
`unless` that must exit 1 for the step to run, a requirement on its output, or a folder to
make), `Plan`, `print_plan`, `run_steps` (stops at the first failing step, removes nothing by itself),
`write_new(prefix, path)` (`dd of=<path> conv=excl status=none`), `InstallRefusedError`.

Module `agent_airlock.hosts.linux`: the runner host's layout (`OUTPUT_AREA`, `LAUNCHER`,
`CONFIG_PATH`, `VENV`, ...), the files written (`delegate_conf`, `output_unit`, `launcher`,
`kit_pin`), and

```python
@dataclass(frozen=True)
class Target:                     # how commands reach the host
    user: str; root_prefix: tuple[str, ...]; user_prefix: tuple[str, ...]; instance: str = ""
def local_target(user: str, *, is_root: bool) -> Target: ...     # sudo -n unless root
def wsl_target(instance: str, user: str) -> Target: ...           # wsl.exe -d ... --exec

@dataclass(frozen=True)
class Expected:
    output_size: int; output_entries: int; wheel: str; wheel_sha256: str
def doctor(target: Target, run: Runner, expected: Expected) -> tuple[Check, ...]: ...
```

Module `agent_airlock.hosts.linux_install` (the Linux half):

```python
@dataclass(frozen=True)
class Settings:
    output_size: int; output_entries: int; wheel: str; wheel_sha256: str
    wheel_data: bytes | None; config_text: bytes
def provision(target: Target, host: Host, settings: Settings, out, ask, *, apply: bool) -> int: ...
def base_plan(target, host, settings, *, fresh: bool, user_made: bool = False) -> Plan: ...
def rest_plan(target, host, settings, *, fresh: bool) -> Plan: ...
def apply_both(target, host, settings, out, *, base: Plan | None = None, first: int = 1) -> Outcome: ...
```

Module `agent_airlock.hosts.windows_install` (the Windows half):

```python
def install(windows: WindowsHost, host: Host, out: Callable[[str], None],
            ask: Callable[[str], str], *, apply: bool, image_file: str | None,
            instances_dir: str, settings: linux_install.Settings,
            image: pins.ImagePin | None) -> int: ...
            # 0 done or dry run, 1 refused, 2 a step failed
def wsl_conf(default_user: str, *, systemd: bool = False) -> bytes: ...  # accepted by doctor
def marker(name: str, role: str) -> bytes: ...     # /etc/agent-airlock-instance
```

- Without `apply` both halves issue only read commands and print the plan. With `apply`,
  `install` asks for the two instance names separated by one space, and `provision` for the
  runner user's name; nothing changes unless the answer matches exactly.
- Both refuse before any change when something they would write exists with other content, and
  neither ever runs `--unregister`, removes a file or downloads. `install` also refuses an
  unreadable or older WSL than `MIN_WSL_VERSION` (2.0.0); an existing instance without the exact
  marker or not intact; a name that differs only in case; an existing instance folder; a missing
  pin; an image file without the pinned SHA-256. It checks the hash before the first change and
  again right before each import.
- Before either reads anything else, the command line reads the owner's pins file from its one
  place and refuses if it is missing, not valid, or could have been written by another account
  (section 1.1). The dry run prints the file's place and SHA-256, the pinned image's address
  and hash with the vendor's list to compare against, and the SHA-256 of the image file and of
  the wheel it was given beside the pinned ones. The Linux half writes the bytes of the pins
  file to `/etc/agent-airlock/pins.toml` of the runner host if they are not there (on a plain
  Linux machine they are: it was read from there).

Self-test: module `agent_airlock.selftest` and `agent_airlock.hosts.windows_selftest`:

```python
@dataclass(frozen=True)
class Result:
    name: str; status: str; reason: str     # "ok", "failed" or "not_run"; reason a fixed text

def exit_code(results: Sequence[Result]) -> int: ...  # 0 all ok, 1 one failed, 2 else

def runner_selftest(config: Config, host: Host, image_digest: str, secret: str,
                    target: linux.Target, expected: linux.Expected) -> list[Result]: ...
def runner_checks(config: Config, image_digest: str, out: Path = Path(linux.OUTPUT_AREA),
                  podman: Sequence[str] = ("podman",)) -> list[Result]: ...
# RUNNER_NAMES: runner.check_output_area on the output area, then a real runner.run_container
# (check_podman, check_no_run, the run lock) with the owner's maximums as limits and the fixed
# LIMITS_SCRIPT, whose cgroup values must equal expected_limits(config). Empties the area after.
def gate_checks(rules: ExportRules, secret: str, planted_export: bytes | None) -> list[Result]: ...
def container_checks(config: Config, host: Host, prefix: Sequence[str], image_digest: str,
                     secret: str) -> tuple[list[Result], bytes | None]: ...
def agent_selftest(config: Config, host: Host, environ: Mapping[str, str] | None = None,
                   note: Callable[[str], None] = ..., *,
                   listen: Callable[[str], Listener | str] = windows_listener,
                   port: int | None = None) -> list[Result]: ...  # windows_selftest
# AGENT_NAMES: agent_no_windows_drives, agent_cannot_write_mnt_wsl, agent_no_windows_programs,
# agent_programs_counter_test, agent_probe_cleanup, runner_no_windows_programs,
# runner_probe_cleanup, agent_no_wslg, agent_no_gpu_share, agent_no_local_listener,
# agent_no_windows_host, agent_no_new_privileges. Every attempt in the agent instance waits for
# its marker first (not_run without it). `note` receives information lines that are not checks; `listen` opens
# the listener on the Windows host, `port` is the runner listener's (random if None). The fixed
# texts install writes into the agent instance and the scripts run there are in
# agent_airlock.hosts.agent_room (BOOT_SCRIPT, NFT_RULES, NET_SCRIPT, PRIVILEGED_SCRIPT,
# AGENT_UID, CONNECT, LISTEN, ...).
```

The launch probe: module `agent_airlock.hosts.windows_probe` (conditions in
`docs/install-windows.md`, section 5):

```python
@dataclass(frozen=True)
class Probe:
    source: str; data: bytes; sha256: str      # %SystemRoot%\System32\whoami.exe, verified

@dataclass(frozen=True)
class Launch:
    verdict: str     # started, interop_live, refused_silent, refused_noexec or not_run
    reason: str; returncode: int | None; seconds: float; stderr_tail: tuple[str, ...]

def load_probe(host: Host, environ: Mapping[str, str]) -> Probe | str: ...  # str: why not
def launch(host: Host, name: str, user: str, probe: Probe) -> tuple[Launch, bool]: ...
def classify(returncode: int, stdout: bytes, stderr: bytes) -> tuple[str, str]: ...
RECORD_PATH = "/etc/agent-airlock-probe"  # counter_test <verdict> sha256=<64 hex>\n
```

The launcher: `airlock` (`agent_airlock.cli:entry`) on Windows forwards the subcommands of
`cli.FORWARDED` (`shape`, `check`, `ledger-verify`) into the runner instance as `wsl.exe -d
<runner> -u <runner user> --exec /usr/local/bin/airlock <subcommand> <args>`. `cli.main` itself
never forwards. The check names and their conditions are listed in the two guides. The container
scripts are fixed texts in `agent_airlock.selftest`; no configuration value enters them.

### 10.1 Updating an installed kit: `airlock update`

`install` and `provision` never overwrite, so they cannot replace a kit. `update` is a command of
its own for that, run by the owner: on Windows from the checkout (it works in the runner instance
and, for its boot files, the agent instance), on a Linux runner host on the machine itself
(`hosts/linux_update.py`, `hosts/windows_update.py`). Kits from version 0.1.0 have it; it is driven
by the new checkout, so the kit already installed needs no part in it.

**What it replaces:** the virtual environment, the wheel, `/etc/airlock/kit.sha256`, the launcher,
the two unit files, the runner instance's copy of the pins file, and in the agent instance the boot
script, the network rules and the agent user's shell where they differ. It adds what the new kit
needs and the host lacks: packages, set-uid clean-up as after an install, user folders, and the
copy of the owner settings if there is none.

**What it never writes:** the ledger and its lock file, kept shapes, project files, approvals, the
runner user's Podman store and the output area. It records no ledger entry: an older kit could not
read a new kind of line.

**Trust** is that of install: the wheel must have the SHA-256 of the `[kit.<name>]` entry that the
owner settings name, in the pins file only the administrator can write. The owner changes `wheel`
and `sha256` of that entry by hand; a new entry name would be a change of `hosts.kit` (section 1.4),
which needs a new installation.

Before the first change, `install`, `provision` and `update` (in their dry runs too) refuse if a
folder they write into as root, or any folder above it up to `/`, is not root's or others may write
to it, in the runner instance (or host) and, on Windows, in the agent instance. A folder that does
not exist yet is passed over. An instance that `install` creates is checked right after its import,
before the kit writes there. `doctor` reports such a folder under `install_files_owned` (on a
Windows host `runner_install_files_owned`, and `agent_wsl_files_owned` for the agent instance).

**Versions** are those in the wheel's file name. A lower one than the installed one, or one that
cannot be compared, is refused without `--allow-older`: an older kit may not understand newer ledger
entries. Two builds of one version cannot be ordered; `update` says so and goes on.

**Dry run by default.** `--apply` asks to type the installed and the new version, separated by a
space (`0.0.0 0.1.0`).

**Refused, nothing of the installed kit changed:** no installed kit; the wheel does not have the
pinned SHA-256; a lower version without `--allow-older`; a file of the installed kit that others
may write; the runner host's owner settings differ from this machine's (finish with `airlock
settings`); the parts made from the settings (users, `wsl.conf`, marker of each instance) are not
intact; a run or preview is in progress (the run lock is held, or a run's container exists); the
ledger holds a run or a change of the settings that is open; the **new** kit cannot verify the
ledger.

**Order, and what an interruption leaves:**

| Step | What happens | A stop here leaves |
|---|---|---|
| 1 | the new environment is built beside the old one, in `/opt/airlock/venv-<first 16 hex of the wheel's SHA-256>` | the old kit, complete |
| 2 | the new environment verifies the ledger and says whether a run or change is open; if it cannot, the new environment is removed | the old kit, complete |
| 3 | packages, sub-ids, lingering and set-uid clean-up, only what is missing: the first changes to the host outside `/opt/airlock` | the old kit, complete |
| 4 | the launcher is replaced by one that only refuses; then runs are looked for once more, and if there is one the old launcher is put back | broken: `kit_installed` |
| 5 | `sync`, folders, unit files, copies, agent instance files (the instance is then stopped), wheel, `kit.sha256` | broken: `kit_installed` |
| 6 | the new launcher replaces the refusing one, `sync` | the new kit, complete |
| 7 | `doctor`; only if every check is ok and no run is going and no process runs from the old environment, the old environment and wheel are removed | the new kit, complete, the old one kept |

Every file is replaced by writing a new file beside it, root's alone, and renaming it over the old
one. Root writes only into folders that no other account may write. No file of the kit is writable
by others at any time, whatever root's umask is, here as at `install` and `provision`: each command
that creates one runs under a umask set for it, the new environment's folder is closed to everyone
but root while it is filled, and nothing is switched or recorded if a file others can write is
found. Running the same command
again finishes an interrupted update: while the refusing launcher is in place the new environment
is built afresh, and the agent instance is stopped again so that it starts with the new files.

**One version.** The files of the agent instance and the unit files come from the owner's
checkout, the kit from the pinned wheel. `update` refuses unless the wheel has the checkout's
version and, where the wheel is given, the same Python sources; a dry run without `--wheel`
compares only the version. So going back works only to a
version that has `update` (0.1.0 or later), from its checkout.

**What an older kit recorded** stays and verifies. A project file without `code` in `[run]` is
refused until the list is added, and an approval made without it, or without a vault label, cannot
start a run: approve the shape again.

**The process check** of step 7 (`pgrep --full` on `^<old environment>/bin/`) reads command
lines, which a process sets itself. It can miss a command of the old kit that runs under another
command line, and it can take an unrelated process for one, which keeps the old environment. Only
the removal of the old environment and wheel depends on it.

**Not established:** a power loss inside `apt-get` (repaired as `apt` repairs itself); a command
of the old kit that had started but not yet taken the run lock when the launcher was replaced (the
old environment stays while it runs, but it goes on under the old kit);
an update of a real host is tested only on CI's disposable machines, from two older kits
(docs/install-windows.md, updating).

`doctor` prints the installed version and whether the pin names the same wheel and hash
(`note    kit: ...`); the check `kit_installed` is `ok` only if they match.

## 11 The code of a run

Module `agent_airlock.code`. It turns a commit ID into a folder on the runner host that holds
exactly the listed files of that commit, read-only. `airlock preview` calls it (section 12), and
the planned `airlock run` will.

Two sides:

1. **Packing**, in the project's repository (Windows or Linux): one commit becomes a byte stream.
2. **Receiving**, on the runner host: the stream is checked, and the listed files are written.

The commit is named by its 40 lower-case hex digits (SHA-1); nothing else is accepted, and no
branch, tag or abbreviation. A repository with another object format is refused.

### 11.1 The stream

A git pack, version 2 or 3, holding the commit, all of its trees and all of its files, and nothing
else: no history, no tag, no object of a submodule, and no object stored as a difference to
another (delta). Limits:

| Limit | Constant | Value |
|---|---|---|
| the stream | `MAX_STREAM_BYTES` | 64 MiB |
| all objects, unpacked | `MAX_UNPACKED_BYTES` | 256 MiB |
| objects | `MAX_OBJECTS` | 20000 |
| entries of all trees together, each tree counted once | `MAX_TREE_ENTRIES` | 100000 |

They are for the whole commit, also the files outside `[run] code`. The first three are checked on
both sides, the tree entries on the runner host.

### 11.2 Packing

The repository and its `.git/config` are written by an agent. Nothing they name may run.

- Only these git commands are used: `rev-parse`, `config` (to read), `cat-file -t` and
  `--batch-check`, `rev-list --objects --no-walk`, `pack-objects --stdout --window=0 --depth=0
  --no-reuse-delta`, and for single objects on the owner's side (section 12.7) `cat-file
  --batch`. None of them checks out, compares, merges, signs, fetches or reads the
  index, so no filter, attribute, diff or merge driver, hook or signing program takes part.
- A git older than 2.32 is refused on both sides (`git_too_old`, read from `git version`): it
  would not heed `GIT_CONFIG_GLOBAL`. A git that does not know `GIT_NO_LAZY_FETCH` is held back
  from fetching by the refusal of a partial clone and by `GIT_ALLOW_PROTOCOL` below.
- `git` is looked up in the folders of `PATH` only, by its full path; relative entries and entries
  inside the repository are skipped, also a link there that points outside, and the path used is
  the one with links followed. Windows would otherwise also start a `git.exe` that lies in
  the current folder.
- Every `GIT_*` variable of the caller is removed. Then: `GIT_CONFIG_NOSYSTEM=1`,
  `GIT_CONFIG_GLOBAL` empty, `GIT_ATTR_NOSYSTEM=1`, `GIT_NO_REPLACE_OBJECTS=1` (replace refs),
  `GIT_GRAFT_FILE` empty (grafts), `GIT_NO_LAZY_FETCH=1` and `GIT_ALLOW_PROTOCOL=none` (no
  transport of any kind), `GIT_TERMINAL_PROMPT=0`, `GIT_OPTIONAL_LOCKS=0`. On the command line:
  `--no-pager`, `core.fsmonitor=false`, `core.hooksPath` empty.
- Refused: a repository with `objects/info/alternates` or `http-alternates` (objects from
  elsewhere), and a partial clone (`extensions.partialclone`, or a remote with `promisor` or
  `partialclonefilter`), whose missing objects git would fetch.

### 11.3 Receiving and writing

In this order; the first failure ends it and nothing of the folder remains.

1. The stream is read up to `MAX_STREAM_BYTES` and refused above it.
2. Before git sees it, the kit reads the pack's own structure: the header, the number of objects,
   each object's type (commit, tree or file only) and size, the sizes added up, and that the pack
   ends where its last object ends. So a small stream cannot unpack to any size.
3. A new, empty, bare repository is made, without templates, with the commit listed in `shallow`
   (its parents are not sent). `git index-pack --strict --stdin` imports the stream from a file:
   git computes every object's ID from its content, checks each object's form and every link
   between them, and refuses bytes after the pack.
4. The kit reads all objects back (`cat-file --batch --batch-all-objects`) and removes the
   repository. The commit must be there under exactly the requested ID, everything it reaches must
   be there with the right type (submodule entries excepted), there must be no other object, and
   the trees together must hold at most `MAX_TREE_ENTRIES` entries. Each tree is read once.
5. The listed paths are looked up in the commit's trees and everything below them is collected.
   Outside the listed paths, links, submodules and unusual names are allowed (but for those
   git's strict import itself refuses anywhere, such as `..` and `.git`); they are not written.
   Inside them, and on the way to them, refused are: a link, a submodule, any mode but
   folder, `100644` and `100755`, and a name that is not **plain**: printable ASCII without
   `\ / : * ? " < > |`, not `.` or `..`, not starting with a space or ending in a space or a
   dot, not `.git` in any case nor `git~<digits>`, and not a device name of Windows (`CON`,
   `PRN`, `AUX`, `NUL`, `CONIN$`, `CONOUT$`, `COM0` to `COM9`, `LPT0` to `LPT9`, also with an
   ending). Refused too: two paths that differ only in case, and a path of more than 200
   characters.
6. Limits of what is written: `MAX_FILES` 5000 files, `MAX_ENTRIES` 10000 files and folders,
   `MAX_FILE_BYTES` 16 MiB a file, `MAX_CODE_BYTES` 64 MiB in all.
7. The kit writes each file itself from the object's bytes: no
   checkout and no `git archive`, so no attribute, filter, line-ending setting or submodule takes
   effect. A file is `0500` if the commit has it as executable (`100755`), else `0400`; folders
   are `0500`. On Windows, where only tests write, this only marks files read-only.

**Cleaning up.** Each call has its own folder `airlock-code-<16 hex>` (`airlock-data-<16 hex>` for the data of a
preview) under the parent folder the
caller gives, which must exist, be a plain folder and, on POSIX, be the caller's and not writable
by group or others. On the runner host that parent is `zone.CODE_DIR`
(`/var/lib/airlock/code`), which `install` and `provision` make. The call holds a lock on a file in it. The folder is removed when the call
ends, also after an error. A folder with that name whose lock nobody holds is a leftover of an
interrupted call; every call removes such folders first (`remove_leftovers`). No symbolic link
and, on Windows, no junction or other reparse point is entered or changed: one inside a folder is
removed as a link, and one with such a name is left alone. If the parent's lock cannot be had when
a call ends, the folder stays as a leftover and the call raises `busy`; after an error inside the
call, that error stays the one raised.

The check of the parent looks at that folder only, not at the folders above it. `run` and
`preview` must check the whole place as section 9.1 does (`zone.check_code_dir()`, which raises
`ZoneError`).

`install` and `provision` give the runner host git (a Debian package) and refuse a version older
than 2.32; `doctor` reports it as `git_version`.

```python
def pack(repository: Path, commit: str) -> bytes: ...               # raises CodeError
def read_stream(stream: BinaryIO, limit: int = MAX_STREAM_BYTES) -> bytes: ...
def code_folder(data: bytes, commit: str, listed: Sequence[str], parent: Path)
    -> ContextManager[Path]: ...                                    # the folder to mount
def remove_leftovers(parent: Path) -> int: ...                      # how many were removed
def listed_problem(listed: Sequence[str]) -> str | None: ...        # for [run] code
def git_new_enough(stdout: bytes) -> bool: ...                      # 2.32 or newer

class CodeError(Exception):      # its message is a code of REASONS
    entry: int | None            # which entry of `listed`, counted from 1, or None
```

A refusal names a code and at most the position of a `[run] code` entry, never a file name.

### 11.4 What this does not establish

- **SHA-1.** An object's ID is its SHA-1. Git's usual build detects the known kinds of collision
  attacks and refuses such an object; it cannot detect an unknown kind. Whether the installed git
  is built that way is not checked (`git version --build-options` shows it on newer versions).
- **That this code ran on real data.** Only `preview` and the self-test call these functions, on
  invented data.
- **That the commit is the reviewed one.** The kit fetches the commit that was named; who reviews
  it is the person approving.
- **The git on the packing side.** It runs with the caller's rights. Settings that only make git
  read a file (`include.path`, `core.excludesFile` and the like) are not blocked, and on Windows
  a path to a network share makes Windows contact it. A repository owned by another account is
  refused by git itself (`git_failed`), also where the owner's own settings allow it.
- **A stream from Windows on the real host.** The self-test (`runner_code_of_commit`) packs an
  invented commit and invented data on the runner host itself; a stream that `preview` sends from
  Windows into the instance is tried only in CI.

## 12 Preview

```text
airlock preview <commit> --standin <folder> --by <name> [--image sha256:<64 hex>] [--repo <folder>]
```

The project's file and the stand-in data can also come from the commit (section 12.7).

Run by the owner, on Windows (forwarded to the runner host) or on a Linux runner host as the
runner user. It runs one commit on **invented** stand-in data and shows the shape of the export
for approval.

**Never give confidential data as the stand-in folder.** Its files are copied to the runner host,
and what the run prints is shown on the screen when the run fails. The command says so in its help
and asks before it reads the folder; only the answer `yes` on standard input goes on. It cannot
tell invented data from real data.

`--repo` is the project's repository (default: the current folder). `--image` is needed if the
owner approved more than one image.

### 12.1 Order

1. The arguments and the project's file are checked; the question is asked.
2. The commit is packed (section 11.2) and the stand-in folder is packed (12.2). On Windows both
   are sent to the runner host on standard input, after the project's file (section 9.1):
   `airlock preview-receive <commit> --by <name> [--image <digest>]`, internal. The input is the
   line `airlock-preview 1`, the length of the code stream as a decimal line, the code stream and
   the stand-in stream.
3. On the runner host: the fixed ledger is checked and verified. Code folders are made only in
   `/var/lib/airlock/code` (`zone.CODE_DIR`) and data folders only in `/var/lib/airlock/data`
   (`zone.DATA_DIR`), both mode 0700 and both checked first as section 9.1 checks the ledger's
   place. `install` and `provision` make both; a missing one is refused.
4. The stand-in data are written into a new folder in `DATA_DIR` (12.2).
5. Under the run lock (section 7): what an interrupted run left is removed (12.3); the code folder
   is made (section 11.3); the container runs with code and data read-only, no network, the
   project's limits and the approved image; the export `/out/export.tsv` is read and passed
   through the gate; the output area is emptied again.
6. If the export passed: its shape is shown with everything an approval binds (as `airlock shape`
   shows it), kept for `approve` under its hash, and a `preview` entry is written to the ledger
   (section 6).

The shared part (step 5) is one function, `execute.execute`, which the planned `airlock run` is
to use with another data folder and with the ledger's start entry written before the container
starts (`before_start`, called after every check and right before podman). A preview reads no
data folder on the runner host but the one it wrote itself, and nothing about a vault.

### 12.2 The stand-in stream

Module `agent_airlock.standin`. The stream is the line `airlock-standin 1`, then for each file,
in the order of the path bytes, the line `<size> <path>` and `<size>` bytes. Its SHA-256 is the
`standin` hash of the preview entry: it covers names and bytes. Folders are only those the paths
need; empty folders are not sent.

The folder is packed on the owner's side and the stream is checked again on the runner host:

| Limit | Value |
|---|---|
| files | 1000 (`MAX_FILES`), at least 1 |
| files and folders | 2000 (`MAX_ENTRIES`) |
| one file | 16 MiB (`MAX_FILE_BYTES`) |
| all files | 64 MiB (`MAX_BYTES`) |

Only regular files and folders: a link (on Windows any reparse point), anything else, or a file
with more than one hard link is refused. Count and size of each file are checked before it is
read, so no more than the limits is ever held.

**A folder that changes while it is packed.** The folder is read with the owner's rights, so
nothing outside it may reach the stream, also while another process changes it. On POSIX no
path is resolved twice: each folder and file is opened from its parent's descriptor without
following a link, folders are listed from their descriptor, and each opened file must be the one
that was checked (file number, size, one hard link). On Windows a path is resolved by name more
than once, so what is read is checked through its handle: type, size and link count are taken
from the handle, and its final path (`GetFinalPathNameByHandleW`) must be the final path of the
top folder plus the file's relative path, when it is opened and again after it is read, with one
hard link then too. Otherwise the folder is refused (`changed`).
Every part of a path is a plain name (section 11.3, step 5), two paths do not differ only in case,
no file is also a folder, and a path is at most 200 characters. The receiver refuses a stream that
is not in exactly this form. It writes the files itself into a new folder, files 0400 and folders
0500. A refusal is one code of `standin.REASONS`, without a file name.

### 12.3 Clean-up, and what is left after a crash

Code, data and output folders are removed or emptied after success, failure, a timeout, a refusal
and Ctrl-C (also `SIGTERM` and `SIGHUP`, which the command treats as Ctrl-C). If a clean-up fails,
the message says so, also after another error (`the code folder was not removed: ...`).

A preview that was killed, or a WSL instance that was stopped, can leave containers (`Created` or
running), output, code and data folders. The next preview, holding the run lock, removes every container
named `airlock-run-<16 hex>` (each confirmed gone, as `airlock clear` does), empties the output area
and removes the unlocked code and data folders. No kit can be supervising such a container then: a run holds
the lock for as long as it lives, and the self-test holds it around the containers it starts
itself.

### 12.4 When it fails

The command prints `preview: <outcome>`, where outcome is `failed`, `timed_out`, `output_refused`,
`export_missing` or `export_refused` (with the gate's findings), then `failed step: <step>`, then,
because the data are invented, the messages of the run. Nothing is recorded or kept.

The failed step: code that wants one to be named writes the name of the step it is in, one of
`[run] steps`, to `/out/step.txt` (overwriting it as it goes; one trailing line feed is allowed).
The name is shown only if it is exactly one of `[run] steps`; otherwise, or if there is no such
file (the output area is emptied after a timeout), the step is `not reported`.

The messages are shown so that they cannot imitate the kit's lines: only printable ASCII and line
feeds (every other byte becomes `?`, a tab a space), cut into pieces of at most 76 characters (with the indent, less than an 80-column screen),
each indented, and at most the last 200 pieces of each stream.

**Exit codes.** 0: recorded. 1: the run failed, the gate refused the export, the stand-in folder or
the commit was refused, or the question was not answered `yes`. 2: could not run.

### 12.5 What a preview does not establish

- **On Windows, a stand-in folder on another file system than NTFS.** The check of section 12.2
  relies on a handle whose name was removed no longer reporting that name, as NTFS does. On other
  file systems, network shares among them, this is not tested: there, someone who can write to
  the folder and may hard-link a file of yours could bring its content in.
- That the stand-in data are invented, or that they look like the real data.
- That the same commit gives the same shape on the real data. A run is checked against the shape.
- That the approver read the code.
- Who ran the preview; `--by` is a name as typed.
- A WSL stop itself: the states it leaves are tested with containers made by hand.

### 12.6 What `run` must not take over as it is

`run` is to call `execute.execute`, but a preview's data are invented and a run's are not:

- **What the code chooses can carry data.** The messages, `step.txt`, the exit code and the
  outcome are all set by the code that reads the data. None of them may be shown or recorded for a
  run as a preview shows them.
- **Notes of exceptions** are printed to the person. Each has to be checked for what it can name.
- **The clearing at the start** removes containers and the output area. After a crashed run that
  would delete its output while the ledger still has no end entry for it.
- **A failure after `before_start`.** If podman then fails, nothing writes the run's end.
- **Signals.** Turning `SIGTERM` and `SIGHUP` into Ctrl-C is done in the preview command, not in
  `execute`.
- **The data are copied to disk.** A preview writes the stand-in data into a folder, and after a
  crash that copy stays until the next call. `run` must mount the data, not copy them, and
  `execute` never removes or changes `data`.
- **`finished` means less than it sounds.** The gate could read the export; it does not say that
  the export has the approved shape. The findings of a refused export carry line numbers, which
  the code can choose.
- **The bound for clearing** the output area comes from the current project's settings, not from
  those of the run that left the output.
- **Only the run lock** stands between the clearing and a live run, and where the lock file is
  comes from `XDG_RUNTIME_DIR`: two processes with different values do not see each other.

### 12.7 From the commit

For scripts that arrive through a Git hosting service: the project's file and the stand-in data
can come from the commit that is previewed, so that a repository an agent wrote is never checked
out and the project's file cannot belong to another version than the code. The owner's guide is
[preview-from-git.md](preview-from-git.md).

```text
airlock preview <commit> --config-in-commit <path> --standin-in-commit <path> --by <name> ...
airlock approve <shape> ... --commit <commit> --config-in-commit <path> [--repo <folder>]
```

| Given | Result |
|---|---|
| `--config` and `--standin` (or `--config` left out) | as before: both are read from disk |
| `--config-in-commit` and `--standin-in-commit` | both are read from the commit |
| only one of the two at `preview`, or `--config` beside `--config-in-commit` | refused (exit 2), nothing read |
| `--repo` at `approve` without `--config-in-commit` | refused (exit 2) |

A mixture is refused because the file or folder that was not named would silently come from
disk, where it may belong to another version.

A path is a path inside the commit: plain names (section 11.3, step 5) separated by `/`, at most
200 characters, no `\`, no `.` or `..`, no `/` at either end.

**How it is read** (`agent_airlock.committed`, `code.Objects`). The repository passes the same
checks as for packing (section 11.2) and is read with the same git calls and environment, with
`cat-file --batch` for single objects. Nothing is checked out or written to disk; no filter,
attribute, hook or setting of the repository takes part. git does not check content against its
ID when it reads, so the kit hashes every commit, tree and file it uses, from the requested
commit ID down (`object_mismatch` otherwise). This is the hash as such (SHA-1), without git's
detection of prepared collisions; the code stream is still checked by git on the runner host
(section 11.3).

Only plain files (also executable ones) and folders are taken. A link, a submodule or another
mode is refused, on the way to a path and inside the stand-in folder, and so are names that
differ only in case. The limits are those of the project's file (64 KiB) and of the stand-in
data (section 12.2), applied to sizes read from object headers, **before** content is read; a
file that lies at several paths counts once per path. A header can state less than the object
holds (a loose object written by hand), so git's output is taken only up to what the headers
add up to, and git is ended beyond that (`object_mismatch`). What git itself needs in memory
for such an object is not bounded by the kit. The trees read on the owner's side are at
most 8 MiB together. The limits of the code stream (section 11.1) still apply to the whole commit,
so stand-in data in the repository count towards them too.

The stand-in stream is the one of section 12.2, so the same files give the same `standin` hash
whether they come from a folder or from a commit. What is sent to the runner host is unchanged,
and so is the runner host.

**What is shown.** Before anything else: the commit, the path, size and SHA-256 of the
project's file and, at `preview`, of the stand-in folder its path, number of files, size, hash
and the first 20 files with their sizes, indented. A line longer than 76 characters is folded, and what
follows is indented further and begins with `...`, so that a part of a name cannot pass for a
line of the list. Then `preview` asks whether everything in that folder
of the commit is invented, saying that whoever wrote the commit chose those data.

**The project's file at `preview` and at `approve`.** An approval and its preview must agree on
the commit, the shape and the hashes of the settings, images, `[run]` and `[limits]` (section 9).
So `approve` with a project file that differs in any of these is refused, whether it comes from
disk or from a commit. The project's name alone is a label and is not bound; `approve` shows the
name of the file it read. `--config-in-commit` at `approve` reads the file from `--commit`.

**Not covered.** That the data are invented; that the named commit is the one the approver
reviewed; that the approver looked at the files listed; a fault of git when it reads what an
agent wrote.

## 13 Vaults on a Windows host

**Planned in part. No vault can be opened yet, and no `airlock vault` command exists. Whatever this
section says the kit does is planned, and it becomes the specification of the code that follows.
Built already are `doctor`'s drive check with its one exception and `runner_vault_parent_shared`
(section 8), the runner instance's mount point with its unit, `/home` among the folders checked
before root writes into the runner host, and the owner's `[vault.<label>]` and `[agents]` tables,
which are read, checked and shown.

A **vault** is a disk file (VHDX) with one NTFS volume encrypted by BitLocker. It holds
confidential data. It is open for one use at a time: attached to Windows **read-only**, unlocked
by the password its owner types, mounted read-only into the runner instance, and closed again.
The data stay in the disk file; the kit copies none of them and never writes into a vault. A
plain Linux host has no vaults.

The measurements this rests on are WSL on a disposable Windows machine, by two probes with an
administrator's rights ("the first probe", "the second probe"), and a hand test on one Windows 11
computer from an ordinary window ("the hand test", run once). What this section says about the
behaviour of Windows, WSL and Podman is marked: **[measured]** (seen there), **[inferred]** (it
should follow from what was seen) or **[not tested]**. What the kit is to do carries no mark.

### 13.1 Threat model

Protected: the content of a vault, from the agent in the agent instance, from a run's container
beyond reading `/data`, from other accounts of the computer as far as the volume's access list
reaches, and from being left open by mistake, an error or an interruption.

| Who | What holds |
|---|---|
| An agent in the agent instance | it sees no drive and no vault mount; nothing here adds a route out of that instance |
| Code in a run's container | reads `/data`, cannot write it, has no network (section 7) |
| Another Windows account on the computer, not an administrator | the attachment, the unlocked volume and its drive letter are the whole computer's. Only the access list on the volume's top folder keeps the account out (13.3) |
| A thief with the switched-off computer or a copy of the disk file | BitLocker, as strong as the password |
| The owner's own mistake, an error, Ctrl-C, a closed window, a time-out | the vault is closed, or the kit says that it is not (13.7) |
| **Any program under the owner's Windows account** | **nothing**. While the vault is open it can read the drive and enter the runner instance as root. At any time it can read the disk file, and it can show a window that looks like the helper's, take the password, and open the disk file itself |
| A program that can act as administrator, or as root in any WSL instance | nothing |

The check for agent programs (13.8) is a reminder against mistakes, not a wall. It catches an
owner who forgot to quit one, and it does not stop a program that means to get at the data. It is
off for a vault of invented data. Windows' elevation prompt is not treated as a wall either.
Microsoft does not call it one, and a program under the same account has known ways around it.

### 13.2 The owner's settings

`owner.toml` may hold any number of tables `[vault.<label>]`, at most 32. The label matches the
ledger's `VAULT_PATTERN` (section 6). Every key is required.

```toml
[vault.rehearsal]
file = 'D:\vaults\rehearsal.vhdx'        # a local drive, ends in .vhdx
id = "0123456789abcdef0123456789abcdef"  # 32 lower-case hex digits, drawn once by the owner
folder = "data"                          # what becomes /data; "" for the whole disk
simulated = true                         # invented data only; the disk says so too (13.8)
```

- `file` is a drive letter, a colon, a backslash and names separated by backslashes, at most 240
  characters, no control character, none of `< > : " / | ? *`, no `.` or `..` part. Letters
  outside ASCII and spaces are allowed. It is handed on as data and never built into a command
  line or a script.
- `folder` is empty or plain names (section 11.3, step 5) separated by `/`.
- Two vaults may not share an `id`, nor a `file` compared without case.
- A file without any vault table stays valid. A project's file cannot name a vault.
- The owner may name further agent programs, for all vaults. The names are added to the kit's
  own list (13.8) and never take one away. Each is a process's file name. There are at most 64
  names, each of the form
  `[A-Za-z0-9][A-Za-z0-9._ +-]{0,63}`, compared without case. A project's file with this table is
  refused, as with every table of the owner's.

  ```toml
  [agents]
  programs = ["myagent.exe"]
  ```
- `airlock settings` shows each vault's values under `vault.<label>.<key>` and may add or remove a
  vault on an installed host. It refuses to change `id` or `simulated` of a label that stays
  (`vault_identity`), and it refuses any change while the disk file of a vault in force is
  attached or in use (`vault_attached`): a vault taken out of the settings while open would be one
  no command knows. A file that cannot be opened for another reason refuses a change that keeps
  its vault, with Windows' error number (`vault_file_unreadable`), and not one that removes it.
- A kit from before this section refuses a settings file with a vault table: run `airlock update`
  first.

An approval names the label and nothing else of the vault (section 9). **A precondition of `run`:**
before it may open a vault that is not `simulated`, approvals
and starts bind `id` and `simulated`, so that pointing a label at another disk ends an
approval. That changes the ledger's format and is not part of this section.

### 13.3 The marker, the access list, and making a vault

At the top of the volume lies `airlock-vault.txt`, exactly these bytes (ASCII, a line feed after
each line):

```text
airlock-vault 1
label rehearsal
id 0123456789abcdef0123456789abcdef
simulated yes
```

It is compared byte for byte, after unlocking, inside the runner instance, on the very mount the
container will see, and again right before the container starts. A missing or different marker
closes the vault and refuses (`marker_missing`, `marker_differs`). It says which vault this is,
and in its last line, `simulated yes` or `simulated no`, whether the data are invented. It is no
secret and no signature. A last line that says otherwise than the owner's settings closes the
vault and refuses (`simulated_differs`), whichever of the two says `yes`.

**The kit never formats, partitions, encrypts, resizes, deletes or writes into a vault.** The
owner makes the disk file and turns on BitLocker with Windows' own tools
(`docs/install-windows.md`, section 10); an existing encrypted disk file is used as it is. The
marker is made outside:

```text
airlock vault marker <label> <folder>
```

writes `airlock-vault.txt` into a folder of the owner's choice, only if no file is there
(exclusive creation). The owner copies it to the top of the disk while filling it.

**The access list.** While a vault is open, every account of the computer can reach its drive.
So the owner restricts the top folder of the volume to their own account, Administrators and
SYSTEM. The helper reads that list after unlocking and refuses (`volume_open_to_others`) if it
allows any other account or group to read. Folders further down with lists of their own are not
looked at.

### 13.4 Who does what

| Part | Rights | Does |
|---|---|---|
| Launcher: `airlock` in the owner's ordinary window | the owner's | the checks that need no elevation; starts the other two parts |
| **Holder**: `airlock vault-hold` in the runner instance | root | holds the vault lock from the first check to the end; mounts read-only, checks, ends run containers, unmounts, checks that nothing still has the disk |
| **Helper**: a PowerShell script in its own window | administrator | attach, ask for the password, unlock, lock, detach. Nothing else |
| Use: `vault try`, later `run` | the runner user | checks the mount and the marker again, runs the container |

**The vault lock** is an exclusive `flock` on `/run/agent-airlock/vault.lock`, a file (0600) in a
folder (0700), both root's. **The run lock** (section 7) is found from the runner user's uid,
`/run/user/<uid>/agent-airlock-run.lock`, never from a variable of the caller; a use whose
`XDG_RUNTIME_DIR` is another folder is refused. Podman is rootless and the runner user's, so the
holder looks at and ends containers as that user (`runuser`, with that runtime folder).

**The helper is small and fixed.** `airlock vault setup --apply`, run by the owner from an
administrator's window, writes two files into the folder of `pins.toml`, with the same owner and
access list (section 1.1): `vault-helper.ps1` (ASCII), the script of the kit, and `vaults.tsv`
(UTF-8), one line per vault (label, runner instance, time limit, disk file) made from
`owner.toml`. **What it installs is what the checkout holds, and it runs as administrator from
then on.** The dry run shows both files and the SHA-256 of the script, to compare with the
release. `setup --apply` refuses while a listed disk file is attached (`vault_attached`). To
open a vault, both files must be trusted and hold exactly the bytes this kit and these settings
give (`helper_outdated`). To **close** one, any trusted helper does, also an outdated one.

The launcher starts `%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe -NoProfile
-ExecutionPolicy Bypass -File <vault-helper.ps1>` with the Windows prompt for administrator
rights. It passes a mode (`open`, `close`), a label and the name of a pipe, each checked against
a strict pattern by the helper. The helper

- reads which file a label means from `vaults.tsv` only;
- sets `PSModulePath` to Windows' own module folder first and imports the modules it uses
  (`Storage`, `BitLocker`) by their full path;
- **never calls `Add-Type`**, which would compile in the account's temporary folder. Calls into
  Windows that have no command are declared by reflection, in memory;
- starts no program but `wsl.exe` from `System32`, and that only to stop the runner instance
  (`--terminate`) after the launcher has died or passed its time limit (13.6). It never runs a
  command in an instance. A virtual machine that an elevated caller started can leave
  ordinary callers without an answer (13.5, **not settled**), so the helper must not be the one
  that starts it;
- takes two things from the pipe and nothing else. One byte, `g`, after it has said `ready`,
  lets it attach. Any other byte, and the end of the pipe, mean "close now". The launcher takes
  only the process it has started as the other end;
- shows mode, label and disk file in its window before it asks for anything.

A policy of the computer can forbid such a script (execution policy set by group policy, or
constrained language mode). Then nothing is opened (`powershell_restricted`); such computers are
not supported.

The elevated window inherits the account's own environment variables, some of which can make a
program load code **[inferred]**. Under one account that is not a wall (13.1).

**One prompt each.** Windows asks once for administrator rights. The helper's window asks once
for the password, hidden, at most three tries. It reads key by key in a loop that also looks at
the pipe, so that a launcher that has gone ends the question; it looks once more before it
unlocks; and it gives up after five minutes. The password never leaves that process. It is not
in an argument, a file, a log, an environment variable, the pipe or a message.

**The pipe.** The launcher creates it under a random name, for the first instance only, with a
handle no child inherits, and takes a client only if it is the process it has just started. The
helper connects without letting the server act in its name, and waits on the server's process as
well as on the pipe. It sends fixed status lines (`ready`, `attached`, `opened <letter> <volume>`,
`closed`, `closed-forced`, `error <code>`, `not-closed <code>`), which the launcher reads
against that fixed list. After its last status line it does nothing more.

**Time.** Every wait of the launcher and the holder for another part has a limit; a part that
does not answer in time is treated as dead (13.6). Time limits are counted by the wall clock, so
that sleep does not stretch them.

### 13.5 Opening, step by step

| # | Who | Step | A refusal leaves |
|---|---|---|---|
| 1 | launcher | owner settings and helper files trusted and current; the label exists; **a command runs in the runner instance** within a short time limit (below) | nothing opened |
| 2 | holder | **takes the vault lock**; runner instance ready: swap off, the parent folder shared, the run lock free, the ledger holds no open run (`run_open`), the output area holds no output that was not released (`output_unreleased`, or `output_unreadable` if that cannot be told), no run container running (a stopped one is removed under the run lock), nothing mounted at the place and no drive mounted in **any process's** mount table | lock given up |
| 3 | launcher | unless the settings say `simulated`, no listed agent program runs (13.8), before the elevation prompt; the disk file exists and is not attached | nothing opened |
| 4 | helper, launcher | the helper connects and says `ready`; the launcher looks for agent programs again and only then lets it go on; not attached; attach **read-only**, **without a drive letter**, **tied to the helper's handle** (below); the disk reports read-only | detached |
| 5 | helper | the disk is found by the number of this attachment; exactly one BitLocker volume, locked, auto-unlock off | detached |
| 6 | helper | password; unlock by volume path; fully encrypted and protection on; the access list of the top folder (13.3) | locked, detached |
| 7 | helper | assign a drive letter; report the letter, the volume and the volume's serial number | locked, detached |
| 8 | launcher | the serial number the launcher sees at that letter is the reported one (`letter_differs`) | closed |
| 9 | holder, launcher | mount `ro,nosuid,nodev,noexec`, owned by the runner user, umask 077, at `/srv/airlock-vault/disk`; exactly one mount there, `9p` with `aname=drvfs` and that letter's path, read-only in every mount table; marker, with its line on invented data; `folder` is a real folder, reached through real folders only | unmounted, closed |
| 10 | use | under the run lock: mount table and marker again, then the container, with `folder` as `/data` read-only | closed |

**The letter is looked at twice.** A drive letter can mean something else in the ordinary
session than in the elevated one (a network drive, `subst`) **[inferred]**, and the ordinary session
is the one
the runner instance is served from. So the helper reports the serial number of the volume it
unlocked, and the launcher refuses a letter at which it sees another one.

The helper remembers the disk number and the volume of its own attachment and acts on those
only; in mode `close` it acts on the disk that the listed file is attached as.

**The first command.** Before anything is opened, the launcher runs a command that does nothing
in the runner instance, with a time limit of 30 seconds. If it does not come back, the launcher
refuses with `instance_unreachable` and the way out: close what uses WSL, run
`wsl.exe --shutdown` (this ends what runs in every distribution and empties the output area),
and start again from an
ordinary window. **[measured]** A caller without administrator rights ran a command **once**,
when its own command had started WSL's virtual machine. The other tries failed: with a token
that was not adjusted the program did not start (`0xc0000142`), and after an elevated caller had
started the machine the command timed out (`Wsl/Service/WSAETIMEDOUT`). That ordinary caller was
a token made from an elevated one. **[measured]** In the hand test an ordinary command answered
after an elevated window had run Podman. That case is **not settled**: the command that looked
whether the instance ran may itself have started the machine first. The time limit and the refusal
stay.

**Elevated commands of the kit may be that elevated caller** (not settled, see above). `airlock
settings --apply` runs
elevated and enters the instance, as `install`, `update`, `provision`, `doctor` and `selftest`
may. One that started the virtual machine says at its end that `wsl.exe --shutdown` is needed
before the next vault is opened, and that it empties the output area. The first command stays the guard.

**Tied to the handle.** A disk attached through Windows' virtual-disk interface
(`AttachVirtualDisk`) without the flag for a permanent lifetime is detached by Windows when the
last handle closes. **[measured]** A killed helper's disk was detached, also while a program in
WSL had a file of it open, and was locked when attached again; an attachment with the permanent
flag survived the kill. **[measured]** Closing the elevated window by
its X detached the disk (hand test, once). **[inferred]** The same happens when the window's user
logs off; **[not tested]**, like sleep and
restart, which the rehearsal of 13.10 covers. No handler has to run at that moment.

**[measured]** also: a read-only attachment reports read-only and Windows refuses a write to it;
BitLocker unlocks it by volume path without a letter, and a letter can then be assigned; WSL
mounts it and a container reads it and cannot write. A disk file that is not attached can be
opened for one caller alone, and an attached one cannot (error 32), by an elevated and by an
ordinary caller; the launcher retries for some seconds, since a virus scanner holds files
briefly. A disk whose read-write session was cut off (a forced dismount after writes) unlocked
and opened read-only afterwards with its content unchanged and not marked dirty. **[inferred]**
An ordinary caller reads a BitLocker volume that was unlocked in the elevated window: the hand
test used a disk without BitLocker.

**How a drive is served.** **[measured]** WSL served the drive as `9p`, with `aname=drvfs` and
the drive's path in the mount's options (for `mount -t drvfs <letter>:` recorded as
`path=<letter>:`, for WSL's own drives with a backslash behind it); with `virtiofs` asked for in `.wslconfig`, the mount
named no drive letter, and a propagated copy of the read-only mount was read-write. The kit
opens a vault only when the drive is served as `9p` with `aname=drvfs` and the expected path;
anything else is refused (`drive_served_otherwise`) and closed. A drive mount is recognised by
its type and mount point, not by a letter alone, and read-only is checked in every mount table.
Each mount form has its own test.

**The place in the runner instance.** **[measured]** Rootless Podman does not see a disk mounted
after its first start (first probe). With the unit below, a mount made after Podman's first
start was in all mount tables read-only, a container read it, and the unmount reached all of
them (second probe, elevated caller). So on a Windows host `install` and `update` give the runner
instance a
unit that runs before the user's manager, and with it before Podman: `/srv/airlock-vault`
(root's, 0755) is bound onto itself and made a shared mount; the unit does nothing where that
folder is a mount point already. `doctor` checks it
(`runner_vault_parent_shared`). The folder, the unit file and `/home` (the parent of the runner user's
home) join `linux.ROOT_FOLDERS`, the folders checked before root writes there.

**The ordinary caller.** **[measured]** (hand test, once, one computer) From an ordinary window,
with a throwaway instance and the unit above: a disk attached by an elevated window was mounted in
the runner instance, was
read-only in every mount table that showed it, a container read it and could not write, the
unmount worked and no mount table named the disk afterwards; after the elevated window was closed
by its X the mount left behind could be unmounted. **[measured]** there also: **not every mount
namespace showed the disk**, and the command's namespace was that of process 1. So no single mount
table answers whether the disk is mounted: the look after closing, the read-only check and
`doctor`'s drive check read the mount table of **every process and thread**, and the kit does not
rely on a mount
reaching all of them. **[not tested]** A mount made after Podman had first run for an elevated
caller.

**Swap.** WSL's swap is a file on the unencrypted disk. `/proc/swaps` in the runner instance must
name none (`swap_on`). The owner sets `[wsl2] swap=0` in `.wslconfig` and restarts WSL, which
empties the output
area; the kit
never writes that file.

### 13.6 Closing

Closing runs after success, every refusal above, every error, Ctrl-C, a signal, a time-out and
an agent program that appears (13.8), in this order.

1. **holder**, on the launcher's word or at the end of its input: end and remove every run
   container and confirm it gone, again before each try of the unmount; unmount; check that no mount table of any process or thread
   still names the drive, at any path (**[measured]** an unmount reports success while a
   container still has the
   disk, first probe). A **dead mount**, whose disk is already detached, is unmounted the same
   way: **[measured]** it stays listed and reading gives "No such device"; **[not tested]** that
   unmounting removes it from all tables. A mount command that is given up, for its time or an
   interruption, is ended with everything in its session; signals wait while it runs; and after
   one that did not succeed the tables are looked at twice, a second apart (**[not tested]** on a
   real host whether that is enough). Step 1 does not touch the output
   area. Report
   `released` or why not.
2. **launcher:** if the holder does not answer in time, stop the runner instance
   (`wsl.exe --terminate`; this empties the output area). Then tell the helper to close.
3. **helper:** lock without force, a few tries over 30 seconds; if something still has a file
   open, lock with force **only if the disk reports read-only**, where nothing can be lost.
   A disk that does not, such as one the owner attached and may be writing to, is left as it
   is: `not-closed`, with the manual steps. **[measured]** Locking
   without force worked in all three read-only cases and in the one read-write counter-check of
   one run; another run refused it once (`0x80070005`), which did not happen again. Close the
   attachment. Check that the image
   reports not attached. Report `closed`, or `closed-forced`.
4. **launcher:** check that the disk file can be opened for itself alone and that the letter no
   longer leads to the volume. This exclusive open on the Windows side is **the proof** that
   the vault is closed; the mount tables of step 1 are a first look. Only then print
   `vault <label> closed`, with `(forced)` if so.

If any step fails, the command prints `VAULT <LABEL> IS NOT CLOSED`, which step failed, and the
manual part, and ends with exit code 2; the helper's window stays open with the same text.
Manual: close windows and programs that use the drive; `wsl.exe --terminate <runner instance>`,
and only if that does not help `wsl.exe --shutdown` (both empty the output area); in an
administrator's PowerShell
`Dismount-DiskImage -ImagePath <file>`; check that `Get-DiskImage -ImagePath <file>` shows
`Attached` as `False`; if not, **Restart** the computer. ("Shut down" with Windows' fast startup
is not a restart.)

**If a part dies**, another one notices it:

| Dies | Who acts | What it does |
|---|---|---|
| launcher (killed, window closed) | holder, at the end of its input | step 1 |
| | helper, at the end of the pipe or of the launcher's process | gives the holder 30 seconds, then stops the runner instance (which empties the output area), locks with force, detaches |
| holder or its `wsl.exe` | launcher | stops the runner instance (which empties the output area), then tells the helper to close |
| helper (killed, window closed, log-off) | Windows | detaches with the handle (**[measured]** when killed and when its window is closed; **[inferred]** for log-off) |
| | launcher | tells the holder to release, which unmounts the dead mount; checks, reports |
| nothing; the time limit passes | helper | as for a dead launcher. The limit is the owner's maximum `time_limit` plus 15 minutes |

Stopping the runner instance ends whatever else runs in it, and the output area, held in
memory, is emptied: by `--terminate`, by `wsl.exe --shutdown` and by a restart. So a vault is
not opened while an output waits there (13.5, step 2). **[measured]** The holder's input
ends when an elevated `wsl.exe` is killed or its input is closed, and an ordinary caller's
`--terminate` stops an instance that an elevated one started. **[not tested]** The end of input
for an ordinary caller's `wsl.exe`, and an elevated window stopping an instance of an ordinary
one; the helper's lock and detach need neither. **[not tested]** Whether `--terminate` starts
WSL's virtual machine, elevated, when nothing runs: the helper looks first
(`wsl.exe --list --running`) and leaves an instance that is not running alone.

### 13.7 What can be left, and what the next command does

"Refuse" means `left_open` or the named code, with the line `run airlock vault close <label>`.
Two codes of step 2 have a message of their own instead, since closing does not help with them:
`output_unreleased` says that the output area is not empty and that the way out is releasing
the output (planned) or `airlock clear`; `output_unreadable` that the area cannot be listed.

| Left behind | From | Next `vault try` or `run` | Other commands |
|---|---|---|---|
| attached (locked or unlocked) | a helper that is still running (not closed, or hung), or the owner's own attachment | refuse (step 3) | `doctor`: `vaults_closed` wrong |
| mounted in the instance | holder and launcher killed | refuse (step 2) | `doctor`: `runner_drives_not_mounted` wrong (no lock holder) |
| mounted, a container running | `wsl.exe` killed (that does not end the container, the probe) | refuse (step 2) | `preview` removes the container and runs; it mounts no vault |
| a mount whose disk is gone | helper ended while mounted | refuse (step 2) | `doctor` wrong |
| a container in state `Created` | WSL stopped (the probe) | removed under the run lock, then go on | as `preview` does (12.3) |
| an open run in the ledger | a run that ended without its end entry | refuse (`run_open`); nothing is cleared | closed by a person (`closed_by_person`, section 6) |
| nothing attached | restart, `--shutdown` (the output area is emptied) | go on | |

**Until `airlock vault close` exists**, the way out after a killed holder is ending the runner
instance (`wsl.exe --terminate <runner instance>`; this empties the output area).

`airlock vault close <label>` clears the first four, except an attachment that does not report
read-only (13.6): the holder's step 1 (it refuses while
another holder has the vault lock), then the helper in mode `close`, then step 4. Nothing is
ever cleared by opening again. **[not tested]** What the helper in mode `close` can do to the
handle-bound attachment of a helper that hangs. If it cannot detach it, `vault close` says to
close that helper's window or end its process, which detaches (measured for a killed process).
`update` refuses while the vault lock is held. There is no
watcher: an attachment the owner made by hand stays until the owner or a restart ends it.

### 13.8 Agent programs on Windows

A reminder against mistakes, not a wall (13.1). The launcher looks at the processes of the
owner's account by name. Left out are its own process and the helper it has started, told apart
by that very process and never by a name.

The **script hosts** are `node.exe`, `bun.exe`, `deno.exe`, `python.exe`, `pythonw.exe`,
`py.exe`, `powershell.exe` and `pwsh.exe`. For one of them the launcher also reads the command
line, takes from it the script or module that runs, and matches that against fixed patterns, never
a part of the whole line; it never shows it. The kit's list names the programs of Claude (desktop
and command line), Codex, Cursor, Windsurf, Copilot's command line, Gemini's command line and
aider. The owner adds further ones (13.2). The project cannot change the list. **Tray,
background and updater processes of a listed program count** and must be quit first.

A program on the list refuses with `agent_running`, which names the program from the list and
neither its path nor its arguments. A list of processes that cannot be read refuses
(`processes_unreadable`). A script host of the owner's whose command line cannot be read refuses
with `command_unreadable`, which names the file name and the process number, never a command
line. The kit's own elevated commands in another window can cause that: end them first.

**An owner that cannot be read** counts as the owner's own, if the process's name is on the list
or is a script host, so that such a one does not pass unnoticed. Other processes are passed over
then: without administrator rights the owners of the system's processes cannot be read
**[inferred]**, and refusing for those would refuse on every computer.

During the looks while a vault is open, `command_unreadable` counts like `agent_running`: the
vault is closed.

**Not recognised.** A renamed program, an agent that lives inside an editor as an extension, an
agent in a browser or in another WSL distribution, and a process known to be of another account.

**When it looks.** Before the elevation prompt (step 3), again right before the disk is attached
(step 4), and then every 5 seconds for as long as the vault is open.

**A program that appears while the vault is open** closes it in the order of 13.6, and the command
ends with `agent_running`. What runs in the vault at that moment is interrupted as by Ctrl-C. The
container is ended and removed, nothing of its output is read or released, the run gets its end
entry in the ledger, and nothing resumes by itself. The owner quits the program and starts again.

**Invented data.** The check is off only if **both** the owner's settings entry of the vault and
the last line of the marker on its disk say `simulated`. A project can set neither. The mark on
the disk can be read only once the disk is mounted, so the looks of steps 3 and 4 go by the
settings entry, and a disk that does not agree closes the vault at once (`simulated_differs`).
So a real disk under settings that say `simulated = true` by mistake is unlocked and mounted
without the check until the marker is read, and closed then. The summary shown before opening
says that the check is off.

### 13.9 Doctor, self-test, trying a vault, and `run`

`doctor` and `selftest` keep treating every Windows drive as wrong, with one exception in the
runner instance: drive mounts only at `/srv/airlock-vault/disk` (and a container's `/data` of
it), read-only, all of one letter, **while the vault lock is held**, judged over the mount table
of every process and thread. Then the check is `ok` with the note `vault open`. Every way WSL serves
a drive
(`drvfs`, `9p`, `virtiofs`) counts as a drive, and `drives_not_mounted` recognises all three and
looks at the mount table of every process and thread. In the agent instance there is no exception.
`doctor` also reports
`runner_vault_parent_shared` and, planned, `vaults_closed` and `vault_helper_current`. Another
distribution of the owner's that starts while a vault is open may mount the drive by itself; the
kit does not look into it.

```text
airlock vault try <label>
```

opens the vault as above, runs a fixed script in a container of an approved image (no project
code), closes it and proves it closed. It prints only

```text
marker: yes
container can read: yes
container cannot write: yes
entries at the top of /data: <number>
vault <label> closed
```

The script counts entries, reads one byte of the first ordinary file it finds into nothing, and
tries to create a file in `/data`, only after the mount table has shown read-only. The kit takes
only lines of that fixed form from its output and shows no other output and no error message of
the container, which could name a file. Exit code 0 only with three times `yes` and closed. For a
vault of invented data every line
about the vault calls it so (`vault <label> (simulated) closed`), and so does the ledger entry of
a planned `run`.

**For the planned `run`.** On the Windows side a context manager does 13.5 and 13.6:

```python
@contextmanager
def opened(owner: OwnerSettings, label: str, host: Host, ...) -> Iterator[OpenVault]: ...
@dataclass(frozen=True)
class OpenVault:
    label: str; id: str; simulated: bool
class VaultNotClosed(Exception): ...
```

- No path goes from Windows into the instance: the use process derives the data folder from the
  label and the runner host's own copy of the settings. `vault.verify(owner, label)` is what
  `before_start` is to call: mount table and marker, or it raises and no container starts.
- `execute` copies nothing and removes nothing in the folder (section 12.6).
- `opened` clears no container while the ledger has an open run.
- A signal and the end of its input are an interruption to the use process, which then writes the
  run's end entry. After a power cut or a stopped instance no end entry can be promised; a person
  closes such a run (`closed_by_person`).
- Leaving `opened` raises `VaultNotClosed` if the vault is not closed, also when the body raised
  (that error stays attached to it). Nothing may be released then.

`run` and `release` are not part of this section.

### 13.10 Tests

| Point | With fakes | For real, on GitHub's Windows machine (new small BitLocker disk, invented files) |
|---|---|---|
| settings, the helper's two files | every refused value; an old file without vaults; `vault_identity`; `vault_attached`; outdated or untrusted files | `setup`; an ordinary account cannot change either file |
| marker, access list | exclusive creation; each refused principal | a wrong marker closes and refuses; a volume readable by Users is refused |
| opening | each refusal of 13.5 in turn, an unreleased output among them, and that closing followed | wrong password; disk already attached; swap on; auto-unlock on |
| closing | an interruption before and after every step; every part silent past its limit; a busy volume; a detach that fails gives NOT CLOSED | open and `try`; kill the launcher, the holder's `wsl.exe`, the helper, in turn; terminate the instance while open |
| next command, `close` | each row of 13.7; `close` with an outdated helper, and on a disk attached read-write, which it leaves | each row the kills above leave |
| doctor | each variant of the exception, and the counter-cases | wrong for a read-write mount, another place, no lock holder; the agent instance's mounts unchanged while open |
| agent programs | found and not found, each name, a script host, a name of the owner's; one that appears between the first two looks, and one that appears while open; a list that cannot be read; a command line or an owner that cannot be read; the helper and the launcher left out; a name that only contains a listed one; a project's file with the table refused; each combination of the two marks of invented data | a harmless program copied under a listed name is found, before opening and while open |
| password | it appears in no argument, environment, pipe line or output | the script types it into the helper's console; search the output, the process list and PowerShell's event log for it |
| how a drive is served | each mount form, read-only and read-write copies | `virtiofs` asked for: refused and closed |
| the helper's surroundings | the fixed module path | a decoy module and a decoy profile in the account's folders are not loaded |
| two parts die at once | each pair | launcher and holder's `wsl.exe` killed together; launcher and helper |
| the letter | the letter leads elsewhere; a serial number that differs | a `subst` on the letter in the ordinary session is refused and closed |
| time limit | the wall clock, with a clock that jumps | the limit runs out while a container holds the disk: closed |

The CI script types the password into the helper's real console window (`WriteConsoleInput`), so
the helper needs no second way in for tests. **The rehearsal on an owner's machine**, with a
practice disk, covers what CI cannot: the elevation prompt, the two windows' different rights,
log-off, sleep and restart.

### 13.11 Not covered

- A program under the owner's account, or with administrator or root rights (13.1); Windows'
  search indexer and virus scanner, which see the drive like any other.
- Copies of data in memory reaching a disk: Windows' page file, hibernation file and crash dumps.
  Encrypt the Windows drive itself.
- Sleep: the vault stays open. Hibernation: the key is in the hibernation file.
- Computers whose policy forbids the helper script (13.4).
- What the run's export carries out of the vault: that is the gate's matter (sections 2 to 9).
- Data still in the memory of WSL's virtual machine after closing.
- That the password is strong, that the disk file has a backup, that it is not in a folder that a
  cloud service copies or locks.

One vault is open at a time: one place, one lock, one use.
