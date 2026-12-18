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

## 1 Configuration: `airlock.toml`

Written by the project, read with `tomllib`. Unknown keys and tables are refused. A file above
`MAX_CONFIG_BYTES` (64 KiB) is refused before it is parsed; a parse that fails in any way,
including deep nesting (`RecursionError`) and an integer literal too long to convert
(`ValueError`), is a `ConfigError`.

```toml
[project]
name = "example"                      # [a-z0-9][a-z0-9_-]{0,39}

[export]
count_mask_below = 10                 # counts from 1 to this minus 1 must be masked, 2 to 1000000
count_base = 1                        # exact counts must be a multiple of this, 1 to 1000000
n_base = 10                           # n must be a multiple of this, 1 to 1000000
estimate_digits = 4                   # significant digits, 1 to 8
max_lines = 2000                      # data lines, 1 to 100000

[limits]
runs_per_day = 0                      # 0 = no limit

[run]
entry = ["quarto", "render", "analysis.qmd"]   # command inside the container, non-empty
steps = ["read", "prepare", "analyse", "export"]  # fixed list for failure reports
memory = "8g"                         # [1-9][0-9]{0,5}[mg]
pids = 512                            # 16 to 65536

[image]
digests = ["sha256:<64 hex>"]         # approved images; may be empty

[hosts.windows]
agent_distribution = "airlock-agents-nodata"
runner_distribution = "airlock-runner-offline"
agent_user = "agent"
runner_user = "runner"

[hosts.windows.image]                 # optional; `install` refuses to create without it
name = "invented-linux"               # [a-z0-9][a-z0-9._-]{0,63}
url = "https://images.example.org/invented-linux.tar"  # https, lower-case host, no query
sha256 = "<64 lower-case hex>"

[hosts.linux]                         # optional; the runner user of `airlock provision`
user = "runner"

[hosts.kit]                           # optional; install and provision refuse without it
wheel = "agent_airlock-0.1.0-py3-none-any.whl"   # agent_airlock-<version>-py3-none-any.whl
sha256 = "<64 lower-case hex>"
```

Every key of `[export]` is required and has no default: each value is the project's (the data
owner's) decision. `templates/airlock.toml` is a commented starting point with suggested values;
advice on choosing them is in `docs/disclosure-settings.md`. The ranges above are not policy;
they only make sure that no protection can be switched off (module constants
`MIN_COUNT_MASK_BELOW`, `MIN_N_BASE`, `MIN_COUNT_BASE`, `MIN_ESTIMATE_DIGITS`,
`MAX_ESTIMATE_DIGITS`, `MIN_LINES`, `MAX_LINES`, `MAX_BASE` in `agent_airlock.config`).
`count_mask_below` must be a multiple of `count_base` and of `n_base`, so that a count at or above
`count_mask_below` cannot round to a number below it; a configuration where it is not is refused.

The settings are shown where a person approves. `settings_text(rules)` is the one line

```text
settings: count_mask_below=<v> count_base=<v> n_base=<v> estimate_digits=<v> max_lines=<v>
```

with the values as decimal integers, and `settings_hash(rules)` is the SHA-256, in lower-case hex,
of that line followed by one line feed. `airlock shape` and `airlock check` print the settings line
and then `settings <hash>` before their shape hash line. Binding an approval to the settings hash
comes with the approval commands; until then the line is shown, not checked.

`[limits]`, `[image]` and `[hosts.windows]` are optional with the defaults shown (`digests`
defaults to empty). The two distribution names must differ also when case is ignored (WSL ignores
it); neither user may be `root`. `[hosts.windows.image]` is optional inside `[hosts.windows]`;
if present, all three keys are required: `url` matches
`https://[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?(?::[1-9][0-9]{0,4})?/[A-Za-z0-9._~/+-]{1,1000}`.
Each of `[hosts.windows]`, `[hosts.linux]` and `[hosts.kit]` is optional; inside each, every key
is required. `[hosts.linux] user` follows the user pattern and is not `root`. `[hosts.kit]` pins
the wheel of this kit that is installed in the runner host: `wheel` matches
`agent_airlock-[0-9][0-9A-Za-z.+]{0,40}-py3-none-any[.]whl` (no path part).
Interface, module `agent_airlock.config`:

```python
class ConfigError(Exception): ...

@dataclass(frozen=True)
class ExportRules:
    max_lines: int; estimate_digits: int; n_base: int; count_base: int; count_mask_below: int
    # no defaults: code cannot build rules without stating every value

@dataclass(frozen=True)
class RunSettings:
    entry: tuple[str, ...]; steps: tuple[str, ...]; memory: str = "8g"; pids: int = 512
    # the defaults serve code that builds settings itself; the file must state both keys

@dataclass(frozen=True)
class WindowsImage:
    name: str; url: str; sha256: str

@dataclass(frozen=True)
class WindowsHost:
    agent_distribution: str; runner_distribution: str; agent_user: str; runner_user: str
    image: WindowsImage | None = None

@dataclass(frozen=True)
class LinuxHost:
    user: str = "runner"

@dataclass(frozen=True)
class KitPin:
    wheel: str; sha256: str

@dataclass(frozen=True)
class Config:
    name: str; export: ExportRules; runs_per_day: int; run: RunSettings
    image_digests: tuple[str, ...]; windows: WindowsHost
    linux: LinuxHost = LinuxHost(); kit: KitPin | None = None

def load_config(path: Path) -> Config: ...      # raises ConfigError
def settings_text(rules: ExportRules) -> str: ...
def settings_hash(rules: ExportRules) -> str: ...
def parse_config(text: str) -> Config: ...
```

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

`airlock check <export> --shape <file> --shape-hash <64 lower-case hex>` refuses, before it looks
at the export, if `shape_hash` of the cells parsed from the shape file differs from the given hash.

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
that cannot write its file ends with exit code 2 and one line.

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

One line per file that crosses, in either direction, and per approval. A text file of JSON lines.

Each line is one JSON object, serialised canonically: keys sorted, separators `,` and `:`, ASCII
only, one line feed at the end. Fields, all required:

| Field | Content |
|---|---|
| `seq` | running number, from 1 |
| `time` | UTC, `YYYY-MM-DDTHH:MM:SSZ`; not earlier than the previous line's (`time_order`); equal is allowed |
| `direction` | `in`, `out` or `internal` |
| `purpose` | `code`, `request`, `shape`, `image`, `export`, `masked_log`, `form`, `selftest`; an entry with purpose `export` and decision `approved` must have a file and its hash (`export_without_hash`) |
| `file` | file name without folder, `[A-Za-z0-9][A-Za-z0-9_.-]{0,127}`, or `""` |
| `size` | bytes, 0 to 2^53 |
| `sha256` | 64 lower-case hex digits, or `""` when there is no file |
| `commit` | 40 lower-case hex digits, or `""` |
| `image` | `sha256:<64 hex>`, or `""` |
| `decision` | `approved` or `refused` |
| `by` | `[a-z0-9][a-z0-9_-]{0,39}` |
| `prev` | SHA-256 (hex) of the bytes of the previous line including its line feed; 64 zeros in the first line |

Module `agent_airlock.ledger`:

```python
class LedgerError(Exception): ...

@dataclass(frozen=True)
class Entry: ...                       # the fields above

def append(path: Path, *, direction: str, purpose: str, file: str, size: int, sha256: str,
           commit: str, image: str, decision: str, by: str, now: datetime | None = None) -> Entry: ...
def verify(path: Path) -> tuple[Entry, ...]: ...     # raises LedgerError naming the first bad line
def head(path: Path) -> str: ...                     # SHA-256 of the last line; 64 zeros if empty or absent
def file_sha256(path: Path) -> tuple[int, str]: ...  # size and hash of a file
```

`append` verifies the whole ledger first and refuses to write to one that does not verify. It
validates every field and raises only `LedgerError`, whatever the argument values or types; it
refuses a time earlier than the last line's, and an entry that would take the file above
`MAX_LEDGER_BYTES` (`too_large`, nothing written). A missing file is an empty ledger. The ledger is read
as described under "Regular files only", with a limit of `MAX_LEDGER_BYTES` (64 MiB); the read
codes are `LedgerError` messages, and `airlock ledger-verify` reports them with exit code 2.

What `verify` establishes: it detects a changed, removed, inserted or reordered line only as long
as the lines after it were not recomputed. Whoever can write the file can rewrite the whole chain
from the changed line on, or cut lines off the end, and the result verifies. Such a change is
detectable only against a head stored where the writer cannot reach it; this version does not yet
store one (`head` gives the value to store). There is no locking yet: two writers at the same time
can interleave and break the chain.

## 7 Runner command

Module `agent_airlock.runner`. A pure function builds the container command; nothing is started.

```python
class RunnerError(Exception): ...

@dataclass(frozen=True)
class RunPaths:
    code: str; data: str; out: str     # absolute POSIX paths on the runner host

def podman_argv(config: Config, paths: RunPaths, image_digest: str) -> list[str]: ...
```

The result is, in this order: `podman`, `run`, `--rm`, `--network=none`, `--read-only`,
`--cap-drop=ALL`, `--security-opt=no-new-privileges`, `--userns=keep-id:uid=65534,gid=65534`, `--user=65534:65534`,
`--tmpfs=/tmp:rw,noexec,nosuid,size=1g`, `--memory=<memory>`, `--pids-limit=<pids>`,
`--env=HOME=/tmp`, `--workdir=/code`, `--volume=<code>:/code:ro`, `--volume=<data>:/data:ro`,
`--volume=<out>:/out:rw`, `--pull=never`, `--http-proxy=false`, the image as `<image_digest>`
(podman accepts an image ID in this form), then the entry command. `--memory-swap=<memory>`, with
the same value as `--memory`, follows `--memory`, so that no swap is added on top of the limit.
`--http-proxy=false` keeps podman from copying the host's proxy variables into the container.

`RunnerError`, with one of these messages:

| Code | When |
|---|---|
| `bad_digest` | `image_digest` is not a string `sha256:<64 lower-case hex>` |
| `digest_not_approved` | it is not in `config.image_digests` |
| `bad_path` | a path is not a string, not absolute, is `/`, holds a byte outside printable ASCII, `:` or `,`, or an empty, `.` or `..` segment |
| `paths_overlap` | two of the three paths are equal or one lies inside another, also when compared ignoring ASCII case (a Windows-backed mount is case-insensitive) |
| `bad_memory` | `memory` does not match `[1-9][0-9]{0,5}[mg]`, the pattern of section 1 (`config.MEMORY_PATTERN`, used by both) |
| `bad_pids` | `pids` is not an integer from 16 to 65536 |
| `bad_entry` | the entry is empty, holds a non-string, starts with an empty string or holds a NUL |

Not yet limited by the command: the run time; CPU; the size of what is written to `/out`; and the
container's stdout and stderr, which go to podman's log driver on the host.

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

def doctor(windows: WindowsHost, run: Runner,
           expected: linux.Expected | None = None) -> tuple[Check, ...]: ...
# Without `expected`: the checks of CHECK_NAMES. With it, also the runner host's checks of
# agent_airlock.hosts.linux (LINUX_CHECK_NAMES), prefixed runner_: ALL_CHECK_NAMES.
def real_runner(argv: Sequence[str]) -> CommandResult: ...   # subprocess, 30 s timeout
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
| `agent_drives_not_mounted` | `ls -A /mnt` exits 0, and for every entry that is a single ASCII letter `ls -A /mnt/<letter>` exits 0 with empty output; and `cat /proc/mounts` exits 0 with at least one line, every line has at least four space-separated fields, and no line has filesystem type `drvfs`, or type `9p` with an option `aname=drvfs` (wherever it is mounted). Any other exit code, a missing `/mnt` or a non-empty drive folder is `wrong`. The `/proc/mounts` pattern is taken from WSL's documented behaviour (WSL's own 9p mounts, such as its driver folders, have other `aname` values and are not flagged); it has not yet been checked against a real instance |
| `runner_distribution_exists` | as above for the runner distribution |
| `runner_distribution_wsl2` | as above |
| `runner_automount_off` | as above, in the runner's `/etc/wsl.conf` |
| `runner_interop_off` | as above |
| `runner_systemd_on` | it has `[boot] systemd = true` (exactly lower-case `true`) |
| `runner_user_exists` | as above |
| `runner_user_no_sudo` | as above |
| `runner_drives_not_mounted` | as above, in the runner distribution |

Every command inside a distribution starts with `windows.wsl_exec(name, user)`:
`wsl.exe -d <name> -u <user> --exec /usr/bin/env PATH=<windows.FIXED_PATH>`.

With `expected`, the checks of the runner host follow, each prefixed `runner_`:
`systemd_running`, `podman_version`, `subids`, `linger`, `cgroup_delegated`, `podman_rootless`,
`output_area`, `kit_installed` (conditions in `docs/install-linux.md`, section 5). They are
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

## 9 Install, provision and self-test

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

class RealHost: ...        # subprocess without a shell; a timeout, OSError or more than
                           # MAX_OUTPUT (8 MiB) on stdout or stderr gives code 127; sha256
                           # reads with the checks of read_limited (files.sha256_limited)
```

Module `agent_airlock.hosts.plan`: `Step` (a command with optional standard input, a condition
`unless` that must exit 1 for the step to run, a requirement on its output, or a folder to
make), `Plan`, `print_plan`, `run_steps` (stops at the first failing step, never removes),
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
            instances_dir: str, settings: linux_install.Settings) -> int: ...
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

Self-test: module `agent_airlock.selftest` and `agent_airlock.hosts.windows_selftest`:

```python
@dataclass(frozen=True)
class Result:
    name: str; status: str; reason: str     # "ok", "failed" or "not_run"; reason a fixed text

def exit_code(results: Sequence[Result]) -> int: ...  # 0 all ok, 1 one failed, 2 else

def runner_selftest(config: Config, host: Host, image_digest: str, secret: str,
                    target: linux.Target, expected: linux.Expected) -> list[Result]: ...
def gate_checks(rules: ExportRules, secret: str, planted_export: bytes | None) -> list[Result]: ...
def container_checks(config: Config, host: Host, prefix: Sequence[str], image_digest: str,
                     secret: str) -> tuple[list[Result], bytes | None]: ...
def agent_selftest(config: Config, host: Host) -> list[Result]: ...   # windows_selftest
```

The launcher: `airlock` (`agent_airlock.cli:entry`) on Windows forwards the subcommands of
`cli.FORWARDED` (`shape`, `check`, `ledger-verify`) into the runner instance as `wsl.exe -d
<runner> -u <runner user> --exec /usr/local/bin/airlock <subcommand> <args>`. `cli.main` itself
never forwards. The check names and their conditions are listed in the two guides. The container
scripts are fixed texts in `agent_airlock.selftest`; no configuration value enters them.
