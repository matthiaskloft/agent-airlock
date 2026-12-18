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
of that line followed by one line feed. `airlock shape`, `airlock approve` and `airlock check` print
the settings line and then `settings <hash>`. `airlock approve` records the settings hash in the
ledger, and `airlock check` refuses an export whose run, or whose configuration at the time of the
check, has another one (section 9).

`[limits]`, `[image]` and `[hosts.windows]` are optional with the defaults shown (`digests`
defaults to empty). The two distribution names must differ also when case is ignored (WSL ignores
it); neither user may be `root`. Interface, module `agent_airlock.config`:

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
class WindowsHost:
    agent_distribution: str; runner_distribution: str; agent_user: str; runner_user: str

@dataclass(frozen=True)
class Config:
    name: str; export: ExportRules; runs_per_day: int; run: RunSettings
    image_digests: tuple[str, ...]; windows: WindowsHost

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

One line per file that crosses, in either direction, per approval and per run. A text file of
JSON lines.

Each line is one JSON object, serialised canonically: keys sorted, separators `,` and `:`, ASCII
only, one line feed at the end. Fields, all required:

| Field | Content |
|---|---|
| `seq` | running number, from 1 |
| `time` | UTC, `YYYY-MM-DDTHH:MM:SSZ`; not earlier than the previous line's (`time_order`); equal is allowed |
| `direction` | `in`, `out` or `internal` |
| `purpose` | `code`, `request`, `shape`, `image`, `export`, `masked_log`, `form`, `selftest`, `approval`, `run`; an entry with purpose `export` and decision `approved` must have a file and its hash (`export_without_hash`) |
| `file` | file name without folder, `[A-Za-z0-9][A-Za-z0-9_.-]{0,127}`, or `""` |
| `size` | bytes, 0 to 2^53 |
| `sha256` | 64 lower-case hex digits, or `""` when there is no file |
| `commit` | 40 lower-case hex digits, or `""` |
| `image` | `sha256:<64 hex>`, or `""` |
| `decision` | `approved` or `refused` |
| `by` | `[a-z0-9][a-z0-9_-]{0,39}` |
| `prev` | SHA-256 (hex) of the bytes of the previous line including its line feed; 64 zeros in the first line |

Entries with purpose `approval` or `run` have more fields, and only they have them (any other set
of keys is `bad_keys`):

| Field | On | Content |
|---|---|---|
| `shape` | `approval`, `run` | SHA-256 of the shape (section 9), 64 lower-case hex digits |
| `settings` | `approval`, `run` | SHA-256 of the settings line (section 1) |
| `images` | `approval`, `run` | SHA-256 of the image list (section 9) |
| `run` | `approval`, `run` | SHA-256 of the run settings, all of `[run]` (section 9) |
| `approval` | `run` | the `seq` of the approval the run claims, an integer from 1 to `seq - 1`; 0 for none |

Rules for these entries, each with its code (`line <n>: <code>` from `verify`, `<code>` from
`append`):

| Code | When |
|---|---|
| `bad_binding` | one of `shape`, `settings`, `images`, `run` is not 64 lower-case hex digits |
| `bad_direction` | the direction is not `internal` |
| `binding_without_commit` | `commit` is empty |
| `bad_file`, `bad_image` | an approval has a file, a size other than 0 or an image (the hashes say what is approved) |
| `run_without_export` | a run has no file: it names the bytes of the export it produced |
| `run_without_image` | a run has no image: it names the one image that ran |
| `bad_approval` | `approval` is not an integer from 0 to `seq - 1` |
| `bad_approval_ref` | `approval` names a line that is not an approval |
| `no_approval` | a run is `approved` but claims none |
| one of `approval_refused`, `commit_differs`, `settings_differs`, `images_differs`, `run_differs`, `shape_differs`, `approval_used` | a run is `approved` but does not follow from the approval it claims (section 9, `bind_code`); the first that applies, in this order |
| `run_decision` | a run is `refused` but follows from the approval it claims |

A run's decision is not chosen by its writer: it is `approved` exactly when the run follows from
the approval it claims. So a refused run never uses an approval, and a run cannot be marked
refused to free its approval for another.

Module `agent_airlock.ledger`:

```python
class LedgerError(Exception): ...

@dataclass(frozen=True)
class Entry: ...                       # the fields above

def append(path: Path, *, direction: str, purpose: str, file: str, size: int, sha256: str,
           commit: str, image: str, decision: str, by: str, now: datetime | None = None,
           shape: str | None = None, settings: str | None = None, images: str | None = None,
           run: str | None = None, approval: int | None = None) -> Entry: ...
    # shape, settings, images, run: given for `approval` and `run` only; approval: for `run` only
def verify(path: Path) -> tuple[Entry, ...]: ...     # raises LedgerError naming the first bad line
def bind_code(run: Entry, approval: Entry, used: Set[int]) -> str | None: ...  # section 9
def head(path: Path) -> str: ...                     # SHA-256 of the last line; 64 zeros if empty or absent
def file_sha256(path: Path) -> tuple[int, str]: ...  # size and hash of a file
```

`append` verifies the whole ledger first and refuses to write to one that does not verify. It
validates every field and raises only `LedgerError`, whatever the argument values or types; it
refuses a time earlier than the last line's, and an entry that would take the file above
`MAX_LEDGER_BYTES` (`too_large`, nothing written), and applies the rules between lines (time order,
and the rules for runs above) as `verify` does. A missing file is an empty ledger. The ledger is read
as described under "Regular files only", with a limit of `MAX_LEDGER_BYTES` (64 MiB); the read
codes are `LedgerError` messages, and `airlock ledger-verify` reports them with exit code 2.

What `verify` establishes: it detects a changed, removed, inserted or reordered line only as long
as the lines after it were not recomputed. Whoever can write the file can rewrite the whole chain
from the changed line on, or cut lines off the end, and the result verifies. Such a change is
detectable only against a head stored where the writer cannot reach it; this version does not yet
store one (`head` gives the value to store). There is no locking yet: two writers at the same time
can interleave and break the chain. For the approval binding this means: cutting off a run entry
frees the approval it used, and an appended approval verifies whoever wrote it (section 9).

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

def doctor(windows: WindowsHost, run: Runner) -> tuple[Check, ...]: ...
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
| `agent_user_no_sudo` | the user exists with a uid above 0; `id -nG <agent_user>` exits 0 and names none of `root`, `sudo`, `admin`, `wheel`, `adm`, `docker`, `podman`, `lxd`, `incus`; `id -G <agent_user>` and `id -g <agent_user>` exit 0 and print decimal ids none of which is 0 (gid 0 is `wrong` whatever the group is called); and, as that user, `sudo -n true` exits 1 |
| `agent_drives_not_mounted` | `ls -A /mnt` exits 0, and for every entry that is a single ASCII letter `ls -A /mnt/<letter>` exits 0 with empty output; and `cat /proc/mounts` exits 0 with at least one line, every line has at least four space-separated fields, and no line has filesystem type `drvfs`, or type `9p` with an option `aname=drvfs` (wherever it is mounted). Any other exit code, a missing `/mnt` or a non-empty drive folder is `wrong`. The `/proc/mounts` pattern is taken from WSL's documented behaviour (WSL's own 9p mounts, such as its driver folders, have other `aname` values and are not flagged); it has not yet been checked against a real instance |
| `runner_distribution_exists` | as above for the runner distribution |
| `runner_distribution_wsl2` | as above |
| `runner_user_exists` | as above |
| `runner_user_no_sudo` | as above |
| `runner_podman_rootless` | as the runner user, `podman info --format json` exits 0 and reports rootless |

Rules: `wsl.exe` prints UTF-16 little endian, sometimes with a byte order mark and null bytes;
decode it as such. Never read message texts: use exit codes, the distribution names, the last
column of `--list --verbose`, and the output of commands run inside a distribution (UTF-8).
Commands inside a distribution are run as `wsl.exe -d <name> -u <user> -- <command...>` with `root`
as the user unless the table says otherwise. Every command is passed as a list; no shell string is
built from configuration values. A drive letter taken from the output of `ls` is checked against
`[A-Za-z]` before use.

`/etc/wsl.conf` is first checked as raw bytes and text, and the setting is `wrong` if it holds a
byte other than printable ASCII, tab and line feed (a carriage return is allowed only right before
a line feed, for a file written on Windows); a line starts with whitespace followed by something
other than a comment or nothing; a key line uses `:` instead of `=`; a section line has text after
its `]`; a section name or key equals one of `automount`, `interop`, `enabled`,
`appendWindowsPath` only when case is ignored; or a section `automount` or `interop`, or a key in
one of them, occurs more than once. These rules refuse the differences between `configparser` and
WSL's parser that are known here; they do not prove that no other difference exists. Then it is
parsed with `configparser`; a value counts as false only if it is exactly lower-case `false` after
ASCII spaces and tabs are removed from both ends (`False`, `FALSE` are `wrong`).

What the checks establish, and what they do not:

- `agent_automount_off` and `agent_interop_off` read the file `/etc/wsl.conf`, not the state of
  a running instance; the file applies at the next start of the distribution.
- `*_user_no_sudo`: `sudo -n true` failing shows that this user cannot run sudo without a
  password. It does not rule out a restricted sudoers rule for some other command, `su` with a
  known password, or any other route to root (a set-uid program, a writable system file).
- `agent_drives_not_mounted` covers drives mounted at the time of the check.
- The runner distribution's automount, interop and network settings are not checked.
- All WSL 2 distributions of a user share one virtual machine and one kernel; the doctor does not
  and cannot check the isolation between them.

## 9 Approval binding

Module `agent_airlock.binding`. `airlock check` passes an export only if the ledger holds a run
entry with exactly those bytes, and that entry follows from an approval no earlier run used, under
the configuration in force at the check.

**Precondition: the agent zone cannot write the ledger.** The entries carry no secret and no
signature. Whoever can write the ledger file can append an approval that verifies, rewrite the
chain from any line on, or cut lines off the end. Cutting lines off the end also frees an approval
that a run had used. `airlock approve` does not check who runs it, so an agent that can run the
command and reach the ledger can approve its own shape. Where the ledger lives, who may write it,
and where its head is stored are not part of this section. They are open decisions (section 6).
Without that precondition, `check` shows only that the ledger is consistent.

### What is bound

An approval and a run each carry five values. The commit is the ledger's `commit` field. The four
hashes are SHA-256, in lower-case hex, of these byte forms. Each form is ASCII with line feeds
only, built only from validated values, so the same input gives the same bytes on every platform:

| Value | Byte form |
|---|---|
| `shape` | `shape_bytes` of the cells (section 3): the header and one line per cell with table, row, column, kind, and the text of labels; no other values. This is what `render_text` shows the person, reduced to its structure. For a run, it is the shape of the export the run produced |
| `settings` | `settings_text` of `[export]` followed by one line feed (section 1) |
| `images` | the line `images`, then each digest of `[image] digests` in sorted (byte) order, each line ending in a line feed. The order in the file does not count |
| `run` | `run_bytes` of `[run]`: the line `run`, then one block per field of `RunSettings` in order of the field names. A text field is one line `<name> <text>`. An integer is `<name> <decimal>`. A list of texts is `<name> <count>`, then each text on its own line. Every line ends in a line feed. Texts are 1 to 4096 characters of printable ASCII, so none holds a line feed and the form reads back exactly. The fields are taken from the dataclass itself, so a field added to `[run]` is bound without a change to `run_bytes`; a field whose type has no form here is refused (`ValueError`), never left out |

The four forms begin differently (`table`, `settings: `, `images`, `run`), so one cannot be taken
for another. For an approval, `settings`, `images` and `run` come from the configuration when the
approval is made; for a run, from the configuration the run was started with. Tests fail when a
field of `ExportRules` is missing from `settings_text`, or a field of `RunSettings` from
`run_bytes`.

### Commands and functions

```python
CODES = ("export_refused", "image_not_approved", "not_recorded", "no_approval", *ledger.BIND_CODES)

class BindingError(Exception): ...                   # its message is one of CODES

def images_bytes(digests: Sequence[str]) -> bytes: ...
def run_bytes(run: RunSettings) -> bytes: ...
def binding_of(config: Config, shape_hash: str, commit: str) -> Binding: ...
def binding_bytes(bound: Binding) -> bytes: ...
def binding_hash(bound: Binding) -> str: ...         # SHA-256 of binding_bytes
def approve(path: Path, config: Config, approved: Sequence[Cell], *, commit: str, by: str,
            now: datetime | None = None) -> Entry: ...
def record_run(path: Path, config: Config, data: bytes, *, file: str, commit: str, image: str,
               approval: int, by: str, now: datetime | None = None) -> Entry: ...
def check(entries: Sequence[Entry], config: Config, data: bytes, cells: Sequence[Cell]) -> Entry: ...
```

- `airlock shape <export>` shows everything an approval would bind: the shape; the settings line
  and `settings <hash>`; the image list and the run settings in their byte forms; then
  `shape <hash>`, `images <hash>`, `run <hash>`; and last `binding <hash>`. The binding hash is the
  SHA-256 of `binding_bytes`: the line `binding`, then `shape <hash>`, `settings <hash>`,
  `images <hash>` and `run <hash>`, each line ending in a line feed. The commit is not part of it,
  because the person types the commit.
- `airlock approve <shape file> --binding-hash <hash> --commit <40 hex> --ledger <file> --by <name>`
  parses the shape file. Before it writes, it refuses if the binding hash of the shape file and
  the configuration it reads is not the one given. So what is written is what the person saw at
  `shape`, configuration included. It then appends an approval entry: direction `internal`,
  purpose `approval`, decision `approved`, no file, no image, the commit, and the four hashes. It
  prints what `shape` prints, then `commit <commit>`, and last `approval <seq>`. Exit code 2,
  with one line on stderr and no `refused:`: a malformed hash, commit or name, or a ledger that
  cannot be read or written. Exit code 1, with `refused: ...` on stdout: a shape file that is not
  valid, a binding hash that differs, or a ledger that does not verify (`refused: ledger: <code>`).
- `record_run` is what the planned `airlock run` is to call once a run has ended. Nothing calls it
  yet. It refuses an export that does not pass the rules (`export_refused`) and an image that is
  not in the configuration (`image_not_approved`). Otherwise it appends a run entry: direction
  `internal`, purpose `run`, the export's file name, size and hash, the commit, the image, the four
  hashes of what ran, the approval claimed, and the decision that follows from them. There is no
  command for it: a run is to be recorded by the program that ran it.
- `airlock check <export> --ledger <file> [--shape <file>]` reads the export, applies the rules
  (section 2) and verifies the ledger. Then it refuses with `refused: binding: <code>`, giving the
  first code that applies, in this order:

| Code | When |
|---|---|
| `not_recorded` | no run entry has the SHA-256 of the export's bytes. If several have, the latest counts |
| `no_approval` | the run claims no approval |
| `approval_refused` | the approval it claims was recorded as refused |
| `commit_differs` | the run's commit is not the approved commit |
| `settings_differs`, `images_differs`, `run_differs`, `shape_differs` | that hash of the run differs from the approval's |
| `approval_used` | an earlier approved run claims the same approval |
| `settings_differs`, `images_differs`, `run_differs`, `shape_differs` | the configuration now, or the export's shape, differs from the approval's |
| `image_not_approved` | the image the run names is not in `[image] digests` now. The ledger holds only the hash of the list; equal list hashes do not show that the run's image is on the list, so `check` tests it |

  With `--shape`, a refusal `shape_differs` is followed by the differences between the export and
  that shape file (section 3). `check` writes nothing and may be repeated.

### Single use

An approval is used by the first run that follows from it. A later run that claims it is recorded
as refused, and its export does not pass (`approval_used`). So a person approves each real run.
Reason: an approval is a person's look at one preview. If it could be reused, any number of runs on
the real data would go out under one look, and the differences between their exports carry
information that no single export does. Whether an approval should instead be reusable for a
number of runs or a time is open: the maintainer decides.

### What the binding does not establish

- **That the ledger is out of the agent's reach.** See the precondition above. Until the ledger's
  place, who may write it, and a stored head are decided and built, a passing `check` does not
  show that a person approved.
- **That a run happened.** There is no `airlock run`, and nothing calls `record_run`. A run entry
  says what ran only because whoever wrote it says so. `check` passing shows that the ledger is
  consistent, not that a run took place. In particular, nothing today binds:
  - which image digest was actually given to the runner;
  - which code was run, and whether it was the approved commit (the gate neither fetches nor
    compares code);
  - which folder was mounted as data;
  - the Podman command line and its flags (section 7), and the limits it was actually started
    with;
  - that the export's bytes came from that run's output folder.
- **What the images contain.** The image list names images by digest; the gate does not look
  inside them. That the image that ran has the content its digest stands for is up to the
  container engine.
- **The rest of the configuration.** The approval binds `[export]`, `[image] digests` and all of
  `[run]`. It does not bind `[project]`, `[limits]` or `[hosts]`.
- **Who approved.** `--by` is a name, not an identity.
- **Expiry or withdrawal.** An approval does not expire with time, and it cannot be withdrawn yet.
