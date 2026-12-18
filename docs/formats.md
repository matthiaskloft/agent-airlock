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

## 1 Configuration: `airlock.toml`

Written by the project, read with `tomllib`. Unknown keys and tables are refused.

```toml
[project]
name = "example"                      # [a-z0-9][a-z0-9_-]{0,39}

[export]
count_mask_below = 10                 # counts from 1 to this minus 1 must be masked, 2 to 1000000
count_base = 1                        # exact counts must be a multiple of this, 1 to 1000000
n_base = 10                           # n must be a multiple of this, 2 to 1000000
estimate_digits = 4                   # significant digits, 1 to 8
max_lines = 2000                      # data lines, 1 to 100000

[limits]
runs_per_day = 0                      # 0 = no limit

[run]
entry = ["quarto", "render", "analysis.qmd"]   # command inside the container, non-empty
steps = ["read", "prepare", "analyse", "export"]  # fixed list for failure reports
memory = "8g"                         # digits followed by m or g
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
`count_mask_below` must be a multiple of `count_base`, so that a count at or above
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
it); neither user may be `root`. Interface, module `agent_airlock.config`:

```python
class ConfigError(Exception): ...

@dataclass(frozen=True)
class ExportRules:
    max_lines: int; estimate_digits: int; n_base: int; count_base: int; count_mask_below: int
    # no defaults: code cannot build rules without stating every value

@dataclass(frozen=True)
class RunSettings:
    entry: tuple[str, ...]; steps: tuple[str, ...]; memory: str; pids: int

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
| `n` | `0`, or `[1-9][0-9]{0,8}`, and a multiple of `n_base` |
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
table in order of first appearance. Estimates are shown in plain decimal notation, `NA` as `NA`,
missing cells as empty. A table
with more than four grid positions per cell is shown as a list instead, one line per cell with
row, column and value, so that a sparse table cannot grow into a huge grid. Labels are shown in double quotes (`"NA"`, `"1.000"`, `"Group A"`), so
that a label cannot be taken for a number, for a missing estimate or for two cells. The output contains only printable ASCII and line feeds.

## 4 Number rules

Module `agent_airlock.rules`:

```python
def count_allowed(value: str, mask_below: int, base: int) -> bool: ...
def n_allowed(value: str, base: int) -> bool: ...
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
| `time` | UTC, `YYYY-MM-DDTHH:MM:SSZ` |
| `direction` | `in`, `out` or `internal` |
| `purpose` | `code`, `request`, `shape`, `image`, `export`, `masked_log`, `form`, `selftest` |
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
validates every field and raises only `LedgerError`, whatever the argument values or types. A missing file is an empty ledger. `verify` detects a changed, removed,
inserted or reordered line; a ledger cut off at the end verifies, which is why `head` exists: its
value is stored elsewhere from time to time.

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
`--volume=<out>:/out:rw`, `--pull=never`, the image as `<image_digest>` (podman accepts an image
ID in this form), then the entry command.

`RunnerError` if `image_digest` is not `sha256:<64 hex>` or not in `config.image_digests`; if a
path is not absolute, contains `:`, `,`, a control character or a `..` segment, or if two of the
three paths are equal or one lies inside another, also when compared ignoring ASCII case (a
Windows-backed mount is case-insensitive).

## 8 Doctor (Windows host)

Module `agent_airlock.hosts.windows`. Reads the state, changes nothing.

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
| `agent_user_no_sudo` | the user exists with a uid above 0; `id -nG <agent_user>` exits 0 and names none of `root`, `sudo`, `admin`, `wheel`, `adm`, `docker`, `podman`, `lxd`, `incus`; and, as that user, `sudo -n true` exits 1 |
| `agent_drives_not_mounted` | `ls -A /mnt` exits 0, and for every entry that is a single ASCII letter `ls -A /mnt/<letter>` exits 0 with empty output. Any other exit code, a missing `/mnt` or a non-empty drive folder is `wrong` |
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

`/etc/wsl.conf` is first checked as raw text, and the setting is `wrong` if a line starts with
whitespace followed by something other than a comment or nothing; a key line uses `:` instead of
`=`; a section line has text after its `]`; a section name or key equals one of `automount`,
`interop`, `enabled`, `appendWindowsPath` only when case is ignored; or a section `automount` or
`interop`, or a key in one of them, occurs more than once. The doctor never says `ok` for a file
that WSL's own parser might read differently. Then it is parsed with `configparser`; a value is
false only if it is the word `false` in any case.
