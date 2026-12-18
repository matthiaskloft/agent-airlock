# Export format v2: typed tables under an approved schema (draft for review)

Status: **draft for the owner's review. Nothing in this document is built.** It does not change
`docs/formats.md`, which stays the specification of what exists until the owner decides. If v2 is
built, its parts move into `docs/formats.md` with the code, as the repository's rules require.

The reader is the owner. Every term is defined where it is first used. Short invented examples
come before abstract rules where that helps. Section numbers follow the order of the request
that asked for this draft; section 15 lists decisions in that request that weaken the gate or
contradict each other, and section 14 lists what is left to decide.

Contents:

1. Purpose and scope
2. The schema file
3. The wire format
4. Keys and the fixed row set
5. Masking and unit counts
6. The `text` type
7. Validation
8. The two approval views and the schema hash
9. JSON
10. Writers and templates
11. Three worked examples
12. What the format does not protect against
13. Migration from v1
14. Open decisions
15. Decisions in the request that weaken the gate or contradict each other

---

## 1 Purpose and scope

### 1.1 What v2 replaces

Today's export (called **v1** here, `docs/formats.md` sections 2 to 4) is one long table with one
value per line: `table, row, column, kind, value`. The **shape** (the list of every cell, its kind
and the text of every label) is approved by a person on stand-in data, and every later export must
have exactly that shape. v1 has four weaknesses found against real study designs:

| v1 weakness | What goes wrong | v2 answer |
|---|---|---|
| Too small | `max_lines` is at most 100000. A simulation or multiverse study needs about a million result values | Wide tables of up to 1000000 rows (open decision 3) |
| No run-dependent status | Labels are fixed at approval, so "this fit failed" cannot be written | `categorical` columns whose value varies per row; a `status` role |
| Counts of non-people are masked | A count of failed fits is a `count` and gets masked, or is disguised as an `estimate` | Masking belongs to integer columns with a `unit`; unit-less integers are never masked |
| A large shape cannot be read | A shape of 500000 cells is a 500000-line file | The schema declares tables and columns; a table of a million rows is described in a few lines |

v2 replaces the v1 export file, the shape file, the kinds, the `[export]` settings of v1 and the
rendering of shapes. It keeps the ledger, the approval binding (with the shape hash replaced by a
schema hash), the runner and the rest of the kit.

### 1.2 What stays

- **Bytes first.** The gate reads the export as bytes and checks them before decoding anything.
  Only printable ASCII, tab and line feed.
- **Fail closed.** Anything this document does not allow is refused. The gate never repairs, trims
  or guesses. A file is accepted whole or not at all.
- **One spelling per value.** Every value has exactly one allowed way to be written, so that the
  choice of spelling cannot carry information. `1.50` and `1.5` are never both allowed in the same
  column.
- **A fixed row set.** Which rows exist, and in which order, is fixed by the approved schema before
  the real data is touched. It cannot vary with the data.
- **No model, no network** in the gate. Findings name a position and a code, never a value.

### 1.3 What is given up compared with v1

Said plainly, because each is a real loss:

- **Every cell's content is no longer fixed at approval.** In v1, labels were fixed and the person
  approved their exact text. In v2, a `categorical` or `logical` cell is chosen by the code at run
  time from the declared levels. That is the point (a status that depends on the run), and it is
  also room for information (section 12).
- **The person no longer sees every value.** For a table of 50000 rows, the export approval shows
  a summary per column, not the rows. v1 also allowed 100000 lines that nobody reads, but v2 makes
  large exports the normal case.
- **Much more room per export.** v1 at its maximum held about 270 KB of freely chosen digits; one
  v2 export of the large example in section 11 holds up to about 1.5 MB, and the hard limits of
  v2 allow about 12 MB (section 12).
- **Masking can be switched off per column.** v1 refuses any configuration that switches a
  protection off. v2 allows a project to switch masking off for a named column, explicitly and
  visibly (section 5.5). This loosens a rule of the kit.
- **Unbounded exponents are gone.** v1 allowed any exponent from -99 to 99 in every estimate.
  In v2 a `double` is written with fixed decimal places by default; scientific notation, v1's
  spelling, must be chosen per column and needs a declared exponent range (section 3.5).

### 1.4 Terms

| Term | Meaning |
|---|---|
| **schema** | A TOML file, written by the agent and approved by a person, that declares the tables, their columns, the type of each column and its constraints |
| **table** | A named block of the export: a header line and a fixed number of data lines |
| **column** | A named, typed field present in every row of its table |
| **type** | One of `logical`, `integer`, `double`, `categorical`, `text` |
| **attribute** | A constraint attached to a column: `min`, `max`, `digits`, `levels`, `unit` and the others of section 2 |
| **key column** | A column with `key = true`. Key columns together name a row. Their values are fixed by the schema, not chosen by the code |
| **combination** | One row's tuple of key values, such as `(file 17, condition 3)` |
| **unit** | What an integer column counts: persons, schools, or `none` |
| **unit-count column** | An integer column whose `unit` is not `none`. Masked by default |
| **mask word** | The word written in place of a small unit count: `masked` |
| **spelling** | The exact bytes of a value in the export |
| **resolved schema** | The schema with every default filled in and the project's masking applied; the bytes that are hashed (section 8.3) |
| **request approval** | The first approval step: a person approves the schema and the code, after seeing a run on stand-in data |
| **export approval** | The second step: a person sees a summary of the real export and decides whether it is released |
| **release** | The moment an export may leave the data zone for the agent zone |
| **finding** | One reason for a refusal: a position and a code |
| **capacity** | How many bits a cell can carry if the code chooses its value freely; log2 of the number of allowed spellings |

---

## 2 The schema file

### 2.1 Syntax and reading

- The schema is a TOML file read with Python's `tomllib`. Any TOML spelling that produces the
  same parsed structure is the same schema: `[[tables.columns]]` blocks and inline tables
  `columns = [ {name = "a", ...}, ]` are interchangeable.
- At most `MAX_SCHEMA_BYTES` = 1 MiB, checked before parsing (the file is read with
  `files.read_limited`, as every other file of the kit). A parse that fails in any way, including
  `RecursionError` and over-long integer literals, is refused with one finding `not_toml`.
- The file must be UTF-8 that is also ASCII: any byte above `0x7E` or a control byte other than
  tab, line feed and carriage return before line feed is refused (`bad_byte`) before parsing.
- **Unknown keys are refused** (`unknown_key`) at every level. A key of the wrong TOML type is
  `wrong_type`. A required key that is missing is `missing_key`.
- TOML floats are not allowed where the grammar asks for an integer, and vice versa, except that
  `min` and `max` of a `double` column accept both (section 2.5).

### 2.2 A first example

```toml
format = 2
description = "Mean scores by region, invented example"

[[tables]]
name = "by_region"

[[tables.columns]]
name = "region"
type = "categorical"
key = true
levels = ["north", "east", "south", "west"]

[[tables.columns]]
name = "n_pupils"
type = "integer"
min = 0
max = 5000
unit = "persons"
na = false

[[tables.columns]]
name = "mean_score"
type = "double"
min = 0
max = 100
digits = 1
min_units = { n_pupils = 20 }
```

This declares one table with four rows (one per region, in the order given). Each row has a pupil
count, masked when it is 1 to 9 under the kit's default, and a mean score with one decimal place
that must be `NA` unless the pupil count in the same row is at least 20.

### 2.3 Grammar

The grammar describes the parsed structure. `?` marks an optional key, `{a..b}` a number of
elements, `|` alternatives. Every string is printable ASCII.

```text
schema      := { format: 2,
                 description?: desc,
                 tables: [ table ]{1..32} }

table       := { name: name,
                 description?: desc,
                 rows?: "cross" | "list",                    default "cross"
                 combinations?: [ [ keyvalue ]{k} ]{1..100000},   only with rows = "list"
                 json?: "root" | name "." name,              section 9
                 json_items?: "objects" | "scalars",         child tables only; default "objects"
                 columns: [ column ]{1..64}, at least one of them not a key }

column      := logical | integer | double | categorical | text

common      := name: name, type: <type>, description?: desc, na?: bool

logical     := { common, type: "logical" }
integer     := { common, type: "integer", min: int53, max: int53,
                 key?: bool, values?: [ int53 ]{1..1000000},        keys only
                 unit?: unitname | "none",                           required unless key
                 mask?: bool, mask_below?: 2..1000000, round_to?: 1..1000000 }
double      := fixed | scientific
fixed       := { common, type: "double", notation?: "fixed",        default notation
                 min: number, max: number, digits: 0..10, dcommon }
scientific  := { common, type: "double", notation: "scientific",
                 min: number, max: number, digits: 1..8,
                 min_exponent: -99..15, max_exponent: -99..15, dcommon }
dcommon     := special?: [ "Inf" | "-Inf" | "NaN" ]{1..3},
               min_units?: { name = 1..999999999 }{1..3}
categorical := { common, type: "categorical", levels: [ level ]{1..1000},
                 ordered?: bool, key?: bool,
                 status?: bool, failed?: [ level ]{1..} }           status: see 4.6
text        := { common, type: "text", max_length: 1..500 }

name        := segment ( "__" segment )*, at most 40 characters,
               not one of the reserved names (2.7)
segment     := [a-z][a-z0-9]*(_[a-z0-9]+)*
unitname    := [a-z][a-z0-9_]{0,23}, not "none"
level       := [A-Za-z0-9][A-Za-z0-9_.:-]*( [A-Za-z0-9_.:-]+)*, at most 40 characters,
               not a reserved spelling (2.7)
desc        := 1 to 200 characters of printable ASCII, no tab, no leading or trailing space
int53       := an integer from -(2^53 - 1) to 2^53 - 1
number      := a TOML integer or float, see 2.5
keyvalue    := int53 for an integer key, a level (string) for a categorical key
```

Column `name` patterns allow single underscores inside a segment (`n_pupils`) and a double
underscore only between segments (`scope__section`); the double underscore means a nested JSON
field (section 9) and nothing else.

### 2.4 Keys of the top level and of a table

| Key | Required | Meaning |
|---|---|---|
| `format` | yes | The integer `2`. Anything else is `bad_format_version` |
| `description` | no | Shown in the schema view; not exported |
| `tables` | yes | 1 to 32 tables, exported in this order |
| table `name` | yes | Unique among tables |
| table `description` | no | Shown in the schema view |
| table `rows` | no | `cross` (default): every combination of the key columns' values. `list`: exactly the combinations in `combinations` (section 4) |
| table `combinations` | only with `rows = "list"` | The approved combinations, in canonical order |
| table `json` | no | Marks the table for the JSON shims (section 9); the gate checks only its form and the structural rules of 9.1 |
| table `json_items` | no, child tables only | `objects` (default) or `scalars`: whether the JSON array holds objects or scalars (section 9.1) |
| table `columns` | yes | Key columns first, then the others |

### 2.5 Every type and every attribute

`na` (all types): whether the spelling `NA` is allowed. Default `true` for non-key columns.
Not allowed on key columns (keys are never `NA`; giving `na` on a key, even `false`, is
`key_attribute`). Choosing `true` as the default is open decision 7.

**`logical`** (R logical, Python `bool`). No further attributes. Values `TRUE`, `FALSE`, and `NA`
if allowed. Cannot be a key.

**`integer`** (R integer or whole-number numeric, Python `int`).

| Attribute | Required | Allowed values | Meaning |
|---|---|---|---|
| `min`, `max` | yes | integers, `min <= max`, absolute value at most 2^53 - 1 | Every number in the column lies in `[min, max]` |
| `key` | no | bool, default `false` | Section 4 |
| `values` | no, keys only | sorted ascending, unique, each in `[min, max]`, 1 to 1000000 entries | The key's values; default all integers from `min` to `max` |
| `unit` | yes on non-key columns, refused on keys | a unit name or `none` | What the column counts. `none` means "not units of the data" and is never masked |
| `mask` | no | bool, default `true`; only with a unit | `false` switches masking off for this column; only valid if `airlock.toml` lists the column too (section 5.5) |
| `mask_below` | no | 2 to 1000000; only with a unit and masking on | A stricter threshold than the project's (section 5.4) |
| `round_to` | no | 1 to 1000000; only with a unit and masking on | A coarser base than the project's |

A masked unit-count column must have `min >= 0` and `max >= mask_below` (`attribute_range`).
A key's domain (its `values`, or `max - min + 1`) is at most 1000000.

The 2^53 limit makes every allowed integer exactly representable as a double, so R (which stores
large whole numbers as doubles) and Python agree on every value.

**`double`** (R numeric, Python `float`).

| Attribute | Required | Allowed values | Meaning |
|---|---|---|---|
| `notation` | no | `fixed` (default) or `scientific` | How values are written (section 3.5); decides what `digits` means |
| `min`, `max` | yes | TOML integer or float; absolute value at most 10^15; `min < max`; `fixed`: at most `digits` decimal places; `scientific`: zero, or at most `digits` significant digits | Every finite value in the column lies in `[min, max]` |
| `digits` | yes | `fixed`: 0 to 10; `scientific`: 1 to 8 | `fixed`: the number of decimal places. `scientific`: the number of significant digits |
| `min_exponent`, `max_exponent` | yes with `scientific`, refused with `fixed` | integers from -99 to 15, `min_exponent <= max_exponent` | Every non-zero value has a (base 10) exponent in this range |
| `special` | no | a list drawn from `Inf`, `-Inf`, `NaN`, no repeats | Which special values are allowed. Default: none |
| `min_units` | no | an inline table of 1 to 3 entries: column name to an integer from 1 to 999999999 | A value must be `NA` unless each named unit-count column in the same row meets its minimum (section 5.6) |

Further, for both notations: a TOML float for `min` or `max` is read as the shortest decimal that
converts back to the same float (Python's `repr`), and the rule on decimal places or significant
digits applies to that decimal: `min = 0.1` with `fixed` and `digits = 0` is `attribute_range`,
and so is `max = 0.12345` with `scientific` and `digits = 4`. A `double` cannot be a key.

- `fixed`: `max(|min|, |max|) * 10^digits < 10^15`. Every allowed value then has at most 15
  significant digits, and a double keeps every decimal of 15 significant digits apart (IEEE 754,
  `DBL_DIG` = 15): reading a value into R or Python and formatting it again gives back the same
  bytes. A bound on the width `max - min` alone would not do: with `min = 999999999999999`,
  `max = 1000000000000000` and `digits = 10`, `999999999999999.0000000000` and
  `999999999999999.0000000001` would both be allowed and read back as the same double.
  `scientific` columns need no extra rule: at most 8 significant digits.
- `scientific`: at least one non-zero value must be allowed, that is some value of the form
  `m x 10^e` (section 3.5) with `e` from `min_exponent` to `max_exponent` must lie in
  `[min, max]`; otherwise `attribute_range`. The exponent bounds -99 and 15 keep every exponent to
  two digits (section 3.5) and every value within the 10^15 limit of `min` and `max`.
- `min_exponent` or `max_exponent` on a `fixed` column, or a `digits` outside the range of the
  notation, is `notation_attribute`.

**`categorical`** (R factor, pandas `Categorical`).

| Attribute | Required | Allowed values | Meaning |
|---|---|---|---|
| `levels` | yes | 1 to 1000 levels, unique, each matching `level` | The only values the column may hold, in this order |
| `ordered` | no | bool, default `false` | Passed to readers (R `ordered`, pandas `ordered=True`). The gate ignores it, apart from showing it |
| `key` | no | bool | Section 4 |
| `status` | no | bool; non-key only; at most one per table; requires `na = false` | Marks the column that says whether a unit failed (section 4.6) |
| `failed` | with `status` only, then required | a non-empty subset of `levels` | The levels that mean "failed" |

**`text`**: section 6. Allowed only if the project switch `allow_text` is on.

### 2.6 Limits

| What | Limit | Code when exceeded |
|---|---|---|
| Schema file | 1 MiB | `schema_too_large` |
| Tables | 32 | `too_many_tables` |
| Columns per table, keys included | 64 | `too_many_columns` |
| Key columns per table | 4 | `too_many_keys` |
| Levels per categorical column | 1000 | `too_many_levels` |
| Rows per table (product of key domains, or length of the list) | 1000000 | `too_many_rows` |
| Cells per export (sum over tables of rows times columns) | 2000000 | `too_many_cells` |
| Explicit combinations, all tables together | 100000 | `too_many_combinations` |
| Decimal places of a `fixed` column | 0 to 10 | `notation_attribute` |
| Significant digits of a `scientific` column | 1 to 8 | `notation_attribute` |
| Exponents of a `scientific` column | -99 to 15 | `attribute_range` |
| Widest possible data line (section 3.4) | 16384 bytes | `line_too_wide` |
| Largest possible export (section 3.4) | 128 MiB | `export_too_large` |

The last two are computed from the schema, so a schema that could produce a too-large export is
refused at request approval, not after the run. The row, cell and combination limits are open
decisions 3 and 4.

### 2.7 Names and reserved spellings

- Table names are unique; column names are unique within a table.
- Reserved names (`reserved_name`), refused for tables and columns: the lower-case reserved words
  of R that a column might collide with (`if`, `else`, `repeat`, `while`, `function`, `for`,
  `in`, `next`, `break`) and the word `airlock`.
- Reserved spellings (`bad_level`), refused as levels whatever their case: `na`, `nan`, `null`,
  `none`, `true`, `false`, `inf`, `-inf`, `masked`, and the empty string. These are the words
  that R or pandas read as missing, boolean or infinite by default, plus the mask word; refusing
  them means a reader can never confuse a level with one of them.
- Levels may contain single spaces (`Group A`), as v1 labels could; never at either end, never two
  in a row.

### 2.8 Rules across a table (checked when the schema is read)

| Rule | Code |
|---|---|
| Key columns come first, before every non-key column | `key_not_first` |
| Only `integer` and `categorical` columns can be keys | `key_type` |
| A table has at least one non-key column | `no_value_column` |
| `rows = "list"` needs `combinations`; `combinations` needs `rows = "list"` and at least one key | `bad_rows` |
| Every combination has one value per key, of the key's type, within its domain | `bad_combination` |
| Combinations are unique and in canonical order (section 4.3) | `combination_order` |
| Every name in `min_units` is a unit-count column of the same table | `bad_min_units` |
| At most one `status` column; `failed` only with `status`; `failed` levels are levels of the column | `bad_status` |
| No column is named `<name>_masked` where `<name>` is a masked unit-count column of the same table: the readers add a column of that name (section 10.3) | `name_collision` |
| In a table with `json`: no column path is a prefix of another (`a` and `a__b`), and no column's first segment equals the field of a child table of this table (section 9.1) | `bad_json` |
| A `text` column needs `allow_text` in `airlock.toml` and the table must have at most `max_text_rows` rows | `text_not_enabled`, `text_rows` |
| Masking rules of section 5 | codes in 5.7 |

---

## 3 The wire format

### 3.1 One file for all tables

The export is **one file, `export.tsv`**, holding every table of the schema, in schema order.

Why one file rather than one file per table:

- **One hash, one ledger line, one approval.** The ledger and the binding record a file's size and
  SHA-256 (`docs/formats.md` section 6 and the approval binding). With one file, "this export" is
  one byte string. With a folder, the kit would need a manifest, a rule for its order, and a hash
  over it: more to get wrong.
- **No folder handling at the gate.** A folder brings file names, extra files, symbolic links,
  hidden files and case-insensitive name clashes, each of which needs a rule and a test.
- **Streaming.** The gate reads one file once, from start to end.

The cost: the file cannot be opened directly with `read.delim` or `pandas.read_csv`, because it
holds several tables. The readers of section 10 split it in one call; a person can also read it
with any text viewer. One file per table is open decision 6.

### 3.2 Layout

```text
airlock-export<TAB>2<TAB><schema hash>
@table<TAB><name of the first table>
<column names of the first table, separated by tabs>
<exactly as many data lines as the schema gives this table>
@table<TAB><name of the second table>
...
```

- **Line 1** is the magic line: `airlock-export`, a tab, `2`, a tab, and the schema hash
  (section 8.3, 64 lower-case hex digits). It ties the file to the schema it was written for. It is
  a fixed value; it carries nothing the gate has not approved.
- **A table line** is `@table`, a tab, and the table's name. Tables appear in schema order, each
  exactly once.
- **The header line** follows the table line: the column names of the table, in schema order,
  separated by single tabs.
- **Data lines** follow: exactly the number of rows the schema fixes for the table, in canonical
  order (section 4.3). Each has exactly one field per column, separated by single tabs.
- The file ends with the line feed of the last data line of the last table. Nothing follows.

The gate knows from the schema how many data lines each table has, so it never has to guess
where a table ends; the `@table` line is a check, not a delimiter it relies on.

### 3.3 Byte rules

- Only the bytes `0x20` to `0x7E`, tab (`0x09`) and line feed (`0x0A`). No carriage return, no
  byte order mark, no NUL.
- Every line ends with a line feed, including the last. No empty lines.
- No field is empty. A missing value is `NA`, never an empty field.
- Fields are separated by exactly one tab. No tab at the start or end of a line.

### 3.4 Size limits

From the resolved schema, the gate computes for each column the widest allowed spelling (for
example 8 bytes for a `double` with `min = -50`, `max = 50`, `digits = 4`: `-50.0000`), and from
those:

- `max_line(t)`: the widest data line of table `t`, the widths of its columns plus tabs. The
  header and table lines are fixed. Every line of the file must be at most as long as the widest
  line the schema allows at that position (`line_too_long`); no schema may allow a line above
  16384 bytes (2.6).
- `max_bytes`: the magic line, plus for each table its table line, header line and rows times
  `max_line(t) + 1`. A file larger than `max_bytes` is refused with `too_large` before any line
  is read; the command line checks the size with `stat` and never reads a larger file. No schema
  may give `max_bytes` above 128 MiB.

The large example of section 11 has a widest `fits` line of 131 bytes; 50000 rows fit in under
7 MB. A `scientific` column with `digits = d` is at most `d + 6` bytes wide (`-9.999e-08` for
`d = 4`), or `d + 5` when every allowed value is at least zero.

### 3.5 Spellings

Every value has exactly one spelling. "Number" below means the spelling of a decimal number
without a sign.

| Type | Allowed spellings | Examples | Refused |
|---|---|---|---|
| `logical` | `TRUE`, `FALSE`; `NA` if `na` | `TRUE` | `true`, `T`, `1`, `True` |
| `integer` | `0`; or an optional `-` and `[1-9][0-9]*`, value in `[min, max]`; `NA` if `na`; `masked` in a masked column (section 5) | `0`, `42`, `-7` | `-0`, `+3`, `007`, `3.0`, `1e3` |
| `double`, `digits = 0` | `0`; or an optional `-` and `[1-9][0-9]*` | `0`, `12`, `-3` | `-0`, `12.`, `1e1` |
| `double`, `digits = d > 0` | an optional `-`, `0` or `[1-9][0-9]*`, a `.`, exactly `d` digits; value in `[min, max]`; `NA` if `na`; `Inf`, `-Inf`, `NaN` where listed in `special` | `d = 3`: `0.000`, `3.142`, `-0.500`, `1200.000` | `-0.000`, `.500`, `0.5`, `3.1416`, `+1.000`, `1.2e3`, `inf` |
| `double`, `scientific`, `digits = d` | non-zero: an optional `-`, one digit `1` to `9`, then (if `d > 1`) a `.` and exactly `d - 1` digits, then `e`, a sign `+` or `-`, exactly two exponent digits; exponent from `min_exponent` to `max_exponent`; value in `[min, max]`. Zero: `0`, then (if `d > 1`) a `.` and `d - 1` zeros, then `e+00`. `NA`, `Inf`, `-Inf`, `NaN` as for `fixed` | `d = 4`: `1.234e-02`, `-9.870e+01`, `0.000e+00`, `2.500e-07`; `d = 1`: `3e-05`, `0e+00` | `1.234E-02`, `12.34e-03`, `1.23e-02`, `1.234e-2`, `1.234e-002`, `1.234e+-2`, `0.000e-00`, `-0.000e+00`, `0.000e+05`, `1.000e-00`, `0.01234` |
| `categorical` | one of `levels`, byte for byte; `NA` if `na` | `ok`, `Group A` | `OK` for `ok`, `"ok"` |
| `text` | section 6 | | |

Two rules apply to every type:

- **No negative zero.** A value whose digits are all zero has no minus sign: `0`, `0.000`,
  `0.000e+00`. A writer that rounds `-0.0004` to three places gets `-0.000` from `sprintf` and
  must write `0.000`.
- **`NA` is the only missing value.** It is not a level, not a text, and not a number.

**Two notations for `double`.** A `double` column is written in one of two notations, chosen per
column by `notation`:

- **`fixed`** (the default): a fixed number of decimal places (`0.012`), with `digits` meaning
  what it means in R's `round(x, digits)`.
- **`scientific`**: a fixed number of significant digits and a two-digit exponent
  (`1.200e-02`), with `digits` meaning what it means in R's `signif(x, digits)`. This is v1's
  `estimate` spelling, with the exponent range now declared per column.

**Why `fixed` is the default.**

1. **One spelling, simply.** A fixed number of decimals has one spelling per value with two
   rules (no negative zero, no leading zeros).
2. **The range bounds the room directly.** A `fixed` column with `min`, `max` and `digits` has
   exactly `(max - min) * 10^digits + 1` allowed values. In `scientific`, the range of the value
   limits little on its own; the exponent range does the work (below).
3. **People read decimals.** The person at the approval reads `0.012`, not `1.200e-02`.

**When to use which.**

- **`fixed`** for bounded quantities on a known scale: shares, proportions, correlations,
  coefficients and standard errors on a known scale, scores, run times.
- **`scientific`** for quantities that span orders of magnitude **and can be zero or negative**:
  variance components (which can be estimated as zero), covariances, small effects, gradients. A
  log scale does not work for them (no logarithm of zero or of a negative number), and `fixed`
  would need so many decimals to keep the small values that it opens much more room (section
  12.1).
- **A log scale in `fixed`** remains an alternative for strictly positive quantities such as
  p-values or likelihood ratios: a column `log10_p` with `min = -300`, `max = 0`, `digits = 2`.
  It is easier to read than `1.000e-300` and its room is just as plain; it is a choice, not the
  only route.

**Exactly one spelling in `scientific`.** A non-zero value is `m x 10^e`, where the mantissa `m`
has exactly `digits` significant digits, `1 <= |m| < 10`, and the exponent `e` is an integer. It
is written as an optional `-`, the first digit of `m` (`1` to `9`), then a `.` and the other
`digits - 1` digits (the `.` is left out when `digits` is 1), then `e`, a sign and `|e|` with
exactly two digits. Rules that make the spelling unique:

- The first digit is never `0` (so `12.34e-03` and `0.123e-01` are refused); the mantissa always
  has exactly `digits` digits, trailing zeros included (`1.200e-02`, never `1.2e-02`).
- **Exponent width: exactly two digits**, as in v1. The declared exponents lie from -99 to 15,
  so two digits always suffice, and `1.234e-2` and `1.234e-002` are refused.
- The exponent `0` is `e+00`; `e-00` is refused. A positive exponent has `+`.
- **Zero** has one spelling: `0`, a `.` and `digits - 1` zeros, `e+00` (`0.000e+00` for four
  digits, `0e+00` for one). No minus sign, no other exponent. Zero needs no exponent in
  `[min_exponent, max_exponent]`; it must lie in `[min, max]` like any other value.

**Exponent outside the declared range.**

- A non-zero value whose exponent is **below `min_exponent`** is refused by the gate
  (`exponent_out_of_range`). A writer stops with an error by default. Only when called with
  `underflow = "zero"` does it write such a value as zero, and then it counts how many values it
  changed and returns that count, so nothing changes silently. The reason for the default: a zero
  that stands for `3e-12` is a different result, and only the author can decide that it is
  acceptable. Zero must then lie in `[min, max]`, or the writer stops.
- A value whose exponent is **above `max_exponent`** is refused by the gate
  (`exponent_out_of_range`) and is always an error in the writer; there is no option to clamp it.

**Rounding first, then every check.** The writer rounds to `digits` significant digits first and
then takes the exponent from the rounded result. Rounding can carry into the next exponent:
`9.9996` at four digits becomes `1.000e+01`, not `9.9996e+00`, and `9.9996e-07` becomes
`1.000e-06`. Every check applies to the rounded value: the exponent range (`9.9996e+15` with
`max_exponent = 15` rounds to `1.000e+16` and is refused; `9.9996e-07` with `min_exponent = -6`
rounds to `1.000e-06` and is allowed), and `[min, max]` (`0.99996` with `max = 1` rounds to
`1.000e+00` and is allowed; with `max = 0.9999` it is refused). The writer never moves a value
back into range; it stops. The gate checks only the written value, as for `fixed`.

**Unchanged in `scientific`.** `NA`, the special values `Inf`, `-Inf`, `NaN`, and `min_units`
(section 5.6) behave exactly as in `fixed`: `NA` where `na` allows it, special values only where
listed, and a `min_units` column must be `NA` unless its companion counts meet their minimums.

**How R and Python produce the spellings exactly.**

- `fixed`. R: `sprintf("%.*f", d, x)` or `formatC(x, format = "f", digits = d)`; Python:
  `format(x, f".{d}f")`. Both round the binary value of `x` to `d` decimals and never switch to
  an exponent within 10^15. The writers add the negative-zero rule and the range check after
  rounding.
- `scientific`. R: `sprintf("%.*e", d - 1, x)`; Python: `format(x, f".{d - 1}e")`. Neither is
  enough alone, as v1's R writer already notes for `formatC`: they write `-0.000e+00` for a
  negative zero, and some C libraries (older Windows builds of R among them) write three exponent
  digits (`1.000e-005`), while Python writes three digits for exponents of 100 and above. The
  writers therefore: write zero (including negative zero) as the fixed zero spelling; otherwise
  format, split at `e`, read the exponent back as an integer, check it against the declared
  range, and write it again with a sign and exactly two digits (v1's `airlock_estimate` does this
  today); then check `[min, max]` on the rounded value. A non-zero value never rounds to a
  negative zero in this notation, because the mantissa is normalised.
- **Product checks across platforms.** R and Python, on every platform the kit supports (Linux in
  CI; Windows run by the maintainer), must write the same bytes for a fixed list of values:
  exact binary ties (`0.125` at two significant digits; `2.5` at one), carries into the next
  exponent (`9.9996`, `9.9996e-07`), values at both exponent bounds and one step outside, negative
  zero, subnormal numbers, and values whose C formatting has a three-digit exponent. A difference
  in a tie would change a last digit between platforms, never the validity of a file; the checks
  exist to find it.

**Mask word**: `masked`, as in v1 (open decision 1).

**Booleans**: `TRUE` and `FALSE`, as R prints them; the Python writer maps `True` and `False`.

**Special values**: exactly `Inf`, `-Inf`, `NaN`, as R prints them. They are allowed only in a
`double` column that lists them in `special`, and they lie outside `[min, max]` by definition.

### 3.6 Line order

Tables in schema order. Within a table, data lines in canonical key order (section 4.3). A table
without keys has exactly one data line. No other order is accepted; a writer sorts before it
writes.

---

## 4 Keys and the fixed row set

### 4.1 Why

If the code could choose which rows exist, the presence or absence of a row would carry
information ("a row for school 17 exists" = "school 17 has a case"). In v2 the schema fixes the
row set before the real data is touched. The code chooses only the values of non-key cells.

### 4.2 Declaring the combinations

Each key column has a **domain**, its allowed values in order:

- an `integer` key: the integers from `min` to `max`, ascending; or, if `values` is given, those
  values (sorted ascending);
- a `categorical` key: its `levels`, in the order written.

A table's rows are then:

- `rows = "cross"` (default): **every** combination of the key domains, each exactly once. Two keys
  `file` (1 to 250) and `condition` (1 to 200) give 50000 rows.
- `rows = "list"`: exactly the combinations in `combinations`, each exactly once. For sampled
  designs, where not every combination is run:

```toml
[[tables]]
name = "fits"
rows = "list"
combinations = [
  [1, "small"],
  [1, "large"],
  [2, "small"],
  [7, "large"],
]
```

Each inner list has one value per key column, in key-column order: an integer for an integer key,
a level (string) for a categorical key, within the key's domain. The list is part of the schema,
so it is approved and hashed with it.

- A table with no key column has exactly one row.

The list is written by the agent in the agent zone, before the real data is seen. It must not be
derived from the real data: if the list of real school identifiers is itself confidential, a
per-school table is not possible in v2, and that is intended.

### 4.3 Canonical order

Rows are sorted by the first key column, then by the second, and so on (the first key varies
slowest), each key in the order of its domain. That is what `dplyr::arrange(k1, k2)` and pandas
`sort_values(["k1", "k2"])` produce when a categorical key is a factor or `Categorical` with the
schema's levels, and integer keys are numbers.

Example, keys `region` (levels `north`, `east`) and `grade` (5 to 6):

```text
north  5
north  6
east   5
east   6
```

`north` comes before `east` because it comes first in `levels`, not because of the alphabet.

### 4.4 What the gate checks

For each data line of a table, the gate computes the combination expected at that position (for a
cross by counting through the key domains like an odometer; for a list by reading the next
entry) and compares the spelled key cells against it, byte for byte. A difference is
`key_mismatch` at that line and column. A table line or end of file where a data line is expected
is `too_few_rows`; a data line where a table line or the end of the file is expected is
`too_many_rows`. Memory use does not depend on the number of rows.

### 4.5 A failed unit

A **unit** of a design (one fit, one file, one condition) can fail. Its row is still present,
because the row set is fixed. Its non-key cells are `NA`, so every non-key column of a table that
can have failed units needs `na = true` (the default).

### 4.6 The `status` role

The gate cannot know that a row failed unless the schema says how failure shows. A `categorical`
column with `status = true` does that:

```toml
[[tables.columns]]
name = "status"
type = "categorical"
levels = ["ok", "singular", "failed"]
status = true
failed = ["failed"]
na = false
```

The gate then checks, for every row whose status is one of the `failed` levels, that every other
non-key cell is `NA` (`failed_not_na`). Rows with other statuses may have `NA` in some cells (a
singular fit without a standard error); the gate does not require it. A status column never holds
`NA` itself.

---

## 5 Masking and unit counts

### 5.1 The rule

A **unit-count column** is an `integer` column with a `unit` other than `none`. With masking on
(the default), a value in it is written as:

- `0` for zero;
- `masked` for 1 to `mask_below - 1`;
- from `mask_below` on: the value rounded to the nearest multiple of `round_to` (halves up);
  `round_to = 1` means exact counts;
- `NA` if the column allows it.

`mask_below` must be a multiple of `round_to`, so that a count at or above the threshold never
rounds to a number below it, and a masked count is never rounded up into a number. This is v1's
`count` rule, now per column.

Integer columns with `unit = "none"` (failed fits, iterations, replications) are **never masked**.
That is the v1 weakness this section fixes.

### 5.2 `unit` is required on every non-key integer column

A column that counts persons but is declared without a unit would never be masked, and the gate
cannot tell what a column counts. v2 therefore makes `unit` required on every non-key integer
column, with `none` as an explicit choice. A forgotten unit is a refused schema
(`missing_key`), not a silently unmasked column. The schema view lists every `unit = "none"`
column under the heading "NOT MASKED", so the person is asked the question each time.

### 5.3 Kit defaults: masking works out of the box

Without any masking setting in `airlock.toml`, every unit-count column is masked with:

| Setting | Kit default |
|---|---|
| `below` | 10 |
| `round_to` | 1 |
| unit names | any name matching `unitname` |

Both approval views say "kit default" next to each value taken from here. These defaults are open
decision 1, and that the kit has defaults at all is a change from v1 (section 15.2).

### 5.4 Project policy in `airlock.toml`

```toml
[export]
release = "manual"            # "manual" (default) or "automatic", section 8.5
allow_text = false            # the text switch, section 6; default false
max_text_rows = 100           # 1 to 1000; default 100
max_text_length = 200         # 1 to 500; default 200; caps max_length of every text column

[export.mask]                 # optional; replaces the kit defaults
below = 10                    # 2 to 1000000
round_to = 5                  # 1 to 1000000; below must be a multiple of it
units = ["persons", "schools", "classes"]   # optional: the only unit names a schema may use

[export.mask.unit.schools]    # optional: a policy for one unit
below = 3
round_to = 1

[[export.unmasked]]           # optional, repeatable: a column where masking is off
table = "by_region"
column = "n_schools"
reason = "The number of schools per region is published by the ministry"
```

How a column's masking is resolved, in order:

1. Start from the kit defaults.
2. Replace with `[export.mask]` `below` and `round_to` if given.
3. Replace with `[export.mask.unit.<unit>]` if given for this column's unit.
4. Apply the column's own `mask_below` and `round_to` from the schema. These may only make it
   stricter: `mask_below` at least the value from step 3, `round_to` a multiple of it, and
   `mask_below` a multiple of the resulting `round_to`. Anything else is `mask_looser`.
5. If the column has `mask = false`, masking is off (section 5.5).

Steps 2 and 3 are the project's (the data owner's) decision and may set any allowed value,
including a lower threshold for one unit. Step 4 is the agent's and can only tighten.

Every key of `[export]` and `[export.mask]` has a default; v1's keys `count_mask_below`,
`count_base`, `n_base`, `estimate_digits` and `max_lines` are removed (section 13).

### 5.5 Switching masking off

Masking is off for a column only if **both**:

- the schema says `mask = false` on that column, and
- `airlock.toml` has an `[[export.unmasked]]` entry naming that table and column, with a reason
  of 1 to 200 printable ASCII characters.

Either one alone is refused (`mask_off_not_listed`, `mask_off_not_declared`). The schema is
written by the agent; `airlock.toml` is the project's. Requiring both means the agent cannot
switch masking off by itself, and the project cannot switch it off for a column the schema does
not declare.

Both approval views show such a column with the flag `MASKING OFF` and the reason, and the
settings hash covers the list, so adding an entry changes the binding.

**This loosens the kit.** v1 refuses every configuration that switches a protection off; the
minimum threshold is 2. v2 lets a project export an exact small count of persons from a named
column. The safeguards are that it is per column, needs two files to agree, and is shown at both
approvals. They do not stop a project from doing it.

### 5.6 Estimates that need enough units behind them

A `double` column may carry `min_units`:

```toml
[[tables.columns]]
name = "mean_score"
type = "double"
min = 0
max = 100
digits = 1
min_units = { n_pupils = 20, n_schools = 3 }
```

The gate then requires, in every row: the `mean_score` cell is `NA` unless **each** named column
in the same row holds a number (not `masked`, not `NA`) at least as large as its minimum.
Otherwise `below_min_units`. Each named column must be a unit-count column of the same table, and
each minimum must be at least that column's resolved `mask_below` (a minimum below the threshold
would be met by no number anyway and is refused as `bad_min_units`).

What this enforces: an estimate never leaves next to a small or masked group count. What it does
**not** enforce:

- **That the named count is the number of units behind the estimate.** The gate sees two cells in
  a row; the code decides what each means. A script can export a large `n_pupils` and compute
  the mean over three of them. Only the review of the script shows that.
- **Rounding.** The gate sees the rounded count. With `round_to = 5`, a written `20` may stand for
  18. The writer checks the unrounded count against the minimum (section 10); the gate cannot.
- **When the count is not exported**, nothing about the number of units behind an estimate is
  enforced or visible. A table of means without counts is valid. The schema view marks every
  `double` column without `min_units` in a table that has a unit-count column, and every `double`
  column in a table that has none, with "units behind this value: not checked".

### 5.7 What the gate refuses

In the schema (when it is read, before any run):

| Code | When |
|---|---|
| `missing_key` | a non-key integer column without `unit` |
| `key_attribute` | `unit`, `mask`, `mask_below`, `round_to` or `na` on a key column |
| `unit_not_allowed` | a unit name not in `[export.mask] units`, when that list is given |
| `mask_on_unitless` | `mask`, `mask_below` or `round_to` on a column with `unit = "none"` |
| `mask_looser` | a column's `mask_below` or `round_to` that is looser than the project's (5.4 step 4) |
| `mask_off_not_listed` | `mask = false` without a matching `[[export.unmasked]]` entry |
| `mask_off_not_declared` | an `[[export.unmasked]]` entry for a column that is not a unit-count column with `mask = false` in the schema (refused when the schema is resolved against the configuration) |
| `attribute_range` | a masked column with `min < 0` or `max < mask_below` |

In the export:

| Code | When |
|---|---|
| `must_mask` | a number from 1 to `mask_below - 1` in a masked column |
| `not_rounded` | a number at or above `mask_below` that is not a multiple of `round_to` |
| `mask_not_allowed` | the mask word in a column that is not masked |

---

## 6 The `text` type

Text is the one type whose content the gate cannot check. It is allowed only under all of these
conditions:

1. **Project switch.** `allow_text = true` in `[export]` of `airlock.toml`. Without it, a schema
   with a `text` column is refused (`text_not_enabled`). The switch is in the settings hash.
2. **Column type.** The column is declared `type = "text"` with `max_length`, 1 to 500 and at most
   the project's `max_text_length`.
3. **Bytes.** Printable ASCII only (`0x20` to `0x7E`; no tab, by the byte rules), 1 to `max_length`
   bytes, no space at either end, no two spaces in a row (`bad_text`, `text_too_long`). The cell
   `NA` is the missing value; a text that is literally `NA` cannot be written.
4. **Rows.** Any table that has a text column has at most `max_text_rows` rows (project setting, 1
   to 1000, default 100; `text_rows`).
5. **Full view.** At export approval the person sees every text cell in full, with its row's key
   values (section 8.2). Nothing is shortened.
6. **Always manual.** An export whose schema has a text column always waits for a person, even if
   `release = "automatic"`.
7. **Marked.** Both approval views mark the column `TEXT - CONTENT UNCHECKED`.

Seeing text in full does not make it safe. A person can read a sentence and not notice that word
choices, spacing of punctuation or the order of items encode something. Text derived from
confidential documents can also carry instructions to the agent that reads it after release (an
injection). Section 11(c) explains why explanations in prose should stay out of the export even
where text is allowed.

---

## 7 Validation

### 7.1 Findings

A finding is a position and a code:

```python
@dataclass(frozen=True)
class Finding:
    line: int      # 1-based line in the file; 0 for the whole file
    table: str     # table name from the schema, or ""
    column: str    # column name from the schema, or ""
    code: str      # one of EXPORT_CODES
```

Table and column names come from the approved schema, never from the file, so a finding never
repeats a byte of the export. The command line prints at most `MAX_FINDINGS_SHOWN` (20) findings
and then `and <N> more`, as today. At most 1000 findings are kept; the count goes on.

### 7.2 Codes for the export

File and structure:

| Code | Meaning |
|---|---|
| `too_large` | the file is larger than `max_bytes` of the schema (line 0); nothing else is read |
| `bad_byte` | a byte outside printable ASCII, tab and line feed |
| `no_final_newline` | the last line has no line feed |
| `empty_line` | a line with no bytes |
| `line_too_long` | a line longer than the schema allows at that position |
| `bad_magic` | line 1 is not `airlock-export`, tab, `2`, tab, 64 lower-case hex digits |
| `schema_differs` | the hash on line 1 is not the hash of the schema the export is checked against |
| `bad_table_line` | a line where a table line is expected is not `@table`, tab, the next table's name |
| `bad_header` | the header line is not the table's column names in schema order |
| `field_count` | a data line with more or fewer fields than the table has columns |
| `too_few_rows` | a table line or the end of the file where a data line is expected |
| `too_many_rows` | a data line where a table line or the end of the file is expected |

Cells:

| Code | Meaning |
|---|---|
| `empty_field` | an empty field |
| `bad_spelling` | not a spelling of the column's type and notation at all (`1.5` in an integer column, `0.5` where three decimals are required, `-0.000`, `1.23e-02` where four significant digits are required, `1.234e-2`, `0.000e+05`, `true`) |
| `out_of_range` | a correctly spelled number outside `[min, max]` |
| `exponent_out_of_range` | a correctly spelled non-zero value in a `scientific` column whose exponent is below `min_exponent` or above `max_exponent` |
| `na_not_allowed` | `NA` in a column with `na = false`, or in a key |
| `special_not_allowed` | `Inf`, `-Inf` or `NaN` not listed in the column's `special` |
| `not_a_level` | a value that is not one of the column's levels |
| `must_mask`, `not_rounded`, `mask_not_allowed` | section 5.7 |
| `text_too_long`, `bad_text` | section 6 |
| `key_mismatch` | a key cell that is not the value expected at this position (section 4.4) |

Rows:

| Code | Meaning |
|---|---|
| `failed_not_na` | the status is a `failed` level and a non-key cell of the row is not `NA` |
| `below_min_units` | a `double` cell is not `NA` although a column named in its `min_units` is below its minimum, masked or `NA` |

Schema codes are listed in sections 2 and 5 (`not_toml`, `bad_byte`, `unknown_key`,
`missing_key`, `wrong_type`, `bad_format_version`, `bad_name`, `reserved_name`, `duplicate_name`,
`bad_type`, `attribute_range`, `notation_attribute`, `bad_level`, `duplicate_level`, `too_many_tables`,
`too_many_columns`, `too_many_keys`, `too_many_levels`, `too_many_rows`, `too_many_cells`,
`too_many_combinations`, `line_too_wide`, `export_too_large`, `key_not_first`, `key_type`,
`key_attribute`, `no_value_column`, `bad_rows`, `bad_combination`, `combination_order`,
`bad_min_units`, `bad_status`, `bad_json`, `name_collision`, `text_not_enabled`, `text_rows`,
`unit_not_allowed`, `mask_on_unitless`, `mask_looser`, `mask_off_not_listed`, `mask_off_not_declared`,
`schema_too_large`). A schema finding names the table, the column and the attribute (`key`
field), never a value.

### 7.3 Streaming

The gate never holds the export whole. It reads the file in blocks (64 KiB), checks every byte as
it arrives, and cuts lines; a line longer than the schema allows is refused as soon as it grows
past the limit. A small state machine walks magic line, then for each table: table line, header,
the fixed number of data lines. Per line it keeps only:

- the expected key combination (a counter, or a position in the list);
- the row's values needed for row checks (status, the counts named by `min_units`);
- per column, the summary counters of section 8.2.

Memory is bounded by the schema (columns, levels and the distinct-value cap), not by the number
of rows. A test generates an export of 1000000 rows and checks with `tracemalloc` that peak memory
stays below a fixed bound (section 13).

**Accepted whole or not at all.** Validation and the summary are computed in one pass. If there is
any finding, the summary is discarded and only the findings are shown.

### 7.4 Exit codes

As in the rest of the kit: 0 passed; 1 refused, the input was read and does not pass; 2 could not
run (bad arguments, a configuration or schema file that cannot be read, a ledger that cannot be
written). No content of any file ends a command in a traceback.

A schema that is read but refused gives 1 at `airlock schema` and `airlock approve`. At `airlock
check`, the schema was approved earlier; if it no longer parses (because `airlock.toml` changed,
say), the result is 1 with `schema_differs` or the schema's own finding.

### 7.5 Interface (sketch)

```python
# module agent_airlock.schema
def parse_schema(data: bytes, config: Config) -> tuple[Schema | None, tuple[SchemaFinding, ...]]: ...
def schema_bytes(schema: Schema) -> bytes: ...       # the resolved form, section 8.3
def schema_hash(schema: Schema) -> str: ...
def max_bytes(schema: Schema) -> int: ...
def capacity_bits(schema: Schema) -> CapacityReport: ...

# module agent_airlock.export (replaces today's)
def check_export(stream: BinaryIO, size: int, schema: Schema) -> tuple[Summary | None, tuple[Finding, ...]]: ...
```

---

## 8 The two approval views and the schema hash

### 8.1 Request approval: the schema view

Shown by `airlock schema <schema.toml>` and by the planned `airlock preview`, which adds the
summary of a run on stand-in data. It is built only from the resolved schema and, in preview, from
the stand-in export. It never shows anything from real data.

How it stays readable for a table of a million rows:

- **Rows are never listed.** A table is described by its keys: name, type, the size of its domain,
  and the first three and last three values (all values with `--full`). An explicit list is
  described by its length, the number of distinct values used per key, and its first five and
  last five combinations.
- **Columns are always listed**, one line each (at most 64 per table), with every attribute that
  constrains them.
- **Levels** of up to 12 are shown in full; more are shown as the first five, `...`, the last
  five and the count (all with `--full`).
- **Flags** in capitals at the end of the line: `MASKED <10 ROUND 5 (project)`,
  `MASKED <10 (kit default)`, `MASKING OFF: <reason>`, `NOT MASKED (unit none)`,
  `TEXT - CONTENT UNCHECKED`, `STATUS failed => rest NA`, `NEEDS n_pupils >= 20`, `SCIENTIFIC`,
  `units behind this value: not checked`.
- **Capacity.** Each column shows its capacity in bits per cell; each table its bits per row and in
  all; the export its total, as an upper bound on what code could carry if it chose every cell
  freely. Key columns carry 0 bits. The capacity of a column is log2 of its number of allowed
  spellings, counted exactly from the resolved schema:
  - `logical`: 2; `categorical`: the number of levels; `integer`: `max - min + 1`, or for a
    masked column the zero, the mask word and the multiples of `round_to` from `mask_below` to
    `max`; `text`: the number of allowed strings up to `max_length`;
  - `double`, `fixed`: `(max - min) * 10^digits + 1`;
  - `double`, `scientific`: the number of values `m x 10^e` in `[min, max]`, over every exponent
    `e` from `min_exponent` to `max_exponent` and every mantissa of `digits` significant digits
    (9 x 10^(digits - 1) per sign and exponent), plus one for zero if zero lies in `[min, max]`.
    When `[min, max]` contains every such value, of both signs, this is
    `18 x 10^(digits - 1) x (max_exponent - min_exponent + 1) + 1`; otherwise the gate counts per
    exponent and sign with whole-number arithmetic (no floats);
  - in every type, plus one for `NA` where allowed and one per listed special value.
- **Layout as `airlock shape` has it today** (`docs/formats.md` section 9 on `main`): every
  line of content is indented by two spaces: the schema view, then, after the line
  `an approval binds the schema above and:`, the settings line and the image list, run settings
  and limits in their byte forms. The kit's own lines stand at column 0: a line saying that the
  commit is recorded as typed and not verified, then `schema <hash>`, `settings <hash>`,
  `images <hash>`, `run <hash>`, `limits <hash>`, and last `binding <hash>`. No name, level or
  description from the schema is ever printed at column 0, so none can imitate one of these lines;
  the binding hash is always the last line. (In the mock-ups below, the byte forms of images, run
  and limits are left out.)

A mock-up (the large example of section 11(b), shortened where marked):

```text
  SCHEMA  format 2   "Simulation: 250 generated files x 200 conditions, invented example"

  TABLE fits   50,000 rows = file (250) x condition (200), every combination
    keys
      file          integer      1, 2, 3 ... 248, 249, 250                (250 values)
      condition     integer      1, 2, 3 ... 198, 199, 200                (200 values)
    columns                                                      NA    bits/cell
      status        categorical  ok | singular | failed           no     1.58   STATUS failed => rest NA
      b0            double       -50.0000 .. 50.0000              yes   19.93
      b1 .. b3      (same as b0)                                  yes   19.93 each
      se_b0         double       0.0000 .. 50.0000                yes   18.93
      se_b1 .. se_b3 (same as se_b0)                              yes   18.93 each
      var_u0        double sci   4 significant, exponent -8 .. +1,
                                 0.000e+00 .. 1.000e+02           yes   16.46   SCIENTIFIC
      cov_u01       double sci   4 significant, exponent -8 .. +1,
                                 -1.000e+02 .. 1.000e+02          yes   17.46   SCIENTIFIC
      iterations    integer      0 .. 10000, unit none            yes   13.29   NOT MASKED (unit none)
      converged     logical                                       yes    1.58
      max_rhat      double       0.900 .. 5.000, also Inf, NaN    yes   12.00   SPECIAL Inf, NaN
      seconds       double       0.0 .. 3600.0                    yes   15.14
    units behind these values: not checked (no unit-count column in this table)
    room: 233.0 bits per row, 11.65 Mbit (1.46 MB) in all

  TABLE per_condition   200 rows = condition (200)
    ...
    room: 72.7 bits per row, 14.5 kbit (1.8 KB) in all

  EXPORT
    2 tables, 50,200 rows, 851,400 cells; largest possible file 6.6 MB
    room if every cell were chosen freely: 11.66 Mbit (1.46 MB)
    text columns: none     masking off: none     release: manual

  STAND-IN RUN (preview of commit 3f2a9c1, stand-in data)
    [the export summary of section 8.2, computed from the stand-in export]

  an approval binds the schema above and:
  settings: release=manual allow_text=false max_text_rows=100 max_text_length=200
    mask below=10 round_to=1 (kit default) units=any unmasked=none
the commit is recorded as typed and not verified
schema   9c4e...                            (64 hex digits, shortened here)
settings 5d0e...
images   a1b2...
run      77f0...
limits   3b8d...
binding  e3c9...
```

### 8.2 Export approval: the export summary view

Shown by `airlock check <export> --ledger <file>` after validation passes, on the gate's screen.
It is computed from the real export, in the same pass as the validation, and **never written to a
place the agent zone can read before release**. (The format cannot enforce where a screen is seen;
see section 15.8.)

Per column:

| Type | Summary |
|---|---|
| `categorical`, `logical` | a frequency table: every level (or `TRUE`, `FALSE`) with its count, then `NA` |
| `integer`, `double` | minimum, maximum, number of `NA`, number of distinct values (exact up to 100000, otherwise `more than 100000`); special values counted separately |
| masked unit-count columns, additionally | number of `masked` cells and number of `0` cells |
| `text` | every cell in full, with its row's key values |
| key columns | nothing (they are fixed) |

Per table: rows, and for a table with a status column, the number of failed rows and the note that
the gate checked they are all `NA`. Per export: its SHA-256 and size, the schema hash, the run and
approval it follows from.

Mock-up (large example):

```text
EXPORT export.tsv   sha256 0b7d...   5,094,310 bytes
follows run 18, approval 17, schema 9c4e...      validation: passed
COMPUTED FROM REAL DATA. Do not copy any part of this screen to the agent zone.

TABLE fits   50,000 rows   failed rows 238 (all non-key cells NA: checked)
  status       ok 46,812   singular 2,950   failed 238
  b0           min -3.2117   max 4.0021   NA 238      distinct 41,377
  b1           min -1.9950   max 2.8810   NA 3,188    distinct 39,004
  ...
  var_u0       min 0.000e+00   max 8.412e-01    NA 238    distinct 44,910
  cov_u01      min -2.207e-01  max 1.935e-01    NA 2,117  distinct 46,388
  iterations   min 4         max 10000    NA 238      distinct 611
  converged    TRUE 48,630   FALSE 1,132  NA 238
  max_rhat     min 0.998     max 4.212    NA 238      distinct 1,204   Inf 3   NaN 17
  seconds      min 0.4       max 912.7    NA 238      distinct 6,850

TABLE per_condition   200 rows
  n_ok         min 223       max 250      NA 0        distinct 21
  ...

Release this export to the agent zone? Type the export's sha256 to release.
```

### 8.3 The schema hash: which bytes

The **resolved schema** is a text form produced by `schema_bytes` from the parsed schema and the
project's configuration. Its bytes are hashed with SHA-256 (lower-case hex) to give the **schema
hash**. Comments, key order inside TOML tables, inline versus block tables, and number spellings
of the TOML file do not change it; everything the gate checks does.

Rules for the resolved form:

- ASCII, fields separated by single tabs, every line ending in a line feed.
- Line 1: `airlock-schema`, tab, `2`.
- An optional line `description`, tab, the text.
- Per table, in schema order: a line `table`, `<name>`, `<cross|list>`, `<rows>`; an optional
  `description` line; an optional `json` line (for a child table with its resolved
  `json_items`); then one line per column; then, for a list, one
  `row` line per combination with its key values in their export spellings.
- A column line: `column`, name, type, then **every** attribute with its resolved value as
  `name=value`, in a fixed order per type, defaults included: for example
  `column  n_pupils  integer  key=false  na=false  min=0  max=5000  unit=persons  mask=on
  mask_below=10  round_to=5  source=project`. Numbers in their export spelling (`min=-50.0000`
  for `fixed` with `digits = 4`, `max=1.000e+02` for `scientific` with `digits = 4`); a `double`
  line always carries `notation=`, and a `scientific` one also `min_exponent=` and
  `max_exponent=`; lists of levels as one `level` line each after the column line.
- `source=` records where the masking came from (`kit`, `project`, `unit`, `column`), so a change
  of kit default changes the hash.

Because defaults and the project's masking are written out, the schema hash alone identifies what
the gate checks: a change to `airlock.toml` that changes masking changes the schema hash, not only
the settings hash.

The resolved form also serves the writers. `airlock schema <schema.toml> --out schema.resolved`
writes it; the R writer reads it with base R (it is tab-separated lines), and neither writer needs
a TOML parser. The magic line of the export carries its hash.

### 8.4 What the approval binding then covers

The approval binding (`docs/formats.md` section 9, on `main` since `3452736`) binds an approval
to six values: the commit and five hashes, `shape`, `settings`, `images`, `run` and `limits`. v2
replaces the `shape` part and leaves the other four as they are, apart from what `settings`
covers:

- **`shape` becomes `schema`**: the SHA-256 of `schema_bytes`. Its byte form begins with
  `airlock-schema`, which differs from the other forms (`settings: `, `images`, `run`,
  `limits`), so one cannot be taken for another. `binding_bytes` becomes the line `binding`,
  then `schema <hash>`, `settings <hash>`, `images <hash>`, `run <hash>` and `limits <hash>`,
  each ending in a line feed; the binding hash is its SHA-256, and the commit stays outside it
  because the person types it. `binding_of(config, schema_hash, commit)` takes the schema hash
  where it took the shape hash. The ledger entries of purpose `approval` and `run` carry the field
  `schema` in place of `shape`.
- **`settings`** covers the new `[export]` keys: `release`, `allow_text`, `max_text_rows`,
  `max_text_length`, the masking policy (`below`, `round_to`, `units`, each per-unit policy) and
  every `[[export.unmasked]]` entry with its reason, in a fixed order. `images`, `run` and
  `limits` are unchanged.
- **`airlock schema <schema.toml>`** takes the place of `airlock shape <export>`. It shows
  everything an approval would bind, in the layout of section 8.1, ending with `binding <hash>`.
- **`airlock approve <schema.toml> --binding-hash <hash> --commit <40 hex> --ledger <file>
  --by <name>`** works as today with a schema in place of a shape file: it checks its arguments,
  reads and resolves the schema against the configuration as they are at that moment, verifies
  the ledger, shows the same block as `airlock schema` and then `commit <commit>`, refuses if the
  binding hash of what it shows is not the one given, and otherwise asks
  `record this approval? type yes:`. Only `yes` counts; anything else ends with
  `not approved: nothing was written`. Exit codes as today (2 for bad arguments or an unreadable
  ledger, 1 for a refused schema, a different binding hash, no confirmation or a ledger that does
  not verify).
- **`airlock check <export> --ledger <file> [--schema <schema.toml>]`** keeps its order of codes,
  with `schema_differs` in place of `shape_differs` in both of its rows. Where `check` today
  computes the shape of the export from its bytes again, it now validates the export against the
  approved schema (section 7) and compares the hash on the export's magic line with the approved
  schema hash; a run entry that claims the approved schema for an export written for another is
  refused. With `--schema`, a refusal is followed by the validation findings.
- **What the binding then guarantees**, under its precondition as stated on `main` (the ledger
  path and the configuration path that `approve` and `check` use are fixed outside the agent's
  reach, and the agent cannot run `approve`): an export passes `airlock check` only if it
  validates against the approved schema, was produced by a run recorded under that approval,
  under the same settings, images, `[run]` and `[limits]`, and the approval was not used before.
  The precondition itself is not built; without it, `check` shows only that the ledger it was
  given is consistent.
- **Export approval** adds a ledger entry: direction `out`, purpose `export`, decision `approved`
  or `refused`, the export's file name, size and SHA-256, the run entry it follows from, and `by`.
  `airlock release <export> --sha256 <hex> --ledger <file> --by <name>` appends it, after running
  the same check again and showing the summary view; the person types the hash shown in the
  summary view, so a file swapped in between is refused, and then confirms with a typed `yes` as
  at `approve`.

Unchanged and still not established (from section 9 of the binding): that the ledger and
configuration are out of the agent's reach, that a run happened, what the images contain, and
who `--by` is.

### 8.5 Release mode

`release = "manual"` (default): every export waits for `airlock release`. `release = "automatic"`:
the gate appends the release entry itself, with `by = "automatic"`, if validation passes. Even
then a schema with a text column, or with any `MASKING OFF` column, waits for a person (the second
condition is this draft's proposal). Whether automatic release should exist at all is open
decision 2 and section 15.3.

---

## 9 JSON

The gate knows only tables. JSON is supported by two shims in the writers (section 10): a
**flattener** inside the run, which turns JSON-like records into the schema's tables, and a
**rebuilder** in the agent zone after release, which turns the tables back into JSON records. The
schema is the single source for both.

### 9.1 Mapping, JSON to tables

A **root table** (`json = "root"`) holds one row per top-level record.

| JSON | Table |
|---|---|
| a record (object) | one row of the root table |
| a field with a scalar value | the column of the same name |
| a field whose value is an object `{"a": {"b": 1}}` | columns named with `__` between the parts: `a__b` |
| a field whose value is an array of objects `"locators": [ {...}, {...} ]` | a **child table** declared with `json = "<parent>.<field>"` and `json_items = "objects"` (the default) |
| a field whose value is an array of scalars `"scores": [42, 17]` | a child table declared with `json = "<parent>.<field>"` and `json_items = "scalars"`, with exactly one item column, named `value` |
| `true`, `false` | `logical` |
| an integer | `integer` |
| a number | `double`, rounded to `digits` |
| a string | `categorical` (must be a level) or `text` |
| `null`, or a field that is absent | `NA` |

A **child table** has:

- first, the key columns of its parent, with the same names and definitions;
- then one more integer key, the item's position in the array, from 1 to a fixed maximum
  (`min = 1`, `max = <largest array length allowed>`);
- a `logical` column named `present` with `na = false`: `TRUE` for an item that exists;
- then the item's fields as columns.

**Which kind of array a child table holds is declared, not guessed.** Without it,
`"scores": [42]` and `"scores": [{"value": 42}]` would give the same cells, and the rebuilder
could not tell which to write back. So a child table states `json_items`:

- `"objects"` (default): every item is an object; its fields are the item columns. A scalar item
  is an error in the flattener.
- `"scalars"`: every item is a scalar; the table has exactly one item column, named `value`
  (`bad_json` otherwise). An object item, including `{"value": 42}`, is an error in the
  flattener. `json_items` on a table that is not a child table is `bad_json`.

Because the row set is fixed, a child table has a row for every possible position of every
parent row. An array shorter than the maximum fills the remaining positions with `present = FALSE`
and `NA` in all other cells. An array longer than the maximum is an error in the flattener; it is
never cut.

Child tables may themselves have children, to a depth of three below the root. The gate checks
the structure of a `json` declaration (`bad_json`): the parent exists and comes earlier, the keys
match, the index key and `present` exist, and no two children of one table use the same field. It
also refuses, when the schema is read, any schema whose records could not be rebuilt:

- **a field that would be both a value and an object**: a column `a` next to `a__b`, or `a__b`
  next to `a__b__c`. Every column path (its name split at `__`) must not be a prefix of another
  column path of the same table;
- **a field that would be both a column and an array**: a column whose first segment is the
  field of a child table of the same table (a column `locators`, or `locators__page`, next to a
  child table declared `json = "verdicts.locators"`).

It does not otherwise treat these tables differently.

The root table must have at least one key, because records need an identity that is fixed in
advance (an item from a declared list, or a position 1 to N).

### 9.2 Mapping, tables to JSON

The rebuilder reads the released export and the resolved schema and writes, for each root row in
canonical order, one record:

- fields in schema column order; `a__b` columns become nested objects;
- each child table becomes an array of the items with `present = TRUE`, in index order: with
  `json_items = "objects"`, each item an object of its item columns (without the key columns and
  without `present`); with `json_items = "scalars"`, each item the bare value of its `value`
  column;
- `NA` becomes `null`; `masked` becomes the string `"masked"` (a consumer that expects a number
  sees a type error rather than a wrong number);
- `double` values are written as JSON numbers with the digits of their export spelling: `fixed`
  as decimals (`0.91`), `scientific` in JSON's exponent form (`2.315e-02`, which JSON allows);
  `Inf`, `-Inf`, `NaN` (not valid JSON) become the strings `"Inf"`, `"-Inf"`, `"NaN"`.

### 9.3 What JSON cannot express here

- **Free-length arrays.** Every array has a declared maximum, and the maximum rows are always
  present.
- **Maps keyed by data** (`{"school_17": ...}`). Keys of objects are column names from the
  schema; a map keyed by values must become a child table with a categorical key of declared
  levels.
- **Fields not in the schema.** The flattener refuses them; it never drops them silently.
- **Mixed types** in one field, and arrays of arrays (an array must hold objects or scalars).
- **`null` versus absent**: both become `NA` and come back as `null`. An object whose fields are
  all `NA` comes back as an object of `null`s, not as `null`.
- **Strings** outside the declared levels, unless the column is `text` (with all of section 6).
- **Numbers** outside `[min, max]`, or with more decimals than `digits` (they are rounded, so the
  round trip is not exact).
- **Key order** of the original objects (the rebuilder writes schema order).
- **Dates and times, nested values in a cell, very large integers** (above 2^53 - 1).

### 9.4 Worked example

Records produced inside the run (invented):

```json
[
  {"item": "q01", "verdict": "supported", "confidence": 0.91,
   "scope": {"document": "d2", "section": 4},
   "locators": [{"document": "d2", "page": 31}, {"document": "d3", "page": 7}]},
  {"item": "q02", "verdict": "unclear", "confidence": null,
   "scope": {"document": "d1", "section": null},
   "locators": []}
]
```

become (with `item` levels `q01` to `q40`, locators at most 3; fields separated by tabs, shown
aligned):

```text
@table      verdicts
item   verdict    confidence  scope__document  scope__section
q01    supported  0.91        d2               4
q02    unclear    NA          d1               NA
...
@table      locators
item   loc  present  document  page
q01    1    TRUE     d2        31
q01    2    TRUE     d3        7
q01    3    FALSE    NA        NA
q02    1    FALSE    NA        NA
q02    2    FALSE    NA        NA
q02    3    FALSE    NA        NA
...
```

The rebuilder gives back the two records above, except that `"locators": []` stays an empty
array and the order of fields follows the schema. The full schema is in section 11(c).

### 9.5 A JSON Schema view

The resolved schema can be shown as a JSON Schema (draft 2020-12) of the records the rebuilder
produces: types, `enum` for levels, `minimum` and `maximum`, `maxItems` for arrays, `null` where
`NA` is allowed. This is documentation for consumers, generated from the single source; the gate
never reads it. Whether to build it in the first version is open decision 5 (recommendation: not
yet).

---

## 10 Writers and templates

Two reference writers, one per language, with the same functions. Neither replaces the gate: the
gate checks the file again, and a writer bug can only produce a refused file. Both are single
files a project copies into its repository. R: base R only (`writers/r/airlock_export.R`, rewritten).
Python: standard library, `pandas` optional (`writers/python/airlock_export.py`, new).

### 10.1 R

```r
# Draft a schema from stand-in results. Returns TOML text; does not write a file.
airlock_schema_draft(tables, keys = list(), units = list())
#   tables: a named list of data frames (table name -> stand-in result)
#   keys:   a named list: table name -> character vector of key column names, in order
#   units:  a named list: table name -> named character vector column -> unit ("none" allowed)
#   Types from classes: logical -> logical; integer -> integer; numeric -> double;
#   factor -> categorical with levels(x) and ordered = is.ordered(x);
#   character -> categorical with sort(unique(x)) as levels and a comment that the levels must
#   cover every value the real data can produce. Date, POSIXct, complex, list -> an error.
#   Ranges, digits and missing units are written as the string "TODO", which the gate refuses
#   (wrong_type), so a draft never passes unedited. Key domains are taken from the stand-in
#   values, with a comment to check them. A numeric column is drafted as `fixed`; if its
#   non-zero stand-in values span more than three powers of ten, the draft adds a comment
#   suggesting `notation = "scientific"` with `min_exponent` and `max_exponent` as "TODO".

# Read the resolved schema written by `airlock schema --out`.
airlock_schema_read(path)                    # -> an object of class "airlock_schema"

# Validate and write all tables to one export file.
airlock_export_write(tables, schema, path, underflow = "error")
#   tables: named list of data frames, one per schema table, columns by name (extra columns are
#   an error, missing ones too). Rows are sorted into canonical order; a missing combination or
#   a duplicate is an error. Each value is spelled by its column's rules: doubles rounded to
#   `digits` decimal places (fixed) or significant digits (scientific), negative zero removed,
#   exponent and range checked after rounding (section 3.5); a scientific value below
#   `min_exponent` is an error unless underflow = "zero", which writes it as zero and returns
#   (invisibly) the number of values so changed, per column; unit counts masked and
#   rounded from the unrounded value; `min_units` checked against the unrounded counts; status
#   rows checked. Writes to a temporary name and renames, so a failed write leaves no file.

# Add the rows of failed units: every combination missing from `df` gets status `level` and NA.
airlock_fill_failed(df, schema, table, level = "failed")

# Single values, vectorised, for use inside an analysis.
airlock_double(x, digits)                    # fixed: character spellings
airlock_scientific(x, digits, min_exponent, max_exponent, underflow = "error")
                                             # scientific: character spellings
airlock_count(x, mask_below, round_to)       # "masked", "0", or the rounded count

# Agent zone, after release: read the export back.
airlock_export_read(path, schema)            # -> named list of data frames
#   column classes as in section 10.3, decided by the schema, never by the data. A masked
#   column keeps its class, with NA for masked cells, plus a logical column <name>_masked
#   (a name the schema cannot use for another column, section 2.8).

# JSON shims (records as nested lists, e.g. from jsonlite::fromJSON(simplifyVector = FALSE)).
airlock_from_json(records, schema, root)     # -> named list of data frames for airlock_export_write
airlock_to_json(tables, schema, root)        # -> list of nested lists
```

### 10.2 Python

```python
def draft_schema(tables: Mapping[str, "DataFrame | Mapping[str, Sequence]"], *,
                 keys: Mapping[str, Sequence[str]] = {},
                 units: Mapping[str, Mapping[str, str]] = {}) -> str: ...
#   dtypes: bool -> logical; int64/Int64 -> integer; float64 -> double;
#   category -> categorical (cat.categories, cat.ordered); object/string -> categorical from the
#   sorted distinct values, with the same warning as in R; datetime, complex, object holding
#   lists or dicts -> ValueError. "TODO" placeholders as in R.

def read_schema(path: str | os.PathLike[str]) -> Schema: ...
def write_export(tables: Mapping[str, "DataFrame | Mapping[str, Sequence]"],
                 schema: Schema, path: str | os.PathLike[str], *,
                 underflow: Literal["error", "zero"] = "error",
                 nan_as_nan: Collection[str] = ()) -> dict[str, int]: ...
#   returns, per "table.column", how many scientific values underflow = "zero" wrote as zero
#   nan_as_nan: "table.column" names of double columns in which a float nan is written as NaN
#   instead of NA (section 10.3); each must list NaN in `special`, or the writer stops
def fill_failed(table: "DataFrame", schema: Schema, name: str, level: str = "failed") -> "DataFrame": ...
def format_double(x: float, digits: int) -> str: ...                  # fixed
def format_scientific(x: float, digits: int, min_exponent: int, max_exponent: int, *,
                      underflow: Literal["error", "zero"] = "error") -> str: ...
def format_count(x: int, mask_below: int, round_to: int) -> str: ...
def read_export(path: str | os.PathLike[str], schema: Schema, *,
                numpy: bool = False) -> dict[str, "DataFrame"]: ...   # dtypes: section 10.3
def flatten_json(records: Sequence[Mapping[str, Any]], schema: Schema, root: str) -> dict[str, list[dict[str, Any]]]: ...
def rebuild_json(tables: Mapping[str, "DataFrame"], schema: Schema, root: str) -> list[dict[str, Any]]: ...
```

Behaviour as in R. Two Python points:

- **Missing values.** By default, `None`, `pandas.NA` and a float `nan` are all written as `NA`,
  because pandas uses `nan` for missing. `nan_as_nan` writes `NaN` instead, column by column
  (section 10.3).
- `read_export` reads every field as text (`dtype=str`, `keep_default_na=False`) and converts
  each column itself by its schema type, so that a level such as `n/a` (allowed: only the
  reserved spellings of 2.7 are refused) is not turned into a missing value, and no column's dtype
  depends on what the data holds.

### 10.3 Missing and special values in R and Python

The file has one spelling for each missing or special value, whatever language wrote it: `NA`,
`NaN`, `Inf`, `-Inf` (section 3.5). The languages have more kinds of missing than the file, and
they differ from each other. This section fixes, for both writers and both readers, which
language value becomes which spelling and back.

**What the file allows, once more.** `NA` is allowed by default in every non-key column
(`na = true`) and never in a key column; `na = false` forbids it in a non-key column. `Inf`, `-Inf`
and `NaN` exist only in `double` columns, and only those listed in the column's `special`. In
every other type they have no spelling.

**Writing, R.**

| Column type | R value | Written as |
|---|---|---|
| any | `NA` (logical), `NA_integer_`, `NA_real_`, `NA_character_` | `NA` |
| `logical` | `TRUE`, `FALSE` | `TRUE`, `FALSE` |
| `logical` | `NaN`, a number, a string | writer error |
| `integer` | an integer, or a whole-number double, in range | the number |
| `integer` | `NaN`, `Inf`, `-Inf`, a fraction | writer error |
| `double` | a finite number | its spelling (section 3.5) |
| `double` | `NaN` (`is.nan(x)` is true) | `NaN`, if `NaN` is in `special`; otherwise writer error |
| `double` | `Inf`, `-Inf` | `Inf`, `-Inf`, if listed in `special`; otherwise writer error |
| `categorical` | a factor value or a string that is a level | the level |
| `categorical` | a missing factor value; also the value of a level created with `addNA()`, which R prints as `<NA>` | `NA` |
| `categorical` | a string that is not a level | writer error |
| `text` | a string | the string (section 6) |
| `text` | the string `"NA"` | writer error: it cannot be told from a missing value |

In R, `is.na(NaN)` is true; the writer therefore tests `is.nan()` before `is.na()`, so that `NaN`
and `NA_real_` are never confused.

**Writing, Python.** Which Python values count as missing depends on the column's storage:

| Storage | Missing value it can hold |
|---|---|
| numpy `float64` | `nan` only (`None` and `pandas.NA` become `nan` when stored) |
| numpy `int64`, numpy `bool` | none; a missing value turns the column into `float64` or `object` |
| nullable `Int64`, `boolean`, `Float64`, `string` | `pandas.NA` (the mask); `Float64` can also hold a `nan` as a value, distinct from the mask |
| `category` | a missing value (code -1) |
| `object` or plain lists | `None`, `pandas.NA`, `nan`, each as given |

| Column type | Python value | Written as |
|---|---|---|
| any | `None`, `pandas.NA`, a masked entry of a nullable array, a missing entry of a `category` | `NA` |
| any | `pandas.NaT`, a `datetime`, `date` or `timedelta` | writer error: dates and times are not supported |
| `logical` | `True`, `False`, `numpy.True_`, `numpy.False_` | `TRUE`, `FALSE` |
| `logical` | a float `nan` (an `object` or `float64` column holding booleans and `nan`) | `NA` |
| `integer` | `int`, numpy integer, or a whole-number float, in range | the number |
| `integer` | a float `nan` (a numpy integer column with missing values has become `float64`) | `NA` |
| `integer` | `inf`, `-inf`, a fraction | writer error |
| `double` | a finite number | its spelling |
| `double` | a float `nan` (`float("nan")`, `numpy.nan`, or a `nan` value of a `Float64` array) | `NA` by default; `NaN` if the column is named in `nan_as_nan` |
| `double` | `numpy.inf`, `-numpy.inf`, `float("inf")` | `Inf`, `-Inf`, if listed in `special`; otherwise writer error |
| `categorical` | a string that is a level | the level |
| `categorical` | a float `nan` | `NA` |
| `text` | a string; `None`, `pandas.NA`, `nan` | the string; `NA` |
| `text` | the string `"NA"` | writer error |

**When `NaN` is written from Python.** Only when the author names the column in the writer
argument `nan_as_nan`, and only in a `double` column that lists `NaN` in `special` (otherwise the
writer stops before writing anything). In such a column:

- a float `nan` is written `NaN`;
- `None`, `pandas.NA` and a masked entry of a `Float64` array are still written `NA`.

So a column can carry both `NA` and `NaN` from Python only if its storage can hold both: a
nullable `Float64` column (the mask for `NA`, a `nan` value for `NaN`) or an `object` column
(`None` for `NA`, `nan` for `NaN`). A numpy `float64` column named in `nan_as_nan` holds no
`NA` at all: every `nan` in it becomes `NaN`. Why an argument and not the dtype alone: whether
pandas keeps a `nan` value in a `Float64` array apart from its mask has changed between pandas
versions and is configurable, so the dtype alone would make the file depend on the pandas version.
The argument makes the author's intent explicit; the writer's product check pins the pandas
version it was tested with. This resolves the asymmetry noted in section 15.9.

**Refusal of values a column does not allow.** A value a column does not allow is refused twice:
by the writer before the file is written (the writer stops with an error naming the table, column
and row, and writes no file), and by the gate if the file is written another way:

| Value | Where it is not allowed | Gate finding |
|---|---|---|
| `NA` | a column with `na = false`, or any key column | `na_not_allowed` |
| `Inf`, `-Inf`, `NaN` | a `double` column that does not list it in `special` | `special_not_allowed` |
| `Inf`, `-Inf`, `NaN` | any column that is not `double` | `bad_spelling` (no such spelling in the type) |
| a missing value written any other way (`na`, `N/A`, `None`, `null`, `<NA>`, an empty field) | anywhere | `bad_spelling`, or `empty_field` for an empty field |

**Reading, R** (`airlock_export_read`). The class of each column is decided by the schema, never
by the data, so the same schema always gives the same classes:

| Column type | R class | `NA` | Special values |
|---|---|---|---|
| `logical` | `logical` | `NA` | none |
| `integer` | `integer` if `min` and `max` both lie from -(2^31 - 1) to 2^31 - 1, otherwise `numeric` | `NA_integer_` or `NA_real_` | none |
| `double` | `numeric` | `NA_real_` | `NaN`, `Inf`, `-Inf` |
| `categorical` | `factor` with the schema's levels, `ordered` where declared; no `NA` level | missing factor value | none |
| `text` | `character` | `NA_character_` | none |

**Reading, Python** (`read_export`). Always the nullable dtypes, so that an integer or logical
column with `NA` never becomes `float64` or `object`, and the dtype does not depend on whether a
given export happens to contain `NA`:

| Column type | pandas dtype | `NA` | Special values |
|---|---|---|---|
| `logical` | `boolean` | `pandas.NA` | none |
| `integer` | `Int64` | `pandas.NA` | none |
| `double` | `Float64` | `pandas.NA` (the mask) | `NaN` as a `nan` value outside the mask; `Inf`, `-Inf` as `inf`, `-inf`. The array is built from values and mask directly, so the two stay apart |
| `categorical` | `CategoricalDtype(levels, ordered)` | missing (code -1) | none |
| `text` | `string` | `pandas.NA` | none |

A masked unit-count column is `Int64` with `pandas.NA` for masked cells, plus a `boolean` column
`<name>_masked`. A key column is never missing. `read_export` with `numpy=True` instead returns
numpy-backed columns for code that needs them, and then states the losses in its documentation:
`NA` and `NaN` both become `nan`, and integer and logical columns with `NA` become `float64` and
`object`.

### 10.4 Starter template

`templates/export-v2/` (planned) holds:

- `schema.toml`: one table with two keys, a status column, a unit-count column, a `fixed`
  `double` with `min_units`, a `scientific` `double` with its exponent range, a unit-less integer, every attribute commented with its meaning and range;
- `analysis.R` and `analysis.py`: a few lines each that build the result data frames, fill failed
  units, and call the writer; no statistics;
- the `[export]` block of `airlock.toml` with every key commented, the kit defaults shown, and an
  `[[export.unmasked]]` entry commented out with a warning;
- a short comment at the top of each file: the order of work (draft, edit ranges, `airlock
  schema`, preview, approve, run, check, release).

---

## 11 Three worked examples

All content is invented. In export excerpts, fields are separated by single tabs, shown here
aligned with spaces, and the 64-digit hashes are shortened.

### 11(a) A small summary table with unit counts and estimates

`airlock.toml` (part):

```toml
[export.mask]
below = 10
round_to = 5
units = ["persons", "schools"]

[export.mask.unit.schools]
below = 3
round_to = 1
```

Schema:

```toml
format = 2
description = "Test scores by region and grade, invented example"

[[tables]]
name = "by_region"
description = "One row per region and grade"
columns = [
  { name = "region", type = "categorical", key = true, levels = ["north", "east", "south", "west"] },
  { name = "grade", type = "integer", key = true, min = 5, max = 7 },
  { name = "n_pupils", type = "integer", min = 0, max = 5000, unit = "persons", na = false },
  { name = "n_schools", type = "integer", min = 0, max = 200, unit = "schools", na = false },
  { name = "mean_score", type = "double", min = 0, max = 100, digits = 1, min_units = { n_pupils = 20, n_schools = 3 } },
  { name = "sd_score", type = "double", min = 0, max = 50, digits = 1, min_units = { n_pupils = 20, n_schools = 3 } },
]
```

Export:

```text
airlock-export  2  6a1f...
@table  by_region
region  grade  n_pupils  n_schools  mean_score  sd_score
north   5      415       12         61.3        14.2
north   6      390       12         58.9        15.0
north   7      masked    masked     NA          NA
east    5      0         0          NA          NA
east    6      25        masked     NA          NA
...
west    7      1210      31         63.4        13.1
```

`east 6`: 25 pupils (rounded to 5) but schools is `masked` (1 or 2; writing `2` there would be
`must_mask`), so the mean must be `NA`;
writing a number there is `below_min_units`. `east 5`: an empty group is `0`, not masked.

Schema view:

```text
  SCHEMA  format 2   "Test scores by region and grade, invented example"

  TABLE by_region   12 rows = region (4) x grade (3), every combination
    keys
      region       categorical  north | east | south | west
      grade        integer      5, 6, 7
    columns                                                     NA    bits/cell
      n_pupils     integer      0 .. 5000, unit persons          no     9.97   MASKED <10 ROUND 5 (project)
      n_schools    integer      0 .. 200, unit schools           no     7.64   MASKED <3 (project, unit schools)
      mean_score   double       0.0 .. 100.0                     yes    9.97   NEEDS n_pupils >= 20, n_schools >= 3
      sd_score     double       0.0 .. 50.0                      yes    8.97   NEEDS n_pupils >= 20, n_schools >= 3
    room: 36.6 bits per row, 439 bits (55 bytes) in all

  EXPORT
    1 table, 12 rows, 72 cells; largest possible file 0.5 KB
    room if every cell were chosen freely: 439 bits (55 bytes)
    text columns: none     masking off: none     release: manual

  STAND-IN RUN (preview of commit 41b07de, stand-in data)
    [summary as below, from the stand-in export]

  an approval binds the schema above and:
  settings: release=manual allow_text=false max_text_rows=100 max_text_length=200
    mask below=10 round_to=5 (project) units=persons,schools
    mask unit schools below=3 round_to=1
    unmasked=none
the commit is recorded as typed and not verified
schema   6a1f...
settings 0f3c...
images   a1b2...
run      77f0...
limits   3b8d...
binding  58d2...
```

Export summary view:

```text
EXPORT export.tsv   sha256 c4e0...   512 bytes
follows run 9, approval 8, schema 6a1f...      validation: passed
COMPUTED FROM REAL DATA. Do not copy any part of this screen to the agent zone.

TABLE by_region   12 rows
  n_pupils     min 0      max 1210    NA 0    distinct 10   masked 1   zero 1
  n_schools    min 0      max 31      NA 0    distinct 9    masked 2   zero 1
  mean_score   min 55.0   max 64.1    NA 3    distinct 9
  sd_score     min 12.9   max 16.8    NA 3    distinct 9

Release this export to the agent zone? Type the export's sha256 to release.
```

### 11(b) A large design grid: a simulation

250 files generated from the confidential data (for example resamples), each analysed under 200
conditions: 50000 fits of a mixed model, each with a status, four coefficients, their standard
errors, two variance parameters (the variance of the random intercept and its covariance with the
random slope) and four diagnostics. A second table summarises each condition.

The variance parameters span many orders of magnitude, a variance can be estimated as exactly
zero, and a covariance can be negative: neither fits a log scale, and `fixed` would need about ten
decimals to keep four significant digits at `1e-07`. They are `scientific`.

Schema:

```toml
format = 2
description = "Simulation: 250 generated files x 200 conditions, invented example"

[[tables]]
name = "fits"
description = "One row per fit"
columns = [
  { name = "file", type = "integer", key = true, min = 1, max = 250 },
  { name = "condition", type = "integer", key = true, min = 1, max = 200 },
  { name = "status", type = "categorical", levels = ["ok", "singular", "failed"], status = true, failed = ["failed"], na = false },
  { name = "b0", type = "double", min = -50, max = 50, digits = 4 },
  { name = "b1", type = "double", min = -50, max = 50, digits = 4 },
  { name = "b2", type = "double", min = -50, max = 50, digits = 4 },
  { name = "b3", type = "double", min = -50, max = 50, digits = 4 },
  { name = "se_b0", type = "double", min = 0, max = 50, digits = 4 },
  { name = "se_b1", type = "double", min = 0, max = 50, digits = 4 },
  { name = "se_b2", type = "double", min = 0, max = 50, digits = 4 },
  { name = "se_b3", type = "double", min = 0, max = 50, digits = 4 },
  { name = "var_u0", type = "double", notation = "scientific", digits = 4, min = 0, max = 100, min_exponent = -8, max_exponent = 1 },
  { name = "cov_u01", type = "double", notation = "scientific", digits = 4, min = -100, max = 100, min_exponent = -8, max_exponent = 1 },
  { name = "iterations", type = "integer", min = 0, max = 10000, unit = "none" },
  { name = "converged", type = "logical" },
  { name = "max_rhat", type = "double", min = 0.9, max = 5, digits = 3, special = ["Inf", "NaN"] },
  { name = "seconds", type = "double", min = 0, max = 3600, digits = 1 },
]

[[tables]]
name = "per_condition"
description = "One row per condition, over the 250 files"
columns = [
  { name = "condition", type = "integer", key = true, min = 1, max = 200 },
  { name = "n_ok", type = "integer", min = 0, max = 250, unit = "none", na = false },
  { name = "n_singular", type = "integer", min = 0, max = 250, unit = "none", na = false },
  { name = "n_failed", type = "integer", min = 0, max = 250, unit = "none", na = false },
  { name = "mean_b1", type = "double", min = -50, max = 50, digits = 4 },
  { name = "sd_b1", type = "double", min = 0, max = 50, digits = 4 },
  { name = "coverage_b1", type = "double", min = 0, max = 1, digits = 3 },
]
```

`n_failed` counts fits, not people: `unit = "none"`, never masked. In v1 it would have been a
`count`, masked when 1 to 9.

Missing and special values in these rows: `NA` in row `1 3` (failed) and in the standard error
and covariance of the singular fit in row `1 2`, allowed because every non-key column has `na = true` by
default; the keys `file` and `condition` can never be `NA`. `max_rhat` lists `Inf` and `NaN` in
`special`: in row `1 4`, all chains of the variance parameter were constant, so R-hat is `NaN`
(0/0); in row `1 5`, one chain was constant and the others not, so it is `Inf`. From R these come
as `NaN` and `Inf` directly. From Python, `Inf` comes from `numpy.inf`, and `NaN` needs
`nan_as_nan=["fits.max_rhat"]` (section 10.3); a failed fit's `NA` then has to be `None` or
`pandas.NA`, so the column is built as `Float64`. In any other `double` column of this table,
`NaN` or `Inf` would be refused by the writer and by the gate (`special_not_allowed`). The export
summary view (section 8.2) counts them separately from `NA`: `NA 238`, `Inf 3`, `NaN 17`.

The singular fit in row `1 2` has a variance estimated as exactly zero, written `0.000e+00`. A
variance of `4e-10` (exponent -10, below `min_exponent = -8`) would be refused by the gate; the
writer stops on it unless the author passes `underflow = "zero"`, which writes `0.000e+00` and
reports the count of changed values.

Export (first lines; `b2`, `b3`, `se_b2`, `se_b3` left out here for width):

```text
airlock-export  2  9c4e...
@table  fits
file  condition  status    b0      b1       ...  se_b0   se_b1   ...  var_u0     cov_u01     iterations  converged  max_rhat  seconds
1     1          ok        0.4987  -1.2031  ...  0.0311  0.0420  ...  2.315e-02  -4.107e-03  23          TRUE       1.004     12.4
1     2          singular  0.5120  NA       ...  0.0298  NA      ...  0.000e+00  NA          41          FALSE      1.390     18.0
1     3          failed    NA      NA       ...  NA      NA      ...  NA         NA          NA          NA         NA        NA
1     4          singular  0.4871  1.0094   ...  0.0322  0.0457  ...  0.000e+00  NA          60          FALSE      NaN       20.3
1     5          ok        0.5003  -1.2210  ...  0.0306  0.0431  ...  1.004e-02  2.218e-03   37          FALSE      Inf       15.6
...
250   200        ok        0.5011  -1.1987  ...  0.0305  0.0417  ...  8.660e-07  1.290e-05   19          TRUE       1.002     11.9
@table  per_condition
condition  n_ok  n_singular  n_failed  mean_b1  sd_b1   coverage_b1
1          246   3           1         -1.2003  0.0418  0.948
...
```

Schema view: the mock-up in section 8.1. The `per_condition` part reads:

```text
TABLE per_condition   200 rows = condition (200)
  keys
    condition     integer      1, 2, 3 ... 198, 199, 200                (200 values)
  columns                                                      NA    bits/cell
    n_ok          integer      0 .. 250, unit none              no     7.97   NOT MASKED (unit none)
    n_singular    integer      0 .. 250, unit none              no     7.97   NOT MASKED (unit none)
    n_failed      integer      0 .. 250, unit none              no     7.97   NOT MASKED (unit none)
    mean_b1       double       -50.0000 .. 50.0000              yes   19.93
    sd_b1         double       0.0000 .. 50.0000                yes   18.93
    coverage_b1   double       0.000 .. 1.000                   yes    9.97
  units behind these values: not checked (no unit-count column in this table)
  room: 72.7 bits per row, 14.5 kbit (1.8 KB) in all
```

Export summary view: the mock-up in section 8.2.

### 11(c) Structured verdicts from JSON records

A script applies 40 fixed checks (items `q01` to `q40`, from a public checklist) to five
confidential documents (`d1` to `d5`) and produces one verdict per item, a confidence, the scope
where it looked, and up to three locators (document and page) of the evidence.

`airlock.toml`: no text switch; the kit's masking defaults (there is no unit-count column).

Schema:

```toml
format = 2
description = "Verdicts on 40 checklist items over five documents, invented example"

[[tables]]
name = "verdicts"
json = "root"

[[tables.columns]]
name = "item"
type = "categorical"
key = true
levels = [
  "q01", "q02", "q03", "q04", "q05", "q06", "q07", "q08", "q09", "q10",
  "q11", "q12", "q13", "q14", "q15", "q16", "q17", "q18", "q19", "q20",
  "q21", "q22", "q23", "q24", "q25", "q26", "q27", "q28", "q29", "q30",
  "q31", "q32", "q33", "q34", "q35", "q36", "q37", "q38", "q39", "q40",
]

[[tables.columns]]
name = "verdict"
type = "categorical"
levels = ["supported", "contradicted", "unclear"]

[[tables.columns]]
name = "confidence"
type = "double"
min = 0
max = 1
digits = 2

[[tables.columns]]
name = "scope__document"
type = "categorical"
levels = ["d1", "d2", "d3", "d4", "d5"]

[[tables.columns]]
name = "scope__section"
type = "integer"
min = 1
max = 40
unit = "none"

[[tables]]
name = "locators"
json = "verdicts.locators"

[[tables.columns]]
name = "item"
type = "categorical"
key = true
levels = [
  "q01", "q02", "q03", "q04", "q05", "q06", "q07", "q08", "q09", "q10",
  "q11", "q12", "q13", "q14", "q15", "q16", "q17", "q18", "q19", "q20",
  "q21", "q22", "q23", "q24", "q25", "q26", "q27", "q28", "q29", "q30",
  "q31", "q32", "q33", "q34", "q35", "q36", "q37", "q38", "q39", "q40",
]

[[tables.columns]]
name = "loc"
type = "integer"
key = true
min = 1
max = 3

[[tables.columns]]
name = "present"
type = "logical"
na = false

[[tables.columns]]
name = "document"
type = "categorical"
levels = ["d1", "d2", "d3", "d4", "d5"]

[[tables.columns]]
name = "page"
type = "integer"
min = 1
max = 400
unit = "none"
```

Export: as in section 9.4.

Schema view:

```text
  SCHEMA  format 2   "Verdicts on 40 checklist items over five documents, invented example"

  TABLE verdicts   40 rows = item (40), every combination        JSON root
    keys
      item             categorical  q01, q02, q03, q04, q05 ... q36, q37, q38, q39, q40   (40 levels)
    columns                                                      NA    bits/cell
      verdict          categorical  supported | contradicted | unclear   yes   2.00
      confidence       double       0.00 .. 1.00                         yes   6.67   units behind this value: not checked
      scope__document  categorical  d1 | d2 | d3 | d4 | d5               yes   2.58
      scope__section   integer      1 .. 40, unit none                   yes   5.36   NOT MASKED (unit none)
    room: 16.6 bits per row, 665 bits (83 bytes) in all

  TABLE locators   120 rows = item (40) x loc (3), every combination   JSON verdicts.locators
    keys
      item             categorical  q01, q02, q03, q04, q05 ... q36, q37, q38, q39, q40   (40 levels)
      loc              integer      1, 2, 3
    columns                                                      NA    bits/cell
      present          logical                                       no    1.00
      document         categorical  d1 | d2 | d3 | d4 | d5           yes   2.58
      page             integer      1 .. 400, unit none              yes   8.65   NOT MASKED (unit none)
    room: 12.2 bits per row, 1.47 kbit (183 bytes) in all

  EXPORT
    2 tables, 160 rows, 800 cells; largest possible file 4 KB
    room if every cell were chosen freely: 2.13 kbit (267 bytes)
    text columns: none     masking off: none     release: manual
  ...
```

Export summary view:

```text
TABLE verdicts   40 rows
  verdict          supported 22   contradicted 7   unclear 9   NA 2
  confidence       min 0.41   max 0.97   NA 2    distinct 27
  scope__document  d1 9   d2 14   d3 6   d4 8   d5 1   NA 2
  scope__section   min 1      max 37     NA 2    distinct 19

TABLE locators   120 rows
  present          TRUE 71   FALSE 49
  document         d1 12   d2 24   d3 13   d4 17   d5 5   NA 49
  page             min 2      max 388    NA 49   distinct 58
```

**Why explanations in prose should not go through this channel.** It would be natural to add a
`reason` text column: "the report states on page 31 that ...". Do not:

- **It quotes the confidential documents.** An explanation of a verdict on a document is, in
  practice, a paraphrase or a quotation of it. The verdict, the confidence and the locator say what
  the agent needs; the words of the document are what the export exists to keep in.
- **It cannot be checked.** The gate checks that a categorical value is one of 3 levels; it can
  check nothing about a sentence. A 500-character text cell can carry about 3300 bits; 40 of them
  about 16 KB, sixty times the room of the whole verdict export above.
- **It speaks to the agent.** Released text is read by an AI agent. Text drawn from documents can
  contain instructions, and the agent may follow them.
- **A person's reading is weak protection** against text written to look harmless (section 6).

If a reviewer needs reasons, a person reads them in the data zone. What crosses is the structure.

---

## 12 What the format does not protect against

The gate checks that every value is spelled correctly, within its declared range, of its declared
type, in a row the schema fixed, and that a few relations hold (masking, status, `min_units`). It
cannot check what a value means. **Code that is written to leak, and that the person approves,
can carry out a large amount of information in exports that pass every check.**

### 12.1 Capacity per cell

The capacity of a cell is log2 of the number of spellings the column allows:

| Column | Allowed spellings | Bits per cell |
|---|---|---|
| `logical`, with `NA` | 3 | 1.58 |
| `categorical`, 3 levels, with `NA` | 4 | 2.00 |
| `integer` 0 to 10000, with `NA` | 10002 | 13.3 |
| masked unit count 0 to 5000, below 10, round to 5, no `NA` | 1001 | 9.97 |
| `double` -50 to 50, 4 decimals, with `NA` | 1000002 | 19.9 |
| `double` -(10^15 - 1) to 10^15 - 1, 0 decimals (the widest `fixed` column) | about 2 x 10^15 | 51 |
| `double`, `scientific`, 4 significant digits, exponents -8 to 1, 0 to 100, with `NA` | 90002 | 16.5 |
| `double`, `scientific`, 4 significant digits, exponents -6 to 2, -1000 to 1000, with `NA` | 162002 | 17.3 |
| `double`, `fixed`, 9 decimals, -1000 to 1000, with `NA` | 2000000000002 | 40.9 |
| `double`, `scientific`, 8 significant digits, exponents -99 to 15 (the widest a schema may declare) | about 2.1 x 10^10 | 34.3 |
| `text`, 500 characters | about 95^500 | about 3300 |

Key cells carry nothing: they are fixed.

**A fair comparison of the two notations.** Take a small quantity that can be zero or negative,
such as a covariance, wanted with four significant digits from `1e-06` up to `999.9`: nine
exponents (-6 to 2), both signs.

- `scientific`, `digits = 4`, `min_exponent = -6`, `max_exponent = 2`, `min = -1000`,
  `max = 1000`: `18 x 10^3 x 9 + 1` = 162001 values plus `NA`, **17.3 bits per cell**.
- `fixed` with the same precision at the small end needs 9 decimals (`0.000001234`), and then
  allows every step of `1e-09` from -1000 to 1000: about 2 x 10^12 values, **40.9 bits per
  cell**. Most of that room is precision nobody asked for (`999.912345678`), and it is room a
  script can use.

So for quantities spanning orders of magnitude, `scientific` is the narrower channel, by about
23.5 bits per cell here. Two cautions: (1) the comparison holds only with a tight exponent range;
v1's unbounded exponents (-99 to 99) gave 21.8 bits at four digits, and the widest `scientific`
column a schema may declare gives 34.3; (2) within a `scientific` value, the last significant
digit is as free as the last decimal of a `fixed` value: about 3.3 bits that no summary shows.

### 12.2 Capacity of the large example

Example 11(b): about 233 bits per row of `fits`, 50000 rows: **about 11.65 million bits, or 1.46
MB per export**, if the code chose every cell freely. With `per_condition`, also 1.46 MB (11.66
million bits).

That upper bound needs values that would look odd in the summary. What a careful script can
carry without the summary looking odd:

- **The last digits.** The fourth decimal of a coefficient whose standard error is 0.03 is noise
  to every reader, and so is the fourth significant digit of a variance component. Replacing it in
  the eight coefficient and standard-error cells and the two variance cells of each row carries
  log2(10) = 3.3 bits per cell: **about 208 KB per export**, with no visible change in any
  minimum, maximum or count of distinct values.
- **Status and `NA` patterns.** Choosing which fits "fail" (and so which rows are `NA`) carries up
  to log2(3) = 1.58 bits per row through the status: **about 10 KB per export**, more if the
  rate of failures is allowed to look high.
- **Categorical choices** carry log2(levels) bits per cell wherever the choice is not forced by
  the data.

208 KB is enough for an identifier and a few attributes for each of more than 10000 persons. v1
at its limit (100000 four-digit estimates) held about 270 KB if chosen freely; the v2 limits
(2000000 cells of up to 51 bits, the widest `fixed` column; a `scientific` column holds at most
34.3) allow about 12.7 MB.

### 12.3 What ranges and digits catch

Ranges and digits catch **mistakes** (an identifier written into a coefficient column, a variance
where a standard deviation belongs, a value with too many decimals) and **crude attempts** (raw
values dumped into a column whose range they exceed). They do not stop a **determined** script,
which encodes inside the range, in plausible digits, and keeps the summary looking normal.
Tighter ranges, fewer digits and, for `scientific` columns, fewer exponents shrink the room; the capacity numbers in the schema view show by
how much. Nothing makes it zero.

### 12.4 Repeated questions (oracle)

The outside agent chooses the code, the conditions, and for a sampled design the key list. Each
run answers a question it chose about the real data. A status column of 50000 rows can be 50000
yes/no answers ("does record k have a value above t?"). Single-use approvals (the binding) limit
how many runs leave, one per approval; they do not limit what one run asks. Across runs, an agent
can refine questions in the light of earlier answers (a binary search on a confidential value).
Only the person who reads the script before approving can see that a "simulation" is asking about
records.

### 12.5 Differencing

Masking works one cell at a time. If an export holds a total and its parts, or two overlapping
groups (all pupils; all pupils except one school), a small group's size follows by subtraction,
even though every cell is masked or large. The same holds across exports: two runs over slightly
different samples. Rounding (`round_to`) blurs this; it does not stop it. The gate checks no
relation between cells other than status, `min_units` and masking, and no relation between
exports.

### 12.6 What therefore rests on the person

- **Reading the script** before the request approval: every value written must be explainable by
  the analysis, and nothing in the code may depend on the real data in a way the analysis does
  not need. This is the main protection, and it needs a reviewer who can read the code.
- **Reading the schema**: ranges as tight as the analysis allows, few decimals or significant
  digits, narrow exponent ranges, few levels, no `NOT MASKED` column that counts people, no column without a clear meaning. The capacity numbers
  are there to make this concrete.
- **Reading the summary** at export: does each column look like what its name says? This catches
  mistakes and crude leaks; it cannot catch hidden digits.
- **How often** exports leave, and whether the questions asked across runs add up to something.

With `release = "automatic"`, the last two are not done by anyone.

---

## 13 Migration from v1

### 13.1 What happens to each part

| v1 | v2 |
|---|---|
| kind `count` | `integer` with a `unit`, masked by the resolved policy |
| kind `n` | `integer` with a `unit`; `n_base` becomes a per-unit `round_to`, or a column's `round_to` |
| kind `estimate` | `double`, `notation = "scientific"`, `digits` = v1's `estimate_digits`: the spelling is v1's, byte for byte, so a v1 estimate that lies within the declared range is already a valid v2 value. The column must add `min`, `max`, `min_exponent` and `max_exponent` (v1 allowed every exponent from -99 to 99; v2 at most -99 to 15, and as narrow as the analysis allows). Columns on a known scale are better moved to `fixed`. Run times are `double`. Whole-number estimates that count non-units become `integer` with `unit = "none"` |
| kind `label` | a `categorical` column (a single-level column for a constant), or the table's `description` when it is only a caption |
| `count_mask_below`, `count_base` | `[export.mask] below`, `round_to` (with kit defaults) |
| `n_base` | per-unit policy `[export.mask.unit.<unit>] round_to` |
| `estimate_digits` | removed; `digits` per `double` column (significant digits in `scientific`, decimal places in `fixed`) |
| `max_lines` | removed; limits per schema (section 3.4) and the kit limits of 2.6 |
| shape file, `shape_bytes`, `shape_hash`, `compare` | schema file, `schema_bytes`, `schema_hash`; `compare` disappears (validation replaces it) |
| `render_text` | the schema view and the export summary view (section 8) |
| `export.tsv` v1 | `export.tsv` v2; the magic line tells them apart. The gate reads v2 only |
| `writers/r/airlock_export.R` | rewritten with the functions of 10.1; v1 functions removed |
| approval binding (`main`, `3452736`: five parts `shape`, `settings`, `images`, `run`, `limits`) | the `shape` part becomes `schema`; the other four parts stay; `settings_text` covers the new `[export]`; `approve` keeps `--binding-hash` and the typed `yes`, with a schema file in place of a shape file; `check` gets `--schema` in place of `--shape` and `schema_differs` in place of `shape_differs`; new `release` command (section 8.4) |
| ledger purpose `shape` | `schema` |
| `docs/formats.md` sections 2, 3, 4 | replaced by sections 2 to 8 of this draft; section 9 (binding) adapted |
| `docs/disclosure-settings.md` | rewritten for units, masking policy, digits per column, capacity, text |
| `examples/`, `templates/` | rewritten |

Recommendation: replace v1 outright, without a period where both are read. Nothing real depends on
v1 yet (the README says so), and two formats in one gate double what must be reviewed
(open decision 15).

### 13.2 Modules

| Module | Change |
|---|---|
| `config.py` | new `[export]` keys and `[export.mask]`, `[[export.unmasked]]`; `settings_text` v2 |
| `schema.py` | new: parse, resolve against the configuration, `schema_bytes`, `schema_hash`, limits, capacity |
| `rules.py` | per-type spelling functions (replace kind functions) |
| `export.py` | rewritten: streaming validation, findings |
| `summary.py` | new: per-column summary accumulators |
| `render.py` | rewritten: schema view, export summary view |
| `shape.py` | removed |
| `binding.py`, `ledger.py` | schema hash in place of shape hash (`binding_of`, `binding_bytes`, `approve`, `record_run`, `check`; the entry field `shape` becomes `schema`); release entry |
| `cli.py` | `schema` (replaces `shape`), `approve` (schema file in place of shape file), `check` (`--schema` in place of `--shape`), new `release` |
| `files.py` | a streaming reader with the same checks as `read_limited` |
| `writers/r/airlock_export.R` | rewritten |
| `writers/python/airlock_export.py` | new |

### 13.3 Order of work, one pull request each

Each step comes with its tests. "Property test" means a test over many generated inputs. The
repository has no property-testing library; adding `hypothesis` as a development dependency is
open decision 14 (the alternative is seeded generators written with the standard library).

1. **Specification.** Move the decided parts of this draft into `docs/formats.md` and
   `docs/disclosure-settings.md`, after the owner's decisions. No code.
2. **Configuration.** New `[export]` keys, resolution of masking, `settings_text` v2. Unit tests:
   every key, every range edge, every refusal code; defaults; `settings_text` covers every field
   (a test fails when a field is missing, as today).
3. **Schema.** Parse, resolve, `schema_bytes`, hash, limits, capacity. Unit tests: every schema
   code; reserved names and spellings; TOML spellings that must give the same hash (block versus
   inline tables, `1` versus `1.0` for a double's `min`); a change of any attribute or of the
   project's masking changes the hash. Property tests: `schema_bytes` is deterministic and
   parses back to the same schema; random valid schemas never exceed the computed `max_bytes`
   when filled with their widest values.
4. **Spellings.** Per-type rules. Unit tests: every row of the table in 3.5, both columns.
   Property tests: for every allowed value, formatting its parsed value gives back the same bytes
   (one spelling), in both notations; for random floats, Python's `format(x, ".{d}f")` with the
   negative-zero rule is accepted exactly when the rounded value is in range; for random floats,
   including subnormals and values next to powers of ten, the `scientific` formatting of 3.5 is
   accepted exactly when the rounded value's exponent and value are in range, and its exponent
   always has two digits; every v1 estimate accepted by v1's `estimate_allowed` with an exponent
   from -99 to 15 is accepted by a `scientific` column with the same digits and a covering range;
   the exact capacity count for random `scientific` columns equals a brute-force count for small
   digits and exponent ranges; no string is accepted by two types' parsers as different values.
5. **Streaming validation and summary.** Unit tests: every export code with a minimal file;
   findings never contain file bytes (a test fills cells with a marker string and checks no
   output contains it); a 1000000-row generated file validates with peak memory under a fixed
   bound (`tracemalloc`) and in bounded time; a file one byte over `max_bytes` is refused
   without being read. Property tests: random valid exports pass; a single random byte change
   in a valid export is refused or still valid, never a crash.
6. **Views.** Unit tests: the mock-ups of this document as golden files for the three examples;
   long level lists and explicit key lists shortened as specified; output is printable ASCII.
7. **Binding and commands.** Schema hash in place of the shape part of the binding on `main`
   (five parts: `schema`, `settings`, `images`, `run`, `limits`); `release`. Unit tests as the
   binding has today, with `schema_differs`: a change of the schema, or of the project's masking
   that changes the resolved schema, gives a different binding hash and is refused at `approve`
   and at `check`; `approve` writes nothing without a typed `yes`; no schema name, level or
   description can appear at column 0 of `schema` or `approve` output (a test with names built to
   look like hash lines). Product check (no marker): the `airlock` command on the shipped
   examples, through real files: `schema`, `approve` (with `yes` on standard input), `check`,
   `release`.
8. **R writer.** Product check `needs_r`: R writes the three examples through the writer, the
   gate's parser accepts them; values at range edges, negative zero, ties in rounding, masking
   edges, failed rows, `min_units`; for `scientific`: carries into the next exponent, both
   exponent bounds and one step outside, underflow with and without `underflow = "zero"`, and
   values for which the platform's C library writes three exponent digits; every row of the R
   tables of section 10.3, in both directions (`NA_integer_`, `NA_real_`, `NaN`, `Inf`, a factor
   with an `addNA()` level, `NA_character_`, the string `"NA"` refused), and refusal before
   writing of `NA` in an `na = false` column and of an unlisted special value; `airlock_schema_draft` output is refused until the `TODO`s
   are replaced, then accepted.
9. **Python writer and JSON shims.** Product check (Python is always present): Python writes the
   three examples, the gate accepts them; JSON round trip of example 11(c) gives back the
   records; every row of the Python tables of section 10.3 in both directions, for numpy-backed,
   nullable (`Int64`, `boolean`, `Float64`, `string`), `category` and `object` columns, with
   `nan_as_nan` on and off, and `pandas.NaT` refused; `read_export` returns the dtypes of 10.3
   whether or not a column holds `NA`; R and Python write the same bytes for the same data
   frames, in both notations, for
   the fixed value list of section 3.5 (a cross-writer check, which is also where platform
   rounding differences would show; run on Linux in CI and on Windows by the maintainer).
10. **Removal of v1**, examples, templates, README and AGENTS status lines.

Steps 8 and 9 can run in parallel after 4; everything else is in order.

---

## 14 Open decisions

Each with the options, a recommendation and the reason in one sentence.

1. **Mask word and kit default threshold.**
   Options: `masked` / `<10`-style per threshold / `NA` plus a flag column; threshold 5, 10 or no
   default.
   Recommendation: `masked` and `below = 10`, `round_to = 1`.
   Reason: `masked` is v1's word and cannot be read as a number; 10 is a common minimum and v1's
   template already suggests it.
2. **Automatic release.**
   Options: never / allowed only for schemas without text, without `MASKING OFF` columns and
   under a project cap on capacity / allowed for any schema without text.
   Recommendation: build manual release only in the first version; add the restricted automatic
   release later if a project needs it.
   Reason: with a million cells and about 200 KB of invisible room per export, the summary view
   is the last protection, and automatic release removes it.
3. **Maximum table size.**
   Options: 100000 rows / 1000000 rows and 2000000 cells / 10000000 rows.
   Recommendation: 1000000 rows per table, 2000000 cells per export, 128 MiB per file.
   Reason: covers the simulation and multiverse cases that motivated v2 while keeping a test of
   the largest case fast.
4. **Large explicit key lists.**
   Options: inline in the schema up to 100000 combinations / inline up to 10000, larger lists in
   a separate hashed file / no explicit lists.
   Recommendation: inline, up to 10000 at first, with a separate list file only when a project
   needs more.
   Reason: a list of 100000 lines makes the schema hard to review and the 1 MiB limit tight.
   (Section 2.6 states 100000 so the draft is complete; this decision would lower it.)
5. **JSON Schema view.**
   Options: build with the first version / later / never.
   Recommendation: later.
   Reason: it is documentation for consumers, not protection, and the shims work without it.
6. **One file or one file per table.**
   Options: one `export.tsv` with table lines / a folder of `<table>.tsv`.
   Recommendation: one file.
   Reason: one hash, one ledger line and no folder handling at the gate outweigh the reader
   convenience, which the reader function restores.
7. **Default of `na`.**
   Options: `true` for non-key columns / `false` / required on every column.
   Recommendation: `true`.
   Reason: failed units need `NA` in every non-key column, and the view shows `NA` per column.
8. **`unit` required on every non-key integer column** (with `none` explicit).
   Options: required / optional with `none` as default.
   Recommendation: required.
   Reason: a forgotten unit would silently switch masking off for a count of persons.
9. **Where masking is switched off.**
   Options: schema and `airlock.toml` both / `airlock.toml` only / schema only.
   Recommendation: both.
   Reason: the schema is written by the agent and must not switch a protection off alone.
10. **Kit masking defaults.**
    Options: defaults in the kit (as the request decides) / `[export.mask]` required in every
    project.
    Recommendation: defaults, shown as "kit default" in both views.
    Reason: the request asks that masking works out of the box; showing the source keeps the
    data owner's decision visible (section 15.2).
11. **Text limits.**
    Options: as in section 6 (500 characters, 1000 rows at most, defaults 200 and 100) / tighter.
    Recommendation: as in section 6.
    Reason: enough for short codes and identifiers of design items; prose should not cross anyway.
12. **Extra statistics in the export summary** (masked and zero counts, failed rows).
    Options: as in section 8.2 / only the four statistics of the request.
    Recommendation: as in section 8.2.
    Reason: without them the person cannot see that masking took place.
13. **Cap on distinct-value counting.**
    Options: exact always / exact up to 100000.
    Recommendation: up to 100000.
    Reason: keeps memory bounded while a million rows stream through.
14. **Property tests.**
    Options: add `hypothesis` as a development dependency / seeded generators in the standard
    library.
    Recommendation: `hypothesis`, development only.
    Reason: it shrinks failing cases to small examples, which matters for a parser of bytes.
15. **Transition.**
    Options: replace v1 outright / read both for a while.
    Recommendation: replace.
    Reason: nothing real depends on v1, and two formats double the review.
16. **`min_units` where a table has unit-count columns.**
    Options: optional / required on every `double` in such a table.
    Recommendation: optional, with the view's "not checked" flag.
    Reason: many doubles in such tables (shares of a fixed design) do not describe units, and a
    required attribute would be filled in mechanically.
17. **Automatic release with `MASKING OFF` columns** (only if decision 2 allows automatic
    release).
    Options: wait for a person / release.
    Recommendation: wait for a person.
    Reason: a switched-off protection should be looked at every time it is used.

Decided by the owner since the first version of this draft, and therefore removed from the list:
the notation of `double`. Scientific notation is a per-column option (`notation = "scientific"`),
fixed decimal places stay the default (section 3.5). The choices this draft made in filling it in
(exponents from -99 to 15 at most, two exponent digits, at most 8 significant digits, underflow an
error unless the author asks for zero) are stated in sections 2.5 and 3.5.

Still open from the approval binding and unchanged by v2: whether an approval may be reused for
several runs, and where the ledger lives and who may write it.

---

## 15 Decisions in the request that weaken the gate or contradict each other

Stated separately, as asked, rather than adjusted quietly.

### 15.1 Switching masking off loosens a rule of the kit

Decision 4 allows a project to switch masking off per column. v1's rule is that no protection can
be switched off. This draft limits it (both files must agree, a reason is required, both views and
the settings hash show it), but it is a loosening, and the kit will no longer be able to say
"small counts of persons never leave".

### 15.2 Kit defaults versus "the data owner decides"

v1 makes every `[export]` value required without default, so that each is the data owner's
decision. Decision 4 asks that masking works out of the box. A project that never thinks about
thresholds will then export under 10 and exact counts, which may be looser than its data owner's
rule. The draft shows "kit default" wherever a default applies; that is a mitigation, not the same
thing as a decision.

### 15.3 Automatic release removes the person where v2 needs them most

Decision 6 makes release mode a project setting. With exports of up to a million values, the
export summary is the only place where a person sees anything of the real result, and the
format's own estimate (section 12.2) is that about 208 KB can hide in plausible digits of one
export. Automatic release removes that look. The draft keeps text and `MASKING OFF` columns manual and
recommends building manual release only (open decision 2).

### 15.4 Large exports weaken "a person approves what leaves"

Decision 1 and the size target mean the person approves summaries, not values. v1 had the same
gap in principle (100000 lines nobody reads), but v2 makes it the normal case and raises the
ceiling from about 270 KB to about 12.7 MB of freely chosen digits per export.

### 15.5 Run-dependent categoricals reopen a channel v1 had closed

Decision 3's status and every non-key categorical are chosen at run time. v1's labels were fixed
at approval and carried nothing. This is the purpose of the change, and it is room for
information (section 12).

### 15.6 Masking depends on an attribute the agent writes

Decision 4 attaches masking to integer columns that declare a `unit`, in a schema the agent
writes. An agent that declares a count of persons as `unit = "none"` gets it out unmasked, and the
gate cannot tell. The draft makes `unit` required and lists every unit-less column as `NOT MASKED`
in the view; it remains a matter for the person's review.

### 15.7 "Ordinary wide tables" and one export file

Decision 1 speaks of ordinary wide tables, which suggests files a statistics program opens
directly. The draft puts all tables in one file (section 3.1) for the gate's sake; such a file is
not opened directly by `read.delim`. This is a tension, not a weakening; open decision 6.

### 15.8 "The summary never reaches the agent zone" is not something the format enforces

Decision 6 says the export summary is for the approver only. The gate can avoid writing it
anywhere, but a person may copy it, or tell the agent what to change after reading it. A refusal
at export, which the agent will notice, is itself information about the real data. The draft
marks the view "COMPUTED FROM REAL DATA"; the rest is a rule for people.

### 15.9 Python's `NaN` is not R's `NaN` (resolved)

Decision 2 maps `double` to Python `float` and lists `NaN` as a special value. In pandas, a float
`nan` means missing; in R, `NaN` and `NA` differ. The first version of this draft only stated that
a Python writer could not produce `NaN`. Section 10.3 now resolves it: by default the Python
writer writes `nan` as `NA`, and the argument `nan_as_nan` writes `NaN` in named columns that
list it in `special`; the Python reader keeps `NA` and `NaN` apart in `Float64` columns. What
remains is a rule for authors, not a gap: a Python column can carry both values only in storage
that can hold both (`Float64` or `object`).

### 15.10 Text, even shown in full, is not checked

Decision 5 keeps text opt-in and visible, and the draft follows it. A person reading text in full
still cannot see what word choices encode, and text derived from documents can carry instructions
to the agent that reads it. "Unchecked" in both views is accurate; it should not be read as
"reviewed and therefore safe".
