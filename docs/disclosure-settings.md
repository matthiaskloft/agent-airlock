# Choosing the settings

The kit fixes how values are written and checked. How strict the checks are is the owner's
decision, in the `[export]` table of the owner's settings file, `owner.toml`, which only an
administrator may write (`docs/formats.md`, section 1.2). A project cannot change these values, nor
choose stricter ones: they are fixed, because one number exported under two rounding bases narrows
down the true value. Only `max_lines` is the project's, up to the owner's maximum. This document
says what each setting does and how to choose it. `templates/owner.toml` is the starting point.

## Who decides

The owner of the data. A data centre or a data use agreement usually has rules for results that
leave: minimum group sizes, rounding, what may be published. Take the values from those rules. The
suggested values in the template are placeholders for the time before you have them; they are not
a statement that these values are safe for your data.

If the rules do not cover a setting, ask the data owner. Record the answer and its source next to
the configuration file.

## What the gate can and cannot do

The gate checks the form of each value: that a small count is masked, that a number has no more
digits than allowed, that the file has the shape a person approved. It cannot check whether a
value is what its name says. A cell called "mean" holds whatever the code wrote there.

So the settings limit two things: what honest code reveals by accident, and how much room code has
that hides something on purpose. They do not make an export safe by themselves. The approval of the
shape by a person, and the review of what each cell means, remain necessary.

## The kinds of value

| Kind | For | Checked how |
|---|---|---|
| `count` | Numbers of people or units in a group or cell | Small counts must be written as the word `masked`; larger ones may be rounded |
| `n` | The size of a sample or of the file an analysis ran on | Must be a multiple of a base |
| `estimate` | Every other number: means, coefficients, shares, variances, run times | A fixed number of significant digits |
| `label` | Fixed text, such as the name of a model | Part of the approved shape; must be identical in every export |

Use `count` for anything that counts units of the data, also when it feels like a detail: the
number of institutions in a category is a `count`. A number that does not count units of the data,
such as how many of twenty repetitions failed, is an `estimate`.

**The kind decides the protection.** Masking applies to the kinds `count` and `n`: a group
size from 1 to `count_mask_below - 1` leaves as the word `masked` under either kind. An
`estimate` is neither masked nor rounded to a base, and the gate cannot tell that a number
written as an `estimate` is really a group size. The commands that show an export print the
kind of every cell (`count:masked`, `n:20`, `estimate:20000`); whoever approves a shape must
read the kinds, not only the values, and ask why a whole number is an `estimate`.

## The settings

### `count_mask_below`

Counts from 1 up to this value minus 1 are written as `masked`. Zero and counts from this value on
are written as numbers.

- Take the minimum cell size of the data owner. Rules of this kind are common; values between 3
  and 20 occur. If there are different minimums for different units (people, institutions), use
  the largest, or keep the smaller units out of the export.
- Zero is not masked. An empty group can be told from a small one. If the fact that a group is
  empty is itself sensitive for your data, do not export that cell.
- A masked cell can be worked out if its row or column total is exported too: the total minus
  the other cells. Masking one cell at a time does not stop this. Either leave the total out, mask
  a second cell in the same row and column, or round all counts (`count_base`).
- The kit refuses values below 2, which would mask nothing. It does not refuse 2 or 3: whether
  groups of that size may be published is the data owner's decision, not the kit's.

### `count_base`

Counts that are written as numbers must be multiples of this value. 1 means exact counts.

- Rounding protects against differencing: two exports whose counts differ by one or two people
  reveal a small group even though each count is large. If several runs with slightly different
  samples will be exported, or tables can be subtracted from each other, round.
- Some secure environments mask small counts and then round the rest, as their own documentation
  describes (for example OpenSAFELY, <https://docs.opensafely.org>; read the current rules there).
- `count_mask_below` must be a multiple of `count_base`.

### `n_base`

Sample sizes of at least `count_mask_below` must be multiples of this value; smaller ones are
masked like counts.

- The reason for rounding is the same as for `count_base`: exact sizes of slightly different
  samples can be subtracted.
- 1 means exact sample sizes. Choose it only if your data owner allows them, and say so in the
  record of your decision.
- `count_mask_below` must be a multiple of `n_base`, so that a sample size at or above the
  threshold never rounds to a number below it.

### `estimate_digits`

Every estimate is written with exactly this many significant digits.

- Fewer digits leave less room. An estimate over a large group does not change in the fourth digit
  when one person is added or removed; an estimate over a small group does, and then the digits
  describe that person. Four digits are enough for most reporting; choose more only for a stated
  need.
- This setting does not protect an estimate over a small group. Nothing in a single value shows
  how many units are behind it. Keep such estimates out of the export, or export the group size as
  a `count` next to it so that the reviewer sees it.
- The format allows 1 to 8.

### `max_lines`

The largest number of values in one export.

- The owner sets the maximum (`[maximum]`), the project a value at or below it in `airlock.toml`.
- Set it a little above what your largest table needs. A limit far above the need is room for
  more than tables.
- The format allows up to 100000.

## Changing a setting

A setting is part of what a person approves. The commands that show a shape, approve it or check
an export print the settings and a hash of them, and `approve` marks what changed since the last
approval. Look at what changed and why before approving anything under it.

The owner changes the owner's settings with `airlock settings` (`docs/formats.md`, section 1.4). It
shows old and new values, asks for a typed confirmation and records the change in the ledger. The
values in this document need no new installation. Change a rounding rule rarely: exports made before
and after can be compared, which narrows down the true values.

Each approval records the settings hash in the ledger. `airlock check` refuses an export whose run
entry records other settings than the approved ones, and an export checked under other settings
than the approved ones (`settings_differs`, see `docs/formats.md`, section 9). A run entry records
what the program that wrote it says the run used; there is no `run` command yet. This holds only
if the ledger path used by `approve` and `check` is fixed outside the agent's reach and the agent
cannot run `approve`.

## How much an accepted export can carry

The format bounds how much information an export can hold; it does not stop code that wants to
use that room. A four-digit estimate can take about 9000 mantissas, two signs and 199 exponents:
about 3.6 million values, roughly 21 bits per cell. With `max_lines = 2000` that is about 42000
bits, roughly 5 kilobytes per export, if every cell is an estimate chosen freely. Fewer digits and
fewer lines shrink this; nothing makes it zero. A determined author of the code can use it, and
only the review of what each cell means, and how often exports leave, limits that.

## What is shown and what is enforced

Checked by `airlock check`, provided the ledger path it uses is fixed
outside the agent's reach and the agent cannot run `approve`: the run entry of the export,
and the owner's and the project's settings at the check, must have the settings, the image list, the whole
`[run]` section (entry command, steps and limits) and `[limits]` of the approval the run claims
(`docs/formats.md`, section 9).

Not checked:
- That a run happened as its ledger entry says. There is no `run` command yet, so nothing records
  real runs or proves which image, code, data folder or limits were really used.
- Who wrote the ledger. It has a fixed place, but no stored head and no signature
  (`docs/formats.md`, section 9.1).
- How many runs there are per day. `runs_per_day` is shown and bound by an approval, and nothing
  enforces it yet.
- Which code ran. The commit is recorded as typed at `approve` and not verified.
- The project's name and `[hosts]`, which are not part of the approval (`docs/formats.md`, section 9,
  says why).
- What is inside the images. The image list names images by digest only.

## What the settings do not cover

- The minimum number of units behind an estimate (see `estimate_digits`).
- Combinations: several harmless tables that together describe a small group.
- How often results are exported. Each export, and each failed run, adds information.
- Whether results may go to the provider of an AI model at all. That is a question for the data
  owner before the first export.
