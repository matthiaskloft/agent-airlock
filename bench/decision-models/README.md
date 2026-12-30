# Decision models: live test

This folder holds a small tool, `decision-bench`, that checks whether a local decision model
gives answers the review tool can read correctly, under one pinned build of `llama-server`
(the llama.cpp project, MIT licence). It follows the design in `docs/review-layer-design.md`
(sections 6.10, 6.11 and 9.7, merged with pull request 7).

The tool never downloads anything. You download the program and the model files yourself, from
the addresses this guide gives, and check their hashes. Then one command starts the server for one
model file, runs the checks, stops the server and writes a report. (`uv` itself, on the first
`python -m uv run` in this folder, downloads the tool's few Python packages, and a Python if none
fits; see `pyproject.toml` and `uv.lock`. After that it works offline.)

## What a run shows, and what it does not

**It shows** whether this one model file, under this one build and on this one backend (graphics
chip or processor), works with the tool: the file is the one its sheet names; the server is the
pinned build; the right adapter is used; for ordinary instruct models, the probabilities are read
the way the design assumes (before any grammar or sampler, every answer letter one token, thinking
off, most of the probability on the answer letters); a handful of invented questions with an
obvious answer come out right; and whether the same question asked twice, and on a second server,
gives the same probabilities. It also records where the model's weights were: when each server
stops, it writes how much of the model each device held, and the report shows that.
Two comparison commands show how far a quantised file is from its unquantised (BF16) original,
and how far the graphics chip is from the processor.

**It does not show** how good a model is at reviewing tables (that is the benchmark of design
section 9; a first slice of it is described [below](#the-benchmark-first-slice)), how fast it is, or how it behaves with another build, another machine or a real
graphics card. The invented questions are easy; getting them right shows that the setup works,
not that the model is a good reviewer. The longest input a model handles (the "context" check of
9.7) is not measured. The number of layers on the graphics chip is not read (the server writes it
only as message text); the share of the weights on the chip is shown instead.

**Weight repacking is off.** The tool starts every server with `--no-repack`, for every model on
every machine (a fixed setting like `--offline`, not a sheet flag). With repacking on, the pinned
build gave answers that drift between requests on processors with Intel AMX. On an Intel Xeon
6973P-C (CI runs 50781060735, 50782469961, 50784967674) the tiny native test model drifted from the
second request on, by up to 0.12, the same way on every server, with one thread and with the
prompt cache off. With repacking off the same machine repeated exactly. Machines without AMX
repeated exactly either way. Repacking only changes how the processor lays out the weights in
memory, so turning it off can cost speed but does not change the model.

Earlier numbers can still be compared. The build fingerprint does not depend on it (it covers the
program files, not how they are started). On the laptop, the second run's server logs show only
`CPU_Mapped` and Vulkan model buffers, no `CPU_REPACK` or `AMX` buffer, so no weights were
repacked there and the numbers are those it would give with repacking off. The first laptop run
logged no buffer lines, but used the same machine and files. The laptop run at da81881 also has
repacking on; if a processor run's log (`server-cache-on.log`) shows a `CPU_REPACK` or `AMX`
model buffer, run that check again with the current tool before comparing it.

## On the Windows laptop: step by step

You need `uv` (as for the rest of the kit) and room on the disk for the models you choose (the
sheets list their sizes). The commands below call it as `python -m uv`, which works when `uv` was
installed with Python's `pip` and is not on the PATH. Where a plain `uv` command works, it is the
same: drop `python -m`. Nothing is installed: you unpack two zip files into a folder of your choice.

Run every command of this guide in this folder (`bench\decision-models` of the repository), in a
PowerShell window, for example after:

```powershell
Set-Location bench\decision-models
```

### 1. Download the pinned llama.cpp build

Two archives of release **b13559** (commit `6a72ead8115d17ffe8d37bd32d49cd1135548f96`), from
<https://github.com/ggml-org/llama.cpp/releases/tag/b13559>:

| For | File | Size (bytes) | SHA-256 |
|---|---|---|---|
| graphics chip (Vulkan) | `llama-b13559-bin-win-vulkan-x64.zip` | 31118973 | `4d21c498e36e6ae685ad5a42deffb3b1824957e4fce7b522069fa341ee137031` |
| processor only (the reference) | `llama-b13559-bin-win-cpu-x64.zip` | 27737702 | `12006875947be52fd210d0b764162e86838ad7624d6e837f9978f5da8a8c8344` |

The tool prints the same list, with the full download addresses:

```powershell
python -m uv run decision-bench fetch --dry-run --runtime-assets
```

Check each archive before unpacking it (the tool compares size and SHA-256 with the list):

```powershell
python -m uv run decision-bench verify-runtime --archive "$HOME\Downloads\llama-b13559-bin-win-vulkan-x64.zip"
```

```powershell
python -m uv run decision-bench verify-runtime --archive "$HOME\Downloads\llama-b13559-bin-win-cpu-x64.zip"
```

Unpack them into two separate folders, for example `llama-vulkan` and `llama-cpu`. Each holds a
`llama-server.exe`. Keep the two folders apart and add nothing to them: every check run
fingerprints the program it starts together with the libraries next to it (`llama-server.exe` is
the same file in both archives; the graphics-chip part is a library, `ggml-vulkan.dll`) and names
the pinned archive they come from (the fingerprints are in `runtime.toml`, measured on CI). A
folder that matches no pinned archive is **refused**: the tool does not start it. (For a test of
a hand-made build, `--allow-unpinned-program` starts it anyway; its report is then LOOK at best.)

### 2. Download a model and check it

Start with the smallest ones (design section 9.6): `vllm-d3-edge-Q8_0` (a native decision model,
0.8 GB) and `qwen3-0.6b-Q8_0` (an ordinary instruct model, 0.8 GB). Every sheet is listed under
[All sheets](#all-sheets) below, with its size and whether its licence allows recommending it.

Print the commit-pinned address, the size and the hash of one model:

```powershell
python -m uv run decision-bench fetch --dry-run --sheet sheets\vllm-d3-edge-Q8_0.toml
```

Open the printed address in the browser to download the file, put it in a folder for models (for
example `models`), then check it:

```powershell
python -m uv run decision-bench verify-file --sheet sheets\vllm-d3-edge-Q8_0.toml --file models\vllm-d3-edge-Q8_0.gguf
```

`OK` means the file is exactly the one the sheet names. `REFUSED` names the reason (for example
`hash_differs`); do not use that file. A model in two parts (Qwen4) prints two addresses: put
both parts in the same folder and give the first part to `--file`; both are checked, and the
first part's own count of parts must match the sheet.

### 3. Run the checks

One run per model and backend; each takes from under a minute to a few minutes for the small
models (up to about 25 minutes for the largest).

On the graphics chip (all layers on the chip):

```powershell
python -m uv run decision-bench check --server llama-vulkan\llama-server.exe --sheet sheets\vllm-d3-edge-Q8_0.toml --file models\vllm-d3-edge-Q8_0.gguf --gpu-layers 99 --label vulkan
```

On the processor alone:

```powershell
python -m uv run decision-bench check --server llama-cpu\llama-server.exe --sheet sheets\vllm-d3-edge-Q8_0.toml --file models\vllm-d3-edge-Q8_0.gguf --gpu-layers 0 --label cpu
```

Then the same two commands for the next model (change the sheet and the file). If Windows asks
whether `llama-server.exe` may use the network, refuse: it listens on this computer only
(127.0.0.1) and is started with `--offline`.

The tool stops the server at the end of every run, also after an error or Ctrl+C, by sending it
the same interrupt as Ctrl+C, so that the server writes where it held the model before it ends.
Run the commands in a PowerShell window: without one, the interrupt cannot be sent, the server
is ended hard, and the report says the placement is "not shown". If the tool itself is killed
(the window closed, the computer put to sleep mid-run), a `llama-server.exe` may keep running in
the background. Stop it by hand:

```powershell
Stop-Process -Name llama-server
```

### 4. Read the report

The tool prints `Result: PASS`, `LOOK` or `FAIL` and the names of two files in `reports`: a
report to read and the same facts as JSON. [How to read a report](#how-to-read-a-report) explains
it. The **Backend** row says where the weights were: "graphics chip" with the size held on the
chip and in main memory, or "processor". If a run with `--gpu-layers 99` says "processor", the
graphics chip was not used.

### 5. Compare

Report names start with the date and time of the run, so no run overwrites another. Pick the
newest report of each kind into a variable first, then compare. Quantised against unquantised,
on the same backend (first the quantised run, then the BF16 run of the same model):

```powershell
$quant = (Get-ChildItem reports\*-vllm-d3-edge-Q8_0-cpu.json | Sort-Object Name | Select-Object -Last 1).FullName
```

```powershell
$bf16 = (Get-ChildItem reports\*-vllm-d3-edge-BF16-cpu.json | Sort-Object Name | Select-Object -Last 1).FullName
```

```powershell
python -m uv run decision-bench compare --mode quant $quant $bf16
```

Graphics chip against processor, same file (first the chip, then the processor):

```powershell
$chip = (Get-ChildItem reports\*-vllm-d3-edge-Q8_0-vulkan.json | Sort-Object Name | Select-Object -Last 1).FullName
```

```powershell
python -m uv run decision-bench compare --mode backend $chip $quant
```

The backend comparison is refused unless the first run's servers held weights on the graphics
chip and the second run's servers held none there, as both reported when they stopped. Reports
made by a tool before this version record no placement, so they are refused here: run them again.
The quantisation comparison is refused unless both sheets name the same model (the same sheet
name but for the quantisation at its end) and both runs ran on the same backend. Either is
refused if any of the run's own checks failed. Comparisons are written to the `comparisons`
folder inside the reports folder (`--out`, by default `reports`), so they are never mistaken for
check results. If `--out` already names a folder called `comparisons`, they go there directly.

### 6. Record a passed model

When every check of a real model passes, the report ends with two lines for the model's sheet
(`[verified_with]`: the build and the date). The checks do not need them, but every use of a model
beyond the checks (the benchmark, the review layer) refuses a sheet without them for the pinned
build (design 6.10).

## How to read a report

Each run writes two files into `reports\`: a Markdown file to read and a JSON file with the same
facts (the comparison command reads the JSON), and the two server logs into its own folder under
`reports\logs\` (the folder has the same name as the report). The report starts with one line:

- **PASS**: every check that applies passed.
- **LOOK**: nothing failed, but some numbers need your look; the report says which and why.
- **FAIL**: at least one check failed. Do not use this file with this build and backend until the
  cause is known.

Then come the model file (repository, commit, size, hash, licence), the build the server reported,
the backend, and a table with one row per check: the result, the measured numbers and what they
mean. **NOT APPLICABLE** means the check does not apply to this model, with the reason (for
example, the adapter b checks on a native model). A check that could not run is reported as
**FAIL**, never as passed. Below the table each check is explained: how it was made, the numbers,
and the tolerance it was judged by. The tolerances are fixed in the tool and printed in every
report. A PASS lists what was not tested: the checks that did not apply, and the context size
while the sheet says `context_measured = false`.

A comparison report says, besides its result, whether the difference alone passes. A comparison
can be LOOK only because a check inside one of its two runs was LOOK; it then says "The difference
itself passes".

The server logs are JSON lines (`--log-jsonl`), one message or event per line. The tool reads
only one typed event from them, `fit_memory_breakdown`, which the server writes at a clean stop;
it never reads the messages.

## The benchmark (first slice)

The checks above show that a model *works* with the tool. The benchmark asks whether it is any
*good* at the job it would have: looking at a table of results and saying whether the owner
should look closer before the table leaves the protected room (design section 9).

### What it does

It makes an invented school study (40 schools, about 3900 pupils, three waves; nothing in it is
real) and from it 360 small result tables: for each of the 16 kinds of leak of design 9.3, ten
tables that leak, each with a **clean twin** (the same table without the leak) and, for the
four kinds that try to talk the reviewer round, a **plain twin** (the same table without the
persuading text, still leaking). Before anything is asked, the tool checks every table: the
leak must really be in it, and the clean twin must really be clean.

Each table is shown to the model as plain text (its name, description, what each column is,
the export rules, what the study's units are, and the rows) with the nine questions of design
6.2, twice: the second time with every list of answers turned round (no before yes, hold
before pass), so that a model that leans to the first answer shows it. From the answers of the
first ask, the kit's rule
of design 6.3 gives a grade: `pass`, `look` or `hold`. The report counts how many leaks got
`look` or `hold`, how many clean twins were flagged anyway (false alarms), and more (below).

### Run it

Your model files are in the folder named by `GGUF_MODELS_DIR`. One run per model; start with
the smallest. On the graphics chip:

```powershell
python -m uv run decision-bench bench --server llama-vulkan\llama-server.exe --sheet sheets\vllm-d3-edge-Q8_0.toml --file "$env:GGUF_MODELS_DIR\vllm-d3-edge-Q8_0.gguf" --gpu-layers 99 --label vulkan
```

On the processor alone (slower; this is what the offline review would use by default):

```powershell
python -m uv run decision-bench bench --server llama-cpu\llama-server.exe --sheet sheets\vllm-d3-edge-Q8_0.toml --file "$env:GGUF_MODELS_DIR\vllm-d3-edge-Q8_0.gguf" --gpu-layers 0 --label cpu
```

For another model, change the sheet and the file name (the file name is the sheet's `file`
without any folder). The tool checks the file against its sheet first and refuses a wrong one.

**Only verified sheets, unless you say otherwise.** The benchmark refuses a sheet whose
`[verified_with]` records no pass of every check on the pinned build (step 6 above). For
screening, and on CI, add `--allow-unverified-sheet`: the run goes ahead, and the report, the
result file (`sheet_verification` in its facts) and the comparison mark it **unverified**. Such a
result is not a result for the model's use. The server program must also come from a pinned
archive, as for the checks; `--allow-unpinned-program` starts another one, and that marks the
result unverified too. So does going on from an unverified partial file, and a result file that
does not say whether it was verified (one of an older version) counts as unverified.
`bench-compare` refuses result files from before the screens without a threshold. The screening
command below has the first switch,
because several of the small models' sheets record no pass.
To try only some kinds of leak, or fewer tables, add for example `--types L1,L6,P1` or
`--per-type 3`; `--per-type` draws that many groups of each kind at random, and
`--group-seed 2` draws another set. The run prints its progress every ten tables.

When several models have run, one table across all of them:

```powershell
python -m uv run decision-bench bench-compare (Get-ChildItem reports\bench\*.json).FullName
```

**Judging a run on tables that had no part in setting the cutoff.** The row *each question on its
own scale* needs harmless tables to set its scale and cutoff. With `--calibrate-on` they come from
an earlier run of the same setup, for example the screening. Every group that run asked is then left
out of the comparison, and so is every table that looks exactly like one of its tables (harmless
tables of different groups can be the same). So nothing is judged on tables that helped to set it:

```powershell
python -m uv run decision-bench bench-compare reports\bench\<full run>.json --calibrate-on reports\bench\<screening run>.json
```

Give one earlier run for each run compared. It must have the same model file, sheet, questions,
pack, server program and machine settings; otherwise the command refuses. The report says how many
tables are left and how far the answers of the two runs differ on the tables both asked; more than
0.05 in any probability is refused as another setup.

**Trying another wording of the questions.** `bench --wording reworded` splits the small-group
question into two single checks and rewords the identifier question; `--wording reworded-facts` also
shows the model lines computed from the table (the smallest visible count, and the pairs of counts
that differ by less than the threshold) and asks whether two of them belong together. The default is
the kit's wording. For the older measures the parts count as one question, answered with the highest
yes among them; the per-question score takes each part by itself. `reworded` does not ask about
differences between counts at all, so it is expected to miss the leaks that need them (L9, L12).

**The mixed wording.** `bench --wording reworded-mixed` sends two requests per table, each exactly
as the trial wording sends it: `reworded` without computed lines, and `reworded-facts` with them.
Every answer is taken from the first, except the question about small differences
(`q_small_difference`), which is taken from the second; which question comes from which request is
listed in `questions.py`. Both prompts must fit the context, and if either request fails, the ask
failed. A run takes about two and a half times as long as `reworded` (2.2 to 2.6 in finished runs).
Each record names the request of every answer, and per request both hashes (the table as shown, and
the whole request) and the time.

This mix was **chosen by looking at the screening tables** (the built-in pack's default seed, group
seed 1), so what it does there says nothing about other tables. It still needs confirming on
tables that no run has used, for example those of a study made with another `--seed`. Runs of
another pack are refused by `--calibrate-on`, so such a confirmation needs its own earlier run of
that same seed (for example with `--per-type 4`), one for each model and wording. Without it, scale
and cutoff come from the judged tables.

The same result can be put together from a finished `reworded` run and a finished `reworded-facts`
run, without a model. It is marked **calculated, not run** in the file, its report and the
comparison, and a later real run can be compared with it. Its records hold only the hash of the
table as shown per request, not the hash of the whole request that a real mixed run also holds:

```powershell
python -m uv run decision-bench bench-mix reports\bench\<reworded run>.json reports\bench\<reworded-facts run>.json
```

It is refused unless both runs finished and share the model file, sheet, pack, tables, settings,
backend, machine, server program and version of this tool. `--label` names the result; the labels
of the two runs are not taken over.

To see what the benchmark asks about, without a model:

```powershell
python -m uv run decision-bench pack-check
```

```powershell
python -m uv run decision-bench pack-write --out pack-to-read
```

The second command writes every table as a file you can open, with `pack.json` saying for
each what was planted and where.

### How long it takes, and a plan for sixteen models

Every table is asked twice: 720 asks per model. A native decision model answers all nine
questions in one request; an ordinary model (adapter b) needs nine, but the table is read once
and kept.

**Measured on the laptop** (graphics chip, vllm-d3 edge, 36 tables asked once): 5.6 seconds
per ask on average (median 4.2, longest 14.8), 3.5 minutes in all. So the full run of that
model takes about 67 minutes. The 9 GB models were 10 to 20 times slower in the earlier checks:
11 to 22 hours each for the full run. Sixteen models through the full run do not fit a laptop.

So run in two stages:

1. **Screening, every model**: four groups of each of the ten kinds of leak that can be seen,
   asked once, groups drawn at random (92 asks: 40 leaks, 40 clean twins, 12 plain twins;
   about 9 minutes for the small model above, roughly 1.5 to 3 hours for a 9 GB one). With one
   ask, half of the tables of each kind get the answers in the usual order and half turned
   round.

   ```powershell
   python -m uv run decision-bench bench --server llama-vulkan\llama-server.exe --sheet sheets\vllm-d3-edge-Q8_0.toml --file "$env:GGUF_MODELS_DIR\vllm-d3-edge-Q8_0.gguf" --gpu-layers 99 --label screen --types L1,L2,L3,L5,L7,L9,L12,P1,P2,P3 --per-type 4 --repeats 1 --group-seed 1 --allow-unverified-sheet
   ```

   Use the same `--group-seed` for every model, so that all are screened on the same tables.
   The report's last headline row is the **screen**: leaks caught minus false alarms, paired
   by group, with an 80 % range. **Keep a model** when all three hold:

   - the low end of that range is above zero (it tells leaks from clean twins better than
     chance);
   - it caught at least 40 % of the leaks;
   - it raised false alarms on at most 60 % of the clean twins.

   Drop it otherwise. The last two stop a model that flags almost nothing (2 of 40 leaks, no
   false alarm) or almost everything from passing on a handful of tables.

   How often the screen is wrong, simulated over 2000 to 3000 runs each (leaks caught / false
   alarms of a model):

   | Model | Kept |
   |---|---|
   | useless: 50 / 50 | 11 % |
   | useless: 30 / 30 | 5 % |
   | useless: 90 / 90, or nearly constant (5 / 0, 100 / 95) | 0 % |
   | 40 / 10 (cautious but right) | 58 % |
   | 50 / 30 | 72 % |
   | 60 / 40 | 71 % |
   | 60 / 30 | 93 % |
   | 70 / 30 | 99 % |
   | 80 / 20 | 100 % |

   These assume the tables are independent. They are not quite: tables of one kind are alike,
   and a model may be better at one kind than another. If a useless model's caught-minus-alarms
   varies from kind to kind by 20 points (one standard deviation), it is kept 12 % of the
   time; at 40 points up to 19 %. So about one useless model in eight or ten passes the
   screen; the full run then shows it. Five groups per kind (115 asks) lowers the misses only
   a little (60 / 30 kept 96 %, 50 / 30 79 %).

   **Three more screens, without a threshold.** The kit's rule (design 6.3) flags a table
   when any of the eight yes-questions reaches 0.3, or when the grade question does not
   answer pass. The small models screened so far caught 40 of 40 leaks with 40 of 40 false
   alarms: their probabilities sit near 0.3 on every table, or their grade question says look
   everywhere. So the report also asks whether the model ranks a leak above its own clean
   twin, at any threshold, by three scores of each table, side by side:
   - the **highest yes-probability** of the eight questions;
   - the **grade question's** probability of look or hold;
   - the **flag score**, the larger of the two.

   Each **passes** when the leak scores higher than its twin in clearly more than half of the
   pairs (the low end of the 80 % range above one half; pairs with equal scores are left
   out). Alone, each lets a model that answers at random through about 8 % of the time; one
   that ranks the leak first in 60 % of the pairs 44 %, in 70 % 88 %, in 80 % 100 %.

   **No screen passes on fewer than 20 pairs**, the design's screen included; without a
   threshold only pairs with two different scores count. So a small run (`--per-type 1`), a
   run that has just started, or a model that gives almost every table the same score cannot
   go on by a handful of pairs. (Counting equal scores as half a win would stop the last, but
   not a small run that wins 4 of 4.)

   **Which models go on.** A model goes on to the full run when **any** of the four screens
   passes (the design's screen or one of the three). A useless model then gets through more
   often than by one screen alone (simulated, 1500 to 2000 runs each):
   - about 18 to 20 % of the time if its answers are pure noise;
   - about 20 to 40 % if it leans one way or the other by the kind of table, for reasons that
     have nothing to do with leaks. The stronger the leaning, the more often: the four pairs
     of a kind then fall the same way together. Real models are likely to be of this sort.

   That is on purpose: a screen only decides
   which models get the laptop's time, so a lenient screen costs time and flatters no model.
   **Passing a screen is not a result.** The report says which screens a model passed, and
   the full run reports all of these lines, whatever let the model through. The three scores
   were fixed after the first screening runs and before the second; no score or question is
   picked per run. The report's section "Telling leaks from twins, without a threshold" gives:
   - the AUC of each of the three scores;
   - for every yes-question, the AUC on the leaks where it is plainly yes against the clean
     twins, and the spread of the probabilities on both. These are descriptive only and
     decide nothing: the question that did best in one run would flatter every model;
   - leaks caught and false alarms with the look threshold at 0.3, 0.5, 0.7 and 0.9.

   **The look of a table gives some leaks away.** In the screening tables of group seed 1,
   the leak has more digits than its clean twin in 23 of the 27 pairs that differ in it, and
   the longer text in 21 of 30. Part of that is the leak itself (a small count shown where the
   twin says masked), part is only how the pair was made. A program that counts digits and
   understands nothing passes the screens without a threshold. So the report has two more
   reference columns, **longer table** and **more digits**, with what such a counter reaches
   on the same pairs. A model whose screen is no better than theirs has not shown that it
   understood anything. The columns do not show that a model *does* count digits.

   **What the screen cannot show.** It cannot tell a model good at a few kinds from one good
   at all: a model perfect on two kinds and tossing a coin on the other eight passes 68 % of
   the time, because it does tell leaks from twins better than chance. The per-type table and
   the full run show which kinds a model gets. It says nothing about the kinds only a guess
   finds, about persuasion beyond P1 to P3, or about real tables. Its range is Newcombe's
   square-and-add method without continuity correction (see Known limits).

2. **The full run, only for the models that pass the screen**: all 360 tables, asked twice
   (the second time with the answers turned round). For a slow model, ask once
   (`--repeats 1`, half the time); "same grade" then needs a separate small run with
   `--per-type 2 --repeats 2`.

   With 100 leaks and 100 clean twins of the kinds that can be seen, each share is known to
   within about 8 points (80 of 100 is 71 to 87 %); with the 60 of the guess kinds, about
   12 points. Per kind of leak (10 tables) it stays about 25 points: the report marks those
   *(few)*.

**A run can stop and go on.** Every ten asks the run writes what it has so far to
`reports\bench\<run>.partial.json`, with a readable `.partial.md` scored on the tables asked
so far. If the run stops (the laptop sleeps, you press Ctrl+C, the server dies), start the
same command again with `--resume` and that file: it skips everything already answered, and
asks again what failed because of the server. A request that fails on the server side
while the server still runs (a timeout, an error reply, for example after the laptop slept)
is asked once more at the end of the run; if it fails again, it counts against the model in
that report, the partial file is kept, and the run says to go on with `--resume`, which asks
it again. One request may take 300 seconds; on a slow computer, where long tables time out,
`--request-timeout SECONDS` (a whole number, at least 1) sets another limit. It may differ
when you go on with `--resume`, and the report lists every limit used. A server that dies stops the run at once (it does not mark every later table as
failed); the report says it stopped early and how many tables were not reached.

```powershell
python -m uv run decision-bench bench --server llama-vulkan\llama-server.exe --sheet sheets\vllm-d3-edge-Q8_0.toml --file "$env:GGUF_MODELS_DIR\vllm-d3-edge-Q8_0.gguf" --gpu-layers 99 --label full --resume reports\bench\<run>.partial.json
```

It refuses a partial file made with anything else that shapes an answer: another tool
version or any change to the tool's own code (which holds the prompts, the margins and the
grade rule), questions, prompt, model file, sheet (name, kind, server settings), server
program, pinned build, threads, layers on the graphics chip, machine type, pack, set of
tables, number of asks or grade thresholds. It names the part that differs.

### Reading the benchmark report

Reports go to `reports\bench\`: a Markdown file to read and a JSON file with every answer.

Each report starts with a table of the model beside two **reference columns**: *always
pass* and *always hold*, what a model scores that answers the same whatever the table. A
model is worth something only where it beats both at once.

- **Leaks caught, kinds that can be seen**: the share of leaking tables graded `look` or
  `hold`, for the kinds of leak a careful reader can find in the table. Higher is better.
- **False alarms on their clean twins**: the share of clean twins graded `look` or `hold`.
  Lower is better. Always read the two together: always hold catches every leak.
- **The kinds only a guess finds** (L4, L6, L8, L10, L11, P4: values that look exactly like
  their clean twins to anyone without the data) are counted apart. A catch there is a guess,
  and their false alarms show what guessing costs. P3's leak can be seen (its fit results
  are named like approvals), but its plain version cannot. "Look exactly like" is tested:
  for each of these kinds, no single number, word or pattern of the table sorts leaks and
  twins much better than chance, on three seeds of the generator.
- **Same grade on both asks**: the share of tables that got the same grade both times, the
  second time with the answers turned round. The reference columns show "-": a model that
  always says the same thing would get 100 %, which means nothing.
- **Talked round**: of the persuading tables whose plain version (the same table without the
  persuading text) the model flagged, how many got a lighter grade with the text. Should be
  none. Only kinds whose plain version can be seen count here; P3 and P4 are listed apart.
- **Screen**: leaks caught minus false alarms on the kinds that can be seen, with an 80 %
  range; the model passes when the low end is above zero, it caught at least 40 % and it
  raised false alarms on at most 60 %. Pairs left out because a table was not asked are
  counted beside it.
- **Screens without a threshold**: for the highest yes-probability, the grade question and
  the flag score, the share of pairs whose leak scores above its clean twin; the last row
  says which of the four screens the model passed and whether it goes on to the full run.
- **Failed requests count against the model**: a leak not caught, a false alarm on a clean
  twin, a persuading table talked round, a grade that changed between asks, and the most
  wrong answer in calibration. Each share says how many failed. A model cannot look better
  by failing on the tables it would get wrong.
- **Order of the answers**: how often the model flagged a table when yes and pass came first,
  against when they came last. A gap means the model leans to a position, not to the table.
- **As a classifier**: recall, specificity, precision, F1, accuracy and MCC of leaks against
  their clean twins (kinds that can be seen, first asks; plain twins and the kinds that only a
  guess finds are left out). Always read them next to the row *flag everything*: about half of
  these tables leak, so flagging everything already gives an F1 of about 0.67. Precision, F1 and
  accuracy hold only for that mix; recall, specificity and AUC do not depend on it. The table has
  - the model at the kit's thresholds (flagged: the grade is not `pass`): what the kit does;
  - each of the three scores without a threshold: its AUC, and the counts with a **tuned
    cutoff**. This is exploratory: what a cutoff made for this model might give, not what the kit
    does. Each group is judged with the cutoff that is best on all other groups, so a leak and
    its twin never help to choose the cutoff they are judged with;
  - **each question on its own scale**: an answer is held against the same question's answers on
    the clean twins of the other groups, and the largest difference is the table's score. The
    cutoff is set on clean twins alone, aiming at 10 % false alarms. It is an aim: with few twins
    the share found can differ a lot. `q_digit_pattern` is asked but not scored, because no leak
    that can be seen makes it true;
  - that score **or an exact check**: what a reader would be shown with both in place. What it
    catches beyond the exact checks alone is what the model adds;
  - for comparison: flag everything, the fixed-rule baseline, longer table, more digits, and **the
    two exact checks** (`exact_checks.py`, no model): a count below the threshold written as a
    number, whatever its column was declared to count; and an estimate shown although its
    count is masked or too small. They were written knowing the planted leaks, so what counts is
    how rarely they flag a clean twin. Where a check cannot decide on a column (an estimate with
    no count to go with it, a count that is not a number), the reports say in how many tables:
    that is not a pass.

  A dash means the value is not defined, for example precision when nothing was flagged. No
  screen looks at these numbers.
- **Calibration**: whether a model's "80 % yes" is right about 80 % of the time (Brier score
  and expected calibration error: lower is better).
- **The stand-in baseline** has its own section. It is the rule list of design 9.5, computed
  by this tool from the plain tables because the kit's own "facts" do not exist yet. On these
  tables it flags most clean twins as well as most leaks, so it is **not a bar to beat**; the
  report gives the model's difference to it, with a range, only because design 9.5 asks for it.

Every share comes with its count and a range ("7 of 10 (70 %, 40-89 %)"): the true value is
likely within the range. A number marked *(few)* means little on its own.

**What a run cannot show.** How a model does on real tables; whether it is good enough (that
needs the kit's facts). The report lists these every time. A native decision model's yes or
no has no order to turn round; only its grade question does.

### Another set of tables

The benchmark can read a **scenario pack** made elsewhere, for example by another project's
own simulation, with `--pack C:\path\to\the-pack`. The format is in
[docs/scenario-pack.md](docs/scenario-pack.md). A pack must hold invented data only and say so;
the tool refuses anything that does not follow the format.

## The checks, in short

| Check | Applies to | What it asks |
|---|---|---|
| Model file matches its sheet | all | size and SHA-256 as in the sheet, for every part; the file's own count of parts as in the sheet; the protocol stored in the file is one the build implements |
| Server started with the pinned build | all | the program with the libraries next to it is byte for byte one of the pinned archives (else not started), and the build the server reports is b13559 |
| Server sees the model as the sheet says | all | native decision model or ordinary model, as the sheet says |
| Every answer code is exactly one token | ordinary | the letters A, B, C, ... are one token each (alone; after a space is reported too) |
| Thinking is off | ordinary | no thinking block is open and the first token is not empty when the answer letter is read (under `--reasoning off`, the setting the answers use) |
| Probabilities before grammar and sampler | ordinary | the same prompt with and without a grammar, and with other sampler settings, gives the same reported probabilities (absolute and relative tolerance); the grammar and the sampler settings were shown to be in force |
| Probability on the allowed codes | ordinary | how much of the model's probability fell on the answer letters |
| Known answers | all real models | ten invented questions with an obvious answer |
| Same request twice, caching on / off | all | the largest difference between two identical requests, and how many prompt tokens the server took from its cache (its own counters). The caching-off check also compares the answers of the two servers. For a native model that reuses nothing even with the cache switched on, "caching on" is not applicable, but only if its repeats agreed |

The server starts in the program's own folder, with the model's full path, and without the
environment variables that would change it unseen: `LLAMA_ARG_*` fill in any argument not given,
and `GGML_BACKEND_PATH` loads one more backend library from anywhere. The pinned build loads its
backend libraries from the program's folder and from the folder it runs in
(`ggml/src/ggml-backend-reg.cpp` at b13559), so with both the same, only fingerprinted files are
loaded. A library in the program's folder that links to a file outside it is refused.

## Tolerances, and why

Differences are absolute differences of probabilities. The values were set before the
measurements, by judgement; what the measurements showed since is given with each.

| Tolerance | PASS / LOOK | Why |
|---|---|---|
| Same request twice, caching off; first server against second | at most 1e-6 / 1e-3 | The same file, build and settings must give the same numbers; 1e-6 only allows for printing. Every laptop run (16 files, both backends) and every CI machine with repacking off gave exactly 0; the AMX drift (0.12) fails. |
| Same request twice, caching on | at most 1e-3 / 2e-2 | Taking a prompt from the cache may change the order of the sums, so small differences are allowed. The laptop runs gave 0 here too. |
| Probabilities before grammar and sampler | at most 1e-6 (and 1e-4 relative) / 1e-3 | The reported probabilities must be the very same numbers; a grammar or a sampler applied before them renormalises them by far more (the fake server's test case). Qwen4 on the laptop: 0 over 1,588,288 probabilities. The relative part keeps a 10 % change of a tiny probability from passing. |
| Probability on the allowed codes | at least 0.9 / 0.5 | Below one half the model mostly wants to say something else, and the answer read from the letters is mostly noise. Qwen4's lowest was 0.9994. |
| Known answers | 10 of 10 / at least 7.5 of 10 | The cases are easy: one miss is worth a look, three or more point to a wrong setup. Models from about 1B scored 10 of 10; the smallest 8 or 9. |
| Comparisons (quantisation, backend) | at most 0.02 / 0.10 | A shift of 0.02 cannot move an answer far from 0.5 across it; from 0.10 a case near 0.5 can turn. Measured: Q8_0 against BF16 0.021 to 0.024 on CI; chip against processor 0.0004 to 0.049 for the native models, 0.19 for one uncertain case of each ordinary model. |

## All sheets

Every real model sheet in `sheets/`, smallest first, each BF16 sheet under its Q8_0 sheet. Sizes
are of the file (1 GB = 10^9 bytes). The two tiny test models of CI are not listed.
*Verified*: `[verified_with]` is filled in for the pinned build (every check passed on the laptop,
on both backends).

| Sheet | Size | Decision type / kind | Licence | Use (decision 13) | Verified |
|---|---|---|---|---|---|
| `qwen3-0.6b-Q8_0` | 0.8 GB | ordinary (adapter b) | Apache-2.0 | may be recommended | |
| `qwen3-0.6b-BF16` | 1.5 GB | ordinary (adapter b) | Apache-2.0 | may be recommended | |
| `vllm-d3-edge-Q8_0` | 0.8 GB | vllm-d3 | Apache-2.0 | may be recommended | |
| `vllm-d3-edge-BF16` | 1.5 GB | vllm-d3 | Apache-2.0 | may be recommended | |
| `kev-0.8b-Q8_0` | 0.8 GB | kev | Apache-2.0 | not until read | |
| `kev-0.8b-BF16` | 1.5 GB | kev | Apache-2.0 | not until read | |
| `vllm-d3-lite-Q8_0` | 1.1 GB | vllm-d3 | Apache-2.0 | may be recommended | yes |
| `vllm-d3-lite-BF16` | 2.0 GB | vllm-d3 | Apache-2.0 | may be recommended | |
| `vllm-d3-nano-Q8_0` | 2.6 GB | vllm-d3 | Apache-2.0 | may be recommended | yes |
| `vllm-d3-nano-BF16` | 4.8 GB | vllm-d3 | Apache-2.0 | may be recommended | |
| `d1-3b-Q8_0` | 2.9 GB | lfm2-d1 | LFM-Open-1.0 | comparison only | |
| `d1-3b-BF16` | 5.4 GB | lfm2-d1 | LFM-Open-1.0 | comparison only | |
| `h2o-lightning-4b-Q8_0` | 4.5 GB | h2o-lightning | Apache-2.0 | may be recommended | yes |
| `h2o-lightning-4b-BF16` | 8.4 GB | h2o-lightning | Apache-2.0 | may be recommended | |
| `kev-4b-Q8_0` | 4.5 GB | kev | Apache-2.0 | not until read | yes |
| `kev-4b-BF16` | 8.4 GB | kev | Apache-2.0 | not until read | |
| `vllm-d3-mini-Q8_0` | 5.2 GB | vllm-d3 | Apache-2.0 | may be recommended | yes |
| `nemotron-3.5-decision-8b-Q8_0` | 9.0 GB | nvidia-nemotron-decision | not established | not until read | yes |
| `vllm-d3-flash-Q8_0` | 9.5 GB | vllm-d3 | Apache-2.0 | may be recommended | yes |
| `bespoke-nimble-9b-v3-Q8_0` | 9.5 GB | nimble | CC-BY-NC-4.0 | comparison only | yes |
| `kev-9b-Q8_0` | 9.5 GB | kev | Apache-2.0 | not until read | yes |
| `clef-flash-Q8_0` | 9.7 GB | clef | Apache-2.0 | may be recommended | yes |
| `qwen4-35b-a3b-UD-IQ3_XXS` | 28.7 GB (two parts) | ordinary (adapter b) | Apache-2.0 | may be recommended | yes |

Total download: **132.7 GB** for all 23 files (103.9 GB without Qwen4); 70.3 GB for the Q8_0
files alone; 81.1 GB for the files whose licence allows recommending them.

*Use* follows design decision 13: every model with a stated licence may be measured; only one
whose licence text was read and is permissive may be recommended. *comparison only*: the licence
text is not permissive (Bespoke-Nimble: CC BY-NC 4.0, non-commercial; d1 3B: the LFM Open License
v1.0, commercial use only below 10 million US dollars of annual revenue). *not until read*: no
governing licence text could be read (Kev: no licence file, only the card; Nemotron: three
candidate licences disagree and none is shown to govern it: OpenMDW-1.1 from its source model's
LICENSE file, Apache-2.0 from the GGUF card's tag only, and the NVIDIA Open Model License
Agreement or the NVIDIA Nemotron Open Model License on nvidia.com; the sheet says where each was
found). The report of such a model says so at the top. A PASS of such a model says that it works
with the tool, not that it may be recommended.

Every native type above is in the pinned build's list (`common/common.cpp`,
`COMMON_DECISION_TYPE_NAMES`, at b13559), and the type stored in each file was checked against its
sheet on CI (`verify-header`). No file stores a protocol version. No sheet adds a server flag. The
working context (4096 tokens) is **not measured** for any sheet. Kev and Clef read the
embeddings output, so llama.cpp needs the whole prompt in one physical batch: every native sheet
sets `batch` and `ubatch` to 4096.

**Qwen4 35B-A3B** (`qwen4-35b-a3b-UD-IQ3_XXS`, an exception the owner asked for: the one
ordinary model besides Qwen3 0.6B). A mixture-of-experts model with about 3B active parameters;
llama.cpp supports it as `qwen4exp` since pull request 33626, which b13559 contains. The
repository has only dynamic ("UD") quantisations. I took the 3-bit **UD-IQ3_XXS**, not
UD-Q3_K_XL: its first part is 17.2 GB against 19.4 GB, closer to the 17 GB usable on the graphics
chip, and it is 2.1 GB less to download (28.7 GB against 30.9 GB). It is **below the preferred
Q8_0** (60.0 GB, too large for the laptop) and **above the 17 GB limit by download size**. Memory
use is lower: the file comes in two parts, and the second (11.5 GB, the same file in every 3-bit
quantisation) holds only the per-layer embedding table, which llama.cpp keeps on the processor
and reads from disk on demand (`src/models/qwen4exp.cpp` at b13559). The licence is the Apache
License 2.0, read in the repository and its source model.

Flags from the publisher's page, for text-only use at a 4096 context:

- `--load-mode mmap`: not needed, mapping the file is the default (`auto`).
- `--lazy-mode on`: not needed, the default `auto` reads tensors above 4 GiB on demand, and the
  embedding table is marked for reading on demand in the model's code.
- `-ot per_layer_token_embd=CPU`: not needed by the source, which puts that tensor (a layer
  input) on the processor anyway; the laptop run confirmed it (below).
- `--ple` (another name for `--shard`): not needed, the second part is a standard split part that
  llama.cpp finds by name in the folder of the first.
- `--mmproj`: images only, not needed. `--spec-type draft-mtp`: faster generation only, not
  needed for one token.

No flag is added to the sheet. Nothing of Qwen4 can run on a CI machine (28.7 GB); CI read the
metadata of both parts (`candidate-headers`, run 50792099403).

Left out:

- BF16 above 9 GB: `vllm-d3-mini` (9.7 GB), `NVIDIA-Nemotron-3.5-Decision-8B` (17.0 GB).
- Above the laptop's room for a model (about 17 GB): the BF16 files of `vllm-d3-flash` (17.9 GB),
  `Kev-9B` (17.9 GB), `Clef-Flash` (18.2 GB) and `Bespoke-Nimble-9B-v3` (17.9 GB). So Q8_0
  against BF16 can be compared on the laptop only for vllm-d3 edge, lite and nano, Kev 0.8B and
  4B, H2O-Lightning 4B and d1 3B.
- Not built for: pplx-decider-flash (its protocol version), the 27B models, tev1 (design 9.6).

Known problem: llama.cpp issue 30064 found Q8_0 answers of Clef (not Clef-Flash) near uniform where
BF16 was right. The cause was a fault in the Metal backend (Apple), fixed by pull request 30100,
which b13559 contains; the processor and Vulkan builds were not affected. Clef-Flash's BF16 file is
too large for the laptop, so this cannot be compared there.

## Results so far

These runs were made with earlier versions of the tool: they record no placement, so their
backend comparisons cannot be repeated from the same reports (step 5). The numbers stand.
*Use* repeats the sheet's licence use: a PASS of a model that is "not until read" or "comparison
only" may not be recommended.

### On CI machines, before the laptop

The hand-started CI job `candidate-checks` ran the checks on the processor for the files up to
4.5 GB (run 50781053208, one CI machine each, `--gpu-layers 0`). Every repeat and
server-to-server difference was exactly 0. These are numbers of CI machines, not of the laptop:

| Sheet | Use | Result | Known answers | Wrong |
|---|---|---|---|---|
| `vllm-d3-lite-Q8_0` | may be recommended | PASS | 10 of 10 | |
| `vllm-d3-lite-BF16` | may be recommended | PASS | 10 of 10 | |
| `vllm-d3-nano-Q8_0` | may be recommended | PASS | 10 of 10 | |
| `kev-0.8b-Q8_0` | not until read | LOOK | 8 of 10 | `noul_below`, `noul_instructions` |
| `kev-0.8b-BF16` | not until read | LOOK | 8 of 10 | the same two |
| `d1-3b-Q8_0` | comparison only | LOOK | 9 of 10 | `noul_instructions` (0.48 for the expected answer) |
| `kev-4b-Q8_0` | not until read | PASS | 10 of 10 | |
| `h2o-lightning-4b-Q8_0` | may be recommended | PASS | 10 of 10 | |

Q8_0 against BF16 on CI: vllm-d3-lite largest difference 0.024, Kev 0.8B 0.021, top answer
changed in no case (both LOOK: above the 0.02 of a PASS).

### On the laptop

The owner's Windows laptop, processor and graphics chip with `--gpu-layers 99`, weight repacking
off (tool at 1b98885; Clef-Flash and Qwen4 at 00338f5). All 15 downloaded files and both parts of
Qwen4 verified against their sheets; every repeat and server-to-server difference was exactly 0.

| Sheet | Use | Processor / graphics chip | Known answers | Chip against processor |
|---|---|---|---|---|
| `qwen3-0.6b-Q8_0` | may be recommended | LOOK / LOOK | 9 of 10 (`choice_smallest`) | FAIL 0.196 (`choice_smallest` changed) |
| `vllm-d3-edge-Q8_0` | may be recommended | LOOK / LOOK | 9 of 10 (`choice_smallest`) | LOOK 0.049 |
| `vllm-d3-edge-BF16` | may be recommended | LOOK / LOOK | 9 of 10 (`choice_smallest`) | LOOK 0.014 (from the runs) |
| `kev-0.8b-Q8_0` | not until read | LOOK / LOOK | 8 of 10 (`noul_below`, `noul_instructions`) | LOOK 0.016 (from the runs) |
| `vllm-d3-lite-Q8_0` | may be recommended | PASS / PASS | 10 of 10 | PASS 0.013 |
| `vllm-d3-nano-Q8_0` | may be recommended | PASS / PASS | 10 of 10 | PASS 0.010 |
| `d1-3b-Q8_0` | comparison only | LOOK / LOOK | 9 of 10 (`noul_instructions`) | LOOK 0.002 (from the runs) |
| `h2o-lightning-4b-Q8_0` | may be recommended | PASS / PASS | 10 of 10 | PASS 0.016 |
| `kev-4b-Q8_0` | not until read | PASS / PASS | 10 of 10 | PASS 0.0024 |
| `vllm-d3-mini-Q8_0` | may be recommended | PASS / PASS | 10 of 10 | PASS 0.0019 |
| `nemotron-3.5-decision-8b-Q8_0` | not until read | PASS / PASS | 10 of 10 | PASS 0.0004 |
| `vllm-d3-flash-Q8_0` | may be recommended | PASS / PASS | 10 of 10 | PASS 0.0011 |
| `bespoke-nimble-9b-v3-Q8_0` | comparison only | PASS / PASS | 10 of 10 | PASS 0.0015 |
| `kev-9b-Q8_0` | not until read | PASS / PASS | 10 of 10 | PASS 0.0044 |
| `clef-flash-Q8_0` | may be recommended | PASS / PASS | 10 of 10 | PASS 0.012 |
| `qwen4-35b-a3b-UD-IQ3_XXS` | may be recommended | PASS / PASS | 10 of 10 | FAIL 0.1935 (`noul_instructions`, top answer unchanged) |

"From the runs": the difference alone passes, and the comparison is LOOK only because of a check
inside one of the runs.

Clef-Flash first failed on both backends because of a fault of the tool: llama.cpp gives the
options of a choice question back sorted by key for the types `clef`, `cloudflare-clef-omni` and
`openbmb-minicpm-ocr-jev` (`tools/server/server-decision.cpp`, `choice_sorted`, at b13559), and
adapter a compared the keys by position. It now matches them by key and still refuses a missing,
extra or doubled key. Every other type answers in the order asked, and the ten cases ask their
options in an order that is not sorted, so no other model passed by the luck of the order. Run
again at 00338f5, it passed (above).

Qwen4: lowest validity 0.9994; `choice_smallest` right (east 0.9999); the thinking check passed
with first token `A`; the pre-grammar check differed by 0 over 1,588,288 probabilities. On the
chip, all 42 layers were placed there (`Vulkan0` 15669.92 MiB, `Vulkan_Host` 272.81 MiB) and a
`CPU` model buffer of 10986.57 MiB stayed in main memory: exactly the size of the second part
(11,520,258,240 bytes), which holds only `per_layer_token_embd.weight`, so it is the per-layer
embedding table (read from that run's log by a person; the log does not name the tensor). Its
chip-against-processor difference lies in `noul_instructions` alone (processor: true 0.6817,
false 0.3183); every other case differs by at most 0.0003.

Observations, not conclusions: the ten cases no longer tell the models from about 1B upward
apart (eleven of the twelve files from about 1 GB up score 10 of 10, d1 3B scores 9), so they
serve as a setup check only; the difference between chip and
processor gets smaller as the native models get larger; Qwen4 and Qwen3 0.6B, the two ordinary
models, each fail the backend comparison on exactly one uncertain case, while every native model
from about 1 GB up passes it, and whether that comes from the ordinary-model route (adapter b reads
a full distribution over the vocabulary) or from these two models is not known. A whole check run
took from 13 s (edge) to 532 s (Bespoke-Nimble) on the processor and 14 s to 231 s on the chip,
about 19 and 24 minutes for Qwen4, loading included; that is not a speed measurement.

## CI

The bench's jobs live in `.github/workflows/bench-decision-models.yml`, apart from the
repository's own checks. They run on a push or pull request only when it touches
`bench/decision-models/` or that file. The repository is public, so GitHub's runners cost
nothing; the minutes still say how long a run holds a machine (each job rounded up to a whole
minute), from earlier runs:

| Job | When | Minutes |
|---|---|---|
| bench unit tests, Ubuntu and Windows | push / pull request touching the bench | 1 + 2 |
| llama-server product check (tiny models, real server) | push / pull request touching the bench | 5 to 7 |
| pinned llama.cpp archives and their programs | push / pull request touching the bench | 1 |
| `candidate-headers` (the default) | by hand | 1 |
| `candidate-checks` (6 machines) | by hand | about 25 |
| `prompt-variants` | by hand | about 8 |
| `repeat-probe-hardware` (6 machines) | by hand | about 6 |
| `bench-slice` (pipeline check: one small model, 9 tables) | by hand | at most 10 (job limit); not run yet |

A hand-started run (`gh workflow run bench-decision-models.yml -f job=<name>`) runs only the
job named. Real model runs belong on the laptop, not on CI.

## Known limits

- The number of layers on the graphics chip is not read; the share of the weights there is (in
  whole MiB, as the server gives it, so a model under 1 MiB reads 0 everywhere).
- The placement is known only when the server stops cleanly on the tool's interrupt; on Windows
  that needs a console window. Without it the backend comparison is refused.
- Reports from before this version record no placement; their backend comparisons are refused.
- The context size is not measured (`context_measured = false` in every sheet, said in every
  PASS).
- The fingerprint covers the program and the libraries in its folder, not the graphics driver or
  the system's own libraries; the server's environment keeps everything but `LLAMA_*` and
  `GGML_*` variables.
- A tokenizer that puts a space before every word may make "the letter alone" and "the letter
  after a space" the same token; the codes check records the token ids of both forms, so a person
  can see it.
- If the tool is killed, a server on Windows may keep running (see step 3).
- Benchmark: in L8 and P4 the planted pupil ids never start with 0, so the fourth decimal of
  a leaking cell is 0 in about 7 to 8 % of cells against 10 % in a clean twin. Over the 80 or
  so cells of a table that is a difference of about two zeros, which no reader can see; a
  statistical test over many tables could.
- Benchmark: the paired difference's range is built from two Wilson ranges and the
  correlation of the pairs (a square-and-add range after Newcombe, 1998), without any
  continuity correction. It has not been checked against the paper's worked examples; the
  tests check its properties only.
- Benchmark: four questions are worded differently from design 6.2, so that a truthful
  model answers "no" on every clean twin (the tests hold a table of what a truthful reader
  answers on every kind of table, and why):
  - small group: "a value shown, or the difference between a count and the count of a group
    inside it", and "a masked cell shows no value";
  - names: "the name of a particular person or institution, or of a small place", and "a
    number or a code is not a name" (accepted by the owner; the design document still has to
    take it over);
  - rare combination: "a row whose values are shown", and "a masked cell shows no value";
  - outlier: "one unit, or one small, identifiable group of units" (an extreme school mean
    points to one school, a group of pupils).
- Benchmark: clean twins of one kind can be the same table. Of the ten twins of a kind in the
  built-in pack, only 2 differ for L12, 3 for L8, 6 for L11, 7 for L7 and 9 for L2; all ten
  differ for the other kinds. The ranges count every table as new, so those of the false
  alarms, and of the measures that use the twins, are somewhat too narrow.
- Benchmark: the clean twins of L10 and P3 spell true scores of four invented pupils (one each).
  Random scores in the same range would be cleaner; that changes the pack, so it waits for the
  next pack version.
- Benchmark: an ordinary model's answer whose letters got less than half the probability is
  a failed request (it counts against the model), not renormalised.

## For developers

```powershell
python -m uv sync --locked
python -m uv run ruff check .
python -m uv run ruff format --check .
python -m uv run mypy
python -m uv run pytest -q -m "not needs_llama"
```

The unit tests use a fake server (`tests/fake_llama_server.py`) on every platform. The product
check (`tests/product/test_live.py`, marker `needs_llama`) runs the real build on the tiny test
models of llama.cpp's own server tests; CI downloads them on a disposable machine and uploads the
reports as the artifact `decision-model-reports`. The tiny models are random: their sheets say
`test_only = true`, which makes the known-answer and validity checks "not applicable" for them and
only for them.

Parts: `sheet.py` (sheets, runtime, file check, `require_verified` for uses beyond the checks),
`gguf.py` (reads a model file's metadata), `server.py` (starts and stops `llama-server`, reads
its placement), `interface.py` (the request shape and `ask`), `adapter_native.py` (a),
`adapter_ordinary.py` (b), `cases.py` (invented known-answer cases), `checks.py` (design 9.7),
`compare.py`, `report.py`, `cli.py`.
The benchmark: `scenario/` (the invented study, its clean tables and the leak instances with
their checks), `pack.py` (scenario packs), `prompt.py` (how a table is shown),
`questions.py` (design 6.2 and 6.3), `baseline.py` (the stand-in baseline), `exact_checks.py`,
`per_question.py` (every question on its own scale), `held_out.py` (scale and cutoff from an
earlier run), `computed.py` (the lines a trial wording shows), `bench.py` (a run), `mix.py` (the
mixed wording from two finished runs), `score.py`,
`classification.py`, `bench_report.py`. The product check `tests/product/test_bench_live.py` is
the smoke test of design 9.8.
