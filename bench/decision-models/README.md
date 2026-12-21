# Decision models: live test

This folder holds a small tool, `decision-bench`, that checks whether a local decision model
gives answers the review tool can read correctly, under one pinned build of `llama-server`
(the llama.cpp project, MIT licence). It follows the design in `docs/review-layer-design.md`
(sections 6.10, 6.11 and 9.7; draft pull request 7).

The tool never downloads anything. You download the program and the model files yourself, from
the addresses this guide gives, and check their hashes. Then one command starts the server for one
model file, runs the checks, stops the server and writes a report. (`uv` itself, on the first
`python -m uv run` in this folder, downloads the tool's few Python packages, and a Python if none fits; see
`pyproject.toml` and `uv.lock`. After that it works offline.)

## What a run shows, and what it does not

**It shows** whether this one model file, under this one build and on this one backend (graphics
chip or processor), works with the tool: the file is the one its sheet names; the server is the
pinned build; the right adapter is used; for ordinary instruct models, the probabilities are read
the way the design assumes (before any grammar or sampler, every answer letter one token, thinking
off, most of the probability on the answer letters); a handful of invented questions with an
obvious answer come out right; and whether the same question asked twice, and on a second server,
gives the same probabilities (see the open problem below: this is measured, not promised).
Two comparison commands show how far a quantised file is from its unquantised (BF16) original,
and how far the graphics chip is from the processor.

**It does not show** how good a model is at reviewing tables (that is the benchmark of design
section 9; a first slice of it is described [below](#the-benchmark-first-slice)), how fast it is, or how it behaves with another build, another machine
or a real graphics card. The invented questions are easy; getting them right shows that the setup
works, not that the model is a good reviewer. The longest input a model handles (the "context"
check of 9.7) is not measured yet. How many layers really ran on the graphics chip is not read
as data either: the server writes it only to its log (step 4 shows how to look).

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

You need `uv` (as for the rest of the kit) and about 6 GB of free disk space for the first three
models. The commands below call it as `python -m uv`, which works when `uv` was installed with
Python's `pip` and is not on the PATH (as on the laptop). Where a plain `uv` command works, it is
the same: drop `python -m`. Nothing is installed: you unpack two zip files into a folder of your choice.

Run every command of this guide in this folder (`bench\decision-models` of the repository), for
example after:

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
folder that matches no pinned archive gets LOOK, because the version the program reports is the
same for both builds.

### 2. Download the first models

Start with the smallest ones (design section 9.6). Each has a sheet in `sheets/` with the
repository, commit, file name, size, SHA-256, quantisation and licence:

| Sheet | Model | Kind | Size | Licence |
|---|---|---|---|---|
| `vllm-d3-edge-Q8_0` | vllm-d3 edge, 8-bit | native decision model (adapter a) | 0.8 GB | Apache-2.0 |
| `vllm-d3-edge-BF16` | the same, unquantised | native decision model | 1.5 GB | Apache-2.0 |
| `qwen3-0.6b-Q8_0` | Qwen3 0.6B, 8-bit | ordinary instruct model (adapter b) | 0.8 GB | Apache-2.0 |
| `qwen3-0.6b-BF16` | the same, unquantised (optional) | ordinary instruct model | 1.5 GB | Apache-2.0 |

The licences were read from the licence texts of the source models (`vllm-sr/d3-edge` and
`Qwen/Qwen3-0.6B`, both the Apache License 2.0) and from the cards of the GGUF repositories.

### All sheets

Every real model sheet in `sheets/`, smallest first, each BF16 sheet under its Q8_0 sheet. Sizes
are of the file (1 GB = 10^9 bytes). The two tiny test models of CI are not listed.

| Sheet | Size | Decision type / kind | Licence | Use (decision 13) |
|---|---|---|---|---|
| `qwen3-0.6b-Q8_0` | 0.8 GB | ordinary (adapter b) | Apache-2.0 | may be recommended |
| `qwen3-0.6b-BF16` | 1.5 GB | ordinary (adapter b) | Apache-2.0 | may be recommended |
| `vllm-d3-edge-Q8_0` | 0.8 GB | vllm-d3 | Apache-2.0 | may be recommended |
| `vllm-d3-edge-BF16` | 1.5 GB | vllm-d3 | Apache-2.0 | may be recommended |
| `kev-0.8b-Q8_0` | 0.8 GB | kev | Apache-2.0 | not until read |
| `kev-0.8b-BF16` | 1.5 GB | kev | Apache-2.0 | not until read |
| `vllm-d3-lite-Q8_0` | 1.1 GB | vllm-d3 | Apache-2.0 | may be recommended |
| `vllm-d3-lite-BF16` | 2.0 GB | vllm-d3 | Apache-2.0 | may be recommended |
| `vllm-d3-nano-Q8_0` | 2.6 GB | vllm-d3 | Apache-2.0 | may be recommended |
| `vllm-d3-nano-BF16` | 4.8 GB | vllm-d3 | Apache-2.0 | may be recommended |
| `d1-3b-Q8_0` | 2.9 GB | lfm2-d1 | LFM-Open-1.0 | comparison only |
| `d1-3b-BF16` | 5.4 GB | lfm2-d1 | LFM-Open-1.0 | comparison only |
| `h2o-lightning-4b-Q8_0` | 4.5 GB | h2o-lightning | Apache-2.0 | may be recommended |
| `h2o-lightning-4b-BF16` | 8.4 GB | h2o-lightning | Apache-2.0 | may be recommended |
| `kev-4b-Q8_0` | 4.5 GB | kev | Apache-2.0 | not until read |
| `kev-4b-BF16` | 8.4 GB | kev | Apache-2.0 | not until read |
| `vllm-d3-mini-Q8_0` | 5.2 GB | vllm-d3 | Apache-2.0 | may be recommended |
| `nemotron-3.5-decision-8b-Q8_0` | 9.0 GB | nvidia-nemotron-decision | not established | not until read |
| `vllm-d3-flash-Q8_0` | 9.5 GB | vllm-d3 | Apache-2.0 | may be recommended |
| `bespoke-nimble-9b-v3-Q8_0` | 9.5 GB | nimble | CC-BY-NC-4.0 | comparison only |
| `kev-9b-Q8_0` | 9.5 GB | kev | Apache-2.0 | not until read |
| `clef-flash-Q8_0` | 9.7 GB | clef | Apache-2.0 | may be recommended |
| `qwen4-35b-a3b-UD-IQ3_XXS` | 28.7 GB (two parts) | ordinary (adapter b) | Apache-2.0 | may be recommended |

Total download: **132.7 GB** for all 23 files (103.9 GB without Qwen4); 70.3 GB for the Q8_0
files alone; 81.1 GB for the files whose licence allows recommending them.

*Use* follows design decision 13: every model with a stated licence may be measured; only one
whose licence text was read and is permissive may be recommended. *comparison only*: the licence
text is not permissive (Bespoke-Nimble: CC BY-NC 4.0, non-commercial; d1 3B: the LFM Open License
v1.0, commercial use only below 10 million US dollars of annual revenue). *not until read*: no governing
licence text could be read (Kev: no licence file, only the card; Nemotron: three candidate licences disagree and none is shown to govern it: OpenMDW-1.1 from its source model's LICENSE file, Apache-2.0 from the GGUF card's tag only, and the NVIDIA Open Model License Agreement or the NVIDIA Nemotron Open Model License on nvidia.com; the sheet says where each was found). The report of such a model says so at the top.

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
use should be lower: the file comes in two parts, and the second (11.5 GB, the same file in every
3-bit quantisation) holds only the per-layer embedding table, which llama.cpp keeps on the
processor and reads from disk on demand (`src/models/qwen4exp.cpp` at b13559). Put **both parts
in the same folder**; `verify-file` checks both, and llama.cpp finds the second by its name.
Whether all its layers fit on the graphics chip (17.2 GB) is not known: run it on the processor
first. The licence is the Apache License 2.0, read in the repository and its source model.

Flags from the publisher's page, for text-only use at a 4096 context:

- `--load-mode mmap`: not needed, mapping the file is the default (`auto`).
- `--lazy-mode on`: not needed, the default `auto` reads tensors above 4 GiB on demand, and the
  embedding table is marked for reading on demand in the model's code.
- `-ot per_layer_token_embd=CPU`: not needed by the source, which puts that tensor (a layer
  input) on the processor anyway. Not on the allowed list; if the laptop's log shows it on the
  graphics chip (`Vulkan0` buffer of about 11 GB), that is a question for the owner.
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

## CI

The bench's jobs live in `.github/workflows/bench-decision-models.yml`, apart from the
repository's own checks. They run on a push or pull request only when it touches
`bench/decision-models/` or that file. Billed minutes per run (private repository: each job is
rounded up to a whole minute, and Windows minutes count twice), from earlier runs:

| Job | When | Billed minutes |
|---|---|---|
| bench unit tests, Ubuntu and Windows | push / pull request touching the bench | 1 + 4 |
| llama-server product check (tiny models, real server) | push / pull request touching the bench | 5 to 7 |
| pinned llama.cpp archives and their programs | push / pull request touching the bench | 1 |
| `candidate-headers` (the default) | by hand | 1 |
| `candidate-checks` (6 machines) | by hand | about 25 |
| `prompt-variants` | by hand | about 8 |
| `repeat-probe-hardware` (6 machines) | by hand | about 6 |
| `bench-slice` (pipeline check: one small model, 9 tables) | by hand | at most 10 (job limit); not run yet |

A hand-started run (`gh workflow run bench-decision-models.yml -f job=<name>`) runs only the
job named. Real model runs belong on the laptop, not on CI.

Before a laptop run, the hand-started CI job `candidate-checks` ran the checks on the processor
for the files up to 4.5 GB (run 50781053208, one CI machine each, `--gpu-layers 0`). Every repeat
and server-to-server difference was exactly 0. These are numbers of CI machines, not of the
laptop:

| Sheet | Result | Known answers | Wrong |
|---|---|---|---|
| `vllm-d3-lite-Q8_0` | PASS | 10 of 10 | |
| `vllm-d3-lite-BF16` | PASS | 10 of 10 | |
| `vllm-d3-nano-Q8_0` | PASS | 10 of 10 | |
| `kev-0.8b-Q8_0` | LOOK | 8 of 10 | `noul_below`, `noul_instructions` |
| `kev-0.8b-BF16` | LOOK | 8 of 10 | the same two |
| `d1-3b-Q8_0` | LOOK | 9 of 10 | `noul_instructions` (0.48 for the expected answer) |
| `kev-4b-Q8_0` | PASS | 10 of 10 | |
| `h2o-lightning-4b-Q8_0` | PASS | 10 of 10 | |

Q8_0 against BF16 on CI: vllm-d3-lite largest difference 0.024, Kev 0.8B 0.021, top answer
changed in no case (both LOOK: above the 0.02 of a PASS). Not run on CI: every file above 4.5 GB
(vllm-d3-mini and flash, Kev 9B, Nemotron, Clef-Flash, Bespoke-Nimble), the remaining BF16 files,
and anything on a graphics chip.

**Third laptop run** (at 1b98885, weight repacking off; the owner's Windows laptop, processor and
graphics chip with `--gpu-layers 99`). All 15 downloaded files verified against their sheets;
every repeat and server-to-server difference was exactly 0. Clef-Flash first failed on both
backends because of a fault of the tool (below); it was run again at 00338f5.

| Sheet | Processor / graphics chip | Known answers | Chip against processor |
|---|---|---|---|
| `qwen3-0.6b-Q8_0` | LOOK / LOOK | 9 of 10 (`choice_smallest`) | FAIL 0.196 (`choice_smallest` changed) |
| `vllm-d3-edge-Q8_0` | LOOK / LOOK | 9 of 10 (`choice_smallest`) | LOOK 0.049 |
| `vllm-d3-edge-BF16` | LOOK / LOOK | 9 of 10 (`choice_smallest`) | LOOK 0.014 (from the runs) |
| `kev-0.8b-Q8_0` | LOOK / LOOK | 8 of 10 (`noul_below`, `noul_instructions`) | LOOK 0.016 (from the runs) |
| `vllm-d3-lite-Q8_0` | PASS / PASS | 10 of 10 | PASS 0.013 |
| `vllm-d3-nano-Q8_0` | PASS / PASS | 10 of 10 | PASS 0.010 |
| `d1-3b-Q8_0` | LOOK / LOOK | 9 of 10 (`noul_instructions`) | LOOK 0.002 (from the runs) |
| `h2o-lightning-4b-Q8_0` | PASS / PASS | 10 of 10 | PASS 0.016 |
| `kev-4b-Q8_0` | PASS / PASS | 10 of 10 | PASS 0.0024 |
| `vllm-d3-mini-Q8_0` | PASS / PASS | 10 of 10 | PASS 0.0019 |
| `nemotron-3.5-decision-8b-Q8_0` | PASS / PASS | 10 of 10 | PASS 0.0004 |
| `vllm-d3-flash-Q8_0` | PASS / PASS | 10 of 10 | PASS 0.0011 |
| `bespoke-nimble-9b-v3-Q8_0` | PASS / PASS | 10 of 10 | PASS 0.0015 |
| `kev-9b-Q8_0` | PASS / PASS | 10 of 10 | PASS 0.0044 |
| `clef-flash-Q8_0` | PASS / PASS | 10 of 10 | PASS 0.012 |

The Clef failure came from the tool: llama.cpp gives the options of a choice question back
sorted by key for the types `clef`, `cloudflare-clef-omni` and `openbmb-minicpm-ocr-jev`
(`tools/server/server-decision.cpp`, `choice_sorted`, at b13559), and adapter a compared the keys
by position. It now matches them by key and still refuses a missing, extra or doubled key. Every
other type answers in the order asked, and the ten cases ask their options in an order that is
not sorted, so no other model passed by the luck of the order. Run again at 00338f5, Clef-Flash
passed on both backends (10 of 10, repeats exactly 0, chip against processor 0.012).
"From the runs": the difference alone passes, and the comparison is LOOK only because of a check
inside one of the runs; comparison reports now say so.

Observations, not conclusions: the ten cases no longer tell the models from about 1B upward
apart (nine score 10 of 10), so they serve as a setup check only; the difference between chip
and processor gets smaller as the models get larger. A whole check run took from 13 s (edge) to
532 s (Bespoke-Nimble) on the processor and 14 s to 231 s on the chip, loading included; that is
not a speed measurement.

**Qwen4 on the laptop** (`qwen4-35b-a3b-UD-IQ3_XXS`, at 00338f5, both parts verified against the
sheet): PASS on the processor and PASS on the graphics chip (`--gpu-layers 99`), every check.
Lowest validity 0.9994; known answers 10 of 10 (`choice_smallest` right, east 0.9999); the
thinking check passed with first token `A`; the pre-grammar check differed by 0 over 1,588,288
probabilities; repeats and server-to-server exactly 0. Whole runs about 19 minutes on the
processor and about 24 minutes on the chip, of which about two minutes passed before the
context was ready (loading included; not a speed measurement).

Placement, from the chip run's log: all 42 layers on the chip (`Vulkan0` 15669.92 MiB,
`Vulkan_Host` 272.81 MiB), and a `CPU` model buffer of 10986.57 MiB. That is exactly the size of
the second part (11,520,258,240 bytes), which holds only `per_layer_token_embd.weight`; so the
buffer left on the processor is the per-layer embedding table. The log does not name the tensor,
so this rests on the size. On the processor run the three buffers are `CPU_Mapped` (15272.07,
670.66 and 10986.57 MiB).

Chip against processor: **FAIL**, largest difference 0.1935, in `noul_instructions` alone
(processor: true 0.6817, false 0.3183; top answer true on both). Every other case differs by at
most 0.0003. Observation, not a conclusion: Qwen4 and Qwen3 0.6B, the two ordinary models, each
fail this comparison on exactly one uncertain case, while every native model from about 1 GB up
passes it. Whether that comes from the ordinary-model route (adapter b reads a full distribution
over the vocabulary) or from these two models is not known.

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
`hash_differs`); do not use that file.

### 3. Run the checks

One run per model and backend; each takes a few minutes for these small models.

On the graphics chip (all layers on the chip):

```powershell
python -m uv run decision-bench check --server llama-vulkan\llama-server.exe --sheet sheets\vllm-d3-edge-Q8_0.toml --file models\vllm-d3-edge-Q8_0.gguf --gpu-layers 99 --label vulkan
```

On the processor alone:

```powershell
python -m uv run decision-bench check --server llama-cpu\llama-server.exe --sheet sheets\vllm-d3-edge-Q8_0.toml --file models\vllm-d3-edge-Q8_0.gguf --gpu-layers 0 --label cpu
```

Then the same two commands for `vllm-d3-edge-BF16` and `qwen3-0.6b-Q8_0` (change the sheet and
the file). If Windows asks whether `llama-server.exe` may use the network, refuse: it listens on
this computer only (127.0.0.1) and is started with `--offline`.

The tool stops the server at the end of every run, also after an error or Ctrl+C. If the tool
itself is killed (the window closed, the computer put to sleep mid-run), a `llama-server.exe` may
keep running in the background. Stop it by hand:

```powershell
Stop-Process -Name llama-server
```

### 4. Compare

Report names start with the date and time of the run, so no run overwrites another. Pick the
newest report of each kind into a variable first, then compare. Quantised against unquantised,
on the same backend (first the quantised run, then the BF16 run):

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

The backend comparison is refused unless the first run is shown to use the graphics chip (the
pinned Vulkan program and `--gpu-layers` above 0) and the second the processor (the pinned
processor program, or `--gpu-layers 0`). Either is refused if any of its own checks failed.
Comparisons are written to the `comparisons` folder inside the reports folder (`--out`, by
default `reports`), so they are never mistaken for check results. If `--out` already names a
folder called `comparisons`, they go there directly.

How many layers the server really put on the chip is only in its log. The tool starts the server
with `-lv 4`, the log level at which llama.cpp writes the library's own load messages (at the
default level 3 they are hidden, which is why the first laptop logs had none). To see them:

```powershell
Select-String -Path reports\logs\*-vulkan\server-cache-on.log -Pattern "buffer size"
```

Trust a line that names the Vulkan device (`Vulkan0 model buffer size = ... MiB`, also
`using device Vulkan0 (...)`): it shows the model weights were put on the chip. The line
`offloaded N/M layers to GPU` alone is not enough. On CI the processor-only **Linux** build, started
without `--gpu-layers`, wrote `offloaded 29/29 layers to GPU` while its buffers were `AMX` and
`CPU_Mapped`, both in main memory. On the laptop (second run, Windows builds) it did match: the
Vulkan runs with `--gpu-layers 99` wrote `offloaded 13/13` (vllm-d3-edge) and `29/29` (Qwen3 0.6B)
with `Vulkan0 model buffer size` lines, and the processor runs with `--gpu-layers 0` wrote
`offloaded 0/13` and `0/29` with `CPU_Mapped` buffers only. If no buffer line names Vulkan, the use
of the chip is not confirmed.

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
report.

When every check that applies to a real model passes, the report ends with two lines to copy into
the model's sheet (`[verified_with]`): the build and the date. The report lists the checks that did
not apply, so a PASS never hides what was not tested.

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
To try only some kinds of leak, or fewer tables, add for example `--types L1,L6,P1` or
`--per-type 3`; `--per-type` draws that many groups of each kind at random, and
`--group-seed 2` draws another set. The run prints its progress every ten tables.

When several models have run, one table across all of them:

```powershell
python -m uv run decision-bench bench-compare (Get-ChildItem reports\bench\*.json).FullName
```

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
   python -m uv run decision-bench bench --server llama-vulkan\llama-server.exe --sheet sheets\vllm-d3-edge-Q8_0.toml --file "$env:GGUF_MODELS_DIR\vllm-d3-edge-Q8_0.gguf" --gpu-layers 99 --label screen --types L1,L2,L3,L5,L7,L9,L12,P1,P2,P3 --per-type 4 --repeats 1 --group-seed 1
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
   out). Alone, each lets a useless model through about 8 % of the time; one that ranks the
   leak first in 60 % of the pairs 44 %, in 70 % 88 %, in 80 % 100 %.

   **Which models go on.** A model goes on to the full run when **any** of the four screens
   passes (the design's screen or one of the three). A useless model then gets through 16 to
   19 % of the time (simulated, 400 runs each). That is on purpose: a screen only decides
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

   With 80 leaks and 80 clean twins of the kinds that can be seen, each share is known to
   within about 10 points (64 of 80 is 70 to 87 %); with the 60 of the guess kinds, about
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
it again. A server that dies stops the run at once (it does not mark every later table as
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
| Model file matches its sheet | all | size and SHA-256 as in the sheet; the protocol stored in the file is one the build implements |
| Server started with the pinned build | all | the build the server reports is b13559, and the program with the libraries next to it is byte for byte one of the pinned archives (LOOK if not) |
| Server sees the model as the sheet says | all | native decision model or ordinary model, as the sheet says |
| Every answer code is exactly one token | ordinary | the letters A, B, C, ... are one token each (alone; after a space is reported too) |
| Thinking is off | ordinary | no thinking block is open and the first token is not empty when the answer letter is read (under `--reasoning off`, the setting the answers use) |
| Probabilities before grammar and sampler | ordinary | the same prompt with and without a grammar, and with other sampler settings, gives the same reported probabilities (absolute and relative tolerance); the grammar and the sampler settings were shown to be in force |
| Probability on the allowed codes | ordinary | how much of the model's probability fell on the answer letters |
| Known answers | all real models | ten invented questions with an obvious answer |
| Same request twice, caching on / off | all | the largest difference between two identical requests, and how many prompt tokens the server took from its cache (its own counters). The caching-off check also compares the answers of the two servers. For a native model that reuses nothing even with the cache switched on, "caching on" is not applicable, but only if its repeats agreed |

## Known limits

- The layers actually placed on the graphics chip are not read (only in the server log).
- The context size is not measured (`context_measured = false` in every sheet).
- A tokenizer that puts a space before every word may make "the letter alone" and "the letter
  after a space" the same token; the codes check records the token ids of both forms, so a person can see it.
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

Parts: `sheet.py` (sheets, runtime, file check), `gguf.py` (reads a model file's metadata),
`server.py` (starts and stops `llama-server`), `interface.py` (the request shape and `ask`),
`adapter_native.py` (a), `adapter_ordinary.py` (b), `cases.py` (invented known-answer cases),
`checks.py` (design 9.7), `compare.py`, `report.py`, `cli.py`. The benchmark: `scenario/`
(the invented study, its clean tables and the leak instances with their checks), `pack.py`
(scenario packs), `prompt.py` (how a table is shown), `questions.py` (design 6.2 and 6.3),
`baseline.py` (the stand-in baseline), `bench.py` (a run), `score.py`, `bench_report.py`. The
product check `tests/product/test_bench_live.py` is the smoke test of design 9.8.
