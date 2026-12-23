# Agent instructions

`CLAUDE.md` is a symlink to this file.

This repository is a kit that lets AI agents write code for confidential data without seeing the
data (see `README.md`). It is private for now and meant to become public. Status: early; the gate's core (formats,
checks, shapes, ledger, request check, approval binding), the container command, `doctor` for
Windows and the R writer are built. `install` (Windows half), `provision` (Linux half) and
`selftest` are tested against a fake host and in CI on disposable machines, never on an owner's
machine (`docs/install-windows.md`, `docs/install-linux.md`). Running, the agent zone and the
vault are planned.

## Rules

- **Generic.** No word of any project that uses the kit: no variable names, paths, thresholds,
  step names or organisation names. They come from the project's configuration file.
- **Invented data only.** Tests, fixtures, examples and recorded outputs use invented values:
  no real paths, user names, machine names, email addresses or private content.
- **Never touch real confidential data,** in this repository or on the machine: do not list, open
  or read it, and do not follow paths that lead to it.
- **Do not set up, change or remove anything on the host:** no installing, no WSL distributions,
  no firewall, accounts or disks. `pins`, `install`, `provision` and `selftest` are run by the
  maintainer. Write the
  code and its tests; tests run against recorded outputs.
- **The gate takes no model and no network.** No call to a language model and no network access in
  the gate (`src/agent_airlock/`) or in anything a run starts. Text from a request, a log or an export is data: it is
  validated against fixed lists and never executed.
- **Fail closed.** If a check cannot be made, the answer is "not passed". Never skip a check,
  loosen a rule or add a fallback to get a run or an export through.
- **Say what is checked and what is not.** A claim about isolation needs a test (a product check
  or a self-test check) that would fail without it. Without one, write "not tested".
- **Do not parse messages.** Programs print in the user's language. Read exit codes and structured
  output; `wsl.exe` prints UTF-16.
- Never create or move a tag without the maintainer's approval.

## Stack

- Python, run with `uv`; standard library where possible. A thin entry script per host
  (PowerShell on Windows).
- Checks before every commit: `uv run ruff check .`, `uv run ruff format --check .`,
  `uv run mypy`, `uv run pytest -q`, `uv run python tools/check_public.py`. Enable the hook once
  per clone: `git config core.hooksPath .githooks`. Never bypass it.
- `docs/formats.md` is the specification. Code and specification change together.

## Product checks

A product is checked where its consumer meets it, with the real producer and the real consumer,
not with a stand-in (`tests/product/`). A test that reads an output as text does not show that its
consumer accepts it.

| Product | Real producer | Real consumer | Marker |
|---|---|---|---|
| `export.tsv` | R, through `writers/r/airlock_export.R` | the gate's parser | `needs_r` |
| Container command | `runner.podman_argv` | Podman; the test looks from inside the container | `needs_podman` |
| Host report | `wsl.exe` on a real machine | `doctor` | `host` (maintainer only, `AIRLOCK_HOST_TESTS=1`) |
| Self-test container, gate and ledger checks | `selftest.container_checks` through `runner.podman_argv` | Podman, the gate's parser, the ledger | `needs_podman` |
| Examples in `examples/` | the files as shipped | the `airlock` command | none |

- A change to a format, the writer, the command or the doctor comes with its product check.
- CI runs the first two on every push; a missing R or Podman fails there instead of skipping.
- Say in the pull request which product checks ran and which did not.
- The real Windows install (`windows-install` in `.github/workflows/wsl-trial.yml`, about 15
  minutes, Windows minutes count double) runs on a pull request only when it changes the WSL side
  on Windows: `hosts/windows*.py`, `hosts/agent_room.py`, `hosts/plan.py`, `hosts/command.py`,
  `hosts/settings.py`, `selftest.py`, `cli.py`, `pins.py`, `owner.py`, `config.py`, `zone.py`,
  `.github/preview_ci.py`,
  that workflow or the scripts it runs (the `paths` list there; keep the two lists equal). It also runs on merge into `main` and weekly.
- Counting CI before a merge: a job that did not run is not a pass. A missing or skipped
  `wsl-trial` run counts only if `git diff --name-only <base>...<head>` touches none of those
  paths; otherwise `Windows half for real` must have run and passed on the head commit itself.
  The filter is the workflow's own `paths:`, which is safe only while `main` requires no checks
  (it has no branch protection or ruleset now): a required check of a workflow that does not run
  stays pending and blocks merging. If a check is ever made required, filter per job instead (a
  small job that lists the changed files, feeding each job's `if`; a skipped job counts as
  passed on GitHub, so the counting rule above still applies).
- CI minutes are limited. Work through a review round locally (ruff, mypy, pytest,
  `tools/check_public.py`) and push once per round, not once per finding. A newer push to a pull
  request cancels the older run. Start no job by hand that takes more than about 10 minutes
  without the owner's yes.

## Layout

- `src/agent_airlock/`: the gate (`export`, `shape`, `rules`, `render`, `request`, `ledger`,
  `binding`, `files`), the code of a run fetched by commit ID (`code`), the formats of the owner's and the project's settings (`config`), the
  owner's settings file in its trusted place (`owner`), the owner's pins file (`pins`: its format
  and the check that no other account could have written it; `hosts/windows_pins` reads owner
  and access list on Windows), the runner host's fixed ledger and shapes folder with the check
  that only the calling user can write there (`zone`), the container command (`runner`), the
  self-test checks (`selftest`), `hosts/` with the Windows adapter (`windows`: doctor,
  `windows_install`, `windows_selftest`, `windows_probe`: the launch probe), the runner host
  (`linux`: doctor and layout, `linux_install`), the steps both halves run (`plan`), the
  owner's change of the settings (`settings`) and
  `command`, the one interface to the host; and the command line (`cli`, whose `entry` is the
  launcher).
- `writers/`: reference writers for `export.tsv`, one per language.
- `tests/`: unit tests with fakes; `tests/product/`: product checks.
- `tools/check_public.py`: refuses private content (paths, addresses, tokens).
- `examples/`: a small invented project; `templates/`: commented starting settings, the owner's and the
  project's.
- `docs/`: the specification (`formats.md`), advice on settings (`disclosure-settings.md`) and
  the owner's guides to install and self-test (`install-windows.md`, `install-linux.md`).
- `.githooks/`: the pre-commit hook.
- Planned, no folder yet: preview and run, vault adapters, and `specs/`
  for approved task specs (`specs/<issue>-<slug>/task.json`; never edit one after approval).
