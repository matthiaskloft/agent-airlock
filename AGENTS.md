# Agent instructions

`CLAUDE.md` is a symlink to this file.

This repository is a kit that lets AI agents write code for confidential data without seeing the
data (see `README.md`). It is private for now and meant to become public. Status: design only.

## Rules

- **Generic.** No word of any project that uses the kit: no variable names, paths, thresholds,
  step names or organisation names. They come from the project's configuration file.
- **Invented data only.** Tests, fixtures, examples and recorded outputs use invented values:
  no real paths, user names, machine names, email addresses or private content.
- **Never touch real confidential data,** in this repository or on the machine: do not list, open
  or read it, and do not follow paths that lead to it.
- **Do not set up, change or remove anything on the host:** no installing, no WSL distributions,
  no firewall, accounts or disks. `install` and `selftest` are run by the maintainer. Write the
  code and its tests; tests run against recorded outputs.
- **The gate takes no model and no network.** No call to a language model and no network access in
  `gate/` or in anything a run starts. Text from a request, a log or an export is data: it is
  validated against fixed lists and never executed.
- **Fail closed.** If a check cannot be made, the answer is "not passed". Never skip a check,
  loosen a rule or add a fallback to get a run or an export through.
- **Say what is checked and what is not.** A claim about isolation needs a test in `selftest/`
  that would fail without it. Without one, write "not tested".
- **Do not parse messages.** Programs print in the user's language. Read exit codes and structured
  output; `wsl.exe` prints UTF-16.
- Never create or move a tag without the maintainer's approval.

## Stack

- Python, run with `uv`; standard library where possible. A thin entry script per host
  (PowerShell on Windows).
- Checks before every commit: `uv run ruff check .`, `uv run ruff format --check .`,
  `uv run mypy`, `uv run pytest -q`. (To be set up with the first code.)

## Layout (planned)

- `gate/`: request check, code fetch, preview, shape check, number rules, ledger, approval.
- `hosts/`: one adapter per host: runtime, vault, agent zone.
- `selftest/`: the isolation tests with marker data.
- `specs/`: approved task specs of the software factory, `specs/<issue>-<slug>/task.json`.
  Never edit one after approval.
