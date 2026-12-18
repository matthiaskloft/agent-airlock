"""The installed launcher, simulated: `/usr/local/bin/airlock <command> ...` runs the kit's real
command line (`cli.main`) in this process with a fixed configuration file, as the launcher runs
it with `--config /etc/airlock/airlock.toml`. Standard input goes to the command (approve's
typed yes). Invented data only."""

from __future__ import annotations

import contextlib
import io
import sys
from dataclasses import dataclass
from pathlib import Path

from agent_airlock import cli
from agent_airlock.config import Config, load_config
from agent_airlock.hosts import linux
from agent_airlock.hosts.windows import CommandResult

DIGEST = "sha256:" + "1f" * 32
CONFIG_TEXT = f"""\
[project]
name = "example"

[export]
max_lines = 100
estimate_digits = 4
n_base = 10
count_base = 1
count_mask_below = 10

[limits]
runs_per_day = 2

[run]
entry = ["sh", "-c", "true"]
steps = ["run"]
memory = "256m"
pids = 64
cpus = "1"
time_limit = 120
output_size = "64m"
output_entries = 1000
log_size = "64k"

[image]
digests = ["{DIGEST}"]
"""


def write_config(folder: Path, text: str = CONFIG_TEXT) -> tuple[Path, Config]:
    path = folder / "airlock.toml"
    path.write_text(text, encoding="utf-8", newline="\n")
    return path, load_config(path)


@dataclass
class Launcher:
    """Answers commands whose first word is the launcher's path."""

    config_path: Path
    calls: int = 0

    def responder(self, argv: tuple[str, ...], stdin: bytes | None) -> CommandResult | None:
        if not argv or argv[0] != linux.LAUNCHER:
            return None
        self.calls += 1
        out, err = io.StringIO(), io.StringIO()
        old_stdin = sys.stdin
        sys.stdin = io.StringIO((stdin or b"").decode("utf-8"))
        try:
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                try:
                    code = cli.main(["--config", str(self.config_path), *argv[1:]])
                except SystemExit as exc:  # argparse
                    code = int(exc.code or 0)
        finally:
            sys.stdin = old_stdin
        return CommandResult(code, out.getvalue().encode(), err.getvalue().encode())
