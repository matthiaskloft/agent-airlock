"""The Windows workflow's pull-request paths and AGENTS.md name the same WSL-side files."""

from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def workflow_paths() -> list[str]:
    text = (ROOT / ".github" / "workflows" / "wsl-trial.yml").read_text(encoding="utf-8")
    block = text.split("  pull_request:\n    paths:\n", 1)[1].split("\n  push:", 1)[0]
    return re.findall(r'^      - "([^"]+)"$', block, flags=re.MULTILINE)


def test_every_wsl_side_path_is_filtered_and_named_in_agents_md() -> None:
    paths = workflow_paths()
    agents = (ROOT / "AGENTS.md").read_text(encoding="utf-8")
    for name in ("windows*.py", "agent_room.py", "plan.py", "command.py", "settings.py"):
        assert f"src/agent_airlock/hosts/{name}" in paths
        assert f"`hosts/{name}`" in agents
    for name in ("selftest.py", "cli.py", "pins.py", "owner.py", "config.py", "zone.py"):
        assert f"src/agent_airlock/{name}" in paths
        assert f"`{name}`" in agents
    assert ".github/workflows/wsl-trial.yml" in paths


def test_every_filtered_file_exists() -> None:
    for pattern in workflow_paths():
        assert list(ROOT.glob(pattern)), pattern
