"""The two settings files from one text with every value, for tests about something else.

`split` puts each value where it belongs: the owner's keys in the owner's file, the project's in
`airlock.toml`, and the project's own limits as the owner's maximums too. Tables a test leaves out
([image], [hosts.*]) get the values below.
"""

from __future__ import annotations

import json
import tomllib
from pathlib import Path
from typing import Any

import pytest

from agent_airlock import pins
from agent_airlock.config import Config, parse_config, parse_owner

LOWERED = {
    "export": ("max_lines",),
    "run": ("memory", "pids", "cpus", "time_limit", "log_size"),
}
OWNERS = {
    "export": ("count_mask_below", "n_base", "count_base", "estimate_digits"),
    "run": ("output_size", "output_entries"),
}
HOSTS = {
    "windows": {
        "agent_distribution": "airlock-agents",
        "runner_distribution": "airlock-runner",
        "agent_user": "agent",
        "runner_user": "runner",
    },
    "linux": {"user": "airlock-runner"},
}


def _toml(tables: dict[str, dict[str, Any]]) -> str:
    # A string, an integer or a list of strings is written the same in JSON and in TOML.
    return "\n".join(
        f"[{name}]\n" + "".join(f"{k} = {json.dumps(v)}\n" for k, v in table.items())
        for name, table in tables.items()
    )


def split(text: str) -> tuple[str, str]:
    """The owner's file and the project's file with the values of `text`."""
    data = tomllib.loads(text)
    hosts = data.get("hosts", {})
    owner = {
        "export": {k: data["export"][k] for k in OWNERS["export"]},
        "limits": data["limits"],
        "run": {k: data["run"][k] for k in OWNERS["run"]},
        "maximum": {k: data[t][k] for t, keys in LOWERED.items() for k in keys},
        "image": data.get("image", {"digests": []}),
        **({"hosts": {"kit": hosts["kit"]}} if "kit" in hosts else {}),
        "hosts.windows": hosts.get("windows", HOSTS["windows"]),
        "hosts.linux": hosts.get("linux", HOSTS["linux"]),
    }
    project = {
        "project": data["project"],
        "export": {k: data["export"][k] for k in LOWERED["export"]},
        "run": {k: v for k, v in data["run"].items() if k not in OWNERS["run"]},
    }
    return _toml(owner), _toml(project)


def effective(text: str) -> Config:
    owner, project = split(text)
    return parse_config(project, parse_owner(owner))


def write(folder: Path, text: str, name: str = "airlock.toml") -> Path:
    """Write both files to `folder`; the path of the project's."""
    owner, project = split(text)
    (folder / pins.OWNER_FILE_NAME).write_bytes(owner.encode())
    path = folder / name
    path.write_bytes(project.encode())
    return path


def trust(monkeypatch: pytest.MonkeyPatch, folder: Path) -> None:
    """Let the kit read the owner's settings (and nothing else) from `folder`, as if that were
    the trusted place. Whether a place is trusted is the subject of test_pins.py and
    test_owner.py."""
    real = pins.read_trusted

    def read(name: str = pins.FILE_NAME) -> bytes:
        if name != pins.OWNER_FILE_NAME:
            return real(name)
        try:
            return (folder / name).read_bytes()
        except FileNotFoundError:
            raise pins.PinsError("missing") from None

    monkeypatch.setattr(pins, "read_trusted", read)
