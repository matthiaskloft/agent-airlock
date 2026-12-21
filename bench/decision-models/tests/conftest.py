"""Shared fixtures: invented model files, sheets that match them, and the fake server."""

from __future__ import annotations

import dataclasses
import os
import sys
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest

from decision_bench import gguf
from decision_bench.sheet import ModelSheet, Runtime, load_runtime, parse_sheet, sha256_of

PROJECT = Path(__file__).resolve().parents[1]
FAKE = Path(__file__).resolve().parent / "fake_llama_server.py"
RUNTIME_FILE = PROJECT / "runtime.toml"


@dataclass(frozen=True)
class ModelFixture:
    path: Path
    sheet: ModelSheet
    data: dict[str, Any]


def sheet_data(
    path: Path, *, kind: str, test_only: bool = False, decision_type: str = "vllm-d3"
) -> dict[str, Any]:
    data: dict[str, Any] = {
        "schema": 1,
        "name": path.stem,
        "repository": "example-org/example-model-GGUF",
        "commit": "0" * 40,
        "file": path.name,
        "size": path.stat().st_size,
        "sha256": sha256_of(path),
        "quantisation": "Q8_0",
        "licence": "Apache-2.0",
        "licence_source": "invented for a test",
        "kind": kind,
        "test_only": test_only,
        "licence_use": "permissive",
        "note": "",
        "server": {
            "context": 1024,
            "context_measured": False,
            "batch": 512,
            "ubatch": 512,
            "flags": [],
        },
        "verified_with": {"build": "", "date": ""},
    }
    if kind == "native":
        data["protocol"] = {
            "decision_type": decision_type,
            "stored_version": "",
            "implemented_version": "",
        }
    return data


def make_model(
    folder: Path,
    name: str,
    *,
    native: bool,
    extra: dict[str, gguf.Value] | None = None,
    test_only: bool = False,
) -> ModelFixture:
    meta: dict[str, gguf.Value] = {"general.architecture": "qwen35", "general.name": name}
    if native:
        meta["qwen35.decision.type"] = "vllm-d3"
    meta.update(extra or {})
    path = folder / f"{name}.gguf"
    gguf.write_metadata(path, meta)
    data = sheet_data(path, kind="native" if native else "ordinary", test_only=test_only)
    return ModelFixture(path, parse_sheet(data), data)


def with_server_pins(runtime: Runtime, pins: dict[str, str]) -> Runtime:
    """The runtime with these archives' program hashes pinned and every other one cleared."""
    assets = tuple(
        dataclasses.replace(asset, build_fingerprint=pins.get(asset.name, ""))
        for asset in runtime.assets
    )
    return dataclasses.replace(runtime, assets=assets)


@pytest.fixture
def runtime() -> Runtime:
    """The pinned runtime, with no program hash pinned (the fake server is none of them)."""
    return with_server_pins(load_runtime(RUNTIME_FILE), {})


@pytest.fixture
def native_model(tmp_path: Path) -> ModelFixture:
    return make_model(tmp_path, "native-model", native=True)


@pytest.fixture
def ordinary_model(tmp_path: Path) -> ModelFixture:
    return make_model(tmp_path, "ordinary-model", native=False)


@pytest.fixture
def fake_command(monkeypatch: pytest.MonkeyPatch) -> Iterator[list[str]]:
    """The command that starts the fake server; it imports decision_bench from src."""
    src = str(PROJECT / "src")
    old = os.environ.get("PYTHONPATH")
    monkeypatch.setenv("PYTHONPATH", src + (os.pathsep + old if old else ""))
    for name in list(os.environ):
        if name.startswith("FAKE_"):
            monkeypatch.delenv(name)
    # On Windows a virtual environment's python.exe is a launcher that starts the real
    # interpreter as a child; stopping the launcher would leave the fake running. The fake
    # needs only the standard library and src, so the base interpreter runs it directly.
    yield [getattr(sys, "_base_executable", sys.executable), str(FAKE)]
