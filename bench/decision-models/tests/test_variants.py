"""The prompt-variant investigation against the fake server."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from conftest import ModelFixture

from decision_bench import cli, report, variants
from decision_bench.adapter_ordinary import OrdinaryAdapter, PromptStyle
from decision_bench.cases import CASES
from decision_bench.server import ServerSettings, running_server


def _settings(model: Path) -> ServerSettings:
    return ServerSettings(model=model, context=1024, batch=512, ubatch=256, cache_prompt=False)


def test_every_wording_is_tried_and_recorded(
    fake_command: list[str], ordinary_model: ModelFixture, tmp_path: Path
) -> None:
    with running_server(
        fake_command, _settings(ordinary_model.path), tmp_path / "log.txt", start_timeout=30
    ) as server:
        data = variants.run_variants(server)
    names = [row["style"]["name"] for row in data["styles"]]
    assert names == [s.name for s in variants.STYLES]
    assert names[0] == "default"
    for row in data["styles"]:
        assert row["asked"] == len(CASES)
        assert 0 < row["lowest_validity"] <= row["mean_validity"] <= 1
        assert set(row["per_case"]) == {c.id for c in CASES}
    text = variants.render_variants(data, "m")
    assert "An investigation, not a check" in text
    assert "| earlier+prefill |" in text


def test_a_style_reaches_the_prompt(
    fake_command: list[str], ordinary_model: ModelFixture, tmp_path: Path
) -> None:
    style = PromptStyle("x", instruction="Say one letter.", system="Be brief.", prefill="Answer:")
    with running_server(
        fake_command, _settings(ordinary_model.path), tmp_path / "log.txt", start_timeout=30
    ) as server:
        adapter = OrdinaryAdapter(server.client, server.n_vocab, style=style)
        prompt = adapter.render(CASES[0].state, CASES[0].question)
        plain = OrdinaryAdapter(server.client, server.n_vocab).render(
            CASES[0].state, CASES[0].question
        )
    assert prompt.endswith("Answer:")
    assert "Say one letter." in prompt
    assert "Say one letter." not in plain


def test_prompt_variants_refuses_a_native_model(
    native_model: ModelFixture, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    sheet = tmp_path / "sheet.toml"
    sheet.write_text(_toml(native_model.data), encoding="utf-8")
    code = cli.main(
        [
            "prompt-variants",
            "--server",
            "x",
            "--sheet",
            str(sheet),
            "--file",
            str(native_model.path),
        ]
    )
    assert code == 1
    assert "ordinary models" in capsys.readouterr().out


def test_comparisons_get_their_own_folder(tmp_path: Path) -> None:
    from test_report_compare_cli import run_json

    a = run_json()
    b = run_json(sha="b" * 64, quant="BF16")
    first, second = tmp_path / "a.json", tmp_path / "b.json"
    first.write_text(json.dumps(a), encoding="utf-8")
    second.write_text(json.dumps(b), encoding="utf-8")
    out = tmp_path / "reports"
    assert cli.main(["compare", "--mode", "quant", str(first), str(second), "--out", str(out)]) == 0
    assert list(out.glob("*.json")) == []  # nothing a check-result pattern could pick up
    made = list((out / "comparisons").glob("*-compare-quant-m-Q8_0.json"))
    assert len(made) == 1
    assert json.loads(made[0].read_text())["kind"] == "decision-bench compare"
    # an --out that already names the comparisons folder is not nested again
    target = out / "comparisons"
    assert (
        cli.main(["compare", "--mode", "quant", str(first), str(second), "--out", str(target)]) == 0
    )
    assert not (target / "comparisons").exists()
    assert list(target.glob("*-compare-quant-m-Q8_0.json"))  # same second: may replace the first
    assert report.WORD["pass"] == "PASS"


def _toml(data: dict[str, Any]) -> str:
    from test_report_compare_cli import _toml as to_toml

    return to_toml(data)
