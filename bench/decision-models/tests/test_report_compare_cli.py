from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

import pytest
from conftest import PROJECT, ModelFixture, make_model

from decision_bench import cli, report
from decision_bench.compare import CompareError, compare_runs

CHIP = {
    "gpu_layers_asked": 99,
    "program_from_pinned_archive": "llama-b13559-bin-win-vulkan-x64.zip",
    "graphics_build": True,
    "shown": "graphics chip",
    "reason": "",
    "devices": [{"name": "Vulkan0", "description": "Invented Chip", "model_mib": 900}],
    "device_model_mib": 900,
    "host_model_mib": 100,
    "share_on_devices": 0.9,
}
PROCESSOR = {
    "gpu_layers_asked": 0,
    "program_from_pinned_archive": "llama-b13559-bin-win-vulkan-x64.zip",
    "graphics_build": True,
    "shown": "processor",
    "reason": "",
    "devices": [],
    "device_model_mib": 0,
    "host_model_mib": 1000,
    "share_on_devices": 0.0,
}


def test_a_chip_run_that_ran_on_the_processor_is_not_compared_as_a_chip_run() -> None:
    """The review's case: the chip build found no usable device and loaded on the processor."""
    asked_but_not_used = dict(PROCESSOR, gpu_layers_asked=99)
    a, b = run_json(backend=asked_but_not_used), run_json()
    assert a["answers"] == b["answers"]
    with pytest.raises(CompareError, match="not shown to have used a graphics chip"):
        compare_runs("backend", a, b)
    # an older report, without the servers' own placement, is refused too
    old = {
        k: CHIP[k] for k in ("gpu_layers_asked", "program_from_pinned_archive", "graphics_build")
    }
    with pytest.raises(CompareError):
        compare_runs("backend", run_json(backend=dict(old, shown="graphics chip asked")), b)
    # a partial offload is compared and said as such
    cmp = compare_runs("backend", run_json(backend=CHIP), b)
    assert "900 MiB" in cmp["meaning"] and "90% on the chip" in cmp["meaning"]
    assert "Invented Chip" in report.render_compare(cmp)


def test_a_quantisation_comparison_needs_one_model() -> None:
    a = run_json(name="kev-4b-Q8_0")
    b = run_json(name="kev-9b-BF16", quant="BF16", sha="b" * 64)
    with pytest.raises(CompareError, match="different models"):
        compare_runs("quant", a, b)


def run_json(
    sha: str = "a" * 64,
    quant: str = "Q8_0",
    backend: dict[str, Any] | None = None,
    answers: dict[str, dict[str, float]] | None = None,
    name: str = "",
) -> dict[str, Any]:
    return {
        "kind": "decision-bench check",
        "overall": "pass",
        "facts": {
            "sheet": {
                "name": name or f"m-{quant}",
                "repository": "example-org/m-GGUF",
                "commit": "0" * 40,
                "file": f"m-{quant}.gguf",
                "size": 1,
                "sha256": sha,
                "quantisation": quant,
                "licence": "Apache-2.0",
                "licence_source": "invented",
                "kind": "native",
                "test_only": False,
            },
            "build_reported": "b13559-6a72ead8",
            "backend": copy.deepcopy(backend or PROCESSOR),
            "pinned_build": {"tag": "b13559", "commit": "6" * 40},
            "machine": "Test x86_64",
            "started": "2026-12-21T00:00:00+00:00",
            "finished": "2026-12-21T00:01:00+00:00",
            "label": "",
        },
        "checks": [
            {
                "id": "file",
                "title": "File",
                "status": "pass",
                "what": "w",
                "meaning": "m",
                "measured": {},
            },
            {
                "id": "server",
                "title": "Server",
                "status": "pass",
                "what": "w",
                "meaning": "m",
                "measured": {},
            },
        ],
        "answers": answers or {"c1": {"yes": 0.9, "no": 0.1}, "c2": {"x": 0.4, "y": 0.6}},
        "validity": {},
    }


def test_quant_comparison_passes_within_tolerance() -> None:
    a = run_json()
    b = run_json(
        sha="b" * 64,
        quant="BF16",
        answers={"c1": {"yes": 0.91, "no": 0.09}, "c2": {"x": 0.39, "y": 0.61}},
    )
    cmp = compare_runs("quant", a, b)
    assert cmp["status"] == "pass"
    assert cmp["max_difference"] == pytest.approx(0.01)
    assert cmp["top_answer_changed"] == []


def test_a_changed_top_answer_is_at_least_look() -> None:
    a = run_json(backend=CHIP)
    b = run_json(
        backend=PROCESSOR,
        answers={"c1": {"yes": 0.9, "no": 0.1}, "c2": {"x": 0.52, "y": 0.48}},
    )
    cmp = compare_runs("backend", a, b)
    assert cmp["status"] == "fail"  # 0.12 is beyond the look tolerance
    assert cmp["top_answer_changed"] == ["c2"]
    a["answers"]["c2"] = {"x": 0.45, "y": 0.55}
    b["answers"]["c2"] = {"x": 0.505, "y": 0.495}
    assert compare_runs("backend", a, b)["status"] == "look"


@pytest.mark.parametrize(
    ("mode", "change", "message"),
    [
        ("quant", lambda a, b: None, "same file"),
        ("quant", lambda a, b: b["facts"]["sheet"].update(sha256="b" * 64), "BF16"),
        ("backend", lambda a, b: b["facts"]["sheet"].update(sha256="b" * 64), "different model"),
        ("backend", lambda a, b: b["facts"].update(build_reported="b1-1234567"), "builds"),
        ("backend", lambda a, b: b["answers"].pop("c2"), "different cases"),
        ("backend", lambda a, b: b["checks"][0].update(status="fail"), "did not pass"),
        ("backend", lambda a, b: b.update(kind="other"), "not the JSON"),
        # a run that failed any of its own checks does not count
        (
            "backend",
            lambda a, b: b["checks"].append(
                {"id": "known_answers", "status": "fail", "measured": {}}
            ),
            "failed its own checks",
        ),
        # the same run twice is not a comparison of two backends
        ("backend", lambda a, b: a["facts"].update(backend=PROCESSOR), "graphics chip"),
        ("backend", lambda a, b: b["facts"].update(backend=CHIP), "processor"),
        (
            "backend",
            lambda a, b: a["facts"].update(backend=dict(CHIP, shown="not shown")),
            "graphics chip",
        ),
        ("backend", lambda a, b: a["facts"].update(backend="99 layers"), "older version"),
        (
            "quant",
            lambda a, b: b["facts"]["sheet"].update(
                sha256="b" * 64, quantisation="BF16", name="m-BF16"
            ),
            "different backends",
        ),
    ],
)
def test_comparisons_that_make_no_sense_are_refused(mode: Any, change: Any, message: str) -> None:
    a, b = run_json(backend=CHIP), run_json()
    change(a, b)
    with pytest.raises(CompareError, match=message):
        compare_runs(mode, a, b)


def test_reports_say_what_was_tested_and_what_it_means(tmp_path: Path) -> None:
    data = run_json()
    data["checks"].append(
        {
            "id": "grammar",
            "title": "Open point",
            "status": "look",
            "what": "Compared",
            "meaning": "Small differences",
            "measured": {
                "max_difference_with_grammar": 1e-5,
                "per_case": {"c1": {"n_probs": 64}},
                "tolerance": {"pass_at_most": 1e-6},
            },
        }
    )
    data["overall"] = "look"
    text = report.render_check(data)
    assert "**Result: LOOK**" in text
    assert "What this run shows" in text and "What it does not show" in text
    assert "m-Q8_0.gguf" in text and "b13559-6a72ead8" in text
    assert "max difference with grammar: 1e-05" in text
    assert "pass at most 1e-06" in text
    assert "| c1 | 64 |" in text
    md, js = report.write(tmp_path, "r", text, data)
    assert json.loads(js.read_text())["overall"] == "look"
    assert md.read_text(encoding="utf-8") == text


def test_a_passed_real_model_gets_the_verified_with_lines() -> None:
    text = report.render_check(run_json())
    assert 'build = "b13559-6a72ead8"' in text
    tiny = run_json()
    tiny["facts"]["sheet"]["test_only"] = True
    text = report.render_check(tiny)
    assert "verified_with" not in text
    assert "random test model" in text


def test_a_look_in_a_run_or_a_moved_validity_makes_the_comparison_look() -> None:
    a, b = run_json(backend=CHIP), run_json()
    assert compare_runs("backend", a, b)["status"] == "pass"
    b["checks"].append({"id": "repeat_with_cache", "status": "look", "measured": {}})
    cmp = compare_runs("backend", a, b)
    assert cmp["status"] == "look"
    assert cmp["checks_to_look_at"] == ["the second run: repeat_with_cache"]
    # a LOOK inherited from a run is not presented as a difference between the runs
    assert cmp["difference_status"] == "pass"
    assert cmp["meaning"].startswith("The difference itself passes")
    assert "the difference alone: PASS" in report.render_compare(cmp)
    a, b = run_json(backend=CHIP), run_json()
    a["validity"] = {"c1": 0.95, "c2": 0.9}
    b["validity"] = {"c1": 0.95, "c2": 0.6}
    cmp = compare_runs("backend", a, b)
    assert cmp["status"] == "look"
    assert cmp["validity_moved"] == ["c2"]
    assert cmp["b"]["lowest_validity"] == 0.6


def test_runs_with_and_without_repacking_are_compared_with_a_warning() -> None:
    a, b = run_json(quant="Q8_0"), run_json(sha="b" * 64, quant="BF16")
    b["facts"]["weight_repacking"] = "off"
    cmp = compare_runs("quant", a, b)
    assert "Weight repacking was on in the first run and off in the second" in cmp["meaning"]
    assert "Weight repacking | off" in report.render_check(b)
    assert "Weight repacking | on" in report.render_check(a)


def test_compare_report_lists_changes() -> None:
    a = run_json()
    b = run_json(
        sha="b" * 64,
        quant="BF16",
        answers={"c1": {"yes": 0.9, "no": 0.1}, "c2": {"x": 0.55, "y": 0.45}},
    )
    text = report.render_compare(compare_runs("quant", a, b))
    assert "Quantised file against unquantised" in text
    assert "Top answer changed in 1 case(s): c2." in text


# --- command line ---


def test_fetch_never_downloads(capsys: pytest.CaptureFixture[str]) -> None:
    sheet = PROJECT / "sheets" / "vllm-d3-edge-Q8_0.toml"
    assert cli.main(["fetch", "--sheet", str(sheet)]) == 2
    assert cli.main(["fetch", "--dry-run", "--sheet", str(sheet)]) == 0
    out = capsys.readouterr().out
    assert "https://huggingface.co/ggml-org/vllm-d3-edge-GGUF/resolve/" in out
    assert "806232480" in out
    assert cli.main(["fetch", "--dry-run", "--runtime-assets"]) == 0
    out = capsys.readouterr().out
    assert "/releases/download/b13559/llama-b13559-bin-win-vulkan-x64.zip" in out


def test_no_code_path_downloads() -> None:
    """The package never opens a network connection to anything but its own child server."""
    source = "\n".join(
        p.read_text(encoding="utf-8") for p in (PROJECT / "src" / "decision_bench").glob("*.py")
    )
    for word in ("urllib", "urlopen", "import requests", "HTTPSConnection", "huggingface_hub"):
        assert word not in source


def test_verify_file_command(
    native_model: ModelFixture, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    sheet = tmp_path / "sheet.toml"
    sheet.write_text(_toml(native_model.data), encoding="utf-8")
    assert cli.main(["verify-file", "--sheet", str(sheet), "--file", str(native_model.path)]) == 0
    assert "OK:" in capsys.readouterr().out
    native_model.path.write_bytes(b"GGUF")
    assert cli.main(["verify-file", "--sheet", str(sheet), "--file", str(native_model.path)]) == 1
    assert "REFUSED (size_differs)" in capsys.readouterr().out


def test_verify_header_reads_only_the_start_of_a_file(
    native_model: ModelFixture, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """CI reads the first part of a large file: the metadata is checked, size and hash are not."""
    data = dict(native_model.data, size=native_model.data["size"] + 10_000_000)
    sheet = tmp_path / "sheet.toml"
    sheet.write_text(_toml(data), encoding="utf-8")
    args = ["verify-header", "--sheet", str(sheet), "--file", str(native_model.path)]
    assert cli.main(args) == 0
    out = capsys.readouterr().out
    assert "qwen35.decision.type = vllm-d3" in out
    assert "size and hash are not checked" in out
    other = dict(data, protocol=dict(data["protocol"], decision_type="kev"))
    sheet.write_text(_toml(other), encoding="utf-8")
    assert cli.main(args) == 1
    assert "REFUSED (protocol_differs)" in capsys.readouterr().out
    native_model.path.write_bytes(b"not a model")
    assert cli.main(args) == 1
    assert "REFUSED (not_gguf)" in capsys.readouterr().out


def test_licence_use_is_shown_where_it_limits_the_model() -> None:
    for use, words in (("comparison", "Comparison only"), ("unread", "Licence text not read")):
        run = run_json()
        run["facts"]["sheet"]["licence_use"] = use
        text = report.render_check(run)
        assert words in text
        assert f"use: {use}" in text
    assert "Comparison only" not in report.render_check(run_json())


def test_verify_runtime_command(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    archive = tmp_path / "llama-b13559-bin-ubuntu-x64.tar.gz"
    archive.write_bytes(b"not the archive")
    assert cli.main(["verify-runtime", "--archive", str(archive)]) == 1
    assert "size_differs" in capsys.readouterr().out
    other = tmp_path / "something.zip"
    other.write_bytes(b"x")
    assert cli.main(["verify-runtime", "--archive", str(other)]) == 1


def test_check_and_compare_commands(
    fake_command: list[str],
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    model = make_model(tmp_path, "cli-model", native=True, test_only=True)
    sheet = tmp_path / "sheet.toml"
    sheet.write_text(_toml(model.data), encoding="utf-8")
    # the CLI takes one program path; wrap the fake in a launcher the platform can start
    monkeypatch.setattr(cli, "Settings", _settings_with(fake_command))
    out = tmp_path / "reports"
    code = cli.main(
        [
            "check",
            "--server",
            "unused",
            "--sheet",
            str(sheet),
            "--file",
            str(model.path),
            "--out",
            str(out),
            "--label",
            "cpu",
            "--tcp",
            "--allow-unpinned-program",
        ]
    )
    # the fake program is none of the pinned llama.cpp builds: started only when asked for,
    # and then LOOK, not PASS
    assert code == 3, capsys.readouterr().out
    jsons = sorted(out.glob("*-cpu.json"))
    assert len(jsons) == 1
    server = next(c for c in json.loads(jsons[0].read_text())["checks"] if c["id"] == "server")
    assert server["status"] == "look"
    assert "match none of the pinned archives" in server["meaning"]
    assert jsons[0].with_suffix(".md").exists()
    capsys.readouterr()
    # refused: the server is not a pinned build (and the same run twice shows no backend change)
    assert (
        cli.main(["compare", "--mode", "backend", str(jsons[0]), str(jsons[0]), "--out", str(out)])
        == 1
    )
    assert "REFUSED" in capsys.readouterr().out  # its server check is only LOOK
    assert not any("compare-backend" in p.name for p in out.glob("*.md"))
    bad = tmp_path / "bad.json"
    bad.write_text("{}", encoding="utf-8")
    assert cli.main(["compare", "--mode", "quant", str(bad), str(bad)]) == 1


def _settings_with(command: list[str]) -> Any:
    from decision_bench.checks import Settings

    def make(**kw: Any) -> Settings:
        kw["command"] = command
        return Settings(**kw)

    return make


def _toml(data: dict[str, Any]) -> str:
    def value(v: Any) -> str:
        if isinstance(v, bool):
            return "true" if v else "false"
        if isinstance(v, int):
            return str(v)
        if isinstance(v, list):
            return "[" + ", ".join(value(x) for x in v) + "]"
        return json.dumps(v)

    data = copy.deepcopy(data)
    lines = [f"{k} = {value(v)}" for k, v in data.items() if not isinstance(v, dict)]
    for section, table in data.items():
        if isinstance(table, dict):
            lines.append(f"[{section}]")
            lines += [f"{k} = {value(v)}" for k, v in table.items()]
    return "\n".join(lines) + "\n"
