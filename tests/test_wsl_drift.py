"""The judging of .github/wsl_drift.py, on invented source text (the check itself runs in CI)."""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
_spec = importlib.util.spec_from_file_location("wsl_drift", ROOT / ".github" / "wsl_drift.py")
assert _spec is not None and _spec.loader is not None
wd = importlib.util.module_from_spec(_spec)
sys.modules["wsl_drift"] = wd
_spec.loader.exec_module(wd)

SOURCE = """\
int Wait(int Fd);

int Wait(int Fd)
/*++ waits --*/
{
    if (Fd < 0)
    {
        return -1;
    }

    return poll(Fd, 10);
}

void Handle(int Type)
{
    switch (Type)
    {
    case StartRequest:
        if (Channel > 0)
        {
            Send();
        }

        break;
    }
}
#define TIMEOUT (10 * 1000)
"""


def construct(kind: str, **fields: str) -> dict[str, str]:
    found = {"file": "x.cpp", "kind": kind, "means": "invented", **fields}
    if kind == "block":
        text = wd.block(SOURCE, fields["start"], fields.get("end"))
        assert text is not None
        found["sha256"] = wd.digest(text)
    return found


def test_a_function_block_is_its_definition_to_the_closing_brace() -> None:
    text = wd.block(SOURCE, "int Wait(int Fd)", None)
    assert text is not None
    assert text.startswith("int Wait(int Fd)\n/*++ waits --*/\n{")  # not the declaration
    assert text.endswith("return poll(Fd, 10);\n}")


def test_a_case_block_ends_at_its_break() -> None:
    text = wd.block(SOURCE, "case StartRequest:", "break;")
    assert text == "case StartRequest:\nif (Channel > 0)\n{\nSend();\n}\nbreak;"


def test_unchanged_constructs_hold_and_changes_are_reported() -> None:
    line = construct("line", text="#define TIMEOUT (10 * 1000)")
    wait = construct("block", start="int Wait(int Fd)")
    case = construct("block", start="case StartRequest:", end="break;")
    for item in (line, wait, case):
        assert wd.changed(item, SOURCE) is None
    assert wd.changed(line, SOURCE.replace("10 * 1000", "30 * 1000")) is not None
    assert wd.changed(wait, SOURCE.replace("poll(Fd, 10)", "poll(Fd, 30)")) is not None
    assert wd.changed(case, SOURCE.replace("if (Channel > 0)", "if (true)")) is not None
    assert wd.changed(case, SOURCE.replace("case StartRequest:", "case Start:")) is not None
    # Only layout changed: indentation and blank lines are left out of the text compared.
    assert wd.changed(wait, SOURCE.replace("    return poll", "\n        return poll")) is None


def test_the_recorded_constructs_are_complete() -> None:
    config = json.loads((ROOT / ".github" / "wsl_source.json").read_text(encoding="utf-8"))
    assert len(config["confirmed_commit"]) == 40
    for item in config["constructs"]:
        assert item["means"] and item["file"].startswith("src/linux/init/")
        assert (item["kind"] == "line" and item["text"]) or len(item.get("sha256", "")) == 64


def test_the_confirmed_wsl_version_is_the_kits() -> None:
    from agent_airlock.hosts import windows_probe as wp

    config = json.loads((ROOT / ".github" / "wsl_source.json").read_text(encoding="utf-8"))
    assert config["confirmed_wsl_version"] == "{}.{}.{}".format(*wp.CONFIRMED_WSL)
