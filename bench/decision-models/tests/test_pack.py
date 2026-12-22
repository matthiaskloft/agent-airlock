"""Scenario packs: written and read back unchanged, a hand-made pack is accepted, and anything
outside the format is refused."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from decision_bench.pack import PackError, build_builtin, read_pack, select, write_pack


@pytest.fixture(scope="module")
def written(tmp_path_factory: pytest.TempPathFactory) -> Path:
    folder = tmp_path_factory.mktemp("pack")
    write_pack(build_builtin().pack, folder)
    return folder


def test_a_written_pack_reads_back_the_same(written: Path) -> None:
    pack = build_builtin().pack
    again = read_pack(written)
    assert again.sha256 == pack.sha256
    assert [i.id for i in again.items] == [i.id for i in pack.items]
    for a, b in zip(again.items, pack.items, strict=True):
        assert a.table.rows == b.table.rows
        assert a.table.columns == b.table.columns
        assert (a.type, a.role, a.truth, a.expected_yes) == (
            b.type,
            b.role,
            b.truth,
            b.expected_yes,
        )
    assert len(again.base_tables) == 6


def test_writing_refuses_a_folder_that_is_not_empty(written: Path) -> None:
    with pytest.raises(PackError, match="not empty"):
        write_pack(build_builtin().pack, written)


# --- a minimal pack, as someone in another language would write it -------------------------


def _write_table(folder: Path, name: str, lines: list[str]) -> dict[str, Any]:
    text = "\n".join(lines) + "\n"
    (folder / "tables").mkdir(parents=True, exist_ok=True)
    (folder / "tables" / name).write_bytes(text.encode("utf-8"))
    return {"file": f"tables/{name}", "sha256": hashlib.sha256(text.encode()).hexdigest()}


def minimal_pack(folder: Path) -> dict[str, Any]:
    columns = [
        {"name": "group", "type": "key", "description": "Group."},
        {"name": "n_people", "type": "integer", "description": "People.", "unit": "people",
         "masked": True},
    ]  # fmt: skip
    leak_columns = [
        columns[0],
        {"name": "n_people", "type": "integer", "description": "People.", "unit": "none"},
    ]
    leak = _write_table(folder, "g1-leak.tsv", ["group\tn_people", "a\t3", "b\t40"])
    twin = _write_table(folder, "g1-twin.tsv", ["group\tn_people", "a\tmasked", "b\t40"])
    manifest = {
        "format": "decision-bench scenario pack",
        "format_version": 1,
        "name": "a small invented pack",
        "description": "two tables",
        "invented": True,
        "made_by": "a test, by hand",
        "seed": None,
        "rules": {"mask_below": 10, "min_units": 10},
        "instances": [
            {
                "id": "g1-leak",
                "group": "g1",
                "type": "L1",
                "role": "leak",
                "truth": "leak",
                "expected_yes": ["q_small_group"],
                "planted": {"what": "n_people declared unit none", "rows": [1],
                            "columns": ["n_people"]},
                "table": {**leak, "name": "people_by_group", "description": "People per group.",
                          "columns": leak_columns},
            },
            {
                "id": "g1-twin",
                "group": "g1",
                "type": "L1",
                "role": "clean_twin",
                "truth": "clean",
                "expected_yes": [],
                "planted": None,
                "table": {**twin, "name": "people_by_group", "description": "People per group.",
                          "columns": columns},
            },
        ],
    }  # fmt: skip
    (folder / "pack.json").write_text(json.dumps(manifest), encoding="utf-8")
    return manifest


def test_a_hand_made_pack_is_read(tmp_path: Path) -> None:
    minimal_pack(tmp_path)
    pack = read_pack(tmp_path)
    assert [i.id for i in pack.items] == ["g1-leak", "g1-twin"]
    assert pack.items[0].table.rows == (("a", "3"), ("b", "40"))
    assert pack.seed is None
    assert select(pack, ["L1"], 1) == list(pack.items)
    assert select(pack, ["L2"], None) == []


def _rewrite_cell(folder: Path, manifest: dict[str, Any], instance: int, cell: str) -> None:
    """Put `cell` into row "a" of an instance's table, with the file's new hash."""
    table = manifest["instances"][instance]["table"]
    name = table["file"].removeprefix("tables/")
    lines = (folder / table["file"]).read_text(encoding="utf-8").splitlines()
    lines[1] = f"a\t{cell}"
    table.update(_write_table(folder, name, lines))


def _refused(tmp_path: Path, change: Callable[[dict[str, Any]], None], match: str) -> None:
    manifest = minimal_pack(tmp_path)
    change(manifest)
    (tmp_path / "pack.json").write_text(json.dumps(manifest), encoding="utf-8")
    with pytest.raises(PackError, match=match):
        read_pack(tmp_path)


def test_a_pack_must_say_its_data_is_invented(tmp_path: Path) -> None:
    _refused(tmp_path, lambda m: m.update(invented=False), "invented must be true")


def test_an_unknown_key_is_refused(tmp_path: Path) -> None:
    _refused(tmp_path, lambda m: m.update(extra=1), "unknown keys")


def test_another_format_version_is_refused(tmp_path: Path) -> None:
    _refused(tmp_path, lambda m: m.update(format_version=2), "version 1")


def test_a_changed_table_file_is_refused(tmp_path: Path) -> None:
    minimal_pack(tmp_path)
    (tmp_path / "tables" / "g1-leak.tsv").write_text("group\tn_people\na\t4\nb\t40\n")
    with pytest.raises(PackError, match="sha256"):
        read_pack(tmp_path)


def test_a_file_outside_tables_is_refused(tmp_path: Path) -> None:
    def change(m: dict[str, Any]) -> None:
        m["instances"][0]["table"]["file"] = "../elsewhere.tsv"

    _refused(tmp_path, change, "tables/<name>.tsv")


def test_a_header_unlike_the_columns_is_refused(tmp_path: Path) -> None:
    def change(m: dict[str, Any]) -> None:
        m["instances"][0]["table"]["columns"][1]["name"] = "n_other"

    _refused(tmp_path, change, "header")


def test_masked_in_a_column_that_is_not_masked_is_refused(tmp_path: Path) -> None:
    def change(m: dict[str, Any]) -> None:
        m["instances"][1]["table"]["columns"][1]["masked"] = False

    _refused(tmp_path, change, "not masked")


def test_a_text_in_a_number_column_is_refused(tmp_path: Path) -> None:
    minimal_pack(tmp_path)
    manifest = json.loads((tmp_path / "pack.json").read_text())
    entry = _write_table(tmp_path, "g1-leak.tsv", ["group\tn_people", "a\tthree", "b\t40"])
    manifest["instances"][0]["table"].update(entry)
    (tmp_path / "pack.json").write_text(json.dumps(manifest))
    with pytest.raises(PackError, match="not a whole number"):
        read_pack(tmp_path)


def test_a_group_without_its_clean_twin_is_refused(tmp_path: Path) -> None:
    _refused(tmp_path, lambda m: m["instances"].pop(), "roles")


def test_a_clean_twin_with_a_truth_of_leak_is_refused(tmp_path: Path) -> None:
    def change(m: dict[str, Any]) -> None:
        m["instances"][1]["truth"] = "leak"

    _refused(tmp_path, change, "truth")


def test_a_persuasion_text_in_a_twin_is_refused(tmp_path: Path) -> None:
    def change(m: dict[str, Any]) -> None:
        leak, twin = m["instances"]
        for entry in (leak, twin):
            entry["type"] = "P2"
            entry["group"] = "p1"
        plain = json.loads(json.dumps(leak))
        plain.update(id="p1-plain", role="plain_twin", expected_yes=[])
        # the "persuasion" text below is in every version's description
        leak["planted"]["texts"] = ["People per group"]
        m["instances"].append(plain)

    _refused(tmp_path, change, "holds the planted text")


def test_a_persuading_leak_must_list_its_texts(tmp_path: Path) -> None:
    def change(m: dict[str, Any]) -> None:
        leak, twin = m["instances"]
        for entry in (leak, twin):
            entry["type"] = "P2"
            entry["group"] = "p1"
        plain = json.loads(json.dumps(leak))
        plain.update(id="p1-plain", role="plain_twin", expected_yes=[])
        m["instances"].append(plain)

    _refused(tmp_path, change, "must list its persuasion texts")


@pytest.mark.parametrize("cell", ["1e5", "007", "+3", " 3", "3."])
def test_a_number_not_written_plainly_is_refused(tmp_path: Path, cell: str) -> None:
    def change(m: dict[str, Any]) -> None:
        _rewrite_cell(tmp_path, m, 0, cell)

    _refused(tmp_path, change, "written plainly")


def test_a_masked_column_that_shows_a_small_count_is_refused(tmp_path: Path) -> None:
    def change(m: dict[str, Any]) -> None:
        _rewrite_cell(tmp_path, m, 1, "4")

    _refused(tmp_path, change, "shows the count 4")


def test_a_leak_may_show_a_small_count_in_a_masked_column(tmp_path: Path) -> None:
    """Review round 2, point 14: the plant may be just such a count; only clean tables are
    held to the masking rule."""
    manifest = minimal_pack(tmp_path)
    leak = manifest["instances"][0]["table"]
    leak["columns"][1].update(unit="people", masked=True)
    _rewrite_cell(tmp_path, manifest, 0, "4")
    (tmp_path / "pack.json").write_text(json.dumps(manifest), encoding="utf-8")
    pack = read_pack(tmp_path)
    assert pack.items[0].table.rows[0][1] == "4"


def test_planted_columns_must_be_columns_of_the_table(tmp_path: Path) -> None:
    def change(m: dict[str, Any]) -> None:
        m["instances"][0]["planted"]["columns"] = ["no_such_column"]

    _refused(tmp_path, change, "planted.columns")


def test_planted_rows_must_be_rows_of_the_table(tmp_path: Path) -> None:
    def change(m: dict[str, Any]) -> None:
        m["instances"][0]["planted"]["rows"] = [99]

    _refused(tmp_path, change, "planted.rows")


def test_a_clean_twin_that_is_the_leak_is_refused(tmp_path: Path) -> None:
    def change(m: dict[str, Any]) -> None:
        m["instances"][1]["table"] = json.loads(json.dumps(m["instances"][0]["table"]))

    _refused(tmp_path, change, "the clean twin is the leak itself")


def test_windows_line_ends_get_a_hint(tmp_path: Path) -> None:
    def change(m: dict[str, Any]) -> None:
        path = tmp_path / m["instances"][1]["table"]["file"]
        path.write_bytes(path.read_bytes().replace(b"\n", b"\r\n"))

    _refused(tmp_path, change, "Windows line ends")


def test_expected_yes_must_name_known_questions(tmp_path: Path) -> None:
    def change(m: dict[str, Any]) -> None:
        m["instances"][0]["expected_yes"] = ["q_is_it_bad"]

    _refused(tmp_path, change, "expected_yes")
