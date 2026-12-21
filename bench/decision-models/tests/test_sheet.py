from __future__ import annotations

import copy
import hashlib
import io
import tarfile
import zipfile
from pathlib import Path
from typing import Any

import pytest
from conftest import PROJECT, ModelFixture, make_model

from decision_bench import gguf
from decision_bench.sheet import (
    Asset,
    ModelSheet,
    Runtime,
    SheetError,
    VerifyError,
    build_files_in_archive,
    build_fingerprint_of,
    folder_build_files,
    load_runtime,
    load_sheet,
    parse_runtime,
    parse_sheet,
    require_verified,
    verify_model_file,
)

SHEETS = sorted((PROJECT / "sheets").glob("*.toml"))


def test_every_shipped_sheet_is_valid() -> None:
    assert len(SHEETS) >= 4
    for path in SHEETS:
        sheet = load_sheet(path)
        assert sheet.name == path.stem
        assert sheet.download_url.startswith("https://huggingface.co/")
        assert f"/resolve/{sheet.commit}/" in sheet.download_url


def test_only_the_tiny_ci_models_are_test_only() -> None:
    """The laptop sheets must apply the known-answer and validity checks."""
    by_name = {p.stem: load_sheet(p) for p in SHEETS}
    test_only = {name for name, s in by_name.items() if s.test_only}
    assert test_only == {"tiny-d3-nano-Q4_0", "tinygemma3-Q8_0"}
    real = [s for s in by_name.values() if not s.test_only]
    assert {s.kind for s in real} == {"native", "ordinary"}
    assert {"BF16", "Q8_0"} <= {s.quantisation for s in real}


def test_licence_use_marks_the_candidates_decision_13_limits() -> None:
    by_name = {p.stem: load_sheet(p) for p in SHEETS}
    comparison = {n for n, s in by_name.items() if s.licence_use == "comparison"}
    assert comparison == {"bespoke-nimble-9b-v3-Q8_0", "d1-3b-Q8_0", "d1-3b-BF16"}
    for name, sheet in by_name.items():
        # a laptop sheet stays below the laptop's room for a model; BF16 only below 9 GB. The
        # one exception, asked for by the owner: Qwen4, above it by download size (two parts)
        if name == "qwen4-35b-a3b-UD-IQ3_XXS":
            assert sheet.total_size > 17_000_000_000 and len(sheet.extra_files) == 1
        else:
            assert sheet.total_size < 17_000_000_000
        if sheet.quantisation == "BF16":
            assert sheet.size < 9_000_000_000
        assert not sheet.server.context_measured
        assert sheet.server.flags == ()


def test_every_part_of_a_split_file_is_checked(tmp_path: Path, runtime: Runtime) -> None:
    model = make_model(
        tmp_path, "native-model-00001-of-00002", native=True, extra={"split.count": 2}
    )
    part = tmp_path / "native-model-00002-of-00002.gguf"

    def write_part(**split: int) -> ModelSheet:
        gguf.write_metadata(part, {"general.architecture": "qwen35", **split})
        return parse_sheet(
            dict(
                model.data,
                extra_files=[
                    {
                        "file": "folder/" + part.name,
                        "size": part.stat().st_size,
                        "sha256": hashlib.sha256(part.read_bytes()).hexdigest(),
                    }
                ],
            )
        )

    sheet = write_part(**{"split.no": 1, "split.count": 2})
    assert sheet.total_size == model.data["size"] + part.stat().st_size
    assert sheet.url_of(sheet.extra_files[0].file).endswith("/folder/" + part.name)
    verify_model_file(sheet, model.path, runtime)
    # the first part says it has two parts: a sheet that names only one is refused, so a
    # second part can never be loaded without its hash checked
    with pytest.raises(VerifyError) as err:
        verify_model_file(model.sheet, model.path, runtime)
    assert err.value.code == "parts_differ"
    # a further part that says it belongs elsewhere is refused, even with the sheet's hash
    with pytest.raises(VerifyError) as err:
        verify_model_file(write_part(**{"split.no": 1, "split.count": 3}), model.path, runtime)
    assert err.value.code == "parts_differ"
    part.write_bytes(b"another part")
    with pytest.raises(VerifyError) as err:
        verify_model_file(sheet, model.path, runtime)
    assert err.value.code == "size_differs"
    part.unlink()
    with pytest.raises(VerifyError) as err:
        verify_model_file(sheet, model.path, runtime)
    assert err.value.code == "file_missing"
    with pytest.raises(SheetError, match="extra_files"):
        parse_sheet(dict(model.data, extra_files=[{"file": "x.gguf"}]))
    # a further part named otherwise than the server derives from the first part's name
    other = dict(sheet_parts(sheet)[0], file="folder/other-00002-of-00002.gguf")
    with pytest.raises(SheetError, match=r"native-model-00002-of-00002\.gguf"):
        parse_sheet(dict(model.data, extra_files=[other]))
    # a first part not named as a part
    single = make_model(tmp_path, "plain", native=True)
    with pytest.raises(SheetError, match="parts must be named"):
        parse_sheet(dict(single.data, extra_files=sheet_parts(sheet)))


def test_a_use_beyond_the_checks_needs_verified_with_for_the_pinned_build(
    native_model: ModelFixture, runtime: Runtime
) -> None:
    with pytest.raises(VerifyError) as err:
        require_verified(native_model.sheet, runtime)  # empty, as a new sheet has it
    assert err.value.code == "not_verified"
    ok = dict(
        native_model.data, verified_with={"build": f"b13559-{runtime.commit[:8]}", "date": "d"}
    )
    require_verified(parse_sheet(ok), runtime)
    other = dict(ok, verified_with={"build": "b13000-1234567", "date": "d"})
    with pytest.raises(VerifyError):
        require_verified(parse_sheet(other), runtime)
    # the sheets that passed every check on the laptop say so for the pinned build
    verified = [s for s in map(load_sheet, SHEETS) if s.verified_build]
    assert len(verified) == 11
    for sheet in verified:
        require_verified(sheet, load_runtime(PROJECT / "runtime.toml"))


def test_tensor_names_are_read_without_the_weights(tmp_path: Path) -> None:
    path = tmp_path / "m.gguf"
    gguf.write_metadata(path, {"general.architecture": "qwen35"})
    assert gguf.read_tensor_names(path) == []
    path.write_bytes(b"nope")
    with pytest.raises(gguf.GGUFError):
        gguf.read_tensor_names(path)


def test_licence_use_must_be_a_known_word(native_model: ModelFixture) -> None:
    with pytest.raises(SheetError, match="licence_use"):
        parse_sheet(dict(native_model.data, licence_use="probably fine"))


def test_shipped_native_sheets_use_a_type_the_pinned_build_implements(runtime: Runtime) -> None:
    for path in SHEETS:
        sheet = load_sheet(path)
        if sheet.protocol is not None:
            assert sheet.protocol.decision_type in runtime.decision_types


def test_runtime_lists_the_three_archives(runtime: Runtime) -> None:
    names = {a.name for a in runtime.assets}
    assert any("ubuntu-x64" in n for n in names)
    assert any("win-vulkan-x64" in n for n in names)
    assert any("win-cpu-x64" in n for n in names)
    for asset in runtime.assets:
        assert runtime.asset_url(asset).endswith(f"/releases/download/{runtime.tag}/{asset.name}")


@pytest.mark.parametrize(
    ("change", "message"),
    [
        (lambda d: d.update(colour="blue"), "unknown field"),
        (lambda d: d.update(sha256="ABC"), "sha256"),
        (lambda d: d.update(commit="main"), "commit"),
        (lambda d: d.update(kind="hosted"), "kind"),
        (lambda d: d.update(size=0), "size"),
        (lambda d: d.update(file="../model.gguf"), "file"),
        (lambda d: d["server"].update(flags=["-m", "other.gguf"]), "not allowed"),
        (lambda d: d["server"].update(flags=["--model=other.gguf"]), "not allowed"),
        (lambda d: d["server"].update(flags=["--lora", "x.gguf"]), "not allowed"),
        (lambda d: d["server"].update(flags=["--flash-attn"]), "needs one of"),
        (lambda d: d["server"].update(flags=["-ctk", "../x"]), "needs one of"),
        (lambda d: d["server"].update(flags=["--reasoning", "on"]), "not allowed"),
        (lambda d: d["server"].update(flags=[1]), "list of words"),
        (lambda d: d["server"].update(ubatch=1024, batch=512), "ubatch"),
        (lambda d: d.pop("protocol"), "protocol"),
        (lambda d: d.pop("verified_with"), "verified_with"),
    ],
)
def test_malformed_sheets_are_refused(
    native_model: ModelFixture, change: Any, message: str
) -> None:
    data = copy.deepcopy(native_model.data)
    change(data)
    with pytest.raises(SheetError, match=message):
        parse_sheet(data)


def test_allowed_flags_pass(native_model: ModelFixture) -> None:
    data = copy.deepcopy(native_model.data)
    data["server"]["flags"] = ["--flash-attn", "off", "--no-mmap", "-ctk", "f16"]
    assert parse_sheet(data).server.flags == ("--flash-attn", "off", "--no-mmap", "-ctk", "f16")


def test_an_ordinary_sheet_has_no_protocol(ordinary_model: ModelFixture) -> None:
    data = copy.deepcopy(ordinary_model.data)
    data["protocol"] = {"decision_type": "x", "stored_version": "", "implemented_version": ""}
    with pytest.raises(SheetError, match="no \\[protocol\\]"):
        parse_sheet(data)


def test_runtime_refuses_unknown_fields() -> None:
    with pytest.raises(SheetError, match="unknown"):
        parse_runtime({"schema": 1, "extra": 1})


# --- verify_model_file ---


def test_a_matching_file_passes(native_model: ModelFixture, runtime: Runtime) -> None:
    result = verify_model_file(native_model.sheet, native_model.path, runtime)
    assert result.decision_type == "vllm-d3"
    assert result.architecture == "qwen35"


def test_a_file_of_another_size_is_refused(native_model: ModelFixture, runtime: Runtime) -> None:
    with native_model.path.open("ab") as handle:
        handle.write(b"x")
    with pytest.raises(VerifyError) as err:
        verify_model_file(native_model.sheet, native_model.path, runtime)
    assert err.value.code == "size_differs"


def test_a_file_with_another_hash_is_refused(native_model: ModelFixture, runtime: Runtime) -> None:
    data = bytearray(native_model.path.read_bytes())
    data[-1] ^= 0xFF
    native_model.path.write_bytes(bytes(data))
    with pytest.raises(VerifyError) as err:
        verify_model_file(native_model.sheet, native_model.path, runtime)
    assert err.value.code == "hash_differs"


def test_a_missing_file_is_refused(native_model: ModelFixture, runtime: Runtime) -> None:
    native_model.path.unlink()
    with pytest.raises(VerifyError) as err:
        verify_model_file(native_model.sheet, native_model.path, runtime)
    assert err.value.code == "file_missing"


def test_a_renamed_file_is_refused(
    native_model: ModelFixture, runtime: Runtime, tmp_path: Path
) -> None:
    other = tmp_path / "other.gguf"
    other.write_bytes(native_model.path.read_bytes())
    with pytest.raises(VerifyError) as err:
        verify_model_file(native_model.sheet, other, runtime)
    assert err.value.code == "name_differs"


def _with(fixture: ModelFixture, **protocol: str) -> ModelFixture:
    data = copy.deepcopy(fixture.data)
    data["protocol"].update(protocol)
    return ModelFixture(fixture.path, parse_sheet(data), data)


def test_another_decision_type_than_the_sheet_is_refused(
    native_model: ModelFixture, runtime: Runtime
) -> None:
    fixture = _with(native_model, decision_type="kev")
    with pytest.raises(VerifyError) as err:
        verify_model_file(fixture.sheet, fixture.path, runtime)
    assert err.value.code == "protocol_differs"


def test_a_decision_type_the_build_does_not_implement_is_refused(
    tmp_path: Path, runtime: Runtime
) -> None:
    fixture = make_model(
        tmp_path, "future", native=True, extra={"qwen35.decision.type": "example-future-type"}
    )
    fixture = _with(fixture, decision_type="example-future-type")
    with pytest.raises(VerifyError) as err:
        verify_model_file(fixture.sheet, fixture.path, runtime)
    assert err.value.code == "protocol_unsupported"


def test_a_stored_protocol_version_the_build_does_not_implement_is_refused(
    native_model: ModelFixture, runtime: Runtime
) -> None:
    """The known case of the design: a file stores version 3, the build implements 1."""
    fixture = _with(native_model, stored_version="3", implemented_version="1")
    with pytest.raises(VerifyError) as err:
        verify_model_file(fixture.sheet, fixture.path, runtime)
    assert err.value.code == "protocol_unsupported"


def test_a_version_key_in_the_file_must_match_the_sheet(tmp_path: Path, runtime: Runtime) -> None:
    fixture = make_model(
        tmp_path, "versioned", native=True, extra={"qwen35.decision.protocol_version": 3}
    )
    with pytest.raises(VerifyError) as err:
        verify_model_file(fixture.sheet, fixture.path, runtime)
    assert err.value.code == "protocol_differs"
    matching = _with(fixture, stored_version="3", implemented_version="3")
    assert verify_model_file(matching.sheet, matching.path, runtime).version_keys == {
        "qwen35.decision.protocol_version": "3"
    }


def test_a_native_file_under_an_ordinary_sheet_is_refused(tmp_path: Path, runtime: Runtime) -> None:
    native = make_model(tmp_path, "mixed", native=True)
    data = copy.deepcopy(native.data)
    data["kind"] = "ordinary"
    data.pop("protocol")
    with pytest.raises(VerifyError) as err:
        verify_model_file(parse_sheet(data), native.path, runtime)
    assert err.value.code == "kind_differs"


def test_an_ordinary_file_under_a_native_sheet_is_refused(tmp_path: Path, runtime: Runtime) -> None:
    ordinary = make_model(tmp_path, "plain", native=False)
    data = copy.deepcopy(ordinary.data)
    data["kind"] = "native"
    data["protocol"] = {"decision_type": "vllm-d3", "stored_version": "", "implemented_version": ""}
    with pytest.raises(VerifyError) as err:
        verify_model_file(parse_sheet(data), ordinary.path, runtime)
    assert err.value.code == "kind_differs"


def test_a_file_that_is_not_gguf_is_refused(tmp_path: Path, runtime: Runtime) -> None:
    path = tmp_path / "junk.gguf"
    path.write_bytes(b"not a model")
    gguf_fixture = make_model(tmp_path, "junk-ref", native=False)
    data = copy.deepcopy(gguf_fixture.data)
    data.update(
        file="junk.gguf",
        size=path.stat().st_size,
        sha256=hashlib.sha256(b"not a model").hexdigest(),
    )
    with pytest.raises(VerifyError) as err:
        verify_model_file(parse_sheet(data), path, runtime)
    assert err.value.code == "not_gguf"
    assert gguf.MAGIC == b"GGUF"


def test_the_build_is_fingerprinted_inside_an_archive_without_unpacking(
    tmp_path: Path,
) -> None:
    program = b"invented program bytes"
    library = b"invented backend library"
    h = {name: hashlib.sha256(data).hexdigest() for name, data in (("p", program), ("l", library))}

    def asset(name: str, server_file: str) -> Asset:
        return Asset("test", name, 1, "0" * 64, False, server_file, "")

    zipped = tmp_path / "x.zip"
    with zipfile.ZipFile(zipped, "w") as zf:
        zf.writestr("build/bin/llama-server.exe", program)
        zf.writestr("build/bin/ggml-vulkan.dll", library)
        zf.writestr("build/bin/llama-cli.exe", b"other program: not part of the server build")
        zf.writestr("build/other/ggml-cpu.dll", b"another folder")
    member, files = build_files_in_archive(zipped, asset("x.zip", "llama-server.exe"))
    assert member == "build/bin/llama-server.exe"
    assert files == {"llama-server.exe": h["p"], "ggml-vulkan.dll": h["l"]}

    # the same folder on disk gives the same fingerprint
    folder = tmp_path / "unpacked"
    folder.mkdir()
    (folder / "llama-server.exe").write_bytes(program)
    (folder / "ggml-vulkan.dll").write_bytes(library)
    (folder / "README.md").write_text("not part of the build", encoding="utf-8")
    on_disk = folder_build_files(folder / "llama-server.exe")
    assert build_fingerprint_of(on_disk) == build_fingerprint_of(files)
    # another backend library: another fingerprint, though the program is the same file
    (folder / "ggml-vulkan.dll").write_bytes(b"processor library")
    assert build_fingerprint_of(folder_build_files(folder / "llama-server.exe")) != (
        build_fingerprint_of(files)
    )

    tarred = tmp_path / "x.tar.gz"
    with tarfile.open(tarred, "w:gz") as tf:
        for name, data in (("llama-b1/llama-server", program), ("llama-b1/libggml.so", library)):
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
        link = tarfile.TarInfo("llama-b1/libggml.so.0")
        link.type = tarfile.SYMTYPE
        link.linkname = "libggml.so"
        tf.addfile(link)
    member, files = build_files_in_archive(tarred, asset("x.tar.gz", "llama-server"))
    assert member == "llama-b1/llama-server"
    assert files == {"llama-server": h["p"], "libggml.so": h["l"]}  # the link is skipped
    with pytest.raises(VerifyError) as err:
        build_files_in_archive(zipped, asset("x.zip", "llama-server"))
    assert err.value.code == "server_missing"
    assert not (tmp_path / "build").exists()  # nothing was unpacked


def test_every_pinned_archive_names_its_server_program() -> None:
    runtime = load_runtime(PROJECT / "runtime.toml")
    for item in runtime.assets:
        assert item.server_file in ("llama-server", "llama-server.exe")
        assert item.graphics == ("vulkan" in item.name)


def sheet_parts(sheet: ModelSheet) -> list[dict[str, Any]]:
    return [{"file": e.file, "size": e.size, "sha256": e.sha256} for e in sheet.extra_files]
