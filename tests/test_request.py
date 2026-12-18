import json

import pytest

from agent_airlock.request import Request, RequestError, parse_request

COMMIT = "0123456789abcdef0123456789abcdef01234567"


def make(commit: str = COMMIT, run: str = "run-1") -> bytes:
    return (json.dumps({"commit": commit, "run": run}, separators=(",", ":")) + "\n").encode()


def code_of(data: bytes) -> str:
    with pytest.raises(RequestError) as info:
        parse_request(data)
    return str(info.value)


def test_valid() -> None:
    assert parse_request(make()) == Request(commit=COMMIT, run="run-1")


def test_valid_exact_bytes() -> None:
    data = b'{"commit":"' + COMMIT.encode() + b'","run":"run-1"}\n'
    assert parse_request(data) == Request(commit=COMMIT, run="run-1")


@pytest.mark.parametrize(
    "data",
    [
        (f'{{"commit": "{COMMIT}", "run": "run-1"}}\n').encode(),
        (f'{{"commit":"{COMMIT}","run":"run-1"}}').encode(),
        (f'{{"commit":"{COMMIT}","run":"run-1"}}\n\n').encode(),
        (f'{{"commit":"{COMMIT}","run":"run-1"}}\r\n').encode(),
        (f' {{"commit":"{COMMIT}","run":"run-1"}}\n').encode(),
        (f'{{"run":"run-1","commit":"{COMMIT}"}}\n').encode(),
        (f'{{"commit":"{COMMIT}","run":"run\\u002d1"}}\n').encode(),
    ],
)
def test_not_canonical(data: bytes) -> None:
    assert code_of(data) == "not_canonical"


def test_empty() -> None:
    assert code_of(b"") == "empty"


def test_too_long() -> None:
    assert code_of(make(run="a") + b" " * 1024) == "too_long"


def test_exactly_max_size_is_not_too_long() -> None:
    data = make() + b" " * (1024 - len(make()))
    assert len(data) == 1024
    assert code_of(data) == "not_canonical"


def test_non_ascii() -> None:
    assert code_of('{"commit": "x", "run": "ä"}'.encode()) == "not_ascii"


def test_duplicate_keys() -> None:
    data = (f'{{"commit": "{COMMIT}", "run": "a", "run": "b"}}').encode()
    assert code_of(data) == "duplicate_key"


def test_upper_case_hex() -> None:
    assert code_of(make(commit=COMMIT.upper())) == "bad_commit"


@pytest.mark.parametrize("length", [39, 41])
def test_wrong_hex_length(length: int) -> None:
    assert code_of(make(commit="a" * length)) == "bad_commit"


def test_non_hex_commit() -> None:
    assert code_of(make(commit="g" * 40)) == "bad_commit"


def test_extra_key() -> None:
    data = json.dumps({"commit": COMMIT, "run": "a", "x": "y"}).encode()
    assert code_of(data) == "bad_keys"


def test_missing_key() -> None:
    assert code_of(json.dumps({"commit": COMMIT}).encode()) == "bad_keys"


@pytest.mark.parametrize(
    "value",
    ["1", "true", "null", "[]", '{"a": "b"}', '["a"]'],
)
def test_wrong_types(value: str) -> None:
    assert code_of((f'{{"commit": "{COMMIT}", "run": {value}}}').encode()) == "bad_type"
    assert code_of((f'{{"commit": {value}, "run": "a"}}').encode()) == "bad_type"


def test_trailing_newline_inside_values() -> None:
    assert code_of(make(commit=COMMIT + "\n")) == "bad_commit"
    assert code_of(make(run="abc\n")) == "bad_run"


@pytest.mark.parametrize("run", ["", "-a", "_a", "A", "a" * 41, "a b", "a/b", "a.b"])
def test_bad_run(run: str) -> None:
    assert code_of(make(run=run)) == "bad_run"


def test_run_max_length() -> None:
    assert parse_request(make(run="a" * 40)).run == "a" * 40


def test_json_array_and_scalars() -> None:
    assert code_of(b"[]") == "not_object"
    assert code_of(b'["a", "b"]') == "not_object"
    assert code_of(b'"x"') == "not_object"
    assert code_of(b"1") == "not_object"
    assert code_of(b"null") == "not_object"


def test_not_json() -> None:
    assert code_of(b"{") == "bad_json"
    assert code_of(b"   ") == "bad_json"
    assert code_of(b"{'commit': 'x'}") == "bad_json"


def test_deep_nesting_is_refused() -> None:
    assert code_of(b"[" * 1000) == "bad_json"


def test_error_never_echoes_input() -> None:
    secret = "zq7secretvalue"
    with pytest.raises(RequestError) as info:
        parse_request(make(run=secret + "!"))
    assert secret not in str(info.value)
