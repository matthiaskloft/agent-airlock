import pytest

from agent_airlock import rules

HOSTILE = [
    "",
    " ",
    "\n",
    "\x00",
    "\ufeff",
    "\u0661\u0660",
    "1\n",
    " 1",
    "1 ",
    "+1",
    "1_0",
    "x" * 10000,
]


@pytest.mark.parametrize("value", ["0", "10", "990", "123456780", "masked"])
def test_n_allowed(value: str) -> None:
    assert rules.n_allowed(value, 10, 10)


@pytest.mark.parametrize(
    "value",
    [
        "01",
        "00",
        "+10",
        "-10",
        "1_0",
        "\u0661\u0660",
        "1e5",
        "10\n",
        " 10",
        "10 ",
        "1234567890",
        "15",
        "10.0",
        "",
        "NA",
        "nan",
        "inf",
    ],
)
def test_n_refused(value: str) -> None:
    assert not rules.n_allowed(value, 10, 10)


@pytest.mark.parametrize("base", [0, -1, True])
def test_bad_base_refused(base: int) -> None:
    assert not rules.n_allowed("10", 10, base)


@pytest.mark.parametrize(
    "value", ["NA", "1.234e-02", "-9.870e+01", "0.000e+00", "1.000e+00", "9.999e+99", "1.234e-99"]
)
def test_estimate_allowed(value: str) -> None:
    assert rules.estimate_allowed(value, 4)


@pytest.mark.parametrize(
    "value",
    [
        "-0.000e+00",
        "1.2340e-02",
        "1.234E-02",
        "1.234e-2",
        "1.234e-00",
        "1.234e+00\n",
        "nan",
        "inf",
        "NA ",
        "na",
        "1.23e-02",
        "0.123e+00",
        "12.34e+00",
        "0.000e-00",
        "0.001e+00",
        "1.234e+100",
        "+1.234e+00",
        "1.234",
        "\u0661.234e+00",
        " 1.234e+00",
        "0.000e+01",
        "",
    ],
)
def test_estimate_refused(value: str) -> None:
    assert not rules.estimate_allowed(value, 4)


def test_estimate_other_digits() -> None:
    assert rules.estimate_allowed("1e+00", 1)
    assert rules.estimate_allowed("0e+00", 1)
    assert not rules.estimate_allowed("1.e+00", 1)
    assert not rules.estimate_allowed("1.0e+00", 1)
    assert not rules.estimate_allowed("-0e+00", 1)
    assert rules.estimate_allowed("1.2e+03", 2)
    assert not rules.estimate_allowed("1.23e+03", 2)
    assert rules.estimate_allowed("1.2345678e-05", 8)
    assert not rules.estimate_allowed("1.234567e-05", 8)
    for digits in (0, 9, -1, True):
        assert not rules.estimate_allowed("1e+00", digits)


@pytest.mark.parametrize("value", ["row_a", "a", "Group 1: x-y.z", "x" * 64, "a b c"])
def test_label_allowed(value: str) -> None:
    assert rules.label_allowed(value)


@pytest.mark.parametrize(
    "value", ["", " a", "a ", "_a", "a\tb", "a\n", "x" * 65, "a/b", "ä", "a  b", "a   b"]
)
def test_label_refused(value: str) -> None:
    assert not rules.label_allowed(value)


def test_estimate_to_plain() -> None:
    assert rules.estimate_to_plain("1.234e-02") == "0.01234"
    assert rules.estimate_to_plain("-9.870e+01") == "-98.70"
    assert rules.estimate_to_plain("0.000e+00") == "0.000"
    assert rules.estimate_to_plain("NA") == "NA"
    assert rules.estimate_to_plain("nan") == ""
    assert rules.estimate_to_plain("1e+99").isdigit()


@pytest.mark.parametrize("value", HOSTILE)
def test_never_raise(value: str) -> None:
    for digits in range(-1, 10):
        rules.estimate_allowed(value, digits)
    rules.n_allowed(value, 10, 10)
    rules.label_allowed(value)
    rules.estimate_to_plain(value)
    rules.count_allowed(value, 10, 1)
    rules.count_allowed(value, 10, 5)


@pytest.mark.parametrize("value", ["masked", "0", "10", "11", "250", "999999999"])
def test_count_allowed(value: str) -> None:
    assert rules.count_allowed(value, 10, 1) is True


@pytest.mark.parametrize(
    "value",
    ["1", "5", "9", "", "Masked", "MASKED", "masked ", " masked", "masked\n", "<10", "00",
     "010", "+10", "-1", "10.0", "1e1", "1_0", "\u0661\u0660", "1000000000", "NA"],
)  # fmt: skip
def test_count_refused(value: str) -> None:
    assert rules.count_allowed(value, 10, 1) is False


def test_count_threshold_follows_the_setting() -> None:
    assert rules.count_allowed("5", 5, 1) is True
    assert rules.count_allowed("4", 5, 1) is False
    assert rules.count_allowed("19", 20, 1) is False
    assert rules.count_allowed("10", 0, 1) is False
    assert rules.count_allowed("10", True, 1) is False  # type: ignore[arg-type]  # bool is refused


def test_count_base() -> None:
    assert rules.count_allowed("10", 10, 5) is True
    assert rules.count_allowed("15", 10, 5) is True
    assert rules.count_allowed("12", 10, 5) is False
    assert rules.count_allowed("5", 10, 5) is False
    assert rules.count_allowed("0", 10, 5) is True
    assert rules.count_allowed("masked", 10, 5) is True
    assert rules.count_allowed("15", 10, 0) is False
    assert rules.count_allowed("15", 10, -5) is False
    assert rules.count_allowed("15", 10, True) is False  # type: ignore[arg-type]  # bool is refused


@pytest.mark.parametrize("value", ["1", "2", "5", "9"])
def test_small_n_has_no_number_spelling(value: str) -> None:
    # Base 1 would make every whole number a multiple: only the mask keeps these out.
    assert not rules.n_allowed(value, 10, 1)
    assert rules.n_allowed("10", 10, 1)
    assert rules.n_allowed("0", 10, 1)
