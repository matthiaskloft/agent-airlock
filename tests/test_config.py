from pathlib import Path

import pytest

from agent_airlock import binding
from agent_airlock.config import (
    ConfigError,
    ExportRules,
    WindowsHost,
    load_config,
    parse_config,
    settings_hash,
    settings_text,
)

BASE = """
[project]
name = "example"

[export]
max_lines = 2000
estimate_digits = 4
n_base = 10
count_base = 1
count_mask_below = 10

[limits]
runs_per_day = 0

[run]
entry = ["tool", "render", "main.qmd"]
steps = ["read", "prepare", "export"]
memory = "8g"
pids = 512
cpus = "2"
time_limit = 3600
output_size = "64m"
output_entries = 10000
log_size = "1m"
"""

FULL = (
    BASE.replace("runs_per_day = 0", "runs_per_day = 3")
    + """
[image]
digests = ["sha256:"""
    + "a" * 64
    + """"]

[hosts.windows]
agent_distribution = "dist-a"
runner_distribution = "dist-b"
agent_user = "user_a"
runner_user = "user_b"
"""
)


def test_minimal_defaults() -> None:
    config = parse_config(BASE)
    assert config.name == "example"
    assert config.export == ExportRules(
        max_lines=2000, estimate_digits=4, n_base=10, count_base=1, count_mask_below=10
    )
    assert config.runs_per_day == 0
    assert config.image_digests == ()
    assert config.windows == WindowsHost()
    assert config.run.entry == ("tool", "render", "main.qmd")


def test_full() -> None:
    config = parse_config(FULL)
    assert config.runs_per_day == 3
    assert config.image_digests == ("sha256:" + "a" * 64,)
    assert config.windows.agent_user == "user_a"


def test_load(tmp_path: Path) -> None:
    path = tmp_path / "airlock.toml"
    path.write_bytes(BASE.encode())
    assert load_config(path).name == "example"
    with pytest.raises(ConfigError):
        load_config(tmp_path / "missing.toml")
    path.write_bytes(b"\xff\xfe")
    with pytest.raises(ConfigError):
        load_config(path)


@pytest.mark.parametrize(
    ("old", "new"),
    [
        ('name = "example"', 'name = "Example"'),
        ('name = "example"', 'name = "-x"'),
        ('name = "example"', 'name = "' + "a" * 41 + '"'),
        ('name = "example"', "name = 1"),
        ('name = "example"', 'name = "example"\nextra = 1'),
        ("max_lines = 2000", "max_lines = 0"),
        ("max_lines = 2000", "max_lines = 100001"),
        ("count_mask_below = 10", "count_mask_below = 2\ncount_base = 4"),
        ("max_lines = 2000", "max_lines = true"),
        ("max_lines = 2000", "max_lines = 2000.0"),
        ("max_lines = 2000", 'max_lines = "2000"'),
        ("max_lines = 2000\n", ""),
        ("estimate_digits = 4", "estimate_digits = 0"),
        ("estimate_digits = 4", "estimate_digits = 9"),
        ("count_mask_below = 10", "count_mask_below = 1"),
        ("n_base = 10", "n_base = 3"),
        ("n_base = 10", "n_base = 20"),
        ("n_base = 10", "n_base = 1000001"),
        ("count_base = 1", "count_base = 0"),
        ("count_base = 1", "count_base = 1000001"),
        ("count_base = 1", "count_base = 3"),
        ("count_base = 1\n", ""),
        ("count_base = 1", "count_base = 1\nseconds_base = 60"),
        ("estimate_digits = 4", "estimate_digits = -1"),
        ("count_mask_below = 10", "count_mask_below = 1000001"),
        ("n_base = 10", "n_base = 0"),
        ("count_base = 1", "count_base = false"),
        ("count_mask_below = 10", "count_mask_below = 0"),
        ('entry = ["tool", "render", "main.qmd"]', "entry = []"),
        ('entry = ["tool", "render", "main.qmd"]', 'entry = ["tool", ""]'),
        ('entry = ["tool", "render", "main.qmd"]', 'entry = ["tool", 1]'),
        ('entry = ["tool", "render", "main.qmd"]', 'entry = "tool"'),
        ('steps = ["read", "prepare", "export"]', 'steps = ["read", "read"]'),
        ('steps = ["read", "prepare", "export"]', "steps = []"),
        ('memory = "8g"', 'memory = "8"'),
        ('memory = "8g"', 'memory = "8G"'),
        ('memory = "8g"', 'memory = "08g"'),
        ('memory = "8g"', 'memory = "8g "'),
        ("pids = 512", "pids = 15"),
        ("pids = 512", "pids = 4097"),
        ('memory = "8g"', 'memory = "15m"'),
        ('memory = "8g"', 'memory = "257g"'),
        ('cpus = "2"', 'cpus = "64.01"'),
        ('output_size = "64m"', 'output_size = "2g"'),
        ("pids = 512", 'pids = "512"'),
        ('cpus = "2"', "cpus = 2"),
        ('cpus = "2"', "cpus = 2.0"),
        ('cpus = "2"', 'cpus = "0"'),
        ('cpus = "2"', 'cpus = "0.00"'),
        ('cpus = "2"', 'cpus = "-1"'),
        ('cpus = "2"', 'cpus = "1.234"'),
        ('cpus = "2"', 'cpus = "1000"'),
        ('cpus = "2"', 'cpus = ".5"'),
        ('cpus = "2"', 'cpus = "2 "'),
        ('cpus = "2"\n', ""),
        ("time_limit = 3600", "time_limit = 0"),
        ("time_limit = 3600", "time_limit = 9"),
        ("output_entries = 10000", "output_entries = 15"),
        ("output_entries = 10000", "output_entries = 100001"),
        ("output_entries = 10000", 'output_entries = "10000"'),
        ("output_entries = 10000\n", ""),
        ("time_limit = 3600", "time_limit = 86401"),
        ("time_limit = 3600", "time_limit = true"),
        ("time_limit = 3600", "time_limit = 60.0"),
        ("time_limit = 3600", 'time_limit = "3600"'),
        ("time_limit = 3600\n", ""),
        ('output_size = "64m"', 'output_size = "64"'),
        ('output_size = "64m"', 'output_size = "64M"'),
        ('output_size = "64m"', 'output_size = "0m"'),
        ('output_size = "64m"', 'output_size = "1t"'),
        ('output_size = "64m"', "output_size = 64"),
        ('output_size = "64m"\n', ""),
        ('log_size = "1m"', 'log_size = "2m"'),
        ('log_size = "1m"', 'log_size = "1g"'),
        ('log_size = "1m"', 'log_size = "0k"'),
        ('log_size = "1m"', 'log_size = "1"'),
        ('log_size = "1m"\n', ""),
        ("[run]", "[run]\nnetwork = true"),
        ("[run]", "[other]\nx = 1\n[run]"),
    ],
)
def test_refused(old: str, new: str) -> None:
    assert old in BASE
    with pytest.raises(ConfigError):
        parse_config(BASE.replace(old, new, 1))


@pytest.mark.parametrize(
    "extra",
    [
        '[image]\ndigests = ["sha256:abc"]\n',
        '[image]\ndigests = ["sha256:' + "A" * 64 + '"]\n',
        '[image]\ndigests = ["sha256:' + "a" * 64 + '", "sha256:' + "a" * 64 + '"]\n',
        "[hosts.linux]\nx = 1\n",
        '[hosts.windows]\nagent_distribution = "x"\n',
        "[hosts]\nwindows = 1\n",
    ],
)
def test_optional_tables_refused(extra: str) -> None:
    with pytest.raises(ConfigError):
        parse_config(BASE + extra)


@pytest.mark.parametrize(
    "new", ["runs_per_day = -1", "runs_per_day = true", "", 'runs_per_day = "2"']
)
def test_limits_refused(new: str) -> None:
    with pytest.raises(ConfigError):
        parse_config(BASE.replace("runs_per_day = 0", new))


@pytest.mark.parametrize("missing", ["[project]", "[export]", "[limits]", "[run]"])
def test_required_tables(missing: str) -> None:
    text = BASE.replace(missing, "[unused]")
    with pytest.raises(ConfigError):
        parse_config(text)


def test_invalid_toml_message_does_not_echo() -> None:
    with pytest.raises(ConfigError) as info:
        parse_config('secret_value_xyz = "')
    assert "secret_value_xyz" not in str(info.value)


def test_bad_value_message_does_not_echo() -> None:
    with pytest.raises(ConfigError) as info:
        parse_config(BASE.replace('name = "example"', 'name = "SECRETXYZ"'))
    assert "SECRETXYZ" not in str(info.value)


@pytest.mark.parametrize(
    ("old", "new"),
    [
        ("max_lines = 2000", "max_lines = 1"),
        ("max_lines = 2000", "max_lines = 100000"),
        ("estimate_digits = 4", "estimate_digits = 1"),
        ("estimate_digits = 4", "estimate_digits = 8"),
        ("n_base = 10", "n_base = 2"),
        ("n_base = 10", "n_base = 1"),
        ("n_base = 10", "n_base = 5"),
        ("count_base = 1", "count_base = 5"),
        ("count_base = 1", "count_base = 10"),
        ("count_mask_below = 10", "count_mask_below = 1000000"),
    ],
)
def test_limits_inclusive(old: str, new: str) -> None:
    parse_config(BASE.replace(old, new, 1))


def test_smallest_mask_needs_a_base_that_divides_it() -> None:
    small = BASE.replace("count_mask_below = 10", "count_mask_below = 2", 1)
    with pytest.raises(ConfigError):
        parse_config(small)  # n_base is still 10
    parse_config(small.replace("n_base = 10", "n_base = 2", 1))


WIN = (
    '[hosts.windows]\nagent_distribution = "{a}"\nrunner_distribution = "{r}"\n'
    'agent_user = "{au}"\nrunner_user = "{ru}"\n'
)


@pytest.mark.parametrize(
    ("a", "r", "au", "ru"),
    [
        ("dist-a", "DIST-A", "user_a", "user_b"),
        ("Dist", "dist", "user_a", "user_b"),
        ("dist-a", "dist-b", "root", "user_b"),
        ("dist-a", "dist-b", "user_a", "root"),
    ],
)
def test_windows_host_refused(a: str, r: str, au: str, ru: str) -> None:
    with pytest.raises(ConfigError):
        parse_config(BASE + WIN.format(a=a, r=r, au=au, ru=ru))


def test_windows_host_allowed() -> None:
    config = parse_config(BASE + WIN.format(a="dist-a", r="dist-b", au="rooter", ru="user_b"))
    assert config.windows.agent_user == "rooter"


def test_limits_upper_count_base() -> None:
    text = BASE.replace("count_base = 1", "count_base = 1000000").replace(
        "count_mask_below = 10", "count_mask_below = 1000000"
    )
    assert parse_config(text).export.count_base == 1000000


def test_seconds_base_is_an_unknown_key() -> None:
    with pytest.raises(ConfigError, match="unknown key"):
        parse_config(BASE.replace("count_base = 1", "count_base = 1\nseconds_base = 60"))


def test_mask_below_must_be_a_multiple_of_count_base() -> None:
    with pytest.raises(ConfigError, match="multiple"):
        parse_config(BASE.replace("count_base = 1", "count_base = 3"))
    rules = parse_config(BASE.replace("count_base = 1", "count_base = 5")).export
    assert rules.count_base == 5


def test_export_rules_have_no_defaults() -> None:
    with pytest.raises(TypeError):
        ExportRules()  # type: ignore[call-arg]


def test_settings_line_and_hash() -> None:
    rules = ExportRules(
        max_lines=2000, estimate_digits=4, n_base=10, count_base=5, count_mask_below=10
    )
    line = settings_text(rules)
    assert line == (
        "settings: count_mask_below=10 count_base=5 n_base=10 estimate_digits=4 max_lines=2000"
    )
    # Recorded independently: sha256 of the line above plus a line feed.
    import hashlib

    assert settings_hash(rules) == hashlib.sha256(line.encode("ascii") + b"\n").hexdigest()
    assert len(settings_hash(rules)) == 64
    other = ExportRules(
        max_lines=2000, estimate_digits=4, n_base=10, count_base=1, count_mask_below=10
    )
    assert settings_hash(other) != settings_hash(rules)


TEMPLATE = Path(__file__).resolve().parents[1] / "templates" / "airlock.toml"


def test_template_parses_with_the_suggested_values() -> None:
    config = load_config(TEMPLATE)
    assert config.export == ExportRules(
        max_lines=2000, estimate_digits=4, n_base=10, count_base=1, count_mask_below=10
    )
    first = TEMPLATE.read_text(encoding="ascii").splitlines()[0]
    assert first.startswith("#")
    assert "docs/disclosure-settings.md" in first


@pytest.mark.parametrize(
    ("text", "expected"),
    [("1k", 1024), ("64m", 64 << 20), ("2g", 2 << 30), ("999999g", 999999 << 30)],
)
def test_size_bytes(text: str, expected: int) -> None:
    from agent_airlock.config import size_bytes

    assert size_bytes(text) == expected


def test_run_limits_parsed() -> None:
    run = parse_config(BASE).run
    assert (run.cpus, run.time_limit, run.output_size, run.log_size) == ("2", 3600, "64m", "1m")
    assert run.output_entries == 10000


ROOT = Path(__file__).resolve().parents[1]


@pytest.mark.parametrize("name", ["templates/airlock.toml", "examples/airlock.toml"])
def test_shipped_configurations_load_and_are_complete(name: str) -> None:
    """Both load, and both have what an approval binds and a run needs: an image list too."""

    config = load_config(ROOT / name)
    assert len(config.image_digests) >= 1
    bound = binding.binding_of(config, "11" * 32, "0" * 40)
    assert all(len(getattr(bound, f)) == 64 for f in ("settings", "images", "run", "limits"))
