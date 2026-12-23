"""The two settings files: the owner's (`owner.toml`) and the project's (`airlock.toml`)."""

import hashlib
import re
from pathlib import Path

import pytest

from agent_airlock import binding
from agent_airlock.config import (
    PINS_MOVED,
    Config,
    ConfigError,
    ExportRules,
    LinuxHost,
    WindowsHost,
    load_config,
    owner_config,
    parse_config,
    parse_owner,
    project_text,
    settings_hash,
    settings_text,
    size_bytes,
)

OWNER = """
[export]
count_mask_below = 10
n_base = 10
count_base = 1
estimate_digits = 4

[limits]
runs_per_day = 0

[run]
output_size = "64m"
output_entries = 10000

[maximum]
max_lines = 100000
memory = "256g"
pids = 4096
cpus = "64"
time_limit = 86400
log_size = "1m"

[image]
digests = ["sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"]

[hosts.linux]
user = "user_l"

[hosts.windows]
agent_distribution = "dist-a"
runner_distribution = "dist-b"
agent_user = "user_a"
runner_user = "user_b"
"""
BASE = """
[project]
name = "example"

[export]
max_lines = 2000

[run]
entry = ["tool", "render", "main.qmd"]
steps = ["read", "prepare", "export"]
code = ["analysis.R", "R"]
memory = "8g"
pids = 512
cpus = "2"
time_limit = 3600
log_size = "1m"
"""
SETTINGS = parse_owner(OWNER)


def project(text: str) -> Config:
    return parse_config(text, SETTINGS)


def owner_with(old: str, new: str) -> str:
    assert old in OWNER, old
    return OWNER.replace(old, new, 1)


def test_both_files_give_the_effective_settings() -> None:
    config = project(BASE)
    assert config.name == "example"
    assert config.export == ExportRules(
        max_lines=2000, estimate_digits=4, n_base=10, count_base=1, count_mask_below=10
    )
    assert config.runs_per_day == 0
    assert config.image_digests == ("sha256:" + "a" * 64,)
    assert config.windows == WindowsHost("dist-a", "dist-b", "user_a", "user_b")
    assert config.linux == LinuxHost("user_l")
    run = config.run
    assert run.entry == ("tool", "render", "main.qmd")
    assert (run.cpus, run.time_limit, run.output_size, run.log_size) == ("2", 3600, "64m", "1m")
    assert (run.memory, run.pids, run.output_entries) == ("8g", 512, 10000)


def test_owner_config_has_every_limit_at_its_maximum() -> None:
    config = owner_config(SETTINGS)
    assert (config.run.memory, config.run.pids, config.export.max_lines) == ("256g", 4096, 100000)
    assert config.windows == SETTINGS.windows and config.run.output_size == "64m"
    # Written as a project's file (the self-test's), it gives the same settings again.
    assert parse_config(project_text(config), SETTINGS) == config
    assert parse_config(project_text(project(BASE)), SETTINGS) == project(BASE)


def test_load(tmp_path: Path) -> None:
    path = tmp_path / "airlock.toml"
    path.write_bytes(BASE.encode())
    assert load_config(path, SETTINGS).name == "example"
    with pytest.raises(ConfigError):
        load_config(tmp_path / "missing.toml", SETTINGS)
    path.write_bytes(b"\xff\xfe")
    with pytest.raises(ConfigError):
        load_config(path, SETTINGS)


# --- who sets what ---------------------------------------------------------------------------

OWNER_ONLY_LINES = [
    ("export.count_mask_below", "[export]", "count_mask_below = 10"),
    ("export.n_base", "[export]", "n_base = 10"),
    ("export.count_base", "[export]", "count_base = 1"),
    ("export.estimate_digits", "[export]", "estimate_digits = 4"),
    ("run.output_size", "[run]", 'output_size = "64m"'),
    ("run.output_entries", "[run]", "output_entries = 10000"),
    ("[limits]", "", "[limits]\nruns_per_day = 0"),
    ("[image]", "", "[image]\ndigests = []"),
    ("[maximum]", "", "[maximum]\npids = 4096"),
    ("[hosts]", "", '[hosts]\nkit = "kit-1.0"'),
    ("[hosts]", "", '[hosts.linux]\nuser = "user_l"'),
    ("[hosts]", "", '[hosts.windows]\nrunner_distribution = "dist-b"'),
    ("[hosts]", "", '[hosts.windows]\nimage = "invented"'),
]


@pytest.mark.parametrize(("name", "table", "line"), OWNER_ONLY_LINES)
def test_an_owner_only_key_in_the_project_file_is_refused(name: str, table: str, line: str) -> None:
    """Even with the owner's own value: the message says where the key belongs."""
    text = BASE.replace(table, f"{table}\n{line}", 1) if table else f"{BASE}\n{line}\n"
    with pytest.raises(ConfigError) as err:
        project(text)
    assert str(err.value).startswith(name + ": set by the owner, not by the project.")
    assert "owner.toml" in str(err.value) and "docs/formats.md, section 1.3" in str(err.value)


def test_the_old_single_file_is_refused_and_every_misplaced_key_named() -> None:
    old = BASE
    for _, table, line in OWNER_ONLY_LINES[:8]:
        old = old.replace(table, f"{table}\n{line}", 1) if table else f"{old}\n{line}\n"
    with pytest.raises(ConfigError) as err:
        project(old)
    assert str(err.value).startswith(
        "[limits], [image], export.count_mask_below, export.n_base, export.count_base,"
        " export.estimate_digits, run.output_size, run.output_entries: set by the owner"
    )


MAXIMA = [
    ("max_lines", "2000", "1999", "2000", "2001"),
    ("memory", '"2g"', '"2047m"', '"2048m"', '"2049m"'),
    ("pids", "128", "127", "128", "129"),
    ("cpus", '"2"', '"1.99"', '"2.00"', '"2.01"'),
    ("time_limit", "1800", "1799", "1800", "1801"),
    ("log_size", '"64k"', '"63k"', '"64k"', '"65k"'),
]


@pytest.mark.parametrize(("key", "maximum", "below", "at", "above"), MAXIMA)
def test_a_project_stays_at_or_below_the_owners_maximum(
    key: str, maximum: str, below: str, at: str, above: str
) -> None:
    """Amounts are compared, not text: 2048m is not above 2g. A value above is refused, never
    lowered."""
    old = next(x for x in OWNER.splitlines() if x.startswith(key + " ="))
    settings = parse_owner(owner_with(old, f"{key} = {maximum}"))
    line = next(x for x in BASE.splitlines() if x.startswith(key + " ="))
    rest = BASE.replace('memory = "8g"', 'memory = "1g"') if key != "memory" else BASE
    line = line if key != "memory" else 'memory = "8g"'
    for value in (below, at):
        config = parse_config(rest.replace(line, f"{key} = {value}"), settings)
        got = getattr(config.export if key == "max_lines" else config.run, key)
        assert got == (value.strip('"') if value.startswith('"') else int(value))
    with pytest.raises(ConfigError, match=f"{key} is above the owner's maximum"):
        parse_config(rest.replace(line, f"{key} = {above}"), settings)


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
        ("max_lines = 2000", "max_lines = true"),
        ("max_lines = 2000", "max_lines = 2000.0"),
        ("max_lines = 2000", 'max_lines = "2000"'),
        ("max_lines = 2000\n", ""),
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
        ("time_limit = 3600", "time_limit = 86401"),
        ("time_limit = 3600", "time_limit = true"),
        ("time_limit = 3600", "time_limit = 60.0"),
        ("time_limit = 3600", 'time_limit = "3600"'),
        ("time_limit = 3600\n", ""),
        ('log_size = "1m"', 'log_size = "2m"'),
        ('log_size = "1m"', 'log_size = "1g"'),
        ('log_size = "1m"', 'log_size = "0k"'),
        ('log_size = "1m"', 'log_size = "1"'),
        ('log_size = "1m"\n', ""),
        ("[run]", "[run]\nnetwork = true"),
        ("[run]", "[other]\nx = 1\n[run]"),
    ],
)
def test_project_refused(old: str, new: str) -> None:
    assert old in BASE
    with pytest.raises(ConfigError) as err:
        project(BASE.replace(old, new, 1))
    assert "maximum" not in str(err.value) or old.startswith("max_lines")


@pytest.mark.parametrize(
    ("old", "new"),
    [
        ("count_mask_below = 10", "count_mask_below = 2\ncount_base = 4"),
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
        ('output_size = "64m"', 'output_size = "2g"'),
        ("output_entries = 10000", "output_entries = 15"),
        ("output_entries = 10000", "output_entries = 100001"),
        ("output_entries = 10000", 'output_entries = "10000"'),
        ("output_entries = 10000\n", ""),
        ('output_size = "64m"', 'output_size = "64"'),
        ('output_size = "64m"', 'output_size = "64M"'),
        ('output_size = "64m"', 'output_size = "0m"'),
        ('output_size = "64m"', 'output_size = "1t"'),
        ('output_size = "64m"', "output_size = 64"),
        ('output_size = "64m"\n', ""),
        ("max_lines = 100000", "max_lines = 100001"),
        ("max_lines = 100000", "max_lines = 0"),
        ('memory = "256g"', 'memory = "257g"'),
        ('memory = "256g"', "memory = 1"),
        ("pids = 4096", "pids = 4097"),
        ('cpus = "64"', 'cpus = "64.01"'),
        ('cpus = "64"', 'cpus = "0"'),
        ("time_limit = 86400", "time_limit = 86401"),
        ('log_size = "1m"', 'log_size = "2m"'),
        ('log_size = "1m"\n', ""),
        ("runs_per_day = 0", "runs_per_day = -1"),
        ("runs_per_day = 0", "runs_per_day = true"),
        ("runs_per_day = 0", 'runs_per_day = "2"'),
        ("runs_per_day = 0", ""),
        ("runs_per_day = 0", "runs_per_day = 0\nruns_per_week = 0"),
        ('digests = ["sha256:' + "a" * 64 + '"]', 'digests = ["sha256:abc"]'),
        ('digests = ["sha256:' + "a" * 64 + '"]', 'digests = ["sha256:' + "A" * 64 + '"]'),
        ('digests = ["sha256:', 'digests = ["sha256:' + "a" * 64 + '", "sha256:'),
        ('user = "user_l"', "x = 1"),
        ('user = "user_l"', 'user = "root"'),
        ('runner_user = "user_b"\n', ""),
        ('runner_user = "user_b"\n', 'runner_user = "root"\n'),
        ('agent_user = "user_a"\n', 'agent_user = "root"\n'),
        ('runner_distribution = "dist-b"', 'runner_distribution = "DIST-A"'),
        ("[maximum]", "[project]\nname = 1\n[maximum]"),
        ("[maximum]", "[review]\nx = 1\n[maximum]"),
    ],
)
def test_owner_refused(old: str, new: str) -> None:
    with pytest.raises(ConfigError):
        parse_owner(owner_with(old, new))


TABLES = ["[export]", "[limits]", "[run]", "[maximum]", "[image]"]


def without(text: str, table: str) -> str:
    before, _, after = text.partition(table + "\n")
    rest = after.partition("\n[")
    return before + rest[1].lstrip("\n") + rest[2]


@pytest.mark.parametrize("missing", TABLES)
def test_every_table_of_the_owner_file_is_required(missing: str) -> None:
    """Nothing is filled in."""
    with pytest.raises(ConfigError, match="missing table"):
        parse_owner(without(OWNER, missing))


def test_one_host_table_is_enough_and_no_name_is_made_up() -> None:
    only_windows = without(OWNER, "[hosts.linux]")
    only_linux = without(OWNER, "[hosts.windows]")
    assert parse_owner(only_windows).linux is None and parse_owner(only_windows).windows
    assert parse_owner(only_linux).windows is None and parse_owner(only_linux).linux
    with pytest.raises(ConfigError, match=r"missing table \[hosts.linux\]"):
        owner_config(parse_owner(only_windows)).linux_host()
    with pytest.raises(ConfigError, match=r"missing table \[hosts.windows\]"):
        owner_config(parse_owner(only_linux)).windows_host()
    with pytest.raises(ConfigError, match="missing table"):
        parse_owner(without(only_windows, "[hosts.windows]"))
    with pytest.raises(ConfigError, match=r"\[hosts.windows\] or \[hosts.linux\]"):
        parse_owner(without(only_windows, "[hosts.windows]") + '\n[hosts]\nkit = "kit-1.0"\n')


@pytest.mark.parametrize(
    ("keep", "bad"),
    [
        ("[hosts.windows]", '\n[hosts.linux]\nuser = "root"\n'),
        ("[hosts.windows]", "\n[hosts.linux]\n"),
        ("[hosts.linux]", '\n[hosts.windows]\nagent_user = "agent"\n'),
    ],
)
def test_the_unused_host_table_is_validated_too(keep: str, bad: str) -> None:
    other = {"[hosts.windows]": "[hosts.linux]", "[hosts.linux]": "[hosts.windows]"}[keep]
    text = without(OWNER, other)
    parse_owner(text)
    with pytest.raises(ConfigError):
        parse_owner(text + bad)


@pytest.mark.parametrize("missing", ["[project]", "[export]", "[run]"])
def test_required_tables(missing: str) -> None:
    before, _, after = BASE.partition(missing + "\n")
    rest = after.partition("\n[")
    with pytest.raises(ConfigError, match="missing table"):
        project(before + rest[1].lstrip("\n") + rest[2])


def test_messages_do_not_echo_the_file() -> None:
    for text in ('secret_value_xyz = "', BASE.replace('"example"', '"secret_value_XYZ"')):
        with pytest.raises(ConfigError) as info:
            project(text)
        assert "secret_value" not in str(info.value)
        with pytest.raises(ConfigError) as info:
            parse_owner(text)
        assert "secret_value" not in str(info.value)


@pytest.mark.parametrize(
    ("old", "new"),
    [
        ("estimate_digits = 4", "estimate_digits = 1"),
        ("estimate_digits = 4", "estimate_digits = 8"),
        ("n_base = 10", "n_base = 2"),
        ("n_base = 10", "n_base = 1"),
        ("n_base = 10", "n_base = 5"),
        ("count_base = 1", "count_base = 5"),
        ("count_base = 1", "count_base = 10"),
        ("count_mask_below = 10", "count_mask_below = 1000000"),
        ("max_lines = 100000", "max_lines = 1"),
        ('agent_user = "user_a"', 'agent_user = "rooter"'),
    ],
)
def test_owner_limits_inclusive(old: str, new: str) -> None:
    parse_owner(owner_with(old, new))


def test_smallest_mask_needs_a_base_that_divides_it() -> None:
    small = owner_with("count_mask_below = 10", "count_mask_below = 2")
    with pytest.raises(ConfigError, match="multiple"):
        parse_owner(small)  # n_base is still 10
    parse_owner(small.replace("n_base = 10", "n_base = 2", 1))


# --- the names of pins entries ---------------------------------------------------------------


def test_the_names_of_pins_entries_are_read_and_may_be_absent() -> None:
    assert SETTINGS.windows.image is None and SETTINGS.kit is None
    named = parse_owner(OWNER + 'image = "invented-linux"\n\n[hosts]\nkit = "kit-1.0"\n')
    assert (named.windows.image, named.kit) == ("invented-linux", "kit-1.0")


@pytest.mark.parametrize("name", ['"Invented"', '""', '"a b"', '"../x"', "1", "true", '["a"]'])
def test_bad_entry_name_is_refused(name: str) -> None:
    with pytest.raises(ConfigError):
        parse_owner(OWNER + f"image = {name}\n")
    with pytest.raises(ConfigError):
        parse_owner(OWNER + f"\n[hosts]\nkit = {name}\n")


@pytest.mark.parametrize("where", ["hosts.windows.image", "hosts.kit"])
def test_a_pin_in_the_owner_settings_is_refused_with_the_way_out(where: str) -> None:
    with pytest.raises(ConfigError) as err:
        parse_owner(OWNER + f'\n[{where}]\nsha256 = "{"ab" * 32}"\n')
    assert str(err.value) == where + PINS_MOVED
    assert "section 1.1" in PINS_MOVED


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
    assert settings_hash(rules) == hashlib.sha256(line.encode("ascii") + b"\n").hexdigest()
    assert len(settings_hash(rules)) == 64
    other = ExportRules(
        max_lines=2000, estimate_digits=4, n_base=10, count_base=1, count_mask_below=10
    )
    assert settings_hash(other) != settings_hash(rules)


@pytest.mark.parametrize(
    ("text", "expected"),
    [("1k", 1024), ("64m", 64 << 20), ("2g", 2 << 30), ("999999g", 999999 << 30)],
)
def test_size_bytes(text: str, expected: int) -> None:
    assert size_bytes(text) == expected


# --- what the repository ships ---------------------------------------------------------------

ROOT = Path(__file__).resolve().parents[1]


def test_template_holds_the_starting_values() -> None:
    text = (ROOT / "templates" / "owner.toml").read_text(encoding="ascii")
    settings = parse_owner(text)
    assert (settings.count_mask_below, settings.n_base, settings.count_base) == (10, 10, 1)
    assert (settings.estimate_digits, settings.runs_per_day) == (4, 0)
    assert (settings.output_size, settings.output_entries) == ("16m", 4096)
    top = settings.maximum
    assert (top.max_lines, top.memory, top.pids) == (2000, "2g", 128)
    assert (top.cpus, top.time_limit, top.log_size) == ("2", 1800, "1m")
    assert "placeholder until the data owner's official minimum is known" in text
    assert "docs/disclosure-settings.md" in text


@pytest.mark.parametrize("folder", ["templates", "examples"])
def test_shipped_configurations_load_and_are_complete(folder: str) -> None:
    """Both load, and both have what an approval binds and a run needs: an image list too."""
    settings = parse_owner((ROOT / folder / "owner.toml").read_text(encoding="utf-8"))
    config = load_config(ROOT / folder / "airlock.toml", settings)
    assert len(config.image_digests) >= 1
    bound = binding.binding_of(config, "11" * 32, "0" * 40)
    assert all(len(getattr(bound, f)) == 64 for f in ("settings", "images", "run", "limits"))


def test_a_project_without_code_is_refused_with_a_clear_message() -> None:
    text = project_text(project(BASE))
    without = "".join(line for line in text.splitlines(True) if not line.startswith("code = "))
    with pytest.raises(ConfigError, match=r"missing key in \[run\]: code \(the files and folders"):
        parse_config(without, SETTINGS)


@pytest.mark.parametrize(
    ("value", "why"),
    [
        ("[]", "empty"),
        ('["R", "R/a"]', "inside one another"),
        ('["R", "r"]', "inside one another"),
        ('["../R"]', "not a plain relative path"),
        ('["R/"]', "not a plain relative path"),
        ('["/R"]', "not a plain relative path"),
        ('["R", "R"]', "duplicate"),
        ('"R"', "not a list"),
    ],
)
def test_code_entries_that_are_refused(value: str, why: str) -> None:
    text = re.sub(r"(?m)^code = .*$", f"code = {value}", project_text(project(BASE)))
    with pytest.raises(ConfigError, match=why):
        parse_config(text, SETTINGS)
