"""The project's file names entries of the owner's pins file and holds no pin itself."""

import pytest

from agent_airlock.config import PINS_MOVED, ConfigError, parse_config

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
runs_per_day = 2

[run]
entry = ["tool"]
steps = ["read"]
memory = "8g"
pids = 512
cpus = "1"
time_limit = 600
output_size = "64m"
output_entries = 1000
log_size = "256k"

[hosts.windows]
agent_distribution = "dist-a"
runner_distribution = "dist-b"
agent_user = "user_a"
runner_user = "user_b"
"""
SHA = "0123456789abcdef" * 4
URL = "https://images.example.org/releases/invented-linux_1.0.tar.xz"
NAMED = BASE + 'image = "invented-linux"\n'
# The form before the pins moved: the hashes and the address in the project's own file.
OLD_IMAGE = f'\n[hosts.windows.image]\nname = "invented-linux"\nurl = "{URL}"\nsha256 = "{SHA}"\n'
OLD_KIT = f'\n[hosts.kit]\nwheel = "agent_airlock-0.0.0-py3-none-any.whl"\nsha256 = "{SHA}"\n'


def test_image_and_kit_are_optional() -> None:
    config = parse_config(BASE)
    assert config.windows.image is None and config.kit is None


def test_named_entries_are_read() -> None:
    config = parse_config(NAMED + '\n[hosts]\nkit = "kit-1.0"\n')
    assert config.windows.image == "invented-linux"
    assert config.kit == "kit-1.0"


@pytest.mark.parametrize("name", ["Invented", "", "a b", "../x", "x" * 65, "-x"])
def test_bad_entry_name_is_refused(name: str) -> None:
    with pytest.raises(ConfigError):
        parse_config(BASE + f'image = "{name}"\n')
    with pytest.raises(ConfigError):
        parse_config(BASE + f'\n[hosts]\nkit = "{name}"\n')


@pytest.mark.parametrize("value", ["1", "true", '["a"]'])
def test_entry_name_must_be_a_string(value: str) -> None:
    with pytest.raises(ConfigError):
        parse_config(BASE + f"image = {value}\n")


def test_a_pinned_image_in_the_project_file_is_refused_with_the_way_out() -> None:
    """An agent may edit this file: a hash or an address in it is never used, and the message
    says where pins live now."""
    with pytest.raises(ConfigError) as err:
        parse_config(BASE + OLD_IMAGE)
    assert str(err.value) == "hosts.windows.image" + PINS_MOVED
    assert "section 1.1" in PINS_MOVED


def test_a_pinned_kit_in_the_project_file_is_refused_with_the_way_out() -> None:
    with pytest.raises(ConfigError) as err:
        parse_config(BASE + OLD_KIT)
    assert str(err.value) == "hosts.kit" + PINS_MOVED


def test_image_does_not_replace_the_names() -> None:
    text = NAMED.replace('agent_user = "user_a"\n', "")
    with pytest.raises(ConfigError):
        parse_config(text)
