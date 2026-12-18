"""The pinned distribution image in `[hosts.windows.image]`."""

import pytest

from agent_airlock.config import ConfigError, WindowsImage, parse_config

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


def image(name: str = "invented-linux", url: str = URL, sha: str = SHA) -> str:
    return f'\n[hosts.windows.image]\nname = "{name}"\nurl = "{url}"\nsha256 = "{sha}"\n'


def test_image_is_optional() -> None:
    assert parse_config(BASE).windows.image is None


def test_pinned_image_is_read() -> None:
    assert parse_config(BASE + image()).windows.image == WindowsImage("invented-linux", URL, SHA)


@pytest.mark.parametrize(
    "text",
    [
        image(url="http://images.example.org/a.tar"),
        image(url="https://user@example.org/a.tar"),
        image(url="https://images.example.org/a.tar?x=1"),
        image(url="https://images.example.org/a.tar#x"),
        image(url="https://Images.example.org/a.tar"),
        image(url="https://images.example.org"),
        image(url="https://images.example.org/a b.tar"),
        image(url="file:///c/a.tar"),
        image(sha="0123"),
        image(sha=SHA.upper()),
        image(name="Invented"),
        image(name=""),
        image() + 'extra = "x"\n',
        '\n[hosts.windows.image]\nname = "x"\nurl = "' + URL + '"\n',
    ],
)
def test_bad_image_is_refused(text: str) -> None:
    with pytest.raises(ConfigError):
        parse_config(BASE + text)


def test_image_does_not_replace_the_names() -> None:
    text = BASE.replace('agent_user = "user_a"\n', "") + image()
    with pytest.raises(ConfigError):
        parse_config(text)
