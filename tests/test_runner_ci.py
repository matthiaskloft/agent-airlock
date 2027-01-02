"""CI's result checker (.github/runner_ci.py expect): it passes only on the owner's command's
exit code and the exact set of check names, each ok but the named open ones."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path
from types import ModuleType

import pytest

ROOT = Path(__file__).resolve().parent.parent


def runner_ci() -> ModuleType:
    spec = importlib.util.spec_from_file_location("runner_ci", ROOT / ".github" / "runner_ci.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def printing(lines: list[str], code: int) -> list[str]:
    text = "".join(line + "\n" for line in lines)
    return [sys.executable, "-c", f"import sys; sys.stdout.write({text!r}); sys.exit({code})"]


NAMES = ("alpha_ok", "beta_ok", "gamma_shared")


def test_every_name_ok_and_exit_0_passes() -> None:
    ci = runner_ci()
    assert ci.expect(set(), NAMES, printing([f"ok      {n}" for n in NAMES], 0)) == 0


@pytest.mark.parametrize(
    ("lines", "code"),
    [
        (["ok      alpha_ok"], 2),  # one ok line and exit 2 (the review's reproduction)
        (["ok      alpha_ok", "ok      beta_ok"], 0),  # a check missing
        ([f"ok      {n}" for n in NAMES], 2),  # every check ok, but the command failed
        ([*(f"ok      {n}" for n in NAMES), "ok      delta_extra"], 0),  # an unexpected one
        ([*(f"ok      {n}" for n in NAMES), "ok      beta_ok"], 0),  # printed twice
        (["ok      alpha_ok", "failed  beta_ok", "ok      gamma_shared"], 1),
    ],
)
def test_anything_short_of_that_fails(lines: list[str], code: int) -> None:
    ci = runner_ci()
    assert ci.expect(set(), NAMES, printing(lines, code)) == 1


def test_a_named_open_check_must_be_open_and_the_exit_code_1() -> None:
    ci = runner_ci()
    lines = ["ok      alpha_ok", "ok      beta_ok", "wrong   gamma_shared"]
    assert ci.expect({"gamma_shared"}, NAMES, printing(lines, 1)) == 0
    assert ci.expect({"gamma_shared"}, NAMES, printing(lines, 0)) == 1


def windows_host_line(reached: str) -> str:
    return (
        "ok      agent_no_windows_host: the agent user is refused at once on the Windows host"
        f" (172.21.240.1, 172.25.64.1, 10.1.0.15); root in the agent instance reaches {reached}."
        " NOTE: on 172.25.64.1 root is not let through either"
    )


def test_a_partly_walled_windows_host_passes_only_if_root_reached_the_gateway() -> None:
    ci = runner_ci()
    names = ("agent_no_windows_host",)
    good = printing([windows_host_line("172.21.240.1, 10.1.0.15")], 0)
    assert ci.expect(set(), names, good) == 0
    bad = printing([windows_host_line("10.1.0.15")], 0)
    assert ci.expect(set(), names, bad) == 1


def test_the_expected_sets_are_the_kits_own() -> None:
    ci = runner_ci()
    from agent_airlock import selftest
    from agent_airlock.hosts import windows, windows_selftest

    assert ci.NAMES["windows-doctor"][: len(windows.ALL_CHECK_NAMES)] == windows.ALL_CHECK_NAMES
    assert set(windows_selftest.AGENT_NAMES) < set(ci.NAMES["windows-selftest"])
    assert set(selftest.FLOW_NAMES) < set(ci.NAMES["linux-selftest"])


def test_the_linux_selftest_set_is_what_runner_selftest_returns() -> None:
    import inspect

    from agent_airlock import cli, selftest

    ci = runner_ci()
    assert "runner_host" in inspect.getsource(selftest.runner_selftest)
    assert ci.NAMES["linux-selftest"] == (
        "runner_host",
        *selftest.RUNNER_NAMES,
        selftest.CODE_NAME,
        *selftest.CONTAINER_NAMES,
        selftest.CLEANUP_NAME,
        *selftest.FLOW_NAMES,
        cli.RUNNER_PINS_NAME,
        cli.RUNNER_OWNER_NAME,
    )
    assert ci.NAMES["windows-selftest"][-4:] == (
        cli.PINS_NAME,
        cli.OWNER_NAME,
        cli.RUNNER_PINS_NAME,
        cli.RUNNER_OWNER_NAME,
    )
    assert ci.NAMES["windows-doctor"][-6:] == (
        "pins_owner_only",
        "runner_pins_are_installed",
        "owner_settings_owner_only",
        "runner_owner_settings_are_installed",
        "owner_settings_change_finished",
        "vaults_closed",
    )


def test_the_linux_selftest_set_matches_a_simulated_run() -> None:
    """The set CI expects is exactly what runner_selftest returns on a working host, and the
    checks of the owner's two files that the command line adds."""
    import test_selftest as ts

    from agent_airlock import cli

    ci = runner_ci()
    world, _ = ts.provisioned()
    names = tuple(r.name for r in ts.run_runner(world))
    assert (*names, cli.RUNNER_PINS_NAME, cli.RUNNER_OWNER_NAME) == ci.NAMES["linux-selftest"]


def test_write_config_gives_files_the_kit_accepts(tmp_path: Path) -> None:
    from agent_airlock import owner, pins
    from agent_airlock.config import load_config

    wheel = tmp_path / "agent_airlock-0.0.0-py3-none-any.whl"
    wheel.write_bytes(b"invented")
    out = [str(tmp_path / n) for n in ("airlock.toml", "owner-draft.toml", "pins-draft.toml")]
    image = ["https://images.example.org/x.tar", "ab" * 32, "https://images.example.org/SUMS"]
    for more in ([], image):
        assert runner_ci().main(["write-config", str(wheel), *out, *more]) == 0
        settings = owner.parse(Path(out[1]).read_bytes())
        config = load_config(Path(out[0]), settings)
        found = pins.parse_pins(Path(out[2]).read_bytes())
        # Each platform's file has only its own table.
        assert (config.windows is not None) == bool(more) == (config.linux is None)
        assert found.kit(config.kit) is not None
