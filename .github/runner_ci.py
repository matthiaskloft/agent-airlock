"""CI only: run both halves of install for real on GitHub's disposable machines, then doctor and
the self-test. Never run on a person's machine.

Until the runner limits (PR #2) are on main, a configuration cannot carry [run] output_size and
output_entries, so this script passes LIMITS itself instead of `airlock provision`, `airlock
doctor` and `airlock selftest`. At the rebase these steps become the plain commands.

Usage:
  runner_ci.py write-config <wheel> <out.toml> [<image url> <image sha256>]
  runner_ci.py provision <config.toml> <wheel>          (Linux, as a user with sudo -n)
  runner_ci.py doctor <config.toml>                     (Linux, as a user with sudo -n)
  runner_ci.py selftest <image digest>                  (Linux, as the runner user, inside)
  runner_ci.py windows-install <config.toml> <wheel> <image file> <instances folder>
  runner_ci.py windows-doctor <config.toml>
  runner_ci.py windows-agent-selftest <config.toml>
  runner_ci.py windows-runner-selftest <config.toml>    (selftest inside the runner instance)
  runner_ci.py windows-interop-probe <config.toml>      (can the agent start whoami.exe?)
"""

from __future__ import annotations

import dataclasses
import hashlib
import os
import sys
from pathlib import Path

from agent_airlock import selftest
from agent_airlock.config import Config, load_config
from agent_airlock.hosts import linux, linux_install, windows, windows_install, windows_selftest
from agent_airlock.hosts.command import RealHost

LIMITS = (64 * 1024 * 1024, 1000)  # what [run] output_size = "64m", output_entries = 1000 give

CONFIG = """\
[project]
name = "ci-runner-host"

[export]
max_lines = 100
estimate_digits = 4
n_base = 10
count_base = 1
count_mask_below = 10

[run]
entry = ["sh", "-c", "true"]
steps = ["run"]
memory = "256m"
pids = 64

[hosts.linux]
user = "airlock"

[hosts.windows]
agent_distribution = "airlock-agents-nodata"
runner_distribution = "airlock-runner-offline"
agent_user = "agent"
runner_user = "runner"

[hosts.kit]
wheel = "{wheel}"
sha256 = "{sha}"
"""
IMAGE = """
[hosts.windows.image]
name = "ubuntu-noble-wsl"
url = "{url}"
sha256 = "{sha}"
"""


def settings(config_path: str, wheel_path: str | None) -> linux_install.Settings:
    config = load_config(Path(config_path))
    assert config.kit is not None
    return linux_install.Settings(
        output_size=LIMITS[0],
        output_entries=LIMITS[1],
        wheel=config.kit.wheel,
        wheel_sha256=config.kit.sha256,
        wheel_data=Path(wheel_path).read_bytes() if wheel_path else None,
        config_text=Path(config_path).read_bytes(),
    )


def report(checks: tuple[windows.Check, ...]) -> int:
    for check in checks:
        print(f"{check.status:<8}{check.name}")
    return 0 if all(c.status == windows.OK for c in checks) else 1


def show(done: windows.CommandResult) -> None:
    print(f"   exit {done.returncode}")
    for line in done.stdout.decode("utf-8", "replace").splitlines()[-60:]:
        print(f"   out | {line}")
    for line in done.stderr.decode("utf-8", "replace").splitlines()[-20:]:
        print(f"   err | {line}")


def windows_runner_selftest(config: Config, host: RealHost) -> int:
    """Copy this script into the runner instance and run its `selftest` there, as the runner
    user, with the kit installed in the instance (the launcher's own Python)."""
    win = config.windows
    root = ["wsl.exe", "-d", win.runner_distribution, "-u", "root", "--exec"]
    user = ["wsl.exe", "-d", win.runner_distribution, "-u", win.runner_user, "--exec"]
    show(
        host.run(
            [*root, "dd", "of=/tmp/runner_ci.py", "status=none"], stdin=Path(__file__).read_bytes()
        )
    )
    uid = host.run([*user, "id", "-u"]).stdout.decode().strip()
    env = ["env", f"XDG_RUNTIME_DIR=/run/user/{uid}"]
    image = "docker.io/library/busybox:stable"
    print("== podman pull, as the runner user")
    show(host.run([*user, *env, "podman", "pull", image], timeout=600))
    found = host.run([*user, *env, "podman", "image", "inspect", "--format", "{{.Id}}", image])
    digest = "sha256:" + found.stdout.decode().strip()
    print(f"== selftest inside {win.runner_distribution} with {digest}")
    inner = host.run(
        [*user, *env, f"{linux.VENV}/bin/python", "-I", "/tmp/runner_ci.py", "selftest", digest],
        timeout=900,
    )
    show(inner)
    return inner.returncode


def interop_probe(config: Config, host: RealHost) -> int:
    """With interop off and no drive mounted, can the agent user start a Windows program? The
    program is copied in through stdin. 0: it cannot; 1: it can."""
    win = config.windows
    root = ["wsl.exe", "-d", win.agent_distribution, "-u", "root", "--exec"]
    agent = ["wsl.exe", "-d", win.agent_distribution, "-u", win.agent_user, "--exec"]
    print("== binfmt_misc in the agent instance")
    show(host.run([*agent, "cat", "/proc/sys/fs/binfmt_misc/status"]))
    show(host.run([*agent, "cat", "/proc/sys/fs/binfmt_misc/WSLInterop"]))
    exe = Path(r"C:\Windows\System32\whoami.exe").read_bytes()
    show(host.run([*root, "dd", "of=/tmp/w.exe", "status=none"], stdin=exe))
    show(host.run([*root, "chmod", "0755", "/tmp/w.exe"]))
    print("== run whoami.exe as the agent user")
    done = host.run([*agent, "/tmp/w.exe"])
    show(done)
    started = done.returncode == 0 and b"\\" in done.stdout
    print(f"RESULT: the agent user can start a Windows program: {started}")
    return 1 if started else 0


def main(argv: list[str]) -> int:
    command, args = argv[0], argv[1:]
    host = RealHost()
    if command == "write-config":
        wheel = Path(args[0])
        text = CONFIG.format(wheel=wheel.name, sha=hashlib.sha256(wheel.read_bytes()).hexdigest())
        if len(args) == 4:
            text += IMAGE.format(url=args[2], sha=args[3])
        Path(args[1]).write_text(text, encoding="utf-8", newline="\n")
        print(text)
        return 0
    if command == "provision":
        config = load_config(Path(args[0]))
        target = linux.local_target(config.linux.user, is_root=False)
        return linux_install.provision(
            target, host, settings(args[0], args[1]), print, lambda _: config.linux.user, apply=True
        )
    if command == "doctor":
        config = load_config(Path(args[0]))
        target = linux.local_target(config.linux.user, is_root=False)
        run = lambda argv: host.run(list(argv))  # noqa: E731
        return report(linux.doctor(target, run, settings(args[0], None).expected()))
    if command == "selftest":
        import pwd

        config = load_config(Path(linux.CONFIG_PATH))
        assert config.kit is not None
        user = pwd.getpwuid(os.geteuid()).pw_name
        expected = linux.Expected(LIMITS[0], LIMITS[1], config.kit.wheel, config.kit.sha256)
        # CI only: the image is pulled fresh, so its digest cannot be in the fixed config.
        config = dataclasses.replace(config, image_digests=(args[0],))
        results = selftest.runner_selftest(
            config,
            host,
            args[0],
            selftest.invented_secret(),
            linux.caller_target(user, user, is_root=False),
            expected,
        )
        for result in results:
            print(f"{result.status:<8}{result.name}: {result.reason}")
        # Before the rebase exactly the runner's own host checks are not_run; all else is ok.
        pending = {r.name for r in results if r.status == selftest.NOT_RUN}
        others_ok = all(r.status == selftest.OK for r in results if r.name not in pending)
        return 0 if others_ok and pending == set(selftest.RUNNER_NAMES) else 1
    if command == "windows-install":
        config = load_config(Path(args[0]))
        win = config.windows
        return windows_install.install(
            win,
            host,
            print,
            lambda _: windows_install.confirmation_text(win),
            apply=True,
            image_file=args[2],
            instances_dir=args[3],
            settings=settings(args[0], args[1]),
        )
    if command == "windows-doctor":
        config = load_config(Path(args[0]))
        run = lambda argv: host.run(list(argv))  # noqa: E731
        return report(windows.doctor(config.windows, run, settings(args[0], None).expected()))
    if command == "windows-agent-selftest":
        results = windows_selftest.agent_selftest(load_config(Path(args[0])), host)
        for result in results:
            print(f"{result.status:<8}{result.name}: {result.reason}")
        return selftest.exit_code(results)
    if command == "windows-runner-selftest":
        return windows_runner_selftest(load_config(Path(args[0])), host)
    if command == "windows-interop-probe":
        return interop_probe(load_config(Path(args[0])), host)
    print(f"unknown command {command}", file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
