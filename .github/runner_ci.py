"""CI only: what the CI jobs cannot do with the plain commands. Never run on a person's machine.

The jobs run `airlock provision --apply`, `airlock install --apply` and `airlock doctor` as an
owner would. This script writes their configuration and runs the self-test with an image pulled
fresh in CI, whose ID cannot be in a configuration written before (it is approved for that run
only); it also probes whether the agent user can start a Windows program.

Usage:
  runner_ci.py write-config <wheel> <out.toml> [<image url> <image sha256>]
  runner_ci.py selftest <image digest>                  (Linux, as the runner user, inside)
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
from agent_airlock.hosts import linux, linux_install, windows, windows_selftest
from agent_airlock.hosts.command import RealHost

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
cpus = "1"
time_limit = 120
output_size = "64m"
output_entries = 1000
log_size = "64k"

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
    if command == "selftest":
        import pwd

        config = load_config(Path(linux.CONFIG_PATH))
        assert config.kit is not None
        user = pwd.getpwuid(os.geteuid()).pw_name
        output_size, output_entries = linux_install.run_limits(config.run)
        expected = linux.Expected(output_size, output_entries, config.kit.wheel, config.kit.sha256)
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
        return selftest.exit_code(results)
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
