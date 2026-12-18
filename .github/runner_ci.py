"""CI only: what the CI jobs cannot do with the plain commands. Never run on a person's machine.

The jobs run `airlock provision --apply`, `airlock install --apply` and `airlock doctor` as an
owner would. This script writes their configuration and runs the self-test with an image pulled
fresh in CI, whose ID cannot be in a configuration written before (it is approved for that run
only).

Usage:
  runner_ci.py write-config <wheel> <out.toml> [<image url> <image sha256>]
  runner_ci.py selftest <image digest>                  (Linux, as the runner user, inside)
  runner_ci.py windows-agent-selftest <config.toml>
  runner_ci.py probe-signature                         (what the probe's check sees)
  runner_ci.py windows-runner-selftest <config.toml>    (selftest inside the runner instance)
  runner_ci.py expect <open checks, comma-separated or -> -- <command...>

`expect` runs an owner's command, prints all it printed, and passes only if every check line
(`<status> <name>`) is ok except exactly the named open ones, which must not be ok: a known gap
(WSL's own shares, owner decision pending) stays visible in the log and is proved to be found.
"""

from __future__ import annotations

import dataclasses
import hashlib
import os
import re
import subprocess
import sys
from pathlib import Path

from agent_airlock import selftest
from agent_airlock.config import Config, load_config
from agent_airlock.hosts import (
    linux,
    linux_install,
    windows,
    windows_probe,
    windows_selftest,
)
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

[limits]
runs_per_day = 2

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


def probe_signature(host: RealHost) -> int:
    """The kit's own signature command for the launch probe, and its raw answer; then more
    fields of the same signature, for the record. Information only."""
    source = windows_probe.probe_source(os.environ)
    shell = windows_probe._powershell(os.environ)
    print(f"probe {source}; powershell {shell}")
    if source is None or shell is None:
        return 1
    data = host.read_bytes(source, windows_probe.MAX_PROBE_BYTES)
    size = None if data is None else len(data)
    print(f"read {size} bytes; PE {data is not None and windows_probe.is_pe(data)}")
    done = host.run(windows_probe.signature_argv(shell, source))
    print(f"exit {done.returncode}; stdout {done.stdout!r}; stderr {done.stderr[-400:]!r}")
    more = (
        f"$s = Get-AuthenticodeSignature -LiteralPath '{source}'; "
        "'Status=' + $s.Status; 'StatusMessage=' + $s.StatusMessage; "
        "'SignatureType=' + $s.SignatureType; 'IsOSBinary=' + $s.IsOSBinary; "
        "'Subject=' + $s.SignerCertificate.Subject"
    )
    extra = host.run([shell, "-NoProfile", "-NonInteractive", "-Command", more])
    print(f"exit {extra.returncode}")
    print(extra.stdout.decode("ascii", "backslashreplace"))
    print(extra.stderr.decode("ascii", "backslashreplace")[-400:])
    return 0


_CHECK_LINE = re.compile(r"(ok|failed|not_run|missing|wrong) +([a-z0-9_]+)(:.*)?")


def expect(open_names: set[str], command: list[str]) -> int:
    done = subprocess.run(command, capture_output=True, check=False)
    text = done.stdout.decode("utf-8", "replace")
    print(text, end="")
    print(done.stderr.decode("utf-8", "replace"), end="", file=sys.stderr)
    seen: dict[str, str] = {}
    for line in text.splitlines():
        match = _CHECK_LINE.fullmatch(line.strip())
        if match is not None:
            seen[match.group(2)] = match.group(1)
    bad = [n for n, s in seen.items() if s != "ok" and n not in open_names]
    unseen = [n for n in open_names if n not in seen]
    closed = [n for n in open_names if seen.get(n) == "ok"]
    print(f"== exit {done.returncode}; {len(seen)} checks")
    print(f"== open as expected (tolerated, visible): {sorted(open_names) or 'none'}")
    if bad or unseen or closed or not seen:
        print(f"== FAILED: not ok {bad}; expected open but absent {unseen}; now ok {closed}")
        return 1
    return 0


def main(argv: list[str]) -> int:
    command, args = argv[0], argv[1:]
    if command == "expect":
        names = set() if args[0] == "-" else set(args[0].split(","))
        assert args[1] == "--"
        return expect(names, args[2:])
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
    if command == "probe-signature":
        return probe_signature(host)
    if command == "windows-agent-selftest":
        results = windows_selftest.agent_selftest(
            load_config(Path(args[0])), host, note=lambda line: print(f"info    {line}")
        )
        for result in results:
            print(f"{result.status:<8}{result.name}: {result.reason}")
        return selftest.exit_code(results)
    if command == "windows-runner-selftest":
        return windows_runner_selftest(load_config(Path(args[0])), host)
    print(f"unknown command {command}", file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
