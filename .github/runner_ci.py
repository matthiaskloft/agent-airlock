"""CI only: what the CI jobs cannot do with the plain commands. Never run on a person's machine.

The jobs run `airlock provision --apply`, `airlock install --apply` and `airlock doctor` as an
owner would. This script writes their configuration and runs the self-test with an image pulled
fresh in CI, whose ID cannot be in a configuration written before (it is approved for that run
only).

Usage:
  runner_ci.py write-config <wheel> <out.toml> <owner draft> <pins draft>
                            [<image url> <sha256> <checksums>]
                                  the project's file, and the drafts of the owner's two files
  runner_ci.py windows-agent-selftest <config.toml>
  runner_ci.py probe-signature                         (what the probe's check sees)
  runner_ci.py windows-pull-image                       (the pinned image, as the owner pulls it)
  runner_ci.py image-id ref|id                          (the pinned test image)
  runner_ci.py expect <open checks, comma-separated or -> <names> -- <command...>
                                  names: windows-doctor, windows-selftest, linux-selftest

`expect` runs an owner's command, prints all it printed, and passes only if it printed every
check of <names> exactly once and no other, each `ok` except exactly the named open ones (which
must not be ok), and exited 0 (1 when a check is open): a known gap (WSL's own shares) stays
visible in the log and is proved to be found.
"""

from __future__ import annotations

import hashlib
import os
import re
import subprocess
import sys
from pathlib import Path

from agent_airlock import cli, owner, selftest
from agent_airlock.config import Config, owner_config
from agent_airlock.hosts import (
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

[run]
entry = ["sh", "-c", "true"]
steps = ["run"]
code = ["analysis.R"]
memory = "256m"
pids = 64
cpus = "1"
time_limit = 120
log_size = "64k"
"""
# The draft of the owner's settings (docs/formats.md, section 1.2), for `airlock settings`.
OWNER = """\
[export]
estimate_digits = 4
n_base = 10
count_base = 1
count_mask_below = 10

[limits]
runs_per_day = 2

[run]
output_size = "64m"
output_entries = 1000

[maximum]
max_lines = 100
memory = "256m"
pids = 64
cpus = "1"
time_limit = 120
log_size = "64k"

[hosts]
kit = "ci-kit"

{host}
[image]
# busybox 1.37.0 for linux/amd64, pinned before install as an owner pins it: the image ID
# (the digest of its configuration), which `podman image inspect --format {{{{.Id}}}}` shows
# after `podman pull docker.io/library/busybox@sha256:aa0fa572...` (the manifest digest).
digests = ["sha256:6829467b9c16a1c6e24da47133fdfd63f0a297a39d39e3d642c3454b2d03ceb2"]
"""
# Each host's file has only the table of its own platform.
LINUX_HOST = """\
[hosts.linux]
user = "airlock"
"""
WINDOWS_HOST = """\
[hosts.windows]
agent_distribution = "airlock-agents-nodata"
runner_distribution = "airlock-runner-offline"
agent_user = "agent"
runner_user = "runner"
image = "ubuntu-noble-wsl"
"""
TEST_IMAGE_REF = (
    "docker.io/library/busybox@sha256:"
    "aa0fa572d0630601cc88d8f42cd617c4703cef2448bef4a1dbfdcd7c64c39e8a"
)
TEST_IMAGE_ID = "sha256:6829467b9c16a1c6e24da47133fdfd63f0a297a39d39e3d642c3454b2d03ceb2"
# The draft of the owner's pins file (docs/formats.md, section 1.1): what `airlock pins`
# installs where only the administrator may write. The owner's settings only name entries.
PINS_KIT = """\
[kit.ci-kit]
wheel = "{wheel}"
sha256 = "{sha}"
"""
PINS_IMAGE = """
[image.ubuntu-noble-wsl]
url = "{url}"
sha256 = "{sha}"
checksums = "{checksums}"
"""


def show(done: windows.CommandResult) -> None:
    print(f"   exit {done.returncode}")
    for line in done.stdout.decode("utf-8", "replace").splitlines()[-60:]:
        print(f"   out | {line}")
    for line in done.stderr.decode("utf-8", "replace").splitlines()[-20:]:
        print(f"   err | {line}")


def windows_pull_image(config: Config, host: RealHost) -> int:
    """The owner's step after install (docs/install-windows.md): pull the pinned image into the
    runner user's own Podman store inside the runner instance, by its manifest digest, and
    compare its ID with the pin in [image] digests."""
    win = config.windows
    user = ["wsl.exe", "-d", win.runner_distribution, "-u", win.runner_user, "--exec"]
    uid = host.run([*user, "id", "-u"]).stdout.decode().strip()
    env = ["env", f"XDG_RUNTIME_DIR=/run/user/{uid}"]
    print(f"== podman pull {TEST_IMAGE_REF}, as {win.runner_user}")
    show(host.run([*user, *env, "podman", "pull", TEST_IMAGE_REF], timeout=600))
    found = host.run(
        [*user, *env, "podman", "image", "inspect", "--format", "{{.Id}}", TEST_IMAGE_REF]
    )
    image_id = "sha256:" + found.stdout.decode().strip()
    print(f"== image ID {image_id}; pinned {TEST_IMAGE_ID}")
    return 0 if image_id == TEST_IMAGE_ID and image_id in config.image_digests else 1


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


# The exact check names each owner's command must print.
NAMES = {
    "windows-doctor": (
        *windows.ALL_CHECK_NAMES,
        "pins_owner_only",
        "runner_pins_are_installed",
        cli.OWNER_NAME,
        "runner_owner_settings_are_installed",
        cli.CHANGE_NAME,
        cli.VAULTS_NAME,
    ),
    "windows-selftest": (
        windows_selftest.WSL_HOST_NAME,
        *windows_selftest.AGENT_NAMES,
        "runner_host",
        *selftest.RUNNER_NAMES,
        selftest.CODE_NAME,
        *selftest.CONTAINER_NAMES,
        selftest.CLEANUP_NAME,
        *selftest.FLOW_NAMES,
        cli.PINS_NAME,  # added by the command line: this machine's two owner files
        cli.OWNER_NAME,
        cli.RUNNER_PINS_NAME,  # and, in the runner part, the copies inside the runner instance
        cli.RUNNER_OWNER_NAME,
    ),
    "linux-selftest": (
        "runner_host",
        *selftest.RUNNER_NAMES,
        selftest.CODE_NAME,
        *selftest.CONTAINER_NAMES,
        selftest.CLEANUP_NAME,
        *selftest.FLOW_NAMES,
        cli.RUNNER_PINS_NAME,
        cli.RUNNER_OWNER_NAME,
    ),
}


def expect(open_names: set[str], names: tuple[str, ...], command: list[str]) -> int:
    done = subprocess.run(command, capture_output=True, check=False)
    text = done.stdout.decode("utf-8", "replace")
    print(text, end="")
    print(done.stderr.decode("utf-8", "replace"), end="", file=sys.stderr)
    seen: dict[str, str] = {}
    order: list[str] = []
    for line in text.splitlines():
        match = _CHECK_LINE.fullmatch(line.strip())
        if match is not None:
            seen[match.group(2)] = match.group(1)
            order.append(match.group(2))
    bad = [n for n, s in seen.items() if s != "ok" and n not in open_names]
    # CI's firewall rule lets root reach the Windows host: the kit's own rule must be shown here
    # (root reaches at least one address, the gateway among them), not the firewall-only ok an
    # owner's machine usually gives. An address Windows does not accept from WSL's network (a
    # second Hyper-V adapter, observed) is named in the result and tolerated.
    if windows_selftest.FIREWALL_NOTE in text:
        bad.append("agent_no_windows_host (firewall only; the kit's rule was not shown)")
    for line in text.splitlines():
        if line.startswith("ok      agent_no_windows_host") and " NOTE: " in line:
            gateway = line.split("(", 1)[1].split(",")[0].split(")")[0]
            if f"reaches {gateway}" not in line:
                bad.append("agent_no_windows_host (root did not reach the gateway)")
    unseen = [n for n in open_names if n not in seen]
    closed = [n for n in open_names if seen.get(n) == "ok"]
    # The exit code an owner sees: 0 when every check is ok, 1 when a named one is open.
    want_code = 1 if open_names else 0
    missing = [n for n in names if n not in seen]
    extra = [n for n in seen if n not in names]
    twice = sorted({n for n in order if order.count(n) > 1})
    print(f"== exit {done.returncode} (expected {want_code}); {len(seen)} checks")
    print(f"== open as expected (tolerated, visible): {sorted(open_names) or 'none'}")
    if bad or unseen or closed or missing or extra or twice or done.returncode != want_code:
        print(
            f"== FAILED: not ok {bad}; expected open but absent {unseen}; now ok {closed};"
            f" missing {missing}; unexpected {extra}; twice {twice};"
            f" exit {done.returncode} not {want_code}"
        )
        return 1
    return 0


def main(argv: list[str]) -> int:
    command, args = argv[0], argv[1:]
    if command == "expect":
        open_names = set() if args[0] == "-" else set(args[0].split(","))
        assert args[2] == "--"
        return expect(open_names, NAMES[args[1]], args[3:])
    host = RealHost()
    if command == "write-config":
        wheel = Path(args[0])
        settings = OWNER.format(host=WINDOWS_HOST if len(args) == 7 else LINUX_HOST)
        owner.parse(settings.encode())  # a mistake here shows now, not on the machine
        draft = PINS_KIT.format(
            wheel=wheel.name, sha=hashlib.sha256(wheel.read_bytes()).hexdigest()
        )
        if len(args) == 7:
            draft += PINS_IMAGE.format(url=args[4], sha=args[5], checksums=args[6])
        for path, text in zip(args[1:4], (CONFIG, settings, draft), strict=True):
            Path(path).write_text(text, encoding="utf-8", newline="\n")
            print(f"-- {path}:\n{text}")
        return 0
    if command == "probe-signature":
        return probe_signature(host)
    if command == "windows-pull-image":
        settings_now = owner.state().settings
        assert settings_now is not None
        return windows_pull_image(owner_config(settings_now), host)
    if command == "image-id":
        print(TEST_IMAGE_REF if args[0] == "ref" else TEST_IMAGE_ID)
        return 0
    print(f"unknown command {command}", file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
