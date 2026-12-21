"""The launch probe in both states, on real WSL (CI only, a disposable machine; never an owner's).

A probe that cannot be shown to fail has not been shown to work. In a throwaway instance from
the pinned image, the kit's own probe (hosts/windows_probe.py) is started three times:

  A  interop on (a new instance, no wsl.conf): must be started or interop_live, never a refusal;
  B  wsl.conf switches interop off, but the instance has not restarted (wsl.conf is read only at
     an instance's start): the same, never a refusal;
  C  after wsl --terminate, so that wsl.conf applies: must be refused_silent.

A sleeping process keeps the instance running through A and B, and a marker in /run (a tmpfs
that every start of the instance makes anew) shows that B ran in the same start and C in a new
one. Usage: probe_states.py <image.tar.gz> <folder for the instance>
"""

from __future__ import annotations

import os
import subprocess
import sys

from agent_airlock.hosts import windows_probe as wp
from agent_airlock.hosts.command import RealHost
from agent_airlock.hosts.windows import wsl_exec
from agent_airlock.hosts.windows_install import parse_wsl_version

NAME = "airlock-probe-states"
USER = "trial"
MARKER = "/run/airlock-probe-states"
CONF = b"[interop]\nenabled = false\n"
EXPECTED = {
    "A": wp.FAILED,
    "B": wp.FAILED,
    "C": (wp.REFUSED_SILENT,),
}


def judge(verdicts: dict[str, str], marker: dict[str, bool]) -> list[str]:
    """What went against the expectations; empty when the run shows the probe works."""
    wrong = [
        f"state {state}: {verdicts.get(state)}, expected one of {', '.join(allowed)}"
        for state, allowed in EXPECTED.items()
        if verdicts.get(state) not in allowed
    ]
    if not marker.get("B", False):
        wrong.append("state B did not run in the same start of the instance as A")
    if marker.get("C", True):
        wrong.append("state C did not run in a new start of the instance")
    return wrong


def version_lines(found: tuple[int, int, int] | None, passed: bool) -> list[str]:
    """For the workflow (GITHUB_OUTPUT): the WSL version this ran on, whether it is newer than the
    one the probe was last confirmed on, and whether the run passed. A pass on a newer version
    is evidence to record (windows_probe.CONFIRMED_WSL, .github/wsl_source.json)."""
    here = "unknown" if found is None else "{}.{}.{}".format(*found)
    newer = found is not None and found > wp.CONFIRMED_WSL
    return [
        f"wsl_version={here}",
        f"newer={'true' if newer else 'false'}",
        f"passed={'true' if passed else 'false'}",
    ]


def report(passed: bool) -> None:
    done = run("wsl.exe", "--version")
    found = parse_wsl_version(done.stdout) if done.returncode == 0 else None
    lines = version_lines(found, passed)
    confirmed = "{}.{}.{}".format(*wp.CONFIRMED_WSL)
    print(f"WSL version {lines[0].partition('=')[2]} (the probe was last confirmed on {confirmed})")
    target = os.environ.get("GITHUB_OUTPUT")
    if target:
        with open(target, "a", encoding="utf-8") as out:
            out.write("".join(f"{line}\n" for line in lines))


def run(*argv: str, stdin: bytes | None = None) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(list(argv), input=stdin, capture_output=True, timeout=300, check=False)


def root(*command: str, stdin: bytes | None = None) -> subprocess.CompletedProcess[bytes]:
    return run(*wsl_exec(NAME, "root"), *command, stdin=stdin)


def marked() -> bool:
    return root("test", "-e", MARKER).returncode == 0


def launch(host: RealHost, probe: wp.Probe, state: str) -> str:
    found, removed = wp.launch(host, NAME, USER, probe)
    print(f"state {state}: {wp.describe(found)}: {found.verdict}: {found.reason}")
    for line in found.stderr_tail:
        print(f"state {state}: stderr | {line}")
    if not removed:
        print(f"state {state}: the probe's folder could not be removed")
    return found.verdict


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print(__doc__)
        return 2
    image, folder = argv
    host = RealHost()
    probe = wp.load_probe(host, os.environ)
    if isinstance(probe, str):
        print(f"no verified probe: {probe}")
        return 1
    if run("wsl.exe", "--import", NAME, folder, image, "--version", "2").returncode != 0:
        print("the throwaway instance could not be imported")
        return 1
    keep: subprocess.Popen[bytes] | None = None
    verdicts: dict[str, str] = {}
    marker: dict[str, bool] = {}
    try:
        if root("useradd", "--create-home", USER).returncode != 0:
            print(f"{USER} could not be created")
            return 1
        keep = subprocess.Popen([*wsl_exec(NAME, "root"), "sleep", "900"])
        if root("touch", MARKER).returncode != 0:
            print("the marker could not be written")
            return 1
        verdicts["A"] = launch(host, probe, "A")
        if root("tee", "/etc/wsl.conf", stdin=CONF).returncode != 0:
            print("wsl.conf could not be written")
            return 1
        verdicts["B"] = launch(host, probe, "B")
        marker["B"] = marked()
        keep.kill()
        keep.wait()
        keep = None
        run("wsl.exe", "--terminate", NAME)
        verdicts["C"] = launch(host, probe, "C")
        marker["C"] = marked()
    finally:
        if keep is not None:
            keep.kill()
            keep.wait()
        run("wsl.exe", "--unregister", NAME)
    wrong = judge(verdicts, marker)
    for line in wrong:
        print(f"wrong: {line}")
    if not wrong:
        print("the probe refuses only where interop is off in the running instance")
    report(not wrong)
    return 1 if wrong else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
