"""CI only: the agent instance's start-up gap on real WSL. Never run on a person's machine.

WSL starts sessions while the agent instance's boot script still runs. This probe shows that a
program started as the agent user in that gap (with `wsl --exec`, which skips the waiting
shell) finds no home and no credentials, and does not live past the boot script's last step.

Usage:
  gap_probe.py gated <instance> <user>     the installed agent instance: every rule must hold
  gap_probe.py counter <instance> <user>   a throwaway copy whose home is not behind the boot
                                           script: an early attempt must see the credentials

Both plant a dummy credentials file in the agent's home, `wsl --shutdown` (gated) or
`wsl --terminate` the instance (counter), then from the first moment start:
- one long-lived program (the lurker) that looks again and again; and
- SAMPLERS threads that start short programs, one after another, for WINDOW seconds.

Each look reads the credentials and the home first, then the marker; then, in a second look,
the marker first, then the credentials and the shares. A first look that saw no marker was
made before the boot script's last step; a second look that saw it was made after.
"""

from __future__ import annotations

import subprocess
import sys
import threading
import time
from dataclasses import dataclass, field

from agent_airlock.hosts import agent_room

WSL = "wsl.exe"
CREDENTIALS = ".airlock-ci-credentials"
SAMPLERS = 4
WINDOW = 25.0
LURKER_LIMIT = 60
SHARES = " ".join(agent_room.CLOSED_MOUNTS)
HOME = agent_room.HOME_PATH
LOOK = (
    f"c=0; [ -e {HOME}/{CREDENTIALS} ] && c=1; h=$(ls -A {HOME} 2>/dev/null | wc -l);"
    f" m=0; [ -e {agent_room.READY_PATH} ] && m=1;"
)
SAMPLE = (
    LOOK + f" m2=0; [ -e {agent_room.READY_PATH} ] && m2=1;"
    f" c2=0; [ -e {HOME}/{CREDENTIALS} ] && c2=1; s=;"
    f" for x in {SHARES}; do mountpoint -q $x && s=$s,$x; done;"
    ' echo "sample c=$c h=$h m=$m m2=$m2 c2=$c2 s=${s:-none} end"'
)
LURKER = f'while :; do {LOOK} echo "lurker c=$c h=$h m=$m end"; sleep 0.05; done'


@dataclass
class Look:
    fields: dict[str, str]

    def __getitem__(self, key: str) -> str:
        return self.fields[key]


def parse(text: str, kind: str) -> list[Look]:
    found = []
    for line in text.splitlines():
        words = line.split()
        if words[:1] != [kind] or words[-1:] != ["end"]:
            continue  # a look cut short (its program was stopped)
        found.append(Look(dict(w.split("=", 1) for w in words[1:-1])))
    return found


@dataclass
class Result:
    samples: list[Look] = field(default_factory=list)
    lurker: list[Look] = field(default_factory=list)
    lurker_ended: bool = False
    lurker_code: int | None = None


def judge_gated(result: Result) -> list[str]:
    """Every failure of the rules for the installed agent instance; empty if all hold."""
    bad = []
    early = [s for s in result.samples if s["m"] == "0"]
    late = [s for s in result.samples if s["m2"] == "1"]
    if not early:
        bad.append("no look before the marker: the gap was not hit, nothing is shown")
    if not late:
        bad.append("no look after the marker: the boot script never finished")
    bad += [
        f"before the marker, the home was seen: {s.fields}"
        for s in early
        if s["c"] != "0" or s["h"] != "0"
    ]
    bad += [f"after the marker, no credentials: {s.fields}" for s in late if s["c2"] != "1"]
    bad += [
        f"after the marker, a share still mounted: {s.fields}" for s in late if s["s"] != "none"
    ]
    seen = [x for x in result.lurker if x["c"] != "0" or x["h"] != "0"]
    if not result.lurker or result.lurker[0]["m"] != "0":
        bad.append("the lurker did not start before the marker")
    if seen:
        bad.append(f"the lurker saw the home: {seen[0].fields}")
    if not result.lurker_ended:
        bad.append("the lurker outlived the boot script's last step")
    return bad


def judge_counter(result: Result) -> list[str]:
    """The counter-test passes when an early look did see what the gate keeps out."""
    early = [s for s in result.samples if s["m"] == "0"] + [
        x for x in result.lurker if x["m"] == "0"
    ]
    if any(x["c"] == "1" for x in early):
        return []
    return [f"no early look saw the credentials without the gate ({len(early)} early looks)"]


def wsl(*args: str, timeout: float = 120) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run([WSL, *args], capture_output=True, timeout=timeout, check=False)


def root(instance: str, script: str) -> subprocess.CompletedProcess[bytes]:
    return wsl("-d", instance, "-u", "root", "--exec", "/bin/sh", "-c", script)


def probe(instance: str, user: str, data: str, restart: list[str]) -> Result:
    planted = root(
        instance,
        f"printf 'dummy, not a secret' > {data}/{CREDENTIALS} && chown {user}:{user}"
        f" {data}/{CREDENTIALS} && chmod 0600 {data}/{CREDENTIALS}",
    )
    assert planted.returncode == 0, planted
    print(f"== planted {data}/{CREDENTIALS}; {' '.join(restart)}")
    assert wsl(*restart).returncode == 0
    result = Result()
    lock = threading.Lock()

    def lurk() -> None:
        try:
            done = wsl(
                "-d", instance, "-u", user, "--exec", "/bin/sh", "-c", LURKER, timeout=LURKER_LIMIT
            )
        except subprocess.TimeoutExpired as err:
            out = err.stdout or b""
            result.lurker = parse(out.decode("ascii", "replace"), "lurker")
            return
        result.lurker = parse(done.stdout.decode("ascii", "replace"), "lurker")
        result.lurker_ended, result.lurker_code = True, done.returncode

    def sample() -> None:
        end = time.monotonic() + WINDOW
        while time.monotonic() < end:
            done = wsl("-d", instance, "-u", user, "--exec", "/bin/sh", "-c", SAMPLE, timeout=60)
            with lock:
                result.samples += parse(done.stdout.decode("ascii", "replace"), "sample")

    threads = [threading.Thread(target=lurk)]
    threads += [threading.Thread(target=sample) for _ in range(SAMPLERS)]
    for t in threads:
        t.start()
        time.sleep(0.02)
    for t in threads:
        t.join()
    early = sum(s["m"] == "0" for s in result.samples)
    print(
        f"== {len(result.samples)} looks, {early} before the marker; the lurker made"
        f" {len(result.lurker)} looks, ended: {result.lurker_ended} (exit {result.lurker_code})"
    )
    for s in result.samples[:3] + [s for s in result.samples if s["m"] == "0"][:5]:
        print(f"   sample {s.fields}")
    for x in result.lurker[:2] + result.lurker[-2:]:
        print(f"   lurker {x.fields}")
    return result


def main(argv: list[str]) -> int:
    mode, instance, user = argv
    if mode == "gated":
        result = probe(instance, user, agent_room.DATA_PATH, ["--shutdown"])
        bad = judge_gated(result)
        rules = root(instance, "nft list table inet airlock_agent >/dev/null && echo loaded")
        print(f"== after the probe, as root: rules {rules.stdout.decode().strip() or 'missing'}")
        if rules.returncode != 0:
            bad.append("the rules are not loaded")
        root(instance, f"rm -f {agent_room.DATA_PATH}/{CREDENTIALS}")
    else:
        # The throwaway copy: the home lies directly at HOME_PATH, as without the measure.
        switched = root(
            instance,
            f"rm -rf {HOME} && mv {agent_room.DATA_PATH} {HOME} && chown {user}:{user} {HOME}",
        )
        assert switched.returncode == 0, switched
        result = probe(instance, user, HOME, ["--terminate", instance])
        bad = judge_counter(result)
    for line in bad:
        print(f"== FAILED: {line}")
    print("== passed" if not bad else "== failed")
    return 1 if bad else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
