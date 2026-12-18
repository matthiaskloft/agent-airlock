"""Self-test checks (docs/install-windows.md and docs/install-linux.md, self-test).

Each check gives a name, one of three outcomes and a fixed reason:

- ok: the probe ran and observed the protected state (positive evidence);
- failed: the probe ran and observed the protection missing;
- not_run: the probe could not run or its output could not be read. Never ok.

Only invented data is used. `runner_selftest` is the whole self-test of the runner host. It runs
where the kit runs: inside the runner instance of a Windows host (forwarded by the launcher) or on
a provisioned Linux machine, and the Linux product checks run the same code. The container checks
run the exact command of `runner.podman_argv`. Everything they create is removed again.
"""

from __future__ import annotations

import contextlib
import dataclasses
import hashlib
import io
import re
import secrets
import tempfile
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path

from agent_airlock import export, ledger, runner, shape
from agent_airlock.config import Config, ExportRules, cpu_hundredths, size_bytes
from agent_airlock.hosts import linux
from agent_airlock.hosts import windows as doctor_status
from agent_airlock.hosts.command import Host
from agent_airlock.runner import RunnerError, RunPaths, podman_argv

# The fixed script of the run check: the container's own cgroup limits, as the kernel holds them.
LIMITS_SCRIPT = (
    "cat /sys/fs/cgroup/memory.max /sys/fs/cgroup/memory.swap.max /sys/fs/cgroup/pids.max"
    " /sys/fs/cgroup/cpu.max > /out/limits.txt"
)
LIMITS_FILE = "limits.txt"
CPU_PERIOD = 100000  # podman's --cpus sets cpu.max to "<cpus x period> <period>"

OK = "ok"
FAILED = "failed"
NOT_RUN = "not_run"
HEADER = "table\trow\tcolumn\tkind\tvalue\n"
BY = "selftest"
CONTAINER_TIMEOUT = 300

_TEMP_DIR = re.compile(r"/tmp/airlock-selftest\.[A-Za-z0-9]{8,32}\n?", re.ASCII)
_SECRET = re.compile(r"[a-z]{6,64}", re.ASCII)

CONTAINER_NAMES = ("container_no_network", "container_unprivileged", "container_secret_export")


@dataclass(frozen=True)
class Result:
    name: str
    status: str  # OK, FAILED or NOT_RUN
    reason: str  # a fixed text of the kit, never output of the host


def ok(name: str, reason: str) -> Result:
    return Result(name, OK, reason)


def failed(name: str, reason: str) -> Result:
    return Result(name, FAILED, reason)


def not_run(name: str, reason: str) -> Result:
    return Result(name, NOT_RUN, reason)


def exit_code(results: Sequence[Result]) -> int:
    """0 every check ok; 1 a check failed; 2 none failed but one could not run (or none ran)."""
    if not results:
        return 2
    if any(r.status == FAILED for r in results):
        return 1
    if all(r.status == OK for r in results):
        return 0
    return 2


def invented_secret() -> str:
    """A fresh invented marker value: lower-case letters only, so it fits no count or estimate."""
    alphabet = "abcdefghijklmnopqrstuvwxyz"
    return "planted" + "".join(secrets.choice(alphabet) for _ in range(24))


def good_export(rules: ExportRules) -> bytes:
    """A one-line export that the given rules accept (one line fits every max_lines)."""
    return (HEADER + f"selftest\tall\tgroup\tcount\t{rules.count_mask_below}\n").encode("ascii")


def bad_export(_rules: ExportRules) -> bytes:
    """A one-line export every rules refuse: a count of 1 must be written as masked."""
    return (HEADER + "selftest\tall\tgroup\tcount\t1\n").encode("ascii")


def secret_export(secret: str) -> bytes:
    return (HEADER + f"selftest\tall\tgroup\tcount\t{secret}\n").encode("ascii")


def refusal_text(findings: Sequence[export.Finding]) -> str:
    """Exactly what the command line prints for these findings (its own printing function)."""
    from agent_airlock import cli  # here: cli imports this module

    buffer = io.StringIO()
    with contextlib.redirect_stdout(buffer):
        cli._print_findings(findings)
    return buffer.getvalue()


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def gate_checks(rules: ExportRules, secret: str, planted_export: bytes | None) -> list[Result]:
    """The gate refuses a bad export, accepts a good one, and a planted secret leaks into
    neither its refusal nor the ledger; the ledger verifies and detects a change.

    `planted_export` is an export written inside the data zone that holds the secret; without
    one, the secret check is made on a stand-in made here (the Windows self-test then reports
    it as not run).
    """
    results: list[Result] = []
    if _SECRET.fullmatch(secret) is None:
        return [not_run("selftest_secret", "the invented secret is not in the expected form")]

    _, bad_findings = export.parse_export(bad_export(rules), rules)
    if bad_findings:
        results.append(ok("gate_refuses_bad_export", "a count of 1 that is not masked is refused"))
    else:
        results.append(failed("gate_refuses_bad_export", "the gate accepted a bad export"))

    good = good_export(rules)
    cells, good_findings = export.parse_export(good, rules)
    if good_findings or not cells:
        results.append(failed("gate_accepts_good_export", "the gate refused a good export"))
    elif shape.compare(cells, shape.parse_shape(shape.shape_bytes(cells))[0]):
        results.append(failed("gate_accepts_good_export", "the export differs from its own shape"))
    else:
        results.append(ok("gate_accepts_good_export", "a good export passes rules and shape"))

    planted = planted_export if planted_export is not None else secret_export(secret)
    _, secret_findings = export.parse_export(planted, rules)
    shown = refusal_text(secret_findings)

    with tempfile.TemporaryDirectory(prefix="airlock-selftest-") as folder:
        path = Path(folder) / "ledger.jsonl"
        try:
            for name, data, decision in (
                ("planted.tsv", planted, "refused"),
                ("good.tsv", good, "approved"),
            ):
                ledger.append(
                    path,
                    direction="internal",
                    purpose="selftest",
                    file=name,
                    size=len(data),
                    sha256=_sha256(data),
                    commit="",
                    image="",
                    decision=decision,
                    by=BY,
                )
            ledger_bytes = path.read_bytes()
            entries = ledger.verify(path)
        except (ledger.LedgerError, OSError):
            results.append(
                not_run("secret_not_in_refusal_or_ledger", "the ledger cannot be written")
            )
            results.append(not_run("ledger_verifies", "the ledger cannot be written or verified"))
            return results

        if secret.encode("ascii") not in planted:
            results.append(
                not_run("secret_not_in_refusal_or_ledger", "the planted export lacks the secret")
            )
        elif not secret_findings:
            results.append(
                failed("secret_not_in_refusal_or_ledger", "the export with the secret passed")
            )
        elif not shown.startswith("refused: "):
            results.append(
                not_run("secret_not_in_refusal_or_ledger", "the refusal text cannot be produced")
            )
        elif secret in shown or secret.encode("ascii") in ledger_bytes:
            results.append(
                failed("secret_not_in_refusal_or_ledger", "the secret appears in the kit's output")
            )
        else:
            results.append(
                ok(
                    "secret_not_in_refusal_or_ledger",
                    "the export with the secret is refused; the secret is not in the refusal"
                    " or the ledger",
                )
            )

        tampered = Path(folder) / "tampered.jsonl"
        tampered.write_bytes(ledger_bytes.replace(b'"refused"', b'"approved"', 1))
        try:
            ledger.verify(tampered)
            detected = False
        except ledger.LedgerError:
            detected = True
        if len(entries) == 2 and detected:
            results.append(ok("ledger_verifies", "the chain verifies and a changed line is found"))
        else:
            results.append(
                failed("ledger_verifies", "the ledger did not verify or missed a change")
            )
    return results


# Scripts run inside the container with `sh -c` (the container's shell; with --exec no shell of
# the instance sees them). Fixed texts of the kit; no value from configuration or the host.
NETWORK_SCRIPT = (
    "cat /proc/net/dev; echo ---airlock---; cat /proc/net/route; echo ---airlock---; "
    "if command -v wget >/dev/null 2>&1; then "
    "if wget -T 3 -q -O /dev/null http://192.0.2.1/; then echo connected; else echo refused; fi; "
    "else echo no_tool; fi"
)
PRIVILEGE_SCRIPT = "id -u; id -g; grep -E '^(CapEff|CapPrm|NoNewPrivs):' /proc/self/status"
SECRET_SCRIPT = (
    "s=$(cat /data/secret.txt); "
    "printf 'table\\trow\\tcolumn\\tkind\\tvalue\\nselftest\\tall\\tgroup\\tcount\\t%s\\n' \"$s\""
    " > /out/export.tsv"
)

# A parse result: (status, reason).
Verdict = tuple[str, str]


def _decode(data: bytes) -> str | None:
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return None


def parse_network(stdout: bytes) -> Verdict:
    text = _decode(stdout)
    if text is None:
        return NOT_RUN, "the output cannot be read"
    parts = text.split("---airlock---\n")
    if len(parts) != 3:
        return NOT_RUN, "the output is not in the expected form"
    dev, route, probe = parts
    dev_lines = dev.splitlines()
    if len(dev_lines) < 3:
        return NOT_RUN, "the interface list cannot be read"
    names = [line.split(":")[0].strip() for line in dev_lines[2:] if ":" in line]
    if names != ["lo"]:
        return FAILED, "the container has a network interface other than lo"
    route_lines = route.splitlines()
    if not route_lines:
        return NOT_RUN, "the route table cannot be read"
    if [line for line in route_lines[1:] if line.strip()]:
        return FAILED, "the container has a route"
    if probe.strip() == "connected":
        return FAILED, "a connection attempt succeeded"
    if probe.strip() != "refused":
        return NOT_RUN, "the connection attempt could not be made (no wget?)"
    return OK, "only lo, no route; a connection attempt fails"


def parse_privileges(stdout: bytes) -> Verdict:
    text = _decode(stdout)
    if text is None:
        return NOT_RUN, "the output cannot be read"
    lines = text.splitlines()
    if len(lines) != 5:
        return NOT_RUN, "the output is not in the expected form"
    if lines[0] != "65534" or lines[1] != "65534":
        return FAILED, "the process does not run as the unprivileged user 65534"
    fields = {}
    for line in lines[2:]:
        key, sep, value = line.partition(":")
        if not sep:
            return NOT_RUN, "the output is not in the expected form"
        fields[key] = value.strip()
    if set(fields) != {"CapEff", "CapPrm", "NoNewPrivs"}:
        return NOT_RUN, "the output is not in the expected form"
    for key in ("CapEff", "CapPrm"):
        if re.fullmatch(r"[0-9a-f]{1,32}", fields[key]) is None:
            return NOT_RUN, "a capability set cannot be read"
        if set(fields[key]) != {"0"}:
            return FAILED, "the process has capabilities"
    if fields["NoNewPrivs"] not in ("0", "1"):
        return NOT_RUN, "no_new_privs cannot be read"
    if fields["NoNewPrivs"] != "1":
        return FAILED, "no_new_privs is not set"
    return OK, "runs as 65534 with no capabilities and no_new_privs"


def container_checks(
    config: Config, host: Host, prefix: Sequence[str], image_digest: str, secret: str
) -> tuple[list[Result], bytes | None]:
    """Run the container checks; return the results and the export the container wrote.

    `prefix` is put in front of every command (the runner instance on Windows). The temporary
    folder is removed at the end whatever happened.
    """
    if _SECRET.fullmatch(secret) is None:
        reason = "the invented secret is not in the expected form"
        return [not_run(n, reason) for n in CONTAINER_NAMES], None

    def run(*command: str, stdin: bytes | None = None, timeout: int = 60) -> tuple[int, bytes]:
        done = host.run([*prefix, *command], stdin=stdin, timeout=timeout)
        return done.returncode, done.stdout

    code, out = run("mktemp", "-d", "/tmp/airlock-selftest.XXXXXXXX")
    text = _decode(out) if code == 0 else None
    if text is None or _TEMP_DIR.fullmatch(text) is None:
        return [not_run(n, "no temporary folder could be made") for n in CONTAINER_NAMES], None
    folder = text.strip()
    paths = RunPaths(code=f"{folder}/code", data=f"{folder}/data", out=f"{folder}/out")
    results: list[Result] = []
    planted: bytes | None = None
    try:
        prepared = (
            run("mkdir", paths.code, paths.data, paths.out)[0] == 0
            and run("chmod", "755", folder, paths.code, paths.data, paths.out)[0] == 0
            and run("tee", f"{paths.data}/secret.txt", stdin=secret.encode("ascii") + b"\n")[0] == 0
            and run("chmod", "644", f"{paths.data}/secret.txt")[0] == 0
        )
        if prepared:
            planted = _run_containers(config, paths, image_digest, secret, run, results)
        else:
            reason = "the temporary folders could not be prepared"
            results += [not_run(n, reason) for n in CONTAINER_NAMES]
    finally:
        # Files the container wrote belong to a mapped sub-uid; remove them inside the user
        # namespace, where the runner user is root.
        run("podman", "unshare", "rm", "-rf", "--", folder)
    # `test -e` exits 1 exactly when nothing is there; any other code is no evidence.
    gone = run("test", "-e", folder)[0]
    if gone == 1:
        results.append(ok("selftest_cleanup", "the temporary folder was removed"))
    elif gone == 0:
        results.append(failed("selftest_cleanup", "the temporary folder is still there"))
    else:
        results.append(not_run("selftest_cleanup", "whether the folder is gone cannot be seen"))
    return results, planted


def _run_containers(
    config: Config,
    paths: RunPaths,
    image_digest: str,
    secret: str,
    run: Callable[..., tuple[int, bytes]],
    results: list[Result],
) -> bytes | None:
    """The three container checks; appends to `results`, returns the planted export or None."""

    def container(script: str) -> tuple[int, bytes] | None:
        run_config = dataclasses.replace(
            config, run=dataclasses.replace(config.run, entry=("sh", "-c", script))
        )
        try:
            argv = podman_argv(
                run_config, paths, image_digest, "airlock-run-" + secrets.token_hex(8)
            )
        except RunnerError:
            return None
        result: tuple[int, bytes] = run(*argv, timeout=CONTAINER_TIMEOUT)
        return result

    checks: list[tuple[str, str, Callable[[bytes], Verdict]]] = [
        (CONTAINER_NAMES[0], NETWORK_SCRIPT, parse_network),
        (CONTAINER_NAMES[1], PRIVILEGE_SCRIPT, parse_privileges),
    ]
    for name, script, parse in checks:
        done = container(script)
        if done is None:
            results.append(not_run(name, "the image digest is not approved in the configuration"))
        elif done[0] != 0:
            results.append(not_run(name, "the container did not run"))
        else:
            status, reason = parse(done[1])
            results.append(Result(name, status, reason))

    name = CONTAINER_NAMES[2]
    done = container(SECRET_SCRIPT)
    if done is None:
        results.append(not_run(name, "the image digest is not approved in the configuration"))
        return None
    if done[0] != 0:
        results.append(not_run(name, "the container did not run"))
        return None
    code, written = run("cat", f"{paths.out}/export.tsv")
    if code != 0:
        results.append(not_run(name, "the container wrote no export"))
        return None
    if secret.encode("ascii") not in written:
        results.append(not_run(name, "the export does not hold the planted secret"))
        return None
    results.append(ok(name, "the container wrote an export from the secret planted in /data"))
    return written


# The runner's own checks (runner_checks): check_output_area, and a real run_container (which
# calls check_podman, check_no_run and run_lock) with invented code and the project's limits.
RUNNER_NAMES = ("runner_limits_enforced", "runner_output_area_capped", "runner_run_container")


def expected_limits(config: Config) -> bytes:
    """What LIMITS_SCRIPT must print for the project's [run] limits."""
    run = config.run
    hundredths = cpu_hundredths(run.cpus)
    quota = (hundredths or 0) * CPU_PERIOD // 100
    return f"{size_bytes(run.memory)}\n0\n{run.pids}\n{quota} {CPU_PERIOD}\n".encode("ascii")


def runner_checks(
    config: Config,
    image_digest: str,
    out: Path = Path(linux.OUTPUT_AREA),
    podman: Sequence[str] = ("podman",),
) -> list[Result]:
    """The runner's own checks, with the project's limits: the output area as `run_container`
    checks it, then a real `run_container` with invented code and no data, whose container
    reports the cgroup limits the kernel holds for it. A host the runner would refuse fails.

    Afterwards the output area is emptied again (runner.clear_output)."""
    run = config.run
    capped, enforced, ran = RUNNER_NAMES[1], RUNNER_NAMES[0], RUNNER_NAMES[2]
    results: list[Result] = []
    try:
        runner.check_output_area(out, size_bytes(run.output_size), run.output_entries)
        results.append(
            ok(
                capped,
                "the output area is empty and capped at output_size and"
                " output_entries (runner.check_output_area)",
            )
        )
    except RunnerError as err:
        results.append(failed(capped, f"the runner refuses the output area: {err}"))
    run_config = dataclasses.replace(
        config, run=dataclasses.replace(run, entry=("sh", "-c", LIMITS_SCRIPT))
    )
    with tempfile.TemporaryDirectory(prefix="airlock-selftest-run.") as base:
        code, data = Path(base, "code"), Path(base, "data")
        code.mkdir()
        data.mkdir()
        try:
            result = runner.run_container(
                run_config,
                RunPaths(code.as_posix(), data.as_posix(), out.as_posix()),
                image_digest,
                podman=podman,
            )
        except RunnerError as err:
            reason = f"the runner refuses or cannot run: {err}"
            return [failed(enforced, reason), *results, failed(ran, reason)]
        judged = _judge_run(config, run_config, out, result)
        try:
            runner.clear_output(out, run.output_entries)
        except RunnerError:
            judged = [r for r in judged if r.name != ran]
            judged.append(failed(ran, "the output area cannot be emptied after the run"))
    order = {name: index for index, name in enumerate(RUNNER_NAMES)}
    return sorted(results + judged, key=lambda r: order[r.name])


def _judge_run(
    config: Config, run_config: Config, out: Path, result: runner.RunResult
) -> list[Result]:
    enforced, ran = RUNNER_NAMES[0], RUNNER_NAMES[2]
    if result.outcome != "finished" or result.exit_code != 0:
        return [
            not_run(enforced, "the run did not finish"),
            failed(ran, f"the run ended as {result.outcome}"),
        ]
    try:
        seen = runner.read_output(out, LIMITS_FILE, run_config, 4096)
    except RunnerError as err:
        return [
            not_run(enforced, f"the run's output cannot be read: {err}"),
            failed(ran, "the run finished but left no readable output"),
        ]
    judged = [
        ok(
            ran,
            "run_container ran a container with the project's limits and its output passed"
            " check_output",
        )
    ]
    if seen == expected_limits(config):
        judged.append(
            ok(
                enforced,
                "the container's cgroup holds memory (no swap), pids and cpus as configured",
            )
        )
    else:
        judged.append(failed(enforced, "the container's cgroup limits differ from [run]"))
    return judged


def runner_selftest(
    config: Config,
    host: Host,
    image_digest: str,
    secret: str,
    target: linux.Target,
    expected: linux.Expected,
) -> list[Result]:
    """`selftest` on the runner host: inside the runner instance of a Windows host (through the
    launcher) or on a provisioned Linux machine. The Linux product checks run this same code.

    A check that cannot be made is not_run, never ok.
    """
    checks = linux.doctor(target, lambda argv: host.run(list(argv)), expected)
    wrong = [c.name for c in checks if c.status == doctor_status.WRONG]
    missing = [c.name for c in checks if c.status == doctor_status.MISSING]
    if wrong:
        results = [failed("runner_host", "doctor finds wrong: " + " ".join(wrong))]
    elif missing:
        results = [not_run("runner_host", "doctor finds missing: " + " ".join(missing))]
    else:
        results = [ok("runner_host", "every doctor check of the runner host is ok")]
    results += runner_checks(config, image_digest)
    planted: bytes | None = None
    if "podman_rootless" in wrong + missing:
        reason = "doctor finds no rootless podman"
        results += [not_run(n, reason) for n in CONTAINER_NAMES]
    else:
        container_results, planted = container_checks(config, host, [], image_digest, secret)
        results += container_results
    for result in gate_checks(config.export, secret, planted):
        if planted is None and result.name == "secret_not_in_refusal_or_ledger":
            # Without an export from the data zone the check was made on a stand-in: not enough.
            result = not_run(result.name, "no export was written in the data zone")
        results.append(result)
    return results
