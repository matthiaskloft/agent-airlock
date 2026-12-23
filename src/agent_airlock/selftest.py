"""Self-test checks (docs/install-windows.md and docs/install-linux.md, self-test).

Each check gives a name, one of three outcomes and a fixed reason:

- ok: the probe ran and observed the protected state (positive evidence);
- failed: the probe ran and observed the protection missing;
- not_run: the probe could not run or its output could not be read. Never ok.

Only invented data is used. `runner_selftest` is the whole self-test of the runner host. It runs
where the kit runs: inside the runner instance of a Windows host (forwarded by the launcher) or on
a provisioned Linux machine, and the Linux product checks run the same code. The container checks
run the exact command of `runner.podman_argv`. The gate checks drive the installed launcher as the
owner would (`shape`, `approve`, `check`, `ledger-verify`, with the installed configuration) on a
temporary ledger in a folder the self-test makes; the run between approval and check is recorded
with `binding.start_run` and `record_run`, as there is no command for a run yet. Everything they
create is removed again.
"""

from __future__ import annotations

import contextlib
import dataclasses
import hashlib
import io
import re
import secrets
import subprocess
import tempfile
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path

from agent_airlock import binding, export, ledger, runner, shape, standin, zone
from agent_airlock.code import CodeError, code_folder, find_git, git_environment, pack, work_folder
from agent_airlock.config import Config, ExportRules, cpu_hundredths, project_text, size_bytes
from agent_airlock.hosts import linux
from agent_airlock.hosts import windows as doctor_status
from agent_airlock.hosts.command import Host
from agent_airlock.hosts.windows import CommandResult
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
VAULT = "selftest-vault"  # the label its approval names; no vault is opened
CONTAINER_TIMEOUT = 300

_TEMP_DIR = re.compile(r"/tmp/airlock-selftest\.[A-Za-z0-9]{8,32}\n?", re.ASCII)
_SECRET = re.compile(r"[a-z]{6,64}", re.ASCII)

CONTAINER_NAMES = ("container_no_network", "container_unprivileged", "container_secret_export")
# Printed after the container checks once a temporary folder was made: is it gone again.
CLEANUP_NAME = "selftest_cleanup"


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


# What `airlock check` prints for bad_export, exactly: the masking rule's finding on its data
# line (line 2 of the file, after the header).
BAD_REFUSAL = "refused: line 2: bad_value (value)\n"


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


# An invented commit for the self-test's approval.
COMMIT = "5e1f7e57" * 5
FLOW_NAMES = (
    "gate_refuses_bad_export",
    "gate_accepts_approved_export",
    "secret_not_in_kit_output",
    "ledger_verifies",
)
_BINDING_LINE = re.compile(r"binding ([0-9a-f]{64})")
# approve asks on the same line ("... type yes: ") before it prints the approval's number.
_APPROVAL_LINE = re.compile(
    rf"(?:record this approval for vault {VAULT}\? type yes: )?approval ([1-9][0-9]{{0,9}})"
)


def _line(stdout: bytes, pattern: re.Pattern[str]) -> str | None:
    """The value of the kit's own line (at column 0) of this form, if exactly one."""
    text = _decode(stdout) or ""
    found = [m.group(1) for line in text.splitlines() if (m := pattern.fullmatch(line))]
    return found[0] if len(found) == 1 else None


def gate_checks(
    config: Config,
    host: Host,
    image_digest: str,
    secret: str,
    planted_export: bytes | None,
    kept: Sequence[bytes] = (),
    launcher: str = linux.LAUNCHER,
) -> list[Result]:
    """The owner's workflow through the installed launcher, on a temporary ledger.

    shape and approve a good export, record its run, then `check` accepts it; `check` refuses a
    bad export and the export with the planted secret; `ledger-verify` passes and finds a changed
    line. The planted value is then searched in everything the kit printed or kept: every
    command's output, the ledger, the shape file, and the container's own output (`kept`).
    """
    names = FLOW_NAMES
    if _SECRET.fullmatch(secret) is None:
        return [not_run(n, "the invented secret is not in the expected form") for n in names]
    outputs: list[bytes] = list(kept)

    def kit(*args: str, stdin: bytes | None = None) -> tuple[int, bytes]:
        done = host.run([launcher, "--config", str(project), *args], stdin=stdin, timeout=120)
        outputs.extend((done.stdout, done.stderr))
        return done.returncode, done.stdout

    with tempfile.TemporaryDirectory(prefix="airlock-selftest-flow.") as folder:
        base = Path(folder)
        # The self-test's own project: the owner's settings with every limit at its maximum.
        project = base / "airlock.toml"
        project.write_bytes(project_text(config).encode("utf-8"))
        good, bad, planted = base / "good.tsv", base / "bad.tsv", base / "planted.tsv"
        shape_file, path = base / "good.shape", base / "ledger.jsonl"
        good_data = good_export(config.export)
        good.write_bytes(good_data)
        bad.write_bytes(bad_export(config.export))
        if planted_export is not None:
            planted.write_bytes(planted_export)
        results: list[Result] = []

        accepted = _accept(config, kit, good, good_data, shape_file, path, image_digest)
        # With an approval and a run in the ledger, so that only the rules can refuse: the
        # refusal must be exactly the masking rule's finding, not any refusal (with an empty
        # ledger "no approval" would refuse whatever the rules do).
        code, out = kit("check", str(bad), "--ledger", str(path))
        if accepted.status != "ok":
            results.append(not_run(names[0], "no approval could be recorded to check against"))
        elif code == 1 and _decode(out) == BAD_REFUSAL:
            results.append(
                ok(names[0], "`airlock check` refuses a count of 1 that is not masked, by name:"
                   f" {BAD_REFUSAL.strip()}, with an approval in the ledger")
            )  # fmt: skip
        elif code == 0:
            results.append(failed(names[0], "`airlock check` accepted a bad export"))
        elif code == 1:
            results.append(
                failed(names[0], "`airlock check` refuses the bad export, but not by the masking"
                       " rule")
            )  # fmt: skip
        else:
            results.append(not_run(names[0], "`airlock check` did not run"))

        results.append(accepted)

        if planted_export is None or secret.encode("ascii") not in planted_export:
            results.append(not_run(names[2], "no export was written from the data zone"))
            results.append(_ledger_check(kit, path))
        else:
            code, _ = kit("check", str(planted), "--ledger", str(path))
            # Before the search: ledger-verify's output is searched too.
            ledger = _ledger_check(kit, path)
            kept_files = [p.read_bytes() for p in (shape_file, path) if p.exists()]
            leaked = any(secret.encode("ascii") in data for data in outputs + kept_files)
            if code == 0:
                results.append(failed(names[2], "`airlock check` accepted the secret's export"))
            elif code != 1:
                results.append(not_run(names[2], "`airlock check` did not run"))
            elif leaked:
                results.append(failed(names[2], "the secret is in what the kit printed or kept"))
            else:
                results.append(
                    ok(
                        names[2],
                        "the export with the secret is refused; the secret is in no output of"
                        " shape, approve, check or ledger-verify, not in the ledger or the shape"
                        " file, and not in what the container printed",
                    )
                )
            results.append(ledger)
    return results


def _accept(
    config: Config,
    kit: Callable[..., tuple[int, bytes]],
    good: Path,
    good_data: bytes,
    shape_file: Path,
    path: Path,
    image_digest: str,
) -> Result:
    """shape, approve (typed yes), record the run's start and export; then `check` accepts it.

    `approve` needs a preview of the commit. The self-test's commit is invented and nothing of
    it runs, so the preview is recorded with the library in the self-test's own ledger."""
    name = FLOW_NAMES[1]
    code, out = kit("shape", str(good), "--out", str(shape_file))
    bound = _line(out, _BINDING_LINE) if code == 0 else None
    if bound is None:
        return not_run(name, "`airlock shape` showed no binding hash")
    cells, _ = export.parse_export(good_data, config.export)
    try:
        binding.record_preview(
            path, config, commit=COMMIT, image=image_digest, shape_hash=shape.shape_hash(cells),
            standin=standin.digest(good_data), by=BY,
        )  # fmt: skip
    except (binding.BindingError, ledger.LedgerError, ValueError, OSError):
        return not_run(name, "a preview could not be recorded")
    code, out = kit(
        "approve", str(shape_file), "--binding-hash", bound, "--commit", COMMIT,
        "--vault", VAULT, "--ledger", str(path), "--by", BY, stdin=b"yes\n",
    )  # fmt: skip
    seq = _line(out, _APPROVAL_LINE) if code == 0 else None
    if seq is None:
        return not_run(name, "`airlock approve` recorded no approval")
    try:
        start = binding.start_run(
            path, config, commit=COMMIT, image=image_digest, vault=VAULT, approval=int(seq), by=BY
        )
        binding.record_run(path, config, good_data, file=good.name, start=start.seq, by=BY)
    except (binding.BindingError, ledger.LedgerError, ValueError, OSError):
        return not_run(name, "the run could not be recorded")
    code, out = kit("check", str(good), "--ledger", str(path))
    if code == 0 and _line(out, re.compile(r"matches approval ([0-9]+) .*")) == seq:
        return ok(
            name,
            "shape, approve (typed yes) and a recorded run: `airlock check` accepts the export"
            " under its approval",
        )
    if code == 1:
        return failed(name, "`airlock check` refused an approved export")
    return not_run(name, "`airlock check` did not run")


def _ledger_check(kit: Callable[..., tuple[int, bytes]], path: Path) -> Result:
    name = FLOW_NAMES[3]
    code, _ = kit("ledger-verify", str(path))
    if code != 0 or not path.exists():
        return not_run(name, "`airlock ledger-verify` did not pass on the self-test's ledger")
    # A changed last line only gives another head (which only a head kept elsewhere reveals);
    # a changed earlier line breaks the chain, and that verify must find on its own.
    tampered = path.with_name("tampered.jsonl")
    lines = path.read_bytes().split(b"\n")
    first = lines[0].replace(b'"' + BY.encode() + b'"', b'"' + BY.encode()[::-1] + b'"', 1)
    if len([line for line in lines if line]) < 2 or first == lines[0]:
        return not_run(name, "the ledger holds no earlier line to change")
    tampered.write_bytes(b"\n".join([first, *lines[1:]]))
    code, _ = kit("ledger-verify", str(tampered))
    if code == 1:
        return ok(
            name,
            "`airlock ledger-verify` passes the ledger and finds a changed earlier line (a changed"
            " last line shows only as another head)",
        )
    return failed(name, "`airlock ledger-verify` missed a changed earlier line")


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
    config: Config,
    host: Host,
    prefix: Sequence[str],
    image_digest: str,
    secret: str,
    kept: list[bytes] | None = None,
) -> tuple[list[Result], bytes | None]:
    """Run the container checks; return the results and the export the container wrote. What
    the secret's container printed (what `run_container` keeps) is added to `kept`.

    `prefix` is put in front of every command (the runner instance on Windows). The temporary
    folder is removed at the end whatever happened.
    """
    if _SECRET.fullmatch(secret) is None:
        reason = "the invented secret is not in the expected form"
        return [not_run(n, reason) for n in CONTAINER_NAMES], None

    def run(*command: str, stdin: bytes | None = None, timeout: int = 60) -> tuple[int, bytes]:
        done = host.run([*prefix, *command], stdin=stdin, timeout=timeout)
        return done.returncode, done.stdout

    def run_both(*command: str, timeout: int = 60) -> tuple[int, bytes, bytes]:
        done = host.run([*prefix, *command], timeout=timeout)
        return done.returncode, done.stdout, done.stderr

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
            try:
                # A preview removes containers of a run when the lock is free.
                with runner.run_lock():
                    planted = _run_containers(
                        config,
                        paths,
                        image_digest,
                        secret,
                        run,
                        run_both,
                        results,
                        [] if kept is None else kept,
                    )
            except RunnerError as err:
                reason = f"no container was started: {err}"
                results += [not_run(n, reason) for n in CONTAINER_NAMES]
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
        results.append(ok(CLEANUP_NAME, "the temporary folder was removed"))
    elif gone == 0:
        results.append(failed(CLEANUP_NAME, "the temporary folder is still there"))
    else:
        results.append(not_run(CLEANUP_NAME, "whether the folder is gone cannot be seen"))
    return results, planted


def _run_containers(
    config: Config,
    paths: RunPaths,
    image_digest: str,
    secret: str,
    run: Callable[..., tuple[int, bytes]],
    run_both: Callable[..., tuple[int, bytes, bytes]],
    results: list[Result],
    kept: list[bytes],
) -> bytes | None:
    """The three container checks; appends to `results`, returns the planted export or None."""

    def container(script: str) -> tuple[int, bytes] | None:
        run_config = dataclasses.replace(
            config, run=dataclasses.replace(config.run, entry=("sh", "-c", script))
        )
        name = "airlock-run-" + secrets.token_hex(8)
        try:
            argv = podman_argv(run_config, paths, image_digest, name)
        except RunnerError:
            return None
        try:
            code, out, err = run_both(*argv, timeout=CONTAINER_TIMEOUT)
        finally:
            # Also after a timeout: a container left behind would block every later run.
            run("podman", "rm", "--force", "--time=0", "--ignore", name)
        # Both streams, as the runner keeps them: the secret is searched in either.
        kept.extend((out, err))
        return code, out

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


# The code of a commit (code.py): packed, checked, written to the fixed folder and read from
# inside a container. The commit is invented and made where the self-test runs.
CODE_NAME = "runner_code_of_commit"
CODE_LISTED = ("run",)
CODE_FILES = {"run/step.txt": b"invented step\n", "notes.txt": b"not listed\n"}
DATA_FILE, DATA_BYTES = "group/table.txt", b"invented data\n"  # the stand-in data of a preview
# The listed file's content, then every name at the top of /code, then the data file.
CODE_SCRIPT = f"cat /code/run/step.txt && ls -A /code && cat /data/{DATA_FILE}"
CODE_SEEN = CODE_FILES["run/step.txt"] + b"run\n" + DATA_BYTES


def _invented_commit(folder: Path) -> str | None:
    """A new repository in `folder` with one commit of CODE_FILES; its ID, or None."""
    git = find_git()
    env = git_environment()
    for role in ("AUTHOR", "COMMITTER"):
        env[f"GIT_{role}_NAME"] = BY
        env[f"GIT_{role}_EMAIL"] = f"{BY}@example.invalid"
    for name, data in CODE_FILES.items():
        path = folder / name
        path.parent.mkdir(exist_ok=True)
        path.write_bytes(data)
    out = b""
    for args in (
        ("init", "-q", "--template="),
        ("add", "--", *CODE_FILES),
        ("commit", "-q", "-m", "invented"),
        ("rev-parse", "HEAD"),
    ):
        try:
            done = subprocess.run(
                [git, "-C", str(folder), *args],
                capture_output=True,
                env=env,
                timeout=60,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired):
            return None
        if done.returncode != 0:
            return None
        out = done.stdout
    return out.decode("ascii", "replace").strip()


def code_check(
    config: Config,
    host: Host,
    image_digest: str,
    parent: str = zone.CODE_DIR,
    data_parent: str = zone.DATA_DIR,
) -> Result:
    """Whether the code of a commit and stand-in data arrive in a container, as in a preview: the
    listed files and nothing else, from a code folder under `parent` and a data folder under
    `data_parent` that are both gone afterwards."""
    try:
        zone.check_code_dir()
        zone.check_data_dir()
    except zone.ZoneError as err:
        return failed(CODE_NAME, f"the folder for code or data folders is not used: {err}")
    with tempfile.TemporaryDirectory(prefix="airlock-selftest-code.") as base:
        repository, source, out = Path(base, "repo"), Path(base, "standin"), Path(base, "out")
        for folder in (repository, source, out):
            folder.mkdir()
        try:
            commit = _invented_commit(repository)
            if commit is None:
                return not_run(CODE_NAME, "no invented commit could be made")
            stream = pack(repository, commit)
            (source / DATA_FILE).parent.mkdir()
            (source / DATA_FILE).write_bytes(DATA_BYTES)
            sent = standin.pack(source)
            with work_folder(Path(data_parent), "data") as holder:
                data = holder / "data"
                standin.write(sent, data)
                with (
                    code_folder(stream, commit, CODE_LISTED, Path(parent)) as written,
                    runner.run_lock(),
                ):
                    done = _read_in_container(
                        config,
                        host,
                        image_digest,
                        RunPaths(written.as_posix(), data.as_posix(), out.as_posix()),
                    )
        except CodeError as err:
            reason = f"the code of a commit or its folders were refused: {err}"
            if str(err) in ("git_not_found", "git_too_old"):
                return not_run(CODE_NAME, reason)
            return failed(CODE_NAME, reason)
        except standin.StandinError as err:
            return failed(CODE_NAME, f"the stand-in data were refused: {err}")
        except RunnerError as err:
            return not_run(CODE_NAME, f"no container was started: {err}")
        except OSError:
            return not_run(CODE_NAME, "the invented files could not be written")
    # 125 to 127 are podman's own: the container was not started or the command not found.
    if done is None or done.returncode in (125, 126, 127):
        return not_run(CODE_NAME, "the container did not run")
    if done.returncode != 0:
        return failed(CODE_NAME, "reading the code in the container ended with an error")
    if done.stdout != CODE_SEEN:
        return failed(CODE_NAME, "the container does not see exactly the listed files and data")
    if written.exists() or holder.exists():
        return failed(CODE_NAME, "the code or data folder is still there")
    return ok(
        CODE_NAME,
        "a container read the listed files of an invented commit and no other, and invented"
        " stand-in data; the code and data folders were removed",
    )


def _read_in_container(
    config: Config, host: Host, image_digest: str, paths: RunPaths
) -> CommandResult | None:
    """CODE_SCRIPT in the runner's own container command; None if that command is refused."""
    run_config = dataclasses.replace(
        config, run=dataclasses.replace(config.run, entry=("sh", "-c", CODE_SCRIPT))
    )
    name = "airlock-run-" + secrets.token_hex(8)
    try:
        argv = podman_argv(run_config, paths, image_digest, name)
    except RunnerError:
        return None
    try:
        return host.run(argv, timeout=CONTAINER_TIMEOUT)
    finally:
        host.run(["podman", "rm", "--force", "--time=0", "--ignore", name])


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
    kept: list[bytes] = []
    if "podman_rootless" in wrong + missing:
        reason = "doctor finds no rootless podman"
        results += [not_run(n, reason) for n in (CODE_NAME, *CONTAINER_NAMES)]
    else:
        if "git_version" in wrong + missing:
            results.append(not_run(CODE_NAME, "doctor finds no git new enough"))
        else:
            results.append(code_check(config, host, image_digest))
        container_results, planted = container_checks(config, host, [], image_digest, secret, kept)
        results += container_results
    if "kit_installed" in wrong + missing:
        results += [not_run(n, "doctor finds the kit not installed") for n in FLOW_NAMES]
    else:
        results += gate_checks(config, host, image_digest, secret, planted, kept)
    return results
