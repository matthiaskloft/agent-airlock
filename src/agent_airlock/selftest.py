"""Self-test checks that do not depend on the host (docs/install-windows.md, self-test).

Each check gives a name, ok or failed, and a fixed reason; a check that cannot be made fails.
Only invented data is used. The container checks run the exact command of `runner.podman_argv`
behind a prefix: `wsl.exe -d <runner> -u <user> --` on Windows, nothing on Linux (the product
check). Everything they create is removed again.
"""

from __future__ import annotations

import dataclasses
import hashlib
import re
import secrets
import tempfile
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path

from agent_airlock import export, ledger, shape
from agent_airlock.config import Config, ExportRules
from agent_airlock.hosts.command import Host
from agent_airlock.runner import RunnerError, RunPaths, podman_argv

OK = "ok"
FAILED = "failed"
HEADER = "table\trow\tcolumn\tkind\tvalue\n"
BY = "selftest"
CONTAINER_TIMEOUT = 300

_TEMP_DIR = re.compile(r"/tmp/airlock-selftest\.[A-Za-z0-9]{8,32}\n?", re.ASCII)
_SECRET = re.compile(r"[a-z]{6,64}", re.ASCII)


@dataclass(frozen=True)
class Result:
    name: str
    status: str  # OK or FAILED
    reason: str  # a fixed text of the kit, never output of the host


def ok(name: str, reason: str) -> Result:
    return Result(name, OK, reason)


def failed(name: str, reason: str) -> Result:
    return Result(name, FAILED, reason)


def invented_secret() -> str:
    """A fresh invented marker value: lower-case letters only, so it fits no count or estimate."""
    alphabet = "abcdefghijklmnopqrstuvwxyz"
    return "planted" + "".join(secrets.choice(alphabet) for _ in range(24))


def _estimate_zero(digits: int) -> str:
    return "0" + ("." + "0" * (digits - 1) if digits > 1 else "") + "e+00"


def good_export(rules: ExportRules) -> bytes:
    """A one-line export that the given rules accept (one line fits every max_lines)."""
    return (HEADER + f"selftest\tall\tgroup\tcount\t{rules.count_mask_below}\n").encode("ascii")


def bad_export(_rules: ExportRules) -> bytes:
    """A one-line export every rules refuse: a count of 1 must be written as masked."""
    return (HEADER + "selftest\tall\tgroup\tcount\t1\n").encode("ascii")


def secret_export(secret: str) -> bytes:
    return (HEADER + f"selftest\tall\tgroup\tcount\t{secret}\n").encode("ascii")


def refusal_text(findings: Sequence[export.Finding]) -> str:
    """What the gate prints for a refused export (the same lines as `airlock check`)."""
    lines = []
    for f in findings:
        where = "file" if f.line == 0 else f"line {f.line}"
        fld = f" ({f.field})" if f.field else ""
        lines.append(f"refused: {where}: {f.code}{fld}")
    return "\n".join(lines) + "\n"


def gate_checks(rules: ExportRules, secret: str, planted_export: bytes | None) -> list[Result]:
    """The gate refuses a bad export, accepts a good one, and a planted secret leaks into
    neither its refusal nor the ledger; the ledger verifies and detects a change.

    `planted_export` is an export written inside the data zone that holds the secret; without
    one (a host without a container), one is made here.
    """
    results: list[Result] = []
    if _SECRET.fullmatch(secret) is None:
        return [failed("selftest_secret", "the invented secret is not in the expected form")]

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
            ledger.append(
                path,
                direction="internal",
                purpose="selftest",
                file="planted.tsv",
                size=len(planted),
                sha256=_sha256(planted),
                commit="",
                image="",
                decision="refused",
                by=BY,
            )
            ledger.append(
                path,
                direction="internal",
                purpose="selftest",
                file="good.tsv",
                size=len(good),
                sha256=_sha256(good),
                commit="",
                image="",
                decision="approved",
                by=BY,
            )
            ledger_bytes = path.read_bytes()
            entries = ledger.verify(path)
        except (ledger.LedgerError, OSError):
            results.append(
                failed("secret_not_in_refusal_or_ledger", "the ledger cannot be written")
            )
            results.append(failed("ledger_verifies", "the ledger cannot be written or verified"))
            return results

        if secret.encode("ascii") not in planted:
            results.append(
                failed("secret_not_in_refusal_or_ledger", "the planted export lacks the secret")
            )
        elif not secret_findings:
            results.append(
                failed("secret_not_in_refusal_or_ledger", "the export with the secret passed")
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


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


# Scripts run inside the container with `sh -c`. Fixed texts of the kit; no value from
# configuration or the host goes into them.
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


def _decode(data: bytes) -> str | None:
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return None


def parse_network(stdout: bytes) -> str | None:
    """None if the output shows no network, else the fixed reason why not."""
    text = _decode(stdout)
    if text is None:
        return "the output cannot be read"
    parts = text.split("---airlock---\n")
    if len(parts) != 3:
        return "the output is not in the expected form"
    dev, route, probe = parts
    names = [line.split(":")[0].strip() for line in dev.splitlines()[2:] if ":" in line]
    if names != ["lo"]:
        return "the container has a network interface other than lo"
    if [line for line in route.splitlines()[1:] if line.strip()]:
        return "the container has a route"
    if probe.strip() == "no_tool":
        return "the image has no wget for the connection attempt"
    if probe.strip() != "refused":
        return "a connection attempt did not fail"
    return None


def parse_privileges(stdout: bytes) -> str | None:
    text = _decode(stdout)
    if text is None:
        return "the output cannot be read"
    lines = text.splitlines()
    if len(lines) != 5 or lines[0] != "65534" or lines[1] != "65534":
        return "the process does not run as the unprivileged user 65534"
    fields = {}
    for line in lines[2:]:
        key, sep, value = line.partition(":")
        if not sep:
            return "the output is not in the expected form"
        fields[key] = value.strip()
    if set(fields) != {"CapEff", "CapPrm", "NoNewPrivs"}:
        return "the output is not in the expected form"
    for key in ("CapEff", "CapPrm"):
        if not fields[key] or set(fields[key]) != {"0"}:
            return "the process has capabilities"
    if fields["NoNewPrivs"] != "1":
        return "no_new_privs is not set"
    return None


def container_checks(
    config: Config, host: Host, prefix: Sequence[str], image_digest: str, secret: str
) -> tuple[list[Result], bytes | None]:
    """Run the container checks; return the results and the export the container wrote.

    `prefix` is put in front of every command (the runner instance on Windows). The temporary
    folder is removed at the end whatever happened.
    """
    names = ("container_no_network", "container_unprivileged", "container_secret_export")
    if _SECRET.fullmatch(secret) is None:
        return [failed(n, "the invented secret is not in the expected form") for n in names], None

    def run(*command: str, stdin: bytes | None = None, timeout: int = 60) -> tuple[int, bytes]:
        done = host.run([*prefix, *command], stdin=stdin, timeout=timeout)
        return done.returncode, done.stdout

    code, out = run("mktemp", "-d", "/tmp/airlock-selftest.XXXXXXXX")
    text = _decode(out) if code == 0 else None
    if text is None or _TEMP_DIR.fullmatch(text) is None:
        return [failed(n, "no temporary folder could be made") for n in names], None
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
            planted = _run_containers(config, paths, image_digest, names, run, results)
        else:
            results += [failed(n, "the temporary folders could not be prepared") for n in names]
    finally:
        # Files the container wrote belong to a mapped sub-uid; remove them inside the user
        # namespace, where the runner user is root.
        run("podman", "unshare", "rm", "-rf", "--", folder)
    if run("test", "-e", folder)[0] == 0:
        results.append(failed("selftest_cleanup", "the temporary folder is still there"))
    else:
        results.append(ok("selftest_cleanup", "the temporary folder was removed"))
    return results, planted


def _run_containers(
    config: Config,
    paths: RunPaths,
    image_digest: str,
    names: tuple[str, str, str],
    run: Callable[..., tuple[int, bytes]],
    results: list[Result],
) -> bytes | None:
    """The three container checks; appends to `results`, returns the planted export or None."""

    def container(script: str) -> tuple[int, bytes] | None:
        run_config = dataclasses.replace(
            config, run=dataclasses.replace(config.run, entry=("sh", "-c", script))
        )
        try:
            argv = podman_argv(run_config, paths, image_digest)
        except RunnerError:
            return None
        result: tuple[int, bytes] = run(*argv, timeout=CONTAINER_TIMEOUT)
        return result

    checks: list[tuple[str, str, Callable[[bytes], str | None], str]] = [
        (names[0], NETWORK_SCRIPT, parse_network, "only lo, no route; a connection fails"),
        (
            names[1],
            PRIVILEGE_SCRIPT,
            parse_privileges,
            "runs as 65534 with no capabilities and no_new_privs",
        ),
    ]
    for name, script, parse, good_reason in checks:
        done = container(script)
        if done is None:
            results.append(failed(name, "the image digest is not approved in the configuration"))
        elif done[0] != 0:
            results.append(failed(name, "the container did not run"))
        else:
            reason = parse(done[1])
            results.append(ok(name, good_reason) if reason is None else failed(name, reason))

    done = container(SECRET_SCRIPT)
    if done is None or done[0] != 0:
        results.append(failed(names[2], "the container did not run"))
        return None
    code, written = run("cat", f"{paths.out}/export.tsv")
    if code != 0:
        results.append(failed(names[2], "the container wrote no export"))
        return None
    results.append(ok(names[2], "the container wrote an export from the planted secret"))
    return written
