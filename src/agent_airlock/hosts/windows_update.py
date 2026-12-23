"""`airlock update` on a Windows host (docs/formats.md, section 10.1): the runner instance is
updated as a runner host (hosts/linux_update.py); here are the checks of what install made of the
two instances, and the files of the agent instance that belong to the kit's version. Run by the
owner, never by an agent; a dry run unless apply.
"""

from __future__ import annotations

from collections.abc import Callable, Sequence
from dataclasses import dataclass

from agent_airlock.config import WindowsHost
from agent_airlock.hosts import agent_room, linux, linux_install, linux_update, windows
from agent_airlock.hosts.command import Host
from agent_airlock.hosts.plan import EXIT_REFUSED, InstallRefusedError, Step
from agent_airlock.hosts.windows import Check, CommandResult
from agent_airlock.hosts.windows_install import (
    AGENT,
    MARKER_PATH,
    RUNNER,
    WSL,
    marker,
    runner_target,
)

# The boot script, the rule file and the agent user's shell: replaced where they differ.
AGENT_FILES = (
    (agent_room.BOOT_PATH, agent_room.BOOT_SCRIPT, "0755"),
    (agent_room.NFT_PATH, agent_room.NFT_RULES, "0644"),
    (agent_room.SHELL_PATH, agent_room.SHELL_SCRIPT, "0755"),
)
# What must be intact in the agent instance: everything made from the owner's settings or the
# image. Not the kit's files above, nor what only holds once they are (the mounts, the rules).
AGENT_NEEDED = tuple(
    "agent_" + n
    for n in (
        "distribution_exists", "distribution_wsl2", "automount_off", "interop_off",
        "user_exists", "user_no_sudo", "drives_not_mounted", "wsl_conf_exact", "default_user",
        "wsl_files_owned", "uid_unique", "no_route_to_root",
    )
)  # fmt: skip


@dataclass(frozen=True)
class _Parts:
    windows_host: WindowsHost
    host: Host
    expected: linux.Expected

    def _run(self, argv: Sequence[str]) -> CommandResult:
        return self.host.run(list(argv), timeout=windows.command_timeout(argv))

    def agent_steps(self, unfinished: bool) -> list[Step]:
        name = self.windows_host.agent_distribution
        root = linux.Target(self.windows_host.agent_user, windows.wsl_exec(name, "root"), (), name)
        steps: list[Step] = []
        for path, data, mode in AGENT_FILES:
            done = self._run(root.root("cat", path))
            if done.returncode != 0 or done.stdout != data:
                steps += linux_update.swap(root, path, data, mode, f"replace {path} in {name}")
        # Also after an unfinished update: the files may be new while the running instance
        # still holds what the old ones loaded.
        if steps or unfinished:
            steps.append(
                Step(
                    f"stop {name} so that its boot script runs again at the next start (ends any"
                    " session open in it)",
                    (WSL, "--terminate", name),
                    name,
                )
            )
        return steps

    def checks(self) -> tuple[Check, ...]:
        found = windows.doctor(self.windows_host, self._run, self.expected)
        complete = tuple(c.name for c in found) == windows.ALL_CHECK_NAMES
        needed = tuple(c for c in found if c.name not in windows.SHARE_CHECKS)
        return needed if complete else (*needed, Check("doctor_incomplete", windows.WRONG))


def check_instances(windows_host: WindowsHost, host: Host) -> None:
    """Both instances are this kit's and what was made of them at their creation is intact."""

    def run(argv: Sequence[str]) -> CommandResult:
        return host.run(list(argv), timeout=windows.command_timeout(argv))

    listed = windows.listed_names(run)
    if listed is None:
        raise InstallRefusedError("the list of WSL instances cannot be read")
    roles = (
        (windows_host.agent_distribution, AGENT),
        (windows_host.runner_distribution, RUNNER),
    )
    for name, role in roles:
        if name not in listed:
            raise InstallRefusedError(f"{name} does not exist; `airlock install` sets it up")
        seen = run((*windows.wsl_exec(name, "root"), "cat", MARKER_PATH))
        if seen.returncode != 0 or seen.stdout != marker(name, role):
            raise InstallRefusedError(f"{name} has no marker of this kit; it is not touched")
    # The folders of the boot script, the rule file and the shell; the runner instance's are
    # checked with the installed kit (linux_update.read_state).
    agent = linux.Target(
        windows_host.agent_user,
        windows.wsl_exec(windows_host.agent_distribution, "root"),
        (),
        windows_host.agent_distribution,
    )
    linux_install.check_folders(agent, host, windows.AGENT_FOLDERS)
    needed = AGENT_NEEDED + windows.WINDOWS_RUNNER_CHECKS
    found = {c.name: c.status for c in windows.doctor(windows_host, run)}
    wrong = [n for n in needed if found.get(n) != windows.OK]
    if wrong:
        raise InstallRefusedError(
            f"not intact: {' '.join(wrong)}. These come from how the instances were made, which"
            " an update cannot change (`airlock doctor` shows them)"
        )


def update(
    windows_host: WindowsHost,
    host: Host,
    settings: linux_install.Settings,
    out: Callable[[str], None],
    ask: Callable[[str], str],
    *,
    apply: bool,
    allow_older: bool,
) -> int:
    try:
        check_instances(windows_host, host)
    except InstallRefusedError as err:
        out(f"refused: {err}")
        return EXIT_REFUSED
    return linux_update.update(
        runner_target(windows_host),
        host,
        settings,
        _Parts(windows_host, host, settings.expected()),
        out,
        ask,
        apply=apply,
        allow_older=allow_older,
    )
