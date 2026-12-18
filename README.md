# agent-airlock

Job submission for AI agents: the agent writes the code, never sees the confidential data, and
gets back only approved results.

Status: **early. The gate's core is built and tested; nothing that touches real data exists
yet.** Built: the export format and its checks, shapes, ledger, request check, the container
command and its supervised run with limits, `doctor`, a reference writer for R; `install` (a
Windows half and a Linux half) and `selftest`, tested against a fake host and in CI on GitHub's
disposable machines, never yet on an owner's machine. Not built: preview and the `run` command,
vault handling. No part has had a security review by a second person. Do not use it to
protect real data.

## What it is for

An AI coding agent hosted by an outside provider should help analyse data that must not reach that
provider. The agent works on stand-in data built from public metadata. A person starts the run on
the real data in a protected place. Only results that pass a fixed check come back.

## How it works

```
 AGENT ZONE                 GATE (fixed rules, no model)        DATA ZONE
 code, stand-in data,       installed where the agent           encrypted vault
 public metadata            cannot write                        runner: container, no network,
                                                                data read-only
   commit + request  ────►  validate, fetch code at commit ──►  run
   preview on stand-in ──►  a person approves the SHAPE
     data (same image)        of the output
   export  ◄──────────────  shape check, number rules,   ◄────  export, log
                            ledger, a person's "yes"
```

The diagram is the design. What exists today is marked in the table; everything else is planned.

| Part | Status | What it does or is to do |
|---|---|---|
| Runner | command and supervised run built | The container command is built and checked: one image, identified by its digest, no network, data read-only, one writable folder. A run is limited in memory, processes, CPU, wall-clock time, output size and kept messages, and refused before it starts on a host where podman does not report what the limits need (see [docs/formats.md](docs/formats.md), section 7). Fetching the code at a commit, a `run` command and placing the writable folder inside the vault are planned. |
| Gate | built (core) | Checks each export against a shape that a person approved on stand-in data, and each value against rules for its kind (small counts masked, rounding). It shows what differs. No model takes part. Recording a person's approval is planned. |
| Agent zone | planned | Is to be where the agent works, unable to see the vault, start programs of the host or reach the container engine. Today `doctor` only reports some of these conditions on Windows. |
| Vault | planned | Is to be an encrypted folder, open only during a run. |
| Ledger | built | One line per file that crosses, in either direction, each line carrying the hash of the one before. Nothing writes to it yet but its own functions. |
| Self-test | written, not yet run on a real host | Proves an installation with invented marker data: no Windows drives or programs in the agent instance, no network and no privileges in the container, a planted secret stays out of a refused export's output and the ledger, the gate and the ledger work. A host is to count as installed only after it passed. See `docs/install-windows.md` and `docs/install-linux.md`. |

## Limits of a run

Every limit is set by the project in `airlock.toml`; none has a default. Each is enforced by the
kernel or by podman. Before each run the kit refuses to start unless podman reports what the
limits need: rootless podman 4.3 or later on cgroup v2, with the `cpu`, `memory` and `pids`
controllers delegated to the user; memory and CPUs at most three quarters of the host's
(checked on the runner at run time, so the same config can be refused on another machine); no
other run in progress (a lock held for the whole run) and no other run's container present; and
an output folder on a file system no larger than the output cap and with no more inodes than the
entry cap. Each limit has a fixed range so that it cannot
be set so high that it is off in effect (256 GiB memory, 4096 processes, 64 CPUs, 10 s to one
day, 1 GiB output, 100000 output entries, 1 MiB kept messages per stream). The checks in
`tests/product/` show each limit with real podman in CI (Linux). Podman inside WSL on Windows has
not been tested. By design the kit runs inside the runner instance.

| Limit | Enforced by |
|---|---|
| Memory, no swap | cgroup, through `--memory` |
| Processes | cgroup, through `--pids-limit` |
| CPU | cgroup, through `--cpus` |
| Wall-clock time | podman `--timeout`, and the kit kills podman if it hangs; the output is deleted |
| Output size and entries | the size and inode count of the output folder's file system; the kit reads output only within the limit |
| Messages | no log driver (`passthrough`): stdout and stderr go only to the kit, which keeps a fixed number of bytes. They are raw and never go to the agent; nor do the run's exit code and outcome, which the code in the container can choose. |

The kit touches the output folder only after podman confirms the container no longer exists;
otherwise it leaves the folder as it is and refuses the next run until a person has cleared it.
Not limited: disk and network bandwidth, and `/tmp` inside the container beyond its fixed 1 GiB
(counted against memory, not tested).

## What it does not protect against

- Software with administrator rights, an exploit of the kernel or the hypervisor, or a person who
  wants to leak.
- Data hidden in the exported numbers. Rounding and a fixed shape limit how much fits; they do not
  make it zero.
- What the person in the middle retells in their own words.
- A wrong result. A run that finishes and an export that passes say nothing about the analysis.

Whether confidential data may be processed this way at all is for the data owner to decide,
not for this tool.

## Hosts

One image and one gate everywhere. A host supplies a container runtime, an encrypted folder and a
way to keep the agent out. Planned, none built:

| Host | Runtime | Vault | Agent zone |
|---|---|---|---|
| Windows laptop | Podman in WSL2 | BitLocker virtual disk | a hardened WSL distribution, or a cloud session |
| Linux | Podman, rootless | LUKS | dev container, or another machine |
| Mac | Podman machine | encrypted disk image | dev container |
| HPC | Apptainer, from the same image | the cluster's protected storage | the agent is never on the cluster |

On Windows the two WSL distributions are named for their rule: `airlock-agents-nodata` (agent work;
confidential data never enter) and `airlock-runner-offline` (runs and gate). Only the run
container in it has no network; the instance itself has network during install and between runs,
and all WSL 2 instances share one virtual machine.

## Commands

Built: `doctor`, `shape`, `check`, `ledger-verify`. Written, run only in CI so far: `install`
(Windows), `provision` (Linux) and `selftest`. The others are planned. On Windows `airlock` is a
launcher: `shape`, `check` and `ledger-verify` run inside the runner instance, where the kit, the
ledger and the output area live.

| Command | Does |
|---|---|
| `airlock doctor` | Reports what the host has and lacks (Windows: both instances and the runner host; Linux: the runner host); issues only read commands (starting a command in a stopped WSL distribution starts it). |
| `airlock install` | Windows. Creates the two WSL instances from a pinned image, then runs the Linux half inside the runner instance. A dry run unless `--apply`; never removes or overwrites anything; safe to run twice. Run by a person, not by an agent. Guide: `docs/install-windows.md`. |
| `airlock provision` | Linux. The Linux half on a plain Linux machine: the runner user, rootless Podman with cgroup delegation, a capped output area, the kit from a pinned wheel. Same rules as `install`. Guide: `docs/install-linux.md`. |
| `airlock selftest` | Proves the isolation with invented marker data, one named check at a time; the runner part runs on the runner host. Run by a person. |
| `airlock preview <commit>` | Runs a commit on stand-in data and asks for approval of the export's shape. |
| `airlock run <commit>` | Runs a commit on the real data. |

## What a project brings

The kit knows nothing about a particular project. A project supplies a configuration file (entry
command, rule values, fixed lists such as the steps of its pipeline), the definition of its image
with pinned packages, and its stand-in data.

## Licence

[MIT](LICENSE).
