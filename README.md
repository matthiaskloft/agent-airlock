# agent-airlock

Job submission for AI agents: the agent writes the code, never sees the confidential data, and
gets back only approved results.

Status: **early. The gate's core is built and tested; nothing that touches real data exists
yet.** Built: the export format and its checks, shapes, ledger, request check, the approval
binding, the container command and its supervised run with limits, `doctor`, a reference
writer for R; `install` (a Windows half and a Linux half) and `selftest`, tested against a fake
host and in CI on GitHub's disposable machines, never yet on an owner's machine. `preview` (run a commit
on invented data and record its shape for approval), run only in CI so far. Not built:
the `run` command, vault handling. No part has had a security review by a second
person. Do not use it to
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
| Runner | command and supervised run built | The container command is built and checked: one image, identified by its digest, no network, data read-only, one writable folder. A run is limited in memory, processes, CPU, wall-clock time, output size and kept messages, and refused before it starts on a host where podman does not report what the limits need (see [docs/formats.md](docs/formats.md), section 7). Fetching the code at a commit and a `run` command are planned. |
| Gate | built (core) | Checks each export against a shape that a person approved on stand-in data, and each value against rules for its kind (small counts masked, rounding). It shows what differs. No model takes part. A person's approval is recorded in the ledger with the commit (one that `preview` ran on stand-in data), the shape, the settings, the image list, the whole `[run]` section and `[limits]`. `check` passes an export only if the ledger records a run that produced it and that matches an approval no other run used. The disclosure rules, images and host names come from the owner's settings file, which only an administrator may write; the project's file cannot change them. This holds only if the ledger path used by `approve` and `check` is fixed outside the agent's reach and the agent cannot run `approve`; the installed launcher on Windows fixes the path, a stored head is not built yet. There is no `run` command yet, so nothing records real runs: a passing `check` shows that the ledger is consistent, not that a run happened. The gate cannot look inside the images. See `docs/formats.md`, section 9. |
| Agent zone | planned | Is to be where the agent works, unable to see the vault, start programs of the host or reach the container engine. Today `doctor` only reports some of these conditions on Windows. |
| Vault | planned | Is to be an encrypted disk file, opened read-only for a run and closed after it. |
| Ledger | built | One line per file that crosses, per approval and per run, each line carrying the hash of the one before. `approve` writes approvals; runs are to be written by the planned `run`. |
| Self-test | run in CI on real hosts (GitHub's Ubuntu and Windows machines, WSL 3.0.5) | Checks an installation with invented marker data, one named check at a time: no Windows drives or programs in the agent instance, no network and no privileges in the container, a planted secret stays out of everything the kit prints or keeps, and the owner's `shape`, `approve`, `check` and `ledger-verify` work through the installed launcher. On a Windows host every check is `ok` but WSL's own shares in the runner instance (`runner_no_shared_mounts`), which install cannot remove and `doctor` reports by name; the agent instance closes them for itself. What a green run proves and what it does not: `docs/install-windows.md`, section 9. See `docs/install-windows.md` and `docs/install-linux.md`. |

## Limits of a run

The owner sets the size of the output and a maximum for every other limit in `owner.toml`; the
project may ask for less in `airlock.toml`. None has a default. Each is enforced by the kernel or by podman. Before each run the kit refuses to start unless podman reports what the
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

One image and one gate everywhere. A host supplies a container runtime, encrypted storage and a
way to keep the agent out. Built so far: the runner host on Windows (two WSL instances, rootless Podman) and on Linux (rootless Podman), with `install`/`provision`, `doctor` and `selftest`, tested in CI on real machines. Vaults and the other hosts are planned:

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

Built: `doctor`, `shape`, `approve`, `check`, `ledger-verify`. Written, run only in CI so far:
`install` (Windows), `provision` (Linux), `selftest` and `preview`. The others are planned. On
Windows `airlock` is a launcher: `shape`, `approve`, `check`, `preview`, `ledger-verify` and
`clear` run inside the
runner instance, where the kit, the ledger and the output area live. There the ledger and the
folder of the shapes are fixed, and a shape is named by its hash.

| Command | Does |
|---|---|
| `airlock doctor` | Reports what the host has and lacks (Windows: both instances and the runner host; Linux: the runner host); issues only read commands (starting a command in a stopped WSL distribution starts it). |
| `airlock approve` | Built. Shows what it is about to approve, refuses unless it matches the binding hash `shape` showed, asks for `yes`, then records the approval of a shape, for one commit (only one whose recorded preview gave this shape under these settings) and one vault label (`--vault`; a word, not checked against any vault), under the settings, images, `[run]` and `[limits]` in force, and marks what changed since the last approval. `runs_per_day` is recorded, not enforced. Does not check who runs it: an approval proves that someone at the owner's account answered, not that it was the owner. Nothing stops an agent running under that account from typing the `yes` (`docs/formats.md`, section 9.1). |
| `airlock check` | Built. Passes an export only if the ledger holds a run that produced it and that follows from an unused approval; the binding holds only while the ledger path is fixed outside the agent's reach and the agent cannot run `approve`. Releases nothing. |
| `airlock pins` | Creates the owner's pins file from a draft. It holds the SHA-256 of the distribution image and of the kit's wheel, outside every project, where only an administrator (Windows) or root (Linux) may write. `install`, `provision`, `doctor` and `selftest` read pins nowhere else. They refuse a file that another account could have written: they check its owner and who may write it and its folders, not only where it lies. A dry run unless `--apply`; never overwrites. Run by a person, as administrator. Format and rules are in `docs/formats.md`, section 1.1. |
| `airlock settings` | Creates the owner's settings file from a draft, or changes it on an installed host: the disclosure rules, approved images, host names and the maximums for projects. Shows old and new values, asks for a typed confirmation, records the change in the ledger. A dry run unless `--apply`. Run by a person, as administrator. Format, rules and migration: `docs/formats.md`, sections 1.2 to 1.4. |
| `airlock install` | Windows. Creates the two WSL instances from a pinned image, then runs the Linux half inside the runner instance. A dry run unless `--apply`; never overwrites; removes only a virtual environment that an unfinished run left before the kit was recorded; safe to run twice. Run by a person, not by an agent. Guide: `docs/install-windows.md`. |
| `airlock provision` | Linux. The Linux half on a plain Linux machine: the runner user, rootless Podman with cgroup delegation, a capped output area, the kit from a pinned wheel. Same rules as `install`. Guide: `docs/install-linux.md`. |
| `airlock update` | Replaces the installed kit with the one the pins file names and keeps the ledger, approvals, container images and output area. A dry run unless `--apply`, which asks for the old and new version. Run by a person, from a checkout of the new version. Guides: the two install documents. |
| `airlock selftest` | Checks the installation with invented marker data, one named check at a time; the runner part runs on the runner host. Run by a person. What it proves and what it does not: `docs/install-windows.md`, section 9. |
| `airlock agent` | Windows. The one supported start of an agent session: starts the agent instance, waits until its boot script has closed WSL's channels and mounted the agent's home, refuses otherwise (exit 1); `-- <command>` runs a command instead of a shell. Guide: `docs/install-windows.md`, section 4. |
| `airlock clear` | After an interrupted run or self-test: removes containers of runs and empties the output area, under the run lock. Forwarded on Windows. |
| `airlock preview <commit>` | Written, run only in CI so far. Fetches the commit by its ID, runs it on a folder of **invented** data (`--standin`, or a folder inside the commit; never confidential data) without network in the approved image, shows the shape of the export and records it for `approve`. If the run fails it shows the outcome, the failed step and the messages. Forwarded on Windows. `docs/formats.md`, section 12. For scripts sent through Git, without a checkout: [docs/preview-from-git.md](docs/preview-from-git.md). |
| `airlock run <commit>` | Runs a commit on the real data. |

## What a project brings

The kit knows nothing about a particular project. A project supplies a settings file (entry
command, limits within the owner's maximums, the steps of its pipeline), the definition of its image
with pinned packages, and its stand-in data.

## Licence

[MIT](LICENSE).
