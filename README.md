# agent-airlock

Job submission for AI agents: the agent writes the code, never sees the confidential data, and
gets back only approved results.

Status: **early. The gate's core is built and tested; nothing that touches real data exists
yet.** Built: the export format and its checks, shapes, ledger, request check, the approval
binding, the container command, `doctor` for Windows, a reference writer for R. Not built: `install`, `selftest`, preview
and run, vault handling. No part has had a security review by a second person. Do not use it to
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
| Runner | command built, start of a run planned | The container command is built and checked: one image, identified by its digest, no network, data read-only, one writable folder. Starting a run, fetching the code at a commit and placing the writable folder inside the vault are planned. |
| Gate | built (core) | Checks each export against a shape that a person approved on stand-in data, and each value against rules for its kind (small counts masked, rounding). It shows what differs. No model takes part. A person's approval is recorded in the ledger with the commit, the shape, the settings, the image list and the whole `[run]` section. `check` passes an export only if the ledger records a run that produced it and that matches an approval no other run used. This holds only if the agent zone cannot write the ledger; the ledger's place, who may write it and a stored head are not built yet. There is no `run` command yet, so nothing records real runs: a passing `check` shows that the ledger is consistent, not that a run happened. The gate cannot look inside the images. See `docs/formats.md`, section 9. |
| Agent zone | planned | Is to be where the agent works, unable to see the vault, start programs of the host or reach the container engine. Today `doctor` only reports some of these conditions on Windows. |
| Vault | planned | Is to be an encrypted folder, open only during a run. |
| Ledger | built | One line per file that crosses, per approval and per run, each line carrying the hash of the one before. `approve` writes approvals; runs are to be written by the planned `run`. |
| Self-test | planned | Is to prove an installation with invented marker data; a host is to count as installed only after it passed. |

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
confidential data never enter) and `airlock-runner-offline` (runs and gate; no network).

## Commands

Built: `doctor` (Windows), `shape`, `approve`, `check`, `ledger-verify`. The others are planned.

| Command | Does |
|---|---|
| `airlock doctor` | Built for Windows. Reports what the host has and lacks; issues only read commands (starting a command in a stopped WSL distribution starts it). |
| `airlock approve` | Built. Records a person's approval of a shape, for one commit, under the settings, images and `[run]` settings in force, in the ledger. Refuses unless they match the binding hash `shape` showed. Does not check who runs it. |
| `airlock check` | Built. Passes an export only if the ledger holds a run that produced it and that follows from an unused approval; the binding holds only while the agent zone cannot write the ledger. Releases nothing. |
| `airlock install` | Sets the host up. Safe to run twice. Run by a person, not by an agent. |
| `airlock selftest` | Proves the isolation with marker data. |
| `airlock preview <commit>` | Runs a commit on stand-in data and asks for approval of the export's shape. |
| `airlock run <commit>` | Runs a commit on the real data. |

## What a project brings

The kit knows nothing about a particular project. A project supplies a configuration file (entry
command, rule values, fixed lists such as the steps of its pipeline), the definition of its image
with pinned packages, and its stand-in data.

## Licence

[MIT](LICENSE).
