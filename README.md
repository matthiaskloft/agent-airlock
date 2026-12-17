# agent-airlock

Job submission for AI agents: the agent writes the code, never sees the confidential data, and
gets back only approved results.

Status: **early. The gate's core is built and tested; nothing that touches real data exists
yet.** Built: the export format and its checks, shapes, ledger, request check, the container
command, `doctor` for Windows, a reference writer for R. Not built: `install`, `selftest`, preview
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

| Part | What it does |
|---|---|
| Runner | Runs the code from one container image, identified by its digest: no network, data read-only, one writable folder inside the vault. Nothing else it writes survives. |
| Gate | Checks each export against a shape that a person approved on stand-in data, and each value against rules for its kind (small counts masked, rounding). It shows what differs. No model takes part in a release. |
| Agent zone | Where the agent works. It cannot see the vault, start programs of the host or reach the container engine. |
| Vault | An encrypted folder, open only during a run. |
| Ledger | One line per file that crosses, in either direction, each line carrying the hash of the one before. |
| Self-test | Proves an installation with invented marker data. A host counts as installed only after it passed. |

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

## Commands (planned)

| Command | Does |
|---|---|
| `airlock doctor` | Reports what the host has and lacks. Changes nothing. |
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
