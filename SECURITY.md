# Security policy

## Status

agent-airlock is early work. No part has had a security review by a second person, and it has
not been used with real data. Do not rely on it to protect confidential data yet. The README
says what is built and what is not.

## Reporting a problem

Please do not open a public issue for a weakness that could expose data.

Use GitHub's private reporting instead: on this repository's **Security** tab, choose
**Report a vulnerability**. The report is visible only to the maintainer.

Helpful in a report: what you did, what you expected, what happened, and the version or commit.
Use invented data only. Never include real confidential data, real paths or credentials.

Problems that expose nothing (a crash, a wrong message, a documentation error) are welcome as
ordinary issues.

## What counts

The kit's promise is narrow: an agent that writes code never sees the confidential data, and only
results that pass the gate's fixed checks come back. A way around that promise is a security
problem, for example:

- a result leaving the data zone without passing the gate,
- the agent's side being able to change the gate, its rules or its ledger,
- the runner reaching the network or writing to the data.

The README and the documents under `docs/` describe what the kit does not protect against.

## Answers

This is maintained by one person in spare capacity. There is no promised response time.
