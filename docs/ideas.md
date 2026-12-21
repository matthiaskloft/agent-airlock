# Ideas for later

Not planned, not designed, not built. Each entry records an idea so that it is not lost, with the
questions a design would have to answer first.

## Agent zone and data zone on different machines

Today the kit puts both zones on one machine and separates them there. The same parts could be
split across machines:

- the **agent zone** on any machine or in a cloud session: code, stand-in data, public metadata;
- the **data zone** on the machine that holds the data, or on a server an organisation runs for
  several users: vault, offline runner, gate, ledger.

The two sides would exchange only two things over a channel such as a Git hosting service: job
requests going in, and exports the gate approved coming back.

Why it is attractive:

- The agent's machine has no data and no path to it. The hardest part of a single-machine
  installation, keeping the agent inside its room, is not needed on the data side, because no
  agent runs there.
- The security argument is short: a reviewer can check "this machine holds no data" far more
  easily than a hardened room on a shared machine.
- An organisation could run one data zone for many users, each with their own agent zone.

What stays necessary, unchanged: the gate, the offline runner with read-only data, the ledger and
the binding of an approval to one exact request. Code arriving over the channel is written by an
agent and is as untrusted as it is today.

Questions a design must answer:

- **Outbound path.** The data side may send only files the gate approved, by a fixed mechanism,
  never a general push of a working folder.
- **Inbound path.** Fetching a repository can run code (hooks, settings, filters). The fetch on
  the data side needs a fixed, safe form, and the request must be pinned to an exact commit.
- **The channel as a third party.** Approved exports pass through the hosting service. Whether
  that is acceptable depends on the data owner's rules.
- **Side channels.** Timing, sizes and counts of what comes back, and what an agent could learn
  from them over many requests.
- **Several users on one data zone.** Separation between users, one ledger or many, who approves
  what, and how a person on a remote machine reviews a preview before approving.
- **Operation.** Who starts runs on the data side, how failures are reported back without leaking
  data, and how both sides are kept on matching versions of the kit.

For a single user with one machine the present layout is simpler and enough. The split layout is
worth designing when an organisation wants to offer the kit to several users.
