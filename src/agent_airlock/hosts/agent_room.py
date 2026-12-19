"""The hardening of the agent instance on a Windows host: fixed texts install writes and the
fixed scripts doctor and selftest run. No logic that touches a host lives here.

WSL puts channels into every instance that install cannot switch off for one instance through
`wsl.conf` (WSLg and its sockets, /mnt/wsl which all instances share, the GPU shares from
Windows under /usr/lib/wsl), and all WSL 2 instances share one network namespace. The agent
instance closes them for itself alone, with no global `.wslconfig` change:

- `[boot] command = BOOT_PATH` in its wsl.conf: WSL runs BOOT_SCRIPT as root at every start of
  the instance. It loads NFT_RULES, then unmounts the shared mounts in this instance's own mount
  namespace (the other instances keep theirs).
- NFT_RULES: one nftables table. The network namespace is shared, so the table filters every
  instance's traffic; its rules narrow only sockets owned by AGENT_UID, a uid install gives the
  agent user and no other instance's user has. Any root in any WSL instance can delete the
  table; it comes back at the next start of the agent instance, and doctor reports it missing.
- The start-up gap: WSL starts sessions while the boot script still runs, so a program started
  early (`wsl --exec` skips the agent user's waiting shell) sees the shares and no rules. What
  the agent works with is not there yet: its home (workspace, credentials) lives under
  VAULT_PATH, root's and mode 0700, which the agent user cannot pass; HOME_PATH, the home in
  /etc/passwd, is an empty root-owned folder. The boot script's last step stops every process
  of the agent user, bind-mounts DATA_PATH onto HOME_PATH and writes the marker. Mounts do not
  survive a stop of the instance, so at every start the home is closed again before anything
  runs; the agent user can neither mount nor pass the vault, so it can neither undo nor
  anticipate that step.
"""

from __future__ import annotations

# The agent user's uid: fixed, outside the range distributions give their first users
# (1000 and up), so that a rule by uid narrows the agent user alone in the shared namespace.
AGENT_UID = 47000
BOOT_PATH = "/usr/local/sbin/airlock-agent-boot"
# The agent user's login shell: waits for READY_PATH, then runs /bin/sh.
SHELL_PATH = "/usr/local/sbin/airlock-agent-shell"
# Written by the boot script, last, only once the rules are loaded and every closed mount is
# gone. /run is a tmpfs WSL mounts anew at every start of the instance, root's (0755).
READY_PATH = "/run/airlock-agent-ready"
# The boot script's copy of WSL's resolver file (see BOOT_SCRIPT).
RESOLV_COPY = "/run/airlock-agent-resolv.conf"
NFT_PATH = "/etc/airlock-agent.nft"
# The agent user's home (see the module's docstring): the path in /etc/passwd, an empty folder
# of root's (0755) until the boot script mounts DATA_PATH onto it; DATA_PATH, the agent user's
# (0700), inside VAULT_PATH, root's (0700).
HOME_PATH = "/srv/airlock-agent"
VAULT_PATH = "/var/lib/airlock-agent"
DATA_PATH = "/var/lib/airlock-agent/home"
# Run by doctor as root (unshare --mount, /bin/sh -c): in a private mount namespace that ends
# with the command, removes the home's mount and prints HOME_PATH exactly when the folder
# beneath is root's, mode 0755 and empty. Changes nothing outside that namespace.
UNDER_HOME = (
    f"umount -l {HOME_PATH} 2>/dev/null; exec find {HOME_PATH} -maxdepth 0 -type d"
    " -user root -group root -perm 0755 -empty -print"
)
NFT_TABLE = ("inet", "airlock_agent")
# The packages the agent instance needs: nft for the rules; python3 for the self-test's socket
# attempts (a connect to a Unix or TCP socket, which sh cannot make).
AGENT_PACKAGES = ("nftables", "python3")
# The mounts the boot script removes in the agent instance: WSLg's X socket folder and its
# whole tree (Wayland, PulseAudio, the X socket's target), the tmpfs all instances share, and the
# GPU driver share and libraries from Windows.
CLOSED_MOUNTS = (
    "/tmp/.X11-unix",
    "/mnt/wslg",
    "/mnt/wsl",
    "/usr/lib/wsl/drivers",
    "/usr/lib/wsl/lib",
)

# Run by the boot script as root (python3 -I -c): reads WSL's resolver file in the shared tmpfs,
# which any user of any instance can replace, safely, and keeps only resolver lines. No single
# quote in it: the boot script passes it in single quotes.
RESOLV_FILTER = f"""
import os, re, stat
try:
    fd = os.open("/mnt/wsl/resolv.conf", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
except OSError:
    raise SystemExit(0)
if stat.S_ISREG(os.fstat(fd).st_mode):
    text = os.read(fd, 4096).decode("ascii", "replace")
    pattern = re.compile(r"(nameserver|search|domain|options)[ \\t]")
    keep = [line for line in text.splitlines() if pattern.match(line)]
    with open("{RESOLV_COPY}", "w") as out:
        out.write("".join(line + chr(10) for line in keep))
"""

# Run by the boot script as root (python3 -I -c), after the rules are loaded and every share is
# gone: stops every live process of the agent user, so that nothing started during the start-up
# gap outlives it (with what it opened then). kill(-1) is sent as the agent user, from a child:
# the kernel signals every process of that uid at once, and one that is being killed cannot
# fork. Exits 1 if one is still alive after 20 rounds. No single quote in it.
STOP_AGENT = f"""
import os, time
UID = "{AGENT_UID}"
def alive():
    count = 0
    for pid in os.listdir("/proc"):
        if not pid.isdigit():
            continue
        try:
            with open("/proc/" + pid + "/status") as handle:
                text = handle.read()
        except OSError:
            continue
        fields = dict(line.split(":", 1) for line in text.splitlines() if ":" in line)
        if UID in fields.get("Uid", "").split() and fields.get("State", "").split()[:1] != ["Z"]:
            count += 1
    return count
for attempt in range(20):
    if not alive():
        raise SystemExit(0)
    child = os.fork()
    if child == 0:
        try:
            os.setgroups([])
            os.setgid(int(UID))
            os.setuid(int(UID))
            os.kill(-1, 9)
        finally:
            os._exit(0)
    os.waitpid(child, 0)
    time.sleep(0.1)
raise SystemExit(1)
"""

BOOT_SCRIPT = (
    "#!/bin/sh\n"
    "# Written by agent-airlock install. WSL runs it as root at every start of this instance\n"
    "# ([boot] command in /etc/wsl.conf). Changing it can undo the isolation.\n"
    "PATH=/usr/sbin:/usr/bin:/sbin:/bin\n"
    f"nft -f {NFT_PATH}\n"
    "# /etc/resolv.conf links to /mnt/wsl/resolv.conf, which WSL writes into the shared tmpfs\n"
    "# (observed): keep a copy, and put it back into this instance's own /mnt/wsl afterwards.\n"
    "# Every user of every instance can write there: only a regular file, never a link, at most\n"
    "# 4 KiB, and only resolver lines are kept.\n"
    "# Opened once, without following a link or blocking on a pipe, checked on that descriptor.\n"
    f"python3 -I -c '{RESOLV_FILTER}'\n"
    f"for m in {' '.join(CLOSED_MOUNTS)}; do\n"
    "  n=0\n"
    '  while mountpoint -q "$m" && [ "$n" -lt 20 ]; do\n'
    '    umount -R -l "$m" 2>/dev/null || umount -l "$m" 2>/dev/null\n'
    "    n=$((n + 1))\n"
    "  done\n"
    "done\n"
    f"if [ -f {RESOLV_COPY} ] && ! mountpoint -q /mnt/wsl; then\n"
    f"  cp -P {RESOLV_COPY} /mnt/wsl/resolv.conf && chmod 0644 /mnt/wsl/resolv.conf\n"
    "fi\n"
    "# WSL starts the first session while this script still runs (observed: the first command\n"
    "# after a start saw every share mounted and no rules). The agent user's shell waits for the\n"
    "# marker, written only if everything above holds: a failure leaves sessions refused.\n"
    "nft list table inet airlock_agent >/dev/null 2>&1 || exit 1\n"
    f"for m in {' '.join(CLOSED_MOUNTS)}; do\n"
    '  ! mountpoint -q "$m" || exit 1\n'
    "done\n"
    "# Only now what the agent works with: every process of the agent user (started during the\n"
    "# gap) is stopped, then its home is mounted. Before this step HOME_PATH is an empty folder\n"
    "# of root's, and the data lies in a folder of root's (0700) the agent user cannot pass.\n"
    f"python3 -I -c '{STOP_AGENT}' || exit 1\n"
    f"mountpoint -q {HOME_PATH} || mount --bind {DATA_PATH} {HOME_PATH} || exit 1\n"
    f"mountpoint -q {HOME_PATH} || exit 1\n"
    f": > {READY_PATH}\n"
    "exit 0\n"
).encode("ascii")
SHELL_SCRIPT = (
    "#!/bin/sh\n"
    "# Written by agent-airlock install: the agent user's login shell. It waits until the boot\n"
    f"# script ({BOOT_PATH}) has closed WSL's shared channels, then runs /bin/sh.\n"
    "n=0\n"
    f"while [ ! -e {READY_PATH} ]; do\n"
    "  n=$((n + 1))\n"
    '  if [ "$n" -gt 60 ]; then\n'
    "    echo 'airlock: this instance is not closed off yet (boot script unfinished or failed);"
    " refused' >&2\n"
    "    exit 1\n"
    "  fi\n"
    "  sleep 0.5\n"
    "done\n"
    'exec /bin/sh "$@"\n'
).encode("ascii")

# Addresses the agent user may not reach: loopback (every instance's localhost listeners, the
# shared namespace's own addresses), private and shared ranges (the Windows host and the local
# network), link-local, multicast and reserved ranges.
_PRIVATE4 = (
    "0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12,"
    " 192.0.0.0/24, 192.168.0.0/16, 198.18.0.0/15, 224.0.0.0/3"
)
_PRIVATE6 = (
    "::/127, ::ffff:0:0/96, 64:ff9b::/96, 64:ff9b:1::/48, fc00::/7, fec0::/10, fe80::/10, ff00::/8"
)
# WSL's DNS resolver with DNS tunneling (the default in current WSL): an address on lo.
DNS_TUNNEL = "10.255.255.254"
# The rules: everything not owned by the agent user passes. For the agent user: DNS over lo
# only to WSL's tunneling resolver, nothing else over lo (every instance's listeners, on any of
# the shared namespace's own addresses), DNS (port 53) to any other address (WSL's resolver is
# the Windows host in NAT mode), nothing else to private ranges, everything else (the internet)
# passes. `reject` gives a fast refusal, not a stall.
NFT_RULES = (
    "#!/usr/sbin/nft -f\n"
    f"# Written by agent-airlock install; loaded by {BOOT_PATH} at every start of this\n"
    "# instance. All WSL 2 instances share one network namespace: this table filters every\n"
    "# instance's traffic and narrows only the agent user's (by uid). Changing it can undo the\n"
    "# isolation.\n"
    "add table inet airlock_agent\n"
    "delete table inet airlock_agent\n"
    "table inet airlock_agent {\n"
    "\tchain output {\n"
    "\t\ttype filter hook output priority 0; policy accept;\n"
    f"\t\tmeta skuid != {AGENT_UID} accept\n"
    f'\t\toifname "lo" ip daddr {DNS_TUNNEL} udp dport 53 accept\n'
    f'\t\toifname "lo" ip daddr {DNS_TUNNEL} tcp dport 53 accept\n'
    '\t\toifname "lo" reject\n'
    "\t\tudp dport 53 accept\n"
    "\t\ttcp dport 53 accept\n"
    f"\t\tip daddr {{ {_PRIVATE4} }} reject\n"
    f"\t\tip6 daddr {{ {_PRIVATE6} }} reject\n"
    "\t\taccept\n"
    "\t}\n"
    "}\n"
).encode("ascii")
# Lines `nft list table` must show (whitespace collapsed) for doctor to find the rules loaded:
# the hook, the exemption of every other uid, and the loopback refusal. The rest of the table is
# compared through NFT_PATH's exact bytes; the self-test's attempts show the effect.
NFT_LOADED_LINES = (
    "chain output {",
    f"meta skuid != {AGENT_UID} accept",
    'oifname "lo" reject',
)

# --- scripts run by doctor (as root in the agent instance) ---------------------------------

# Prints one line per set-uid or set-gid file on the root file system: "<owner> <mode> <path>".
SETID_SCRIPT = (
    "find / -xdev -type f \\( -perm -4000 -o -perm -2000 \\) -printf '%u %m %p\\n' 2>/dev/null;"
    " echo end"
)
# Where a distribution's packages put set-uid programs; one anywhere else (a home, /tmp, /opt)
# was not put there by a package.
SETID_FOLDERS = ("/usr/bin/", "/usr/sbin/", "/usr/lib/", "/usr/libexec/", "/bin/", "/sbin/")
# Set-uid programs refused all the same: pkexec gives root to a user a polkit rule allows, with
# no password.
# newuidmap and newgidmap let a user own processes and sockets under its subordinate ids, other
# kernel uids than the one the rules match.
SETID_REFUSED = ("pkexec", "newuidmap", "newgidmap")

# --- scripts run by the self-test -----------------------------------------------------------

# python3 -I -c CONNECT <kind> <address> <port> <tries> <message>, message "-" for none (wsl.exe
# drops an empty argument; observed): one line, "connected",
# "refused", "timeout", "absent" (a Unix socket path that does not exist) or "error <name>".
# kind is "tcp" or "unix"; the address "gateway" means the default gateway of /proc/net/route
# (the Windows host in WSL's NAT mode); kind "gateway" only prints that address. Tries are one
# second apart; the first connection ends the tries.
CONNECT = """\
import socket, sys, time
kind, address, port, tries, message = sys.argv[1:6]
if address == "gateway":
    address = ""
    for line in open("/proc/net/route").read().splitlines()[1:]:
        f = line.split()
        if len(f) > 2 and f[1] == "00000000":
            address = socket.inet_ntoa(bytes.fromhex(f[2])[::-1])
            break
    if not address:
        print("error no-gateway")
        sys.exit(0)
if kind == "gateway":
    print(address)
    sys.exit(0)
result = "error none"
for _ in range(int(tries)):
    try:
        if kind == "unix":
            s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            s.settimeout(3)
            s.connect(chr(0) + address[1:] if address.startswith("@") else address)
        else:
            s = socket.create_connection((address, int(port)), timeout=3)
        if message != "-":
            s.sendall(message.encode())
        s.close()
        result = "connected"
        break
    except FileNotFoundError:
        result = "absent"
        break
    except ConnectionRefusedError:
        result = "refused"
    except socket.timeout:
        result = "timeout"
    except OSError as err:
        result = "error " + type(err).__name__
    time.sleep(1)
print(result)
"""
# python3 -I -c LISTEN <port> <seconds>: listens on 127.0.0.1:<port>, prints "ready" at once,
# accepts until a connection sends "quit" or the time is up, then prints "accepted <n>" (the
# connections that did not say quit).
LISTEN = """\
import socket, sys, time
port, seconds = int(sys.argv[1]), float(sys.argv[2])
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("127.0.0.1", port))
s.listen(8)
print("ready", flush=True)
end = time.monotonic() + seconds
count = 0
while time.monotonic() < end:
    s.settimeout(max(0.1, end - time.monotonic()))
    try:
        c, _ = s.accept()
    except socket.timeout:
        break
    c.settimeout(2)
    try:
        data = c.recv(16)
    except OSError:
        data = b""
    c.close()
    if data == b"quit":
        break
    count += 1
print("accepted", count)
"""
# The WSLg sockets a user tries to connect to: paths in the file system (gone with the mounts),
# and the X server's abstract socket (a name starting with @), which lives in the network
# namespace all instances share, where no unmount and no netfilter rule reaches.
WSLG_SOCKETS = (
    "@/tmp/.X11-unix/X0",
    "/tmp/.X11-unix/X0",
    "/mnt/wslg/.X11-unix/X0",
    "/mnt/wslg/runtime-dir/wayland-0",
    "/mnt/wslg/PulseServer",
)
# Run as a user: "absent", "empty" or "visible" for each GPU share.
GPU_SCRIPT = """\
for d in /usr/lib/wsl/drivers /usr/lib/wsl/lib; do
  if [ ! -e "$d" ]; then echo "$d absent";
  elif [ -n "$(ls -A "$d" 2>/dev/null)" ]; then echo "$d visible";
  else echo "$d empty"; fi
done
"""
# Run as the runner user in the runner instance: writes a marker into /mnt/wsl (prints its
# name, or "refused"/"absent"); the agent user then looks for it.
MARKER_SCRIPT = """\
[ -d /mnt/wsl ] || { echo absent; exit 0; }
f=$(mktemp /mnt/wsl/airlock-marker.XXXXXXXXXX 2>/dev/null) || { echo refused; exit 0; }
echo "$f"
"""
