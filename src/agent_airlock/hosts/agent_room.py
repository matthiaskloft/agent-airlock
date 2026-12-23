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
  anticipate that step. The home is mounted a moment before the marker is written: a program
  started in between sees it, when the shares are gone and the rules are loaded.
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
BOOT_LOG = "/run/airlock-agent-boot.log"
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

# Addresses the agent user may not reach, always: loopback (every instance's localhost
# listeners, the shared namespace's own addresses), private and shared ranges (the Windows host
# and the local network in WSL's NAT mode), link-local, multicast and reserved ranges. The boot
# script adds what it finds at each start (NET_SCRIPT); `airlock agent` adds the Windows host's
# own addresses and networks.
PRIVATE4 = (
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
    "172.16.0.0/12", "192.0.0.0/24", "192.168.0.0/16", "198.18.0.0/15", "224.0.0.0/3",
)  # fmt: skip
# WSL's DNS resolver with DNS tunneling (the default in current WSL): an address on lo.
DNS_TUNNEL = "10.255.255.254"
BLOCKED_SET = "blocked4"
DNS_SET = "dns4"
# The rules. Only packets of sockets owned by the agent user's uid are evaluated
# (`meta skuid 47000 jump agent`): a packet without a socket (a TCP reset, an ICMP error, a ping
# reply, a late packet) matches no uid and passes untouched, like every other instance's. In
# the agent chain: DNS only to the resolvers the boot script found (DNS_SET), nothing over lo,
# no IPv6 at all, nothing to BLOCKED_SET, no other DNS, everything else (the internet) passes.
# `reject` answers at once (a refusal, not a stall).
NFT_RULES = (
    "#!/usr/sbin/nft -f\n"
    f"# Written by agent-airlock install; loaded by {BOOT_PATH} at every start of this\n"
    "# instance. All WSL 2 instances share one network namespace: this table sees every\n"
    "# instance's traffic and narrows only the agent user's (by uid). Changing it can undo the\n"
    "# isolation.\n"
    "add table inet airlock_agent\n"
    "delete table inet airlock_agent\n"
    "table inet airlock_agent {\n"
    f"\tset {DNS_SET} {{\n"
    "\t\ttype ipv4_addr\n"
    "\t}\n"
    f"\tset {BLOCKED_SET} {{\n"
    "\t\ttype ipv4_addr\n"
    "\t\tflags interval\n"
    "\t\tauto-merge\n"
    f"\t\telements = {{ {', '.join(PRIVATE4)} }}\n"
    "\t}\n"
    "\tchain output {\n"
    "\t\ttype filter hook output priority 0; policy accept;\n"
    f"\t\tmeta skuid {AGENT_UID} jump agent\n"
    "\t}\n"
    "\tchain agent {\n"
    f"\t\tip daddr @{DNS_SET} udp dport 53 accept\n"
    f"\t\tip daddr @{DNS_SET} tcp dport 53 accept\n"
    '\t\toifname "lo" reject\n'
    "\t\tmeta nfproto ipv6 reject\n"
    f"\t\tip daddr @{BLOCKED_SET} reject\n"
    "\t\tudp dport 53 reject\n"
    "\t\ttcp dport 53 reject\n"
    "\t\taccept\n"
    "\t}\n"
    "}\n"
).encode("ascii")
# Lines `nft list table` must show (whitespace collapsed) for doctor to find the rules loaded:
# the hook, the jump for the agent's uid alone, the agent chain and its loopback refusal. The
# rest of the table is compared through NFT_PATH's exact bytes; the self-test's attempts show
# the effect.
# The IPv6 and blocked-set refusals as nft lists them (observed on real WSL, nftables 1.0.9:
# a match a later statement implies is left out, and the default reject type is spelled out).
NFT_IPV6_LISTED = "reject with icmpv6 port-unreachable"
NFT_LOADED_LINES = (
    "chain output {",
    f"meta skuid {AGENT_UID} jump agent",
    "chain agent {",
    'oifname "lo" reject',
    NFT_IPV6_LISTED,
    f"ip daddr @{BLOCKED_SET} reject with icmp port-unreachable",
)
# Run by the boot script as root (python3 -I -c), after the resolver copy: prints nft commands
# that add to the agent's sets what this start of the instance has: every gateway and on-link
# network of /proc/net/route not already in a private range (in WSL's NAT mode all are; with
# mirrored networking they are the real network's), and the IPv4 resolvers of the resolver
# copy (DNS to those only). The resolver file comes from the shared /mnt/wsl, which root of any
# instance can write: a resolver is kept only if it is WSL's tunnel, a gateway of this start
# (the Windows host in NAT mode) or a public address (where port 53 changes little), never
# another private or loopback address. It never creates the table: without the table loaded
# from NFT_PATH its commands fail, and so does the boot script. Prints nothing when there is
# nothing to add. No single quote in it.
NET_SCRIPT = f"""
import ipaddress, socket
private = [ipaddress.ip_network(n) for n in "{" ".join(PRIVATE4)}".split()]
def addr(word):
    return socket.inet_ntoa(bytes.fromhex(word)[::-1])
blocked, dns, gateways = set(), set(), set()
for line in open("/proc/net/route").read().splitlines()[1:]:
    f = line.split()
    if len(f) < 8:
        continue
    if addr(f[2]) != "0.0.0.0":
        gateways.add(addr(f[2]))
        blocked.add(ipaddress.ip_network(addr(f[2]) + "/32"))
    elif addr(f[1]) != "0.0.0.0":
        blocked.add(ipaddress.ip_network(addr(f[1]) + "/" + addr(f[7]), strict=False))
try:
    for line in open("{RESOLV_COPY}"):
        w = line.split()
        if len(w) >= 2 and w[0] == "nameserver":
            try:
                a = ipaddress.ip_address(w[1])
            except ValueError:
                continue
            public = not any(a in p for p in private)
            if a.version == 4 and (str(a) in ("{DNS_TUNNEL}", *gateways) or public):
                dns.add(str(a))
except OSError:
    pass
def new(n):
    return n.prefixlen >= 8 and not any(n.subnet_of(p) for p in private)
extra = sorted(str(n) for n in blocked if new(n))
if extra:
    print("add element inet airlock_agent {BLOCKED_SET} {{ " + ", ".join(extra) + " }}")
if dns:
    print("add element inet airlock_agent {DNS_SET} {{ " + ", ".join(sorted(dns)) + " }}")
"""
NET_PATH = "/run/airlock-agent-net.nft"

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
    f"# What failed: {BOOT_LOG} (root's; /run is new at every start).\n"
    f"exec 2>{BOOT_LOG}\n"
    'fail() { echo "airlock-agent-boot: $1" >&2; exit 1; }\n'
    f"nft -f {NFT_PATH} || fail 'the rules did not load'\n"
    "# /etc/resolv.conf links to /mnt/wsl/resolv.conf, which WSL writes into the shared tmpfs\n"
    "# (observed): keep a copy, and put it back into this instance's own /mnt/wsl afterwards.\n"
    "# Every user of every instance can write there: only a regular file, never a link, at most\n"
    "# 4 KiB, and only resolver lines are kept.\n"
    "# Opened once, without following a link or blocking on a pipe, checked on that descriptor.\n"
    f"python3 -I -c '{RESOLV_FILTER}'\n"
    "# DNS only to the resolvers found, and this start's own networks refused (NET_SCRIPT).\n"
    f"python3 -I -c '{NET_SCRIPT}' > {NET_PATH} || fail 'the networks could not be read'\n"
    f"if [ -s {NET_PATH} ]; then nft -f {NET_PATH} || fail 'the networks did not load'; fi\n"
    f"for m in {' '.join(CLOSED_MOUNTS)}; do\n"
    "  n=0\n"
    '  while mountpoint -q "$m" && [ "$n" -lt 20 ]; do\n'
    '    umount -R -l "$m" 2>/dev/null || umount -l "$m" 2>/dev/null\n'
    "    n=$((n + 1))\n"
    "  done\n"
    "done\n"
    f"if [ -f {RESOLV_COPY} ] && ! mountpoint -q /mnt/wsl; then\n"
    f"  rm -f /mnt/wsl/resolv.conf && cp {RESOLV_COPY} /mnt/wsl/resolv.conf"
    " && chmod 0644 /mnt/wsl/resolv.conf\n"
    "fi\n"
    "# WSL starts the first session while this script still runs (observed: the first command\n"
    "# after a start saw every share mounted and no rules). The agent user's shell waits for the\n"
    "# marker, written only if everything above holds: a failure leaves sessions refused.\n"
    # As nft lists them (NFT_LOADED_LINES): the jump, and the IPv6 refusal.
    f"nft list table inet airlock_agent | grep -qF 'meta skuid {AGENT_UID} jump agent'"
    " || fail 'the rules are not loaded'\n"
    f"nft list table inet airlock_agent | grep -qF '{NFT_IPV6_LISTED}'"
    " || fail 'the IPv6 refusal is not loaded'\n"
    f"for m in {' '.join(CLOSED_MOUNTS)}; do\n"
    '  ! mountpoint -q "$m" || fail "$m is still mounted"\n'
    "done\n"
    "# Only now what the agent works with: every process of the agent user (started during the\n"
    "# gap) is stopped, then its home is mounted. Before this step HOME_PATH is an empty folder\n"
    "# of root's, and the data lies in a folder of root's (0700) the agent user cannot pass.\n"
    f"python3 -I -c '{STOP_AGENT}' || fail 'the processes of the agent user did not stop'\n"
    f"mountpoint -q {HOME_PATH} || mount --bind {DATA_PATH} {HOME_PATH}"
    " || fail 'the home could not be mounted'\n"
    f"mountpoint -q {HOME_PATH} || fail 'the home is not mounted'\n"
    f": > {READY_PATH}\n"
    "exit 0\n"
).encode("ascii")
SHELL_SCRIPT = (
    "#!/bin/sh\n"
    "# Written by agent-airlock install: the agent user's login shell. It waits until the boot\n"
    f"# script ({BOOT_PATH}) has closed WSL's shared channels, then runs /bin/sh with no new\n"
    "# privileges (no set-uid program or file capability can raise them).\n"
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
    'exec setpriv --no-new-privs /bin/sh "$@"\n'
).encode("ascii")

# --- scripts run by doctor (as root in the agent instance) ---------------------------------

# Run as root (python3 -I -c PRIVILEGED_SCRIPT <strip|list> [system [<kept path>...]]) on the
# root file system (other file systems are not entered; "--top <folder>" before the rest, for
# tests, looks at that folder instead of "/"): every regular file with a set-uid or set-gid bit
# or a file capability. "strip" removes them (install, once, after the upgrade); "list" only
# reports.
# Prints "privileged <mode> <path>" for each, then "scanned <n>" (n: regular files looked at),
# so that an empty listing is told apart from a scan that did not run. With "system" (the runner
# instance) a file of an ordinary account and group (ids of 1000 and more) is passed over, and a
# capability that holds only in a user namespace: container images in the runner user's store
# hold such files, which raise nobody to a system account. "strip" leaves the kept paths alone;
# they are still listed.
PRIVILEGED_SCRIPT = """\
import errno, os, stat, sys
args = sys.argv[1:]
start = "/"
if args[:1] == ["--top"]:
    start, args = args[1], args[2:]
strip = args[0] == "strip"
system = args[1:2] == ["system"]
kept = args[2:]
root = os.stat(start).st_dev
reported = set()
# Only a path that vanished meanwhile is passed over; any other error stops the scan (exit 1,
# no "scanned" line), so a file never read is never taken for one without privileges.
def unread(error):
    if error.errno != errno.ENOENT:
        sys.exit("unreadable: " + str(error))
# Each file is opened once, then judged and changed through that descriptor only: a change
# reaches the file that was checked and no other.
flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
# One pass over everything: how many files it looked at, and the folders it left out although
# they are still there. os.fwalk leaves out, without an error, a folder that is not the one it
# first looked at.
def scan():
    walk = os.fwalk(start, onerror=unread, follow_symlinks=False)
    scanned, unvisited = 0, set()
    for top, dirs, files, folder in walk:
        unvisited.discard(top)
        keep = []
        for d in dirs:
            try:
                found = os.lstat(d, dir_fd=folder)
            except OSError as error:
                unread(error)
                continue
            if stat.S_ISDIR(found.st_mode) and found.st_dev == root:
                keep.append(d)
                unvisited.add(os.path.join(top, d))
        dirs[:] = keep
        for name in files:
            path = os.path.join(top, name)
            try:
                seen = os.lstat(name, dir_fd=folder)
                if not stat.S_ISREG(seen.st_mode) or seen.st_dev != root:
                    continue
                fd = os.open(name, flags, dir_fd=folder)
            except OSError as error:
                unread(error)
                continue
            try:
                st = os.fstat(fd)
                same = (st.st_dev, st.st_ino) == (seen.st_dev, seen.st_ino)
                if not same or not stat.S_ISREG(st.st_mode):
                    sys.exit("unreadable: changed while it was looked at: " + path)
                scanned += 1
                try:
                    value = os.getxattr(fd, "security.capability")
                    # Version 3 names the namespace's root (last 4 bytes): 0 is the system's own.
                    caps = not (system and value[3:4] == bytes([3]) and any(value[20:24]))
                except OSError as error:
                    # No such attribute, or a file system without extended attributes: none.
                    if error.errno not in (errno.ENODATA, errno.ENOTSUP):
                        unread(error)
                    caps = False
                bits = st.st_mode & (stat.S_ISUID | stat.S_ISGID)
                if system and st.st_uid >= 1000 and st.st_gid >= 1000:
                    bits = 0
                if bits or caps:
                    if path not in reported:
                        print("privileged", oct(stat.S_IMODE(st.st_mode)), path)
                        reported.add(path)
                    if strip and path not in kept:
                        if caps:
                            os.removexattr(fd, "security.capability")
                        os.fchmod(fd, stat.S_IMODE(st.st_mode) & ~(stat.S_ISUID | stat.S_ISGID))
            finally:
                os.close(fd)
    left = []
    for path in sorted(unvisited):
        try:
            os.lstat(path)
        except OSError as error:
            unread(error)
            continue
        left.append(path)
    return scanned, left
scanned, left = scan()
if left:
    # A folder made anew while the walk ran (a live instance): once more, over everything, so
    # that what now lies there, or has moved, is looked at. Left out again: stop.
    scanned, left = scan()
    if left:
        sys.exit("unreadable: a folder was not entered: " + left[0])
print("scanned", scanned)
"""
# Set-uid, set-gid or file-capability programs allowed in the agent instance: none. The agent
# needs none, and each is a way to root if it has a flaw (sudo, su, mount, fusermount3,
# snap-confine, polkit's helper, ...). A scan of fewer files than this did not cover the system.
PRIVILEGED_ALLOWED: dict[str, str] = {}
PRIVILEGED_MIN_SCANNED = 1000
# The runner instance keeps two, with exactly this mode: rootless podman maps its user's
# subordinate ids through them and cannot start a container without them.
RUNNER_PRIVILEGED_ALLOWED: dict[str, str] = {
    "/usr/bin/newuidmap": "0o4755",
    "/usr/bin/newgidmap": "0o4755",
}

# --- scripts run by the self-test -----------------------------------------------------------

# python3 -I -c CONNECT <kind> <address> <port> <tries> <message>, message "-" for none (wsl.exe
# drops an empty argument; observed): one line, "connected",
# "refused", "timeout", "absent" (a Unix socket path that does not exist) or "error <name>".
# kind is "tcp", "udp" (sends the message or "ping", waits for an answer) or "unix"; an IPv6
# address works for tcp and udp. PermissionError (a datagram the local rules drop at once) is
# printed as "error PermissionError". The address "gateway" means the default gateway of
# /proc/net/route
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
        elif kind == "udp":
            family = socket.AF_INET6 if ":" in address else socket.AF_INET
            s = socket.socket(family, socket.SOCK_DGRAM)
            s.settimeout(3)
            s.connect((address, int(port)))
            s.send((message if message != "-" else "ping").encode())
            s.recv(16)
            s.close()
            result = "connected"
            break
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
# python3 -I -c LISTEN <port> <seconds>: listens on <port> with TCP on 127.0.0.1 and ::1 (if
# this host has IPv6 on lo) and with UDP on 127.0.0.1; prints "ready v6" or "ready no-v6" at
# once; answers each datagram with "pong"; stops when a TCP connection sends "quit" or the time
# is up, then prints "accepted tcp4=<n> tcp6=<n> udp=<n>" (what it accepted, quit excluded).
LISTEN = """\
import select, socket, sys, time
port, seconds = int(sys.argv[1]), float(sys.argv[2])
socks = {}
t4 = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
t4.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
t4.bind(("127.0.0.1", port))
t4.listen(8)
socks[t4] = "tcp4"
try:
    t6 = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
    t6.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    t6.bind(("::1", port))
    t6.listen(8)
    socks[t6] = "tcp6"
except OSError:
    pass
u4 = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
u4.bind(("127.0.0.1", port))
socks[u4] = "udp"
print("ready", "v6" if "tcp6" in socks.values() else "no-v6", flush=True)
count = {"tcp4": 0, "tcp6": 0, "udp": 0}
end = time.monotonic() + seconds
done = False
while not done and time.monotonic() < end:
    ready, _, _ = select.select(list(socks), [], [], max(0.1, end - time.monotonic()))
    for s in ready:
        kind = socks[s]
        if kind == "udp":
            data, peer = s.recvfrom(64)
            s.sendto(b"pong", peer)
            count["udp"] += 1
            continue
        c, _ = s.accept()
        c.settimeout(2)
        try:
            data = c.recv(16)
        except OSError:
            data = b""
        c.close()
        if data == b"quit":
            done = True
        else:
            count[kind] += 1
print("accepted", " ".join(k + "=" + str(v) for k, v in count.items()))
"""
# python3 -I -c SETUID_ID: what a set-uid program gives: the effective uid and NoNewPrivs.
NNP_DIR = "/var/lib/airlock-selftest"
NNP_PROGRAM = "/var/lib/airlock-selftest/id"
NNP_LOOK = f"{NNP_PROGRAM} -u; grep NoNewPrivs /proc/self/status"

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
