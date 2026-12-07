"""One network namespace per worker slot, so parallel trials stay isolated."""

import functools
import os
import re
import shutil
import subprocess
import time
from pathlib import Path


NS_PREFIX = "nel_lab"

# sudo resets the environment, so pass the session through
PASSTHROUGH_ENV = ("HOME", "USER", "LOGNAME", "PATH", "LANG",
                   "XDG_RUNTIME_DIR", "XDG_SESSION_TYPE",
                   "WAYLAND_DISPLAY", "XAUTHORITY")

# One /30 per slot out of 10.201.0.0/16: .1 on the host, .2 in the namespace
SUBNET_PREFIX = "10.201"
POOL = f"{SUBNET_PREFIX}.0.0/16"

# Host-side table that masquerades the pool
NAT_TABLE = "nel_lab_nat"

IP_FORWARD = Path("/proc/sys/net/ipv4/ip_forward")

# Namespace-private resolv.conf lives here; `ip netns exec` bind-mounts it over /etc
NETNS_ETC = Path("/etc/netns")


class NamespaceUnavailable(RuntimeError):
    pass

# Asked of systemd, not of firewall-cmd: unprivileged `firewall-cmd --state` needs a polkit agent,
# and over SSH its "Authorization failed" read as "not running", so the veths never joined a zone
@functools.cache
def firewalld_active() -> bool:
    if shutil.which("firewall-cmd") is None:
        return False
    if shutil.which("systemctl"):
        return subprocess.run(["systemctl", "is-active", "--quiet", "firewalld"],
                              capture_output=True).returncode == 0
    # No systemd: ask firewalld as root, which never needs polkit
    return run(["firewall-cmd", "--state"], check=False).returncode == 0


# The host's default gateway; local, so checking it contacts no third party
def default_gateway() -> str | None:
    done = subprocess.run(["ip", "route", "show", "default"],
                          capture_output=True, text=True)
    for line in done.stdout.splitlines():
        parts = line.split()
        if "via" in parts:
            return parts[parts.index("via") + 1]
    return None


def run(args: list[str], check: bool = True, stdin: str | None = None):
    done = subprocess.run(["sudo", "-n", *args], input=stdin,
                          capture_output=True, text=True)
    if check and done.returncode != 0:
        raise NamespaceUnavailable(
            f"{' '.join(args)} failed: {done.stderr.strip()[:300]}")
    return done


# Upstream first: /etc/resolv.conf is often the host-only 127.0.0.53 stub
RESOLV_FILES = (Path("/run/systemd/resolve/resolv.conf"), Path("/etc/resolv.conf"))


def nameservers_in(path: Path) -> list[str]:
    try:
        text = path.read_text(encoding="utf-8")
    except OSError:
        return []
    return [parts[1] for parts in (line.split() for line in text.splitlines())
            if len(parts) >= 2 and parts[0] == "nameserver"
            and not parts[1].startswith("127.")]


def upstream_nameservers() -> list[str]:
    found = []
    for path in RESOLV_FILES:
        found += nameservers_in(path)
    if not found and shutil.which("resolvectl"):
        done = subprocess.run(["resolvectl", "dns"], capture_output=True, text=True)
        found += [address for address in re.findall(r"[0-9]+(?:\.[0-9]+){3}", done.stdout)
                  if not address.startswith("127.")]
    # Order preserved, duplicates dropped
    return list(dict.fromkeys(found))


# Whether this host can run parallel workers at all. None when it can.
def available() -> str | None:
    for tool in ("ip", "nft", "setpriv"):
        if shutil.which(tool) is None:
            return f"{tool} not found; every trial runs in a network namespace"
    done = run(["ip", "netns", "list"], check=False)
    if done.returncode != 0:
        return ("sudo -n ip failed, so namespaces cannot be created without a password "
                f"prompt. Run `sudo -v` first: {done.stderr.strip()[:160]}")
    if default_gateway() is None:
        return "no default route on the host, so a namespace would have nowhere to go"
    if not upstream_nameservers():
        return ("no non-loopback nameserver in "
                + ", ".join(str(path) for path in RESOLV_FILES)
                + " or `resolvectl dns`, so a namespace would have no DNS and every session 1 would fail. Name a real nameserver in one of those")
    return None


# Masquerade the whole pool out of the host, once for all slots
class Nat:
    def __init__(self):
        self.restore_forwarding = None

    def __enter__(self):
        # Machine-wide setting we don't own, so restore it afterwards
        previous = IP_FORWARD.read_text().strip()
        if previous != "1":
            self.restore_forwarding = previous
            run(["sysctl", "-qw", "net.ipv4.ip_forward=1"])
        run(["nft", "delete", "table", "ip", NAT_TABLE], check=False)
        run(["nft", "-f", "-"], stdin=f"""
table ip {NAT_TABLE} {{
    chain postrouting {{
        type nat hook postrouting priority srcnat; policy accept;
        ip saddr {POOL} oif != "lo" masquerade
    }}
}}
""")
        return self

    def __exit__(self, *exc):
        run(["nft", "delete", "table", "ip", NAT_TABLE], check=False)
        if self.restore_forwarding is not None:
            run(["sysctl", "-qw", f"net.ipv4.ip_forward={self.restore_forwarding}"],
                check=False)


# One worker slot's namespace, reused by every trial in that slot
class Slot:
    def __init__(self, index: int):
        self.index = index
        self.name = f"{NS_PREFIX}_{index}"
        self.host_veth = f"nlv{index}"
        self.ns_veth = f"nlv{index}p"
        self.host_ip = f"{SUBNET_PREFIX}.{index}.1"
        self.ns_ip = f"{SUBNET_PREFIX}.{index}.2"

    def ns(self, args: list[str], check: bool = True):
        return run(["ip", "netns", "exec", self.name, *args], check=check)

    def setup(self) -> None:
        self.teardown()
        run(["ip", "netns", "add", self.name])
        run(["ip", "link", "add", self.host_veth, "type", "veth",
             "peer", "name", self.ns_veth])
        run(["ip", "link", "set", self.ns_veth, "netns", self.name])
        run(["ip", "addr", "add", f"{self.host_ip}/30", "dev", self.host_veth])
        run(["ip", "link", "set", self.host_veth, "up"])
        self.ns(["ip", "addr", "add", f"{self.ns_ip}/30", "dev", self.ns_veth])
        self.ns(["ip", "link", "set", self.ns_veth, "up"])
        # The fault server binds here and the DNAT lands here
        self.ns(["ip", "link", "set", "lo", "up"])
        self.ns(["ip", "route", "add", "default", "via", self.host_ip])
        # Put the veth in firewalld's trusted zone, or forwarding is rejected
        if firewalld_active():
            run(["firewall-cmd", "--quiet", "--zone=trusted",
                 f"--change-interface={self.host_veth}"])
        self.wait_for_addresses()
        # `ip netns exec` bind-mounts this over /etc/resolv.conf inside the namespace
        directory = NETNS_ETC / self.name
        run(["mkdir", "-p", str(directory)])
        lines = "".join(f"nameserver {address}\n" for address in upstream_nameservers())
        run(["tee", str(directory / "resolv.conf")], stdin=lines)

    def wait_for_addresses(self, timeout_s: float = 5.0) -> None:
        deadline = time.monotonic() + timeout_s
        while time.monotonic() < deadline:
            done = self.ns(["ip", "-6", "addr", "show", "dev", self.ns_veth], check=False)
            if "tentative" not in done.stdout:
                return
            time.sleep(0.1)

    # Check egress and nft access now rather than failing every trial later
    def verify(self) -> None:
        gateway = default_gateway()
        done = self.ns(["ping", "-c1", "-W2", gateway], check=False)
        if done.returncode != 0:
            raise NamespaceUnavailable(
                f"{self.name} cannot reach the default gateway {gateway}: "
                f"{(done.stdout + done.stderr).strip().splitlines()[-1:] or ['no output']}. "
                "Something on the host is filtering forwarded traffic; if it is not firewalld, this needs a rule of its own before any trial can run")

        done = subprocess.run([*self.argv_prefix(), "nft", "list", "tables"],
                              capture_output=True, text=True)
        if done.returncode != 0:
            raise NamespaceUnavailable(
                f"a worker in {self.name} cannot run nft: "
                f"{(done.stderr or done.stdout).strip()[:200]}. The firewall modes need "
                "CAP_NET_ADMIN to survive setpriv's uid drop")

    def teardown(self) -> None:
        if firewalld_active():
            run(["firewall-cmd", "--quiet", "--zone=trusted",
                 f"--remove-interface={self.host_veth}"], check=False)
        run(["ip", "netns", "del", self.name], check=False)
        run(["ip", "link", "del", self.host_veth], check=False)
        run(["rm", "-rf", str(NETNS_ETC / self.name)], check=False)

    # Prefix that runs a command in this namespace as the invoking user
    def argv_prefix(self) -> list[str]:
        passed = [f"{name}={os.environ[name]}" for name in PASSTHROUGH_ENV
                  if os.environ.get(name)]
        # Pass DISPLAY unchanged; Xvfb refuses the unix:N form
        if os.environ.get("DISPLAY"):
            passed.append(f"DISPLAY={os.environ['DISPLAY']}")
        return ["sudo", "-n", "ip", "netns", "exec", self.name,
                "setpriv", f"--reuid={os.getuid()}", f"--regid={os.getgid()}",
                "--init-groups",
                # Keep CAP_NET_ADMIN across the uid drop so workers can drive nft
                "--inh-caps=+net_admin", "--ambient-caps=+net_admin",
                "env", *passed]
