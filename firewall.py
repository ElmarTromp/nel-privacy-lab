"""A self-expiring nftables reject or DNAT for the firewall probe modes."""

import subprocess

import fault_server

TABLE = "nel_lab"

# How long an element survives unattended, so a crash leaves nothing
BLOCK_TIMEOUT_S = 900

# The port a probe would connect on
BLOCKED_PORT = 443

# One table so teardown removes both: blocked rejects, redirected DNATs
RULESET = f"""
table inet {TABLE} {{
    set blocked {{
        type ipv4_addr
        flags timeout
    }}
    set redirected {{
        type ipv4_addr
        flags timeout
    }}
    chain output {{
        type filter hook output priority filter; policy accept;
        ip daddr @blocked tcp dport {BLOCKED_PORT} reject with tcp reset
    }}
    chain nat_output {{
        type nat hook output priority dstnat; policy accept;
        ip daddr @redirected tcp dport {BLOCKED_PORT} dnat to 127.0.0.1:{fault_server.FAULT_PORT}
    }}
}}
"""


class FirewallUnavailable(RuntimeError):
    pass


# Runs inside a worker, which holds CAP_NET_ADMIN, so no sudo
def nft(args: list[str], stdin: str | None = None, check: bool = True):
    done = subprocess.run(["nft", *args],
                          input=stdin, capture_output=True, text=True)
    if check and done.returncode != 0:
        raise FirewallUnavailable(f"nft {' '.join(args)} failed: {done.stderr.strip()[:300]}")
    return done

# Replace any previous version of our table with a fresh one
def ensure_table() -> None:
    nft(["delete", "table", "inet", TABLE], check=False)
    nft(["-f", "-"], stdin=RULESET)


def teardown() -> None:
    nft(["delete", "table", "inet", TABLE], check=False)


# redirect=False rejects with a TCP reset; True DNATs to the fault server
class Effect:
    def __init__(self, address: str, redirect: bool):
        self.address = address
        self.set = "redirected" if redirect else "blocked"
        # True if the element expired mid-batch, letting later probes through
        self.lapsed = False

    def holds_address(self) -> bool:
        listing = nft(["list", "set", "inet", TABLE, self.set], check=False)
        return listing.returncode == 0 and self.address in listing.stdout

    def __enter__(self):
        nft(["add", "element", "inet", TABLE, self.set,
              f"{{ {self.address} timeout {BLOCK_TIMEOUT_S}s }}"])
        # Read it back: an unapplied rule would let the probe reach the real origin
        if not self.holds_address():
            raise FirewallUnavailable(
                f"{self.address} is not in nft set {self.set} after adding it; refusing to probe, because an unaffected probe would reach the real origin")
        return self

    def __exit__(self, *exc):
        # Read back again: an element that expired mid-batch leaves no trace
        self.lapsed = not self.holds_address()
        nft(["delete", "element", "inet", TABLE, self.set,
              f"{{ {self.address} }}"], check=False)
