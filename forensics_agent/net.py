from __future__ import annotations

import ipaddress

# Listed explicitly: Python's is_private also covers ranges that do turn up as real peers in odd logs.
PRIVATE = [ipaddress.ip_network(n) for n in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "169.254.0.0/16", "100.64.0.0/10",
    "224.0.0.0/4", "0.0.0.0/8", "::1/128", "fe80::/10", "fc00::/7")]


def is_external(ip: str, case) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    nets = PRIVATE + [ipaddress.ip_network(n) for n in case.meta["internal_nets"]]
    return not any(addr in n for n in nets if n.version == addr.version)


def known_good(ip: str, case) -> str:
    """The customer's stated reason this address is legitimate, or an empty string."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return ""
    for net, why in case.meta["known_good"].items():
        n = ipaddress.ip_network(net)
        if n.version == addr.version and addr in n:
            return why
    return ""


def size(n: int) -> str:
    for unit in ("bytes", "KB", "MB", "GB"):
        if n < 1000:
            return f"{n:.0f} {unit}" if unit == "bytes" else f"{n:.1f} {unit}"
        n /= 1000
    return f"{n:.1f} TB"
