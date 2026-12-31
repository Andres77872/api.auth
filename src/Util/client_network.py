"""The part of a client address that a rate limit can count."""

import ipaddress


def client_network(address: str) -> str:
    """Return an IPv4 address unchanged and the /64 network of an IPv6 address.

    One IPv6 subscriber controls a whole /64, so counting single addresses would give
    it a fresh counter for each one.
    """
    try:
        ip = ipaddress.ip_address(str(address).strip())
    except ValueError:
        return address
    if ip.version == 4:
        return address
    if ip.ipv4_mapped:
        return str(ip.ipv4_mapped)
    return str(ipaddress.ip_network((ip.packed, 64), strict=False))
