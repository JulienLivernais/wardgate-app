import ipaddress
from dataclasses import dataclass
from urllib.parse import urlsplit

import dns.exception
import dns.resolver

from app.core.config import settings


# Allowed values
ALLOWED_SCHEMES = {"http", "https"}
ALLOWED_PORTS = {80, 443}


# Error and result
class UnsafeURLError(ValueError):
    pass


@dataclass
class SafeTarget:
    scheme: str
    host: str
    port: int
    ips: list[str]


# URL check
def check_url(url: str) -> SafeTarget:
    parts = urlsplit(url)

    scheme = parts.scheme.lower()
    if scheme not in ALLOWED_SCHEMES:
        raise UnsafeURLError("Only http and https URLs are allowed.")

    if parts.username or parts.password:
        raise UnsafeURLError("URLs with a username or password are not allowed.")

    host = parts.hostname
    if not host:
        raise UnsafeURLError("The URL has no host.")

    try:
        port = parts.port or (443 if scheme == "https" else 80)
    except ValueError:
        raise UnsafeURLError("The port is invalid.")
    if port not in ALLOWED_PORTS:
        raise UnsafeURLError("Only ports 80 and 443 are allowed.")

    ips = resolve_host(host)

    for ip in ips:
        if not is_public_ip(ip):
            raise UnsafeURLError(f"{host} points to a non-public address.")

    return SafeTarget(scheme=scheme, host=host, port=port, ips=ips)


# DNS resolution
def resolve_host(host: str) -> list[str]:
    try:
        ipaddress.ip_address(host)
        return [host]
    except ValueError:
        pass

    resolver = dns.resolver.Resolver()
    resolver.lifetime = settings.DNS_TIMEOUT_SECONDS

    ips = []
    for record_type in ("A", "AAAA"):
        try:
            answer = resolver.resolve(host, record_type)
            ips.extend(record.to_text() for record in answer)
        except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN):
            continue
        except dns.exception.Timeout:
            raise UnsafeURLError(f"DNS lookup for {host} timed out.")
        except dns.exception.DNSException:
            raise UnsafeURLError(f"DNS lookup for {host} failed.")

    if not ips:
        raise UnsafeURLError(f"The domain {host} was not found.")
    return ips


# IP check
def is_public_ip(ip: str) -> bool:
    address = ipaddress.ip_address(ip)

    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
        address = address.ipv4_mapped

    return address.is_global and not address.is_multicast