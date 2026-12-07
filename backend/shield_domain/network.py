"""SSRF-safe single-hop HTTP. DNS is resolved once, validated, and pinned.

No redirects, proxies, URL credentials, implicit cookies, or arbitrary ports.
Private targets require an exact operator-maintained isolated-worker allowlist.
"""

from dataclasses import dataclass
import http.client
import ipaddress
import socket
import ssl
import time
from urllib.parse import urlsplit, urlunsplit


class NetworkDenied(ValueError):
    pass


@dataclass(frozen=True)
class Target:
    url: str
    scheme: str
    host: str
    port: int
    path: str
    addresses: tuple


def parse_url(url):
    if not isinstance(url, str) or len(url) > 2048 or any(ord(c) < 33 for c in url) or "\\" in url:
        raise NetworkDenied("Invalid URL.")
    try:
        p = urlsplit(url)
        if (
            p.scheme not in {"http", "https"}
            or not p.hostname
            or p.username is not None
            or p.password is not None
            or p.fragment
        ):
            raise ValueError()
        host = p.hostname.encode("idna").decode("ascii").lower().rstrip(".")
        port = p.port or (443 if p.scheme == "https" else 80)
    except (ValueError, UnicodeError):
        raise NetworkDenied(
            "Only absolute HTTP(S) URLs without credentials or fragments are supported."
        ) from None
    if "%" in host or host in {"metadata.google.internal", "instance-data"}:
        raise NetworkDenied("Forbidden hostname.")
    return p, host, port


def resolve_target(url, *, internal_allowlist=(), resolver=socket.getaddrinfo, ports=(80, 443)):
    p, host, port = parse_url(url)
    exact_internal = (host, port) in set(internal_allowlist)
    if port not in ports and not exact_internal:
        raise NetworkDenied("Port is outside the operator-approved scan scope.")
    try:
        addresses = tuple(sorted({row[4][0] for row in resolver(host, port, type=socket.SOCK_STREAM)}))
    except OSError:
        raise NetworkDenied("DNS resolution failed.") from None
    if not addresses or len(addresses) > 32:
        raise NetworkDenied("No bounded DNS answer available.")
    for value in addresses:
        ip = ipaddress.ip_address(value)
        if ip.version == 6 and ip.ipv4_mapped:
            ip = ip.ipv4_mapped
        if (
            ip.is_link_local
            or ip.is_multicast
            or ip.is_unspecified
            or str(ip) in {"169.254.169.254", "100.100.100.200"}
        ):
            raise NetworkDenied("Metadata, multicast, and link-local endpoints are forbidden.")
        if not ip.is_global and not exact_internal:
            raise NetworkDenied("Private/reserved network target denied.")
    path = urlunsplit(("", "", p.path or "/", p.query, ""))
    return Target(url, p.scheme, host, port, path, addresses)


class PinnedHTTPSConnection(http.client.HTTPSConnection):
    def __init__(self, host, port, address, timeout):
        super().__init__(host, port, timeout=timeout, context=ssl.create_default_context())
        self.address = address

    def connect(self):
        raw = socket.create_connection((self.address, self.port), self.timeout)
        self.sock = self._context.wrap_socket(raw, server_hostname=self.host)


def fetch(url, *, internal_allowlist=(), limit=1048576, timeout=10, method="GET", ports=(80, 443)):
    if method not in {"GET", "HEAD"}:
        raise NetworkDenied("Only read-only metadata requests are permitted.")
    target = resolve_target(url, internal_allowlist=internal_allowlist, ports=ports)
    address = target.addresses[0]
    conn = (
        PinnedHTTPSConnection(target.host, target.port, address, timeout)
        if target.scheme == "https"
        else http.client.HTTPConnection(address, target.port, timeout=timeout)
    )
    host = f"[{target.host}]" if ":" in target.host else target.host
    if target.port not in {80, 443}:
        host += f":{target.port}"
    start = time.monotonic()
    try:
        conn.request(
            method,
            target.path,
            headers={
                "Host": host,
                "User-Agent": "DPO-Shield/1.0 (authorized posture inspection)",
                "Accept-Encoding": "identity",
                "Connection": "close",
            },
        )
        cert = conn.sock.getpeercert() if target.scheme == "https" and conn.sock else None
        response = conn.getresponse()
        body = response.read(limit + 1)
        if len(body) > limit:
            raise NetworkDenied("Response size limit exceeded.")
        return {
            "status": response.status,
            "headers": {k.lower(): v for k, v in response.getheaders()},
            "body": body,
            "elapsed_ms": int((time.monotonic() - start) * 1000),
            "addresses": list(target.addresses),
            "certificate": cert,
        }
    finally:
        conn.close()
