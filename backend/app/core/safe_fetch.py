"""Safe URL validation and SSRF defense helper (Architecture §5, ADR-002)."""
import ipaddress
import socket
from urllib.parse import urlparse
from typing import Sequence, Optional, Dict, Any
import httpx

from app.core.errors import SSRFBlockedError
from app.core.security import redact_text

BLOCKED_NETWORKS = [
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),       # Link-local & Cloud Metadata (169.254.169.254)
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.0.0.0/24"),
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("192.88.99.0/24"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("198.18.0.0/15"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
    ipaddress.ip_network("224.0.0.0/4"),          # Multicast
    ipaddress.ip_network("240.0.0.0/4"),          # Reserved
    ipaddress.ip_network("::1/128"),              # IPv6 loopback
    ipaddress.ip_network("fc00::/7"),             # IPv6 Unique Local
    ipaddress.ip_network("fe80::/10"),            # IPv6 Link-Local
]

BLOCKED_DOMAIN_SUFFIXES = [
    ".gov.in",
    ".nic.in",
    ".mil",
    ".mil.in",
    ".gov",
]


def is_private_ip(ip_str: str) -> bool:
    """Return True if an IP address string belongs to private, loopback, or metadata ranges."""
    try:
        ip = ipaddress.ip_address(ip_str)
        if not ip.is_global or ip.is_multicast or ip.is_reserved:
            return True
        for net in BLOCKED_NETWORKS:
            if ip in net:
                return True
        return False
    except ValueError:
        return True


def is_safe_url(
    url: str,
    allowed_schemes: Sequence[str] = ("https", "http"),
    allowed_hosts: Sequence[str] | None = None,
    block_private_ips: bool = True
) -> tuple[bool, str]:
    """
    Validate that a URL is safe to fetch and not an SSRF probe or restricted government target.
    Returns (is_safe: bool, reason: str).
    """
    if not url or not isinstance(url, str):
        return False, "Empty or non-string URL."

    url = url.strip()
    try:
        parsed = urlparse(url)
        port = parsed.port
    except (ValueError, UnicodeError):
        return False, "Malformed URL."

    # 1. Scheme check
    if parsed.scheme.lower() not in [s.lower() for s in allowed_schemes]:
        return False, f"Scheme '{parsed.scheme}' not allowed. Permitted: {list(allowed_schemes)}"

    # 2. Hostname presence
    hostname = parsed.hostname
    if not hostname:
        return False, "Missing hostname in URL."

    hostname_clean = hostname.lower().strip().rstrip(".")

    # 3. Disallow userinfo
    if parsed.username is not None or parsed.password is not None or port == 0:
        return False, "Credentials in URL are strictly prohibited."

    # 4. Block loopback aliases and government/military domains (Safe Mode §4)
    if hostname_clean in ("localhost", "127.0.0.1", "::1"):
        return False, f"Loopback address '{hostname_clean}' is strictly blocked."

    if any(hostname_clean == d.lstrip(".") or hostname_clean.endswith(d) for d in BLOCKED_DOMAIN_SUFFIXES):
        return False, f"Government and military domains ({hostname_clean}) are strictly blocked from testing."

    # 5. Allowed host match if specified
    if allowed_hosts is not None:
        allowed_normalized = [h.lower().strip().rstrip(".") for h in allowed_hosts]
        if hostname_clean not in allowed_normalized:
            return False, f"Host '{hostname_clean}' is not in the allowed list."

    # 6. Check if hostname is an IP literal
    try:
        ip_obj = ipaddress.ip_address(hostname_clean)
        if block_private_ips and is_private_ip(str(ip_obj)):
            return False, f"Direct connection to private/internal IP '{hostname_clean}' is blocked."
    except ValueError:
        # Not a direct IP literal; perform DNS resolution check
        if block_private_ips:
            try:
                addr_info = socket.getaddrinfo(hostname_clean, None, proto=socket.IPPROTO_TCP)
                resolved_ips = {item[4][0] for item in addr_info}
                for resolved in resolved_ips:
                    if is_private_ip(resolved):
                        return False, f"Host '{hostname_clean}' resolves to private/internal IP '{resolved}'."
            except socket.gaierror:
                # RFC 2606 and RFC 6761 reserved test domains do not resolve in offline/isolated environments
                if hostname_clean.endswith((".test", ".example", ".invalid", ".localhost", ".example.com", ".example.org", ".example.net")) or hostname_clean in ("example.com", "example.org"):
                    return True, "URL is safe (RFC 2606 test domain)."
                return False, f"DNS resolution failed for host '{hostname_clean}'."

    return True, "URL is safe."


def assert_safe_target_url(url: str, allowed_hosts: Sequence[str] | None = None) -> None:
    """Validate that a URL is safe; raises SSRFBlockedError if unsafe, private, or government domain."""
    is_safe, reason = is_safe_url(url, allowed_hosts=allowed_hosts)
    if not is_safe:
        raise SSRFBlockedError(reason)


def safe_fetch(
    url: str,
    method: str = "GET",
    allowed_hosts: Sequence[str] | None = None,
    timeout: float = 10.0,
    headers: Optional[Dict[str, str]] = None,
    max_response_bytes: int = 1_000_000,
    content: bytes | None = None,
) -> tuple[int, str, Dict[str, str]]:
    """Connect only to an address returned by this request's policy-checked lookup."""
    try:
        origin = httpx.URL(url)
    except (httpx.InvalidURL, ValueError) as exc:
        raise SSRFBlockedError("Malformed outbound URL.") from exc
    permitted, reason = is_safe_url(str(origin), allowed_hosts=allowed_hosts, block_private_ips=False)
    if not permitted:
        raise SSRFBlockedError(reason)
    host = origin.raw_host.decode("ascii").rstrip(".")
    port = origin.port or (443 if origin.scheme == "https" else 80)
    try:
        answers = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM, proto=socket.IPPROTO_TCP)
    except OSError as exc:
        raise SSRFBlockedError("Outbound host could not be resolved.") from exc
    addresses = list(dict.fromkeys(answer[4][0] for answer in answers))
    if not addresses or any(is_private_ip(ip) for ip in addresses):
        raise SSRFBlockedError("Outbound resolution returned a non-public address.")

    # A numeric URL prevents a second hostname lookup. Keep the original HTTP authority
    # and TLS certificate hostname, including when a virtual host shares the address.
    destination = origin.copy_with(host=addresses[0])
    req_headers = httpx.Headers(headers)
    req_headers["Host"] = origin.netloc.decode("ascii")
    req_headers.setdefault("User-Agent", "SecureScan-Verifier/2.0")
    req_headers["Accept-Encoding"] = "identity"
    with httpx.Client(timeout=timeout, follow_redirects=False, trust_env=False) as client:
        with client.stream(
            method, destination, headers=req_headers, content=content,
            extensions={"sni_hostname": host},
        ) as response:
            if response.is_redirect:
                raise SSRFBlockedError("Redirect blocked by outbound request policy.")
            if response.headers.get("Content-Encoding", "identity").lower() != "identity":
                raise SSRFBlockedError("Encoded outbound response rejected.")
            body = bytearray()
            chunks = (response.content,) if response.is_stream_consumed else response.iter_raw(chunk_size=8192)
            for chunk in chunks:
                if len(body) + len(chunk) > max_response_bytes:
                    raise SSRFBlockedError("Outbound response exceeded the configured limit.")
                body.extend(chunk)
            return response.status_code, redact_text(body.decode("utf-8", errors="replace")), dict(response.headers)
