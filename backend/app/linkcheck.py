"""SSRF-hardened link checking for user-provided recruitment links.

Defense set: http/https only, DNS resolution validated against public global
addresses (private, loopback, link-local, multicast, reserved, and unspecified
ranges are refused), the connection is pinned to a validated address literal so
no second DNS resolution can rebind mid-fetch, redirects are re-validated per
hop with a hard cap, responses are size-capped, nothing is executed, and no
cookies or credentials are sent.
"""
import ipaddress
import re
import socket
from urllib.parse import urljoin, urlsplit, urlunsplit

import httpx

MAX_LINKS_PER_CASE = 5
MAX_REDIRECTS = 3
MAX_BYTES = 512 * 1024
FETCH_TIMEOUT = 10.0
USER_AGENT = "RecruitmentVerify/0.2 (self-hosted link check; no script execution)"
TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.I | re.S)
TAG_RE = re.compile(r"<[^>]+>")


def _validated_addresses(hostname: str) -> list[str]:
    try:
        infos = socket.getaddrinfo(hostname, None)
    except OSError as exc:
        # The cause is named by its class only. The resolver's own error text can
        # echo the name that was looked up, so it is not kept on the exception.
        raise ValueError(f"DNS lookup failed ({exc.__class__.__name__})") from None
    addresses = sorted({info[4][0] for info in infos})
    if not addresses:
        raise ValueError("DNS returned no addresses")
    for address in addresses:
        parsed = ipaddress.ip_address(address)
        if (
            parsed.is_private
            or parsed.is_loopback
            or parsed.is_link_local
            or parsed.is_multicast
            or parsed.is_reserved
            or parsed.is_unspecified
            or not parsed.is_global
        ):
            raise ValueError(f"Blocked non-public address {address}")
    return addresses


def _literal(address: str) -> str:
    return f"[{address}]" if ":" in address else address


def _fetch_pinned(parts: urlsplit):
    """Fetch one hop, connecting only to a validated address literal."""
    addresses = _validated_addresses(parts.hostname)
    port = parts.port or (443 if parts.scheme == "https" else 80)
    host = _literal(addresses[0]) + (f":{port}" if port not in (80, 443) else "")
    target = urlunsplit((parts.scheme, host, parts.path or "/", parts.query, ""))
    headers = {
        "Host": parts.hostname,
        "User-Agent": USER_AGENT,
        "Accept": "text/html,application/xhtml+xml,text/plain;q=0.9,*/*;q=0.5",
    }
    extensions = {"sni_hostname": parts.hostname} if parts.scheme == "https" else {}
    with httpx.Client(follow_redirects=False, timeout=FETCH_TIMEOUT) as client:
        request = client.build_request("GET", target, headers=headers, extensions=extensions)
        response = client.send(request, stream=True)
        try:
            status = response.status_code
            content_type = (response.headers.get("content-type") or "")[:120]
            location = response.headers.get("location")
            body = b""
            if status < 300 or "text" in content_type or "html" in content_type or content_type == "":
                for chunk in response.iter_bytes(64 * 1024):
                    body += chunk
                    if len(body) > MAX_BYTES:
                        break
        finally:
            response.close()
    return status, content_type, location, body[:MAX_BYTES]


def check_link(url: str) -> dict:
    result = {"url": url, "final_url": None, "http_status": None, "title": "", "redirects": 0, "content_type": ""}
    parts = urlsplit(url)
    if parts.scheme not in {"http", "https"}:
        raise ValueError("Only http and https links are checked")
    if not parts.hostname:
        raise ValueError("Link has no hostname")
    current = url
    for _ in range(MAX_REDIRECTS + 1):
        hop = urlsplit(current)
        if hop.scheme not in {"http", "https"}:
            raise ValueError("Redirect left the http(s) scheme")
        status, content_type, location, body = _fetch_pinned(hop)
        result["http_status"] = status
        result["content_type"] = content_type
        if status in (301, 302, 303, 307, 308):
            if not location:
                raise ValueError("Redirect response without a Location header")
            current = urljoin(current, location)
            result["redirects"] += 1
            continue
        result["final_url"] = current
        match = TITLE_RE.search(body.decode("utf-8", "replace"))
        if match:
            result["title"] = TAG_RE.sub("", match.group(1)).strip()[:200]
        return result
    raise ValueError(f"More than {MAX_REDIRECTS} redirects")
