"""Normalize probe targets and reject anything that is not a global address."""

from __future__ import annotations

import ipaddress
import re
import socket
from dataclasses import dataclass
from ipaddress import IPv4Address, IPv6Address, ip_network

BLOCKED_NAMES = {
    "localhost",
    "metadata",
    "metadata.google.internal",
    "metadata.goog",
    "localtest.me",
}
_PIECE = re.compile(r"(?:0x[0-9a-fA-F]+|\d+)")
_DOTTED = re.compile(rf"{_PIECE.pattern}(?:\.{_PIECE.pattern}){{0,3}}")


@dataclass
class ResolveResult:
    error: str | None
    addresses: list[str]


def parse_allowlist(text: str) -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
    nets = []
    for item in (text or "").split(","):
        item = item.strip()
        if not item:
            continue
        if "/" not in item:
            item = f"{item}/32" if ":" not in item else f"{item}/128"
        nets.append(ip_network(item, strict=False))
    return nets


def _piece(part: str) -> int:
    text = part.lower()
    if text.startswith("0x"):
        return int(text, 16)
    if len(text) > 1 and text.startswith("0") and all(ch in "01234567" for ch in text):
        return int(text, 8)
    return int(text, 10)


def normalize_literal(host: str) -> IPv4Address | IPv6Address | None:
    """Collapse decimal, octal, hex, and IPv6-mapped spellings to one address."""
    text = host.strip().strip("[]")
    try:
        parsed = ipaddress.ip_address(text)
    except ValueError:
        parsed = None
    else:
        if isinstance(parsed, IPv6Address) and parsed.ipv4_mapped is not None:
            return parsed.ipv4_mapped
        return parsed
    if re.fullmatch(r"0x[0-9a-fA-F]+", text):
        number = int(text, 16)
        if 0 <= number <= 0xFFFFFFFF:
            return IPv4Address(number)
        return None
    if re.fullmatch(r"\d+", text):
        number = int(text, 10)
        if 0 <= number <= 0xFFFFFFFF:
            return IPv4Address(number)
        return None
    if not _DOTTED.fullmatch(text):
        return None
    parts = [_piece(part) for part in text.split(".")]
    if any(part < 0 for part in parts):
        return None
    try:
        if len(parts) == 1:
            number = parts[0]
        elif len(parts) == 2:
            number = (parts[0] << 24) | parts[1]
        elif len(parts) == 3:
            number = (parts[0] << 24) | (parts[1] << 16) | parts[2]
        else:
            if any(part > 255 for part in parts):
                return None
            number = (parts[0] << 24) | (parts[1] << 16) | (parts[2] << 8) | parts[3]
    except (ValueError, OverflowError):
        return None
    if not 0 <= number <= 0xFFFFFFFF:
        return None
    return IPv4Address(number)


def _name_blocked(host: str) -> bool:
    name = host.lower().rstrip(".")
    return name in BLOCKED_NAMES or name.endswith(".localhost") or name.endswith(".local")


def _permitted(ip: IPv4Address | IPv6Address, allow: list) -> bool:
    if any(ip in net for net in allow):
        return True
    check = ip.ipv4_mapped if isinstance(ip, IPv6Address) and ip.ipv4_mapped is not None else ip
    # is_global is false for CGNAT and the reserved ranges. Multicast is still global
    # in this interpreter, and it is not a dial target.
    if check.is_multicast or check.is_unspecified:
        return False
    return bool(check.is_global)


def resolve_destination(host: str, allowlist: str) -> ResolveResult:
    """Resolve a host and refuse it unless every answer is global or allowlisted."""
    allow = parse_allowlist(allowlist)
    if _name_blocked(host):
        return ResolveResult("blocked_address", [])
    literal = normalize_literal(host)
    if literal is not None:
        if _permitted(literal, allow):
            return ResolveResult(None, [str(literal)])
        return ResolveResult("blocked_address", [])
    try:
        infos = socket.getaddrinfo(host, None)
    except socket.gaierror:
        return ResolveResult("dns_failed", [])
    addresses: list[str] = []
    for info in infos:
        raw = str(info[4][0]).split("%", 1)[0]
        try:
            ip = ipaddress.ip_address(raw)
        except ValueError:
            return ResolveResult("dns_failed", [])
        if isinstance(ip, IPv6Address) and ip.ipv4_mapped is not None:
            ip = ip.ipv4_mapped
        if not _permitted(ip, allow):
            return ResolveResult("blocked_address", [])
        rendered = str(ip)
        if rendered not in addresses:
            addresses.append(rendered)
    if not addresses:
        return ResolveResult("dns_failed", [])
    return ResolveResult(None, addresses)


def assess_destination(host: str, allowlist: str, *, resolve: bool = True) -> str | None:
    """Compatibility wrapper. Names are always resolved; `resolve` is ignored."""
    del resolve
    return resolve_destination(host, allowlist).error


def rewrite_outbound_address(outbound: dict, dial_ip: str, original: str) -> None:
    """Point the generated outbound at a validated IP and drop removed TLS fields."""
    settings = outbound.get("settings") or {}
    for key in ("vnext", "servers"):
        rows = settings.get(key) or []
        if rows and isinstance(rows[0], dict):
            rows[0]["address"] = dial_ip
    stream = outbound.get("streamSettings")
    if isinstance(stream, dict):
        tls = stream.get("tlsSettings")
        if isinstance(tls, dict):
            tls.pop("allowInsecure", None)
            if original != dial_ip and normalize_literal(original) is None and not tls.get("serverName"):
                tls["serverName"] = original
        reality = stream.get("realitySettings")
        if isinstance(reality, dict) and original != dial_ip and normalize_literal(original) is None:
            reality.setdefault("serverName", original)


def plaintext_public_rejection(outbound: dict, dial_ip: str) -> str | None:
    """Xray 26.11.9 refuses plaintext VLESS or Trojan when the address is a public IP.

    Reconcile dials the validated IP, so a bare domain is not available as a loophole.
    A private address is still accepted by that binary.
    """
    try:
        parsed = ipaddress.ip_address(dial_ip)
    except ValueError:
        return None
    if not parsed.is_global:
        return None
    protocol = str(outbound.get("protocol") or "")
    security = str((outbound.get("streamSettings") or {}).get("security") or "none")
    if security not in {"none", ""}:
        return None
    if protocol == "trojan":
        return "trojan_requires_tls"
    if protocol != "vless":
        return None
    vnext = ((outbound.get("settings") or {}).get("vnext") or [{}])[0]
    users = vnext.get("users") or [{}]
    encryption = str((users[0] or {}).get("encryption") or "none")
    if encryption in {"none", ""}:
        return "vless_requires_tls"
    return None


def outbound_host(outbound: dict) -> str:
    settings = outbound.get("settings") or {}
    vnext = (settings.get("vnext") or [{}])[0]
    servers = (settings.get("servers") or [{}])[0]
    return str(vnext.get("address") or servers.get("address") or "")
