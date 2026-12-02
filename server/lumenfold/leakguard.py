"""Zero-leak scanner and log redaction.

Client responses are allow-listed by JSON key and scanned for URI schemes,
UUIDs, IP addresses, and any secret observed while importing upstream nodes.
"""

from __future__ import annotations

import ipaddress
import json
import logging
import re
from typing import Any

URI_RE = re.compile(r"(?i)(?:vless|vmess|trojan|ss)://\S*")
UUID_RE = re.compile(
    r"(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b"
)
IPV4_RE = re.compile(
    r"\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b"
)
BEARER_RE = re.compile(r"(?i)\bbearer\s+\S+")
LF_TOKEN_RE = re.compile(r"\blf_[A-Za-z0-9_\-]{6,}")
SCHEME_RE = re.compile(r"://")

# Every key a client JSON body is allowed to contain. Additions must be deliberate.
CLIENT_KEYS = frozenset(
    {
        "active_sessions",
        "alias",
        "detail",
        "exits",
        "expires_at",
        "id",
        "latency_ms",
        "location",
        "max_concurrent_sessions",
        "ok",
        "quota_bytes",
        "relay_password",
        "relay_pin_sha256",
        "relay_pins",
        "relay_port",
        "remaining_bytes",
        "selected_exit_id",
        "server_time",
        "session_id",
        "status",
        "tls",
        "used_bytes",
        "username",
    }
)

_SKIP_SECRETS = {
    "none",
    "auto",
    "tcp",
    "ws",
    "grpc",
    "chrome",
    "firefox",
    "safari",
    "ios",
    "edge",
    "tls",
    "reality",
    "xtls-rprx-vision",
    "aes-128-gcm",
    "aes-256-gcm",
    "chacha20-poly1305",
    "chacha20-ietf-poly1305",
}


_active_registry: "LeakRegistry | None" = None


def set_active_registry(registry: "LeakRegistry | None") -> None:
    global _active_registry
    _active_registry = registry


def get_active_registry() -> "LeakRegistry | None":
    return _active_registry


# Mapped form is matched before the generic IPv6 pattern. Otherwise `::ffff:127`
# is consumed as hex and the rest of the dotted quad is left behind.
_MAPPED_V4_RE = re.compile(r"(?i)(?<![0-9A-Fa-f:])\[?::ffff:(?:\d{1,3}\.){3}\d{1,3}\]?(?!\d)")
# A trailing :port is optional. Uvicorn logs an IPv6 client as address:port, and a
# five-digit port is not a hextet, so it must not block the address match.
_IPV6_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9])\[?(?:[0-9a-f]{0,4}:){2,7}[0-9a-f]{0,4}(?::\d{1,5})?\]?(?![A-Za-z0-9:])"
)


def _redact_ipv6(match: re.Match[str]) -> str:
    raw = match.group(0)
    token = raw.strip("[]")
    port = ""
    try:
        ipaddress.ip_address(token)
    except ValueError:
        head, separator, tail = token.rpartition(":")
        if not separator or not tail.isdigit() or not head:
            return raw
        try:
            ipaddress.ip_address(head)
        except ValueError:
            return raw
        port = ":" + tail
    return "[redacted-ip]" + port


def _redact_addresses(text: str) -> str:
    """Replace IPv4, IPv6, and IPv4-mapped addresses. Ordinary words with a colon stay."""
    cleaned = _MAPPED_V4_RE.sub("[redacted-ip]", text)
    cleaned = _IPV6_RE.sub(_redact_ipv6, cleaned)
    return IPV4_RE.sub("[redacted-ip]", cleaned)


def contains_ip(text: str) -> bool:
    if IPV4_RE.search(text):
        return True
    for token in re.findall(r"[0-9A-Fa-f:]{2,}", text):
        if token.count(":") < 2:
            continue
        try:
            ipaddress.ip_address(token.strip("[]"))
        except ValueError:
            continue
        return True
    return False


def looks_sensitive(value: str) -> bool:
    if URI_RE.search(value) or UUID_RE.search(value) or SCHEME_RE.search(value):
        return True
    return contains_ip(value)


def safe_label(value: str, fallback: str, needles: set[str] | None = None) -> str:
    cleaned = re.sub(r"[\x00-\x1f\x7f]", "", value or "").strip()
    if not cleaned or len(cleaned) > 64 or looks_sensitive(cleaned) or any(ch in cleaned for ch in "<>"):
        return fallback
    lowered = cleaned.lower()
    for needle in needles or ():
        if needle and len(needle) >= 6 and needle.lower() in lowered:
            return fallback
    return cleaned


def mask_host(host: str) -> str:
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        ip = None
    if isinstance(ip, ipaddress.IPv4Address):
        parts = host.split(".")
        return f"{parts[0]}.{parts[1]}.*.*"
    if isinstance(ip, ipaddress.IPv6Address):
        return "****:****"
    labels = host.split(".")
    if len(labels) >= 2 and labels[0]:
        return labels[0][:1] + "***." + ".".join(labels[1:])
    return "***"


def collect_secrets(outbound: dict[str, Any]) -> list[str]:
    found: list[str] = []
    secret_keys = {
        "address",
        "id",
        "password",
        "publicKey",
        "shortId",
        "serverName",
        "spiderX",
        "Host",
        "host",
        "path",
        "serviceName",
    }

    def walk(node: Any) -> None:
        if isinstance(node, dict):
            for key, value in node.items():
                if key in secret_keys:
                    if isinstance(value, str):
                        found.append(value)
                    elif isinstance(value, list):
                        for item in value:
                            if isinstance(item, str):
                                found.append(item)
                    else:
                        walk(value)
                else:
                    walk(value)
        elif isinstance(node, list):
            for item in node:
                walk(item)

    walk(outbound)
    kept: list[str] = []
    for raw in found:
        text = raw.strip()
        if not text or text.lower() in _SKIP_SECRETS:
            continue
        if text in {"/", "/"} or text.startswith("/") and len(text) < 4:
            continue
        if contains_ip(text) or UUID_RE.fullmatch(text) or len(text) >= 12:
            kept.append(text)
    return kept


def redact(text: str, needles: set[str] | None = None, log_secrets: set[str] | None = None) -> str:
    cleaned = URI_RE.sub("[redacted-uri]", text)
    cleaned = UUID_RE.sub("[redacted-uuid]", cleaned)
    cleaned = BEARER_RE.sub("Bearer [redacted]", cleaned)
    cleaned = LF_TOKEN_RE.sub("lf_[redacted]", cleaned)
    cleaned = _redact_addresses(cleaned)
    secrets = set(needles or ()) | set(log_secrets or ())
    for needle in sorted(secrets, key=len, reverse=True):
        if len(needle) < 6:
            continue
        cleaned = re.compile(re.escape(needle), re.IGNORECASE).sub("[redacted]", cleaned)
    return cleaned


class LeakRegistry:
    def __init__(self) -> None:
        self.needles: set[str] = set()
        self.log_secrets: set[str] = set()

    def observe_log(self, values: list[str] | tuple[str, ...] | set[str]) -> None:
        for value in values:
            text = str(value or "").strip()
            if len(text) >= 12:
                self.log_secrets.add(text)

    def observe(self, values: list[str] | tuple[str, ...] | set[str]) -> None:
        for value in values:
            if not value:
                continue
            text = str(value).strip()
            if len(text) < 6:
                continue
            if text.lower() in _SKIP_SECRETS:
                continue
            self.needles.add(text)

    def inspect_text(self, text: str) -> list[str]:
        problems: list[str] = []
        if URI_RE.search(text):
            problems.append("uri")
        if UUID_RE.search(text):
            problems.append("uuid")
        if IPV4_RE.search(text) or _ipv6_in(text):
            problems.append("ip")
        if SCHEME_RE.search(text):
            problems.append("scheme")
        lowered = text.lower()
        for needle in self.needles:
            if needle.lower() in lowered:
                problems.append("needle")
                break
        return problems

    def inspect_json(self, payload: Any) -> list[str]:
        problems: list[str] = []
        self._walk(payload, problems, key=None)
        return problems

    def _walk(self, node: Any, problems: list[str], key: str | None) -> None:
        if key is not None and key not in CLIENT_KEYS:
            problems.append(f"key:{key}")
        if isinstance(node, str):
            problems.extend(self.inspect_text(node))
        elif isinstance(node, dict):
            for child_key, value in node.items():
                self._walk(value, problems, str(child_key))
        elif isinstance(node, list):
            for item in node:
                self._walk(item, problems, key)
        elif node is None or isinstance(node, (int, float, bool)):
            return
        else:
            problems.extend(self.inspect_text(str(node)))


def _ipv6_in(text: str) -> bool:
    for token in re.findall(r"[0-9A-Fa-f:]{4,}", text):
        if token.count(":") < 2:
            continue
        try:
            ipaddress.ip_address(token)
        except ValueError:
            continue
        return True
    return False


def _redact_arg(value: Any, needles: set[str], log_secrets: set[str]) -> Any:
    if isinstance(value, str):
        return redact(value, needles, log_secrets)
    return value


class RedactionFilter(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        """Redact text but leave the shape of record.args alone.

        Uvicorn's access formatter unpacks five arguments. Replacing args with
        an empty tuple makes that formatter raise and drops the access line.
        """
        registry = get_active_registry()
        needles = registry.needles if registry else set()
        log_secrets = registry.log_secrets if registry else set()
        if isinstance(record.msg, str):
            record.msg = redact(record.msg, needles, log_secrets)
        args = record.args
        if isinstance(args, dict):
            record.args = {key: _redact_arg(value, needles, log_secrets) for key, value in args.items()}
        elif isinstance(args, tuple):
            record.args = tuple(_redact_arg(value, needles, log_secrets) for value in args)
        record.exc_info = None
        record.exc_text = None
        return True


def _attach_redaction(handler: logging.Handler) -> None:
    if not any(isinstance(item, RedactionFilter) for item in handler.filters):
        handler.addFilter(RedactionFilter())


def install_log_filter() -> None:
    """Redact on the handler. A filter on the root logger never sees lumenfold.* records."""
    for logger in [logging.getLogger(), *logging.Logger.manager.loggerDict.values()]:
        if isinstance(logger, logging.Logger):
            for handler in list(logger.handlers):
                _attach_redaction(handler)
    current = logging.Logger.addHandler
    if getattr(current, "_lumenfold_redacts", False):
        return

    def add_handler(self: logging.Logger, handler: logging.Handler) -> None:
        _attach_redaction(handler)
        current(self, handler)

    add_handler._lumenfold_redacts = True  # type: ignore[attr-defined]
    logging.Logger.addHandler = add_handler  # type: ignore[method-assign]


def scan_response_bytes(registry: LeakRegistry, raw: bytes) -> list[str]:
    text = raw.decode("utf-8", errors="replace")
    try:
        payload = json.loads(text)
    except json.JSONDecodeError:
        return registry.inspect_text(text)
    return registry.inspect_json(payload)
