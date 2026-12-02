"""Share-link parsers. Failures carry a stable reason code and never echo the line."""

from __future__ import annotations

import base64
import json
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import parse_qs, unquote, urlparse

from lumenfold.leakguard import collect_secrets


class ParseFailure(Exception):
    def __init__(self, code: str) -> None:
        self.code = code
        super().__init__(code)


REASON_TEXT = {
    "scheme": "Unrecognized or missing scheme",
    "user_id": "Missing user id",
    "password": "Missing password",
    "address": "Invalid address",
    "port": "Invalid port",
    "vmess": "Malformed vmess payload",
    "ss": "Malformed shadowsocks payload",
    "long": "Line is too long",
    "malformed": "Malformed config",
    "network": "Unsupported transport",
    "security": "Unsupported security",
}


@dataclass
class ParsedLink:
    protocol: str
    transport: str
    security: str
    host: str
    port: int
    name: str
    outbound: dict[str, Any]
    secrets: list[str] = field(default_factory=list)
    fingerprint: str = ""


def b64decode_loose(data: str) -> bytes:
    text = data.strip().replace("-", "+").replace("_", "/")
    text += "=" * ((4 - len(text) % 4) % 4)
    return base64.b64decode(text, validate=False)


def _validate_host_port(host: str, port: int) -> None:
    if not host or len(host) > 255 or any(ch.isspace() for ch in host):
        raise ParseFailure("address")
    if any(ch in host for ch in "/?#@"):
        raise ParseFailure("address")
    if not isinstance(port, int) or isinstance(port, bool) or not (1 <= port <= 65535):
        raise ParseFailure("port")


def _split_hostport(hostport: str) -> tuple[str, int]:
    if hostport.startswith("["):
        end = hostport.find("]")
        if end < 0 or not hostport[end:].startswith("]:"):
            raise ParseFailure("address")
        host = hostport[1:end]
        try:
            port = int(hostport[end + 2 :])
        except ValueError as exc:
            raise ParseFailure("port") from exc
        return host, port
    if hostport.count(":") != 1:
        raise ParseFailure("address")
    host, port_str = hostport.rsplit(":", 1)
    try:
        port = int(port_str)
    except ValueError as exc:
        raise ParseFailure("port") from exc
    return host, port


def _query(parsed: Any) -> dict[str, str]:
    return {key: values[0] for key, values in parse_qs(parsed.query, keep_blank_values=True).items()}


def _stream(params: dict[str, str], default_sni: str, default_security: str) -> tuple[dict[str, Any], str, str]:
    network = (params.get("type") or params.get("net") or "tcp").lower()
    if network in {"", "raw"}:
        network = "tcp"
    if network == "http":
        network = "h2"
    if network == "splithttp":
        network = "xhttp"
    allowed = {"tcp", "ws", "grpc", "h2", "httpupgrade", "xhttp", "quic"}
    if network not in allowed:
        raise ParseFailure("network")
    security = (params.get("security") or default_security or "none").lower()
    if security not in {"none", "tls", "reality"}:
        raise ParseFailure("security")
    stream: dict[str, Any] = {"network": "h2" if network == "h2" else network, "security": security}
    if network == "h2":
        stream["network"] = "h2"
    host_header = params.get("host", "")
    path = params.get("path", "/") or "/"
    if network == "ws":
        ws: dict[str, Any] = {"path": path}
        if host_header:
            ws["headers"] = {"Host": host_header}
        stream["wsSettings"] = ws
    elif network == "grpc":
        service = params.get("serviceName") or path.strip("/")
        stream["grpcSettings"] = {
            "serviceName": service,
            "multiMode": params.get("mode", "") == "multi",
        }
    elif network == "h2":
        http_settings: dict[str, Any] = {"path": path}
        if host_header:
            http_settings["host"] = [host_header]
        stream["httpSettings"] = http_settings
    elif network == "httpupgrade":
        upgrade: dict[str, Any] = {"path": path}
        if host_header:
            upgrade["host"] = host_header
        stream["httpupgradeSettings"] = upgrade
    elif network == "xhttp":
        extra: dict[str, Any] = {"path": path}
        if host_header:
            extra["host"] = host_header
        if params.get("mode"):
            extra["mode"] = params["mode"]
        stream["xhttpSettings"] = extra
    sni = params.get("sni") or default_sni
    fp = params.get("fp", "")
    alpn = [item.strip() for item in params.get("alpn", "").split(",") if item.strip()]
    if security == "tls":
        tls: dict[str, Any] = {}
        if sni:
            tls["serverName"] = sni
        if fp:
            tls["fingerprint"] = fp
        if alpn:
            tls["alpn"] = alpn
        # Xray 26 removed allowInsecure; leaving it in breaks the whole server config.
        stream["tlsSettings"] = tls
    elif security == "reality":
        stream["realitySettings"] = {
            "fingerprint": fp or "chrome",
            "serverName": sni,
            "publicKey": params.get("pbk", ""),
            "shortId": params.get("sid", ""),
            "spiderX": params.get("spx", "/") or "/",
        }
    return stream, network if network != "h2" else "h2", security


def _finish(
    protocol: str,
    transport: str,
    security: str,
    host: str,
    port: int,
    name: str,
    outbound: dict[str, Any],
) -> ParsedLink:
    outbound = dict(outbound)
    secrets = collect_secrets(outbound)
    if host not in secrets:
        secrets.append(host)
    return ParsedLink(protocol, transport, security, host, port, name[:120], outbound, secrets)


def parse_vless(link: str) -> ParsedLink:
    parsed = urlparse(link)
    user_id = unquote(parsed.username or "")
    host = parsed.hostname or ""
    port = parsed.port or 443
    _validate_host_port(host, port)
    if not user_id or any(ch.isspace() for ch in user_id):
        raise ParseFailure("user_id")
    params = _query(parsed)
    stream, transport, security = _stream(params, host, "none")
    user: dict[str, Any] = {"id": user_id, "encryption": params.get("encryption") or "none"}
    if params.get("flow"):
        user["flow"] = params["flow"]
    outbound = {
        "protocol": "vless",
        "settings": {"vnext": [{"address": host, "port": port, "users": [user]}]},
        "streamSettings": stream,
    }
    name = unquote(parsed.fragment) if parsed.fragment else ""
    return _finish("vless", transport, security, host, port, name, outbound)


def parse_trojan(link: str) -> ParsedLink:
    parsed = urlparse(link)
    password = unquote(parsed.username or "")
    host = parsed.hostname or ""
    port = parsed.port or 443
    _validate_host_port(host, port)
    if not password:
        raise ParseFailure("password")
    params = _query(parsed)
    params.setdefault("security", "tls")
    stream, transport, security = _stream(params, host, "tls")
    outbound = {
        "protocol": "trojan",
        "settings": {"servers": [{"address": host, "port": port, "password": password}]},
        "streamSettings": stream,
    }
    name = unquote(parsed.fragment) if parsed.fragment else ""
    return _finish("trojan", transport, security, host, port, name, outbound)


def parse_vmess(link: str) -> ParsedLink:
    try:
        data = json.loads(b64decode_loose(link[8:]).decode("utf-8"))
    except (ValueError, UnicodeError, json.JSONDecodeError):
        raise ParseFailure("vmess") from None
    if not isinstance(data, dict):
        raise ParseFailure("vmess")
    host = str(data.get("add") or "").strip()
    try:
        port = int(str(data.get("port")).strip())
    except (TypeError, ValueError):
        raise ParseFailure("port") from None
    _validate_host_port(host, port)
    user_id = str(data.get("id") or "").strip()
    if not user_id:
        raise ParseFailure("user_id")
    tls_flag = str(data.get("tls") or "").lower()
    security = "tls" if tls_flag == "tls" else "none"
    if tls_flag == "reality":
        security = "reality"
    params = {
        "type": str(data.get("net") or "tcp").lower(),
        "security": security,
        "sni": str(data.get("sni") or data.get("host") or ""),
        "host": str(data.get("host") or ""),
        "path": str(data.get("path") or "/"),
        "fp": str(data.get("fp") or ""),
        "alpn": str(data.get("alpn") or ""),
        "pbk": str(data.get("pbk") or ""),
        "sid": str(data.get("sid") or ""),
        "serviceName": str(data.get("path") or ""),
    }
    stream, transport, security = _stream(params, host, security)
    try:
        alter_id = int(data.get("aid") or 0)
    except (TypeError, ValueError):
        alter_id = 0
    outbound = {
        "protocol": "vmess",
        "settings": {
            "vnext": [
                {
                    "address": host,
                    "port": port,
                    "users": [
                        {
                            "id": user_id,
                            "alterId": alter_id,
                            "security": str(data.get("scy") or "auto"),
                        }
                    ],
                }
            ]
        },
        "streamSettings": stream,
    }
    name = str(data.get("ps") or "")
    return _finish("vmess", transport, security, host, port, name, outbound)


def parse_ss(link: str) -> ParsedLink:
    body = link[5:]
    name = ""
    if "#" in body:
        body, frag = body.split("#", 1)
        name = unquote(frag)
    if "?" in body:
        body = body.split("?", 1)[0]
    try:
        if "@" in body:
            userinfo, hostport = body.rsplit("@", 1)
            decoded_user = userinfo
            if ":" not in userinfo:
                decoded_user = b64decode_loose(userinfo).decode("utf-8")
            if ":" not in decoded_user:
                raise ParseFailure("ss")
            method, password = decoded_user.split(":", 1)
            host, port = _split_hostport(hostport)
        else:
            decoded = b64decode_loose(body).decode("utf-8")
            if "@" not in decoded:
                raise ParseFailure("ss")
            userinfo, hostport = decoded.rsplit("@", 1)
            if ":" not in userinfo:
                raise ParseFailure("ss")
            method, password = userinfo.split(":", 1)
            host, port = _split_hostport(hostport)
    except ParseFailure:
        raise
    except Exception as exc:
        raise ParseFailure("ss") from exc
    if not method or not password:
        raise ParseFailure("password")
    _validate_host_port(host, port)
    outbound = {
        "protocol": "shadowsocks",
        "settings": {
            "servers": [{"address": host, "port": port, "method": method, "password": password}]
        },
    }
    return _finish("shadowsocks", "tcp", "none", host, port, name, outbound)


def parse_link(line: str) -> ParsedLink:
    if len(line) > 16_384:
        raise ParseFailure("long")
    lower = line.lower()
    if lower.startswith("vless://"):
        return parse_vless(line)
    if lower.startswith("vmess://"):
        return parse_vmess(line)
    if lower.startswith("trojan://"):
        return parse_trojan(line)
    if lower.startswith("ss://"):
        return parse_ss(line)
    raise ParseFailure("scheme")


def parse_bulk(text: str) -> tuple[list[tuple[int, ParsedLink]], list[tuple[int, str]]]:
    parsed: list[tuple[int, ParsedLink]] = []
    rejected: list[tuple[int, str]] = []
    for index, raw in enumerate(text.splitlines(), start=1):
        line = raw.replace("\ufeff", "").replace("\u200b", "").strip()
        if not line or line.startswith("#") or line.startswith("//"):
            continue
        try:
            parsed.append((index, parse_link(line)))
        except ParseFailure as exc:
            rejected.append((index, exc.code if exc.code in REASON_TEXT else "malformed"))
        except Exception:
            rejected.append((index, "malformed"))
    return parsed, rejected
