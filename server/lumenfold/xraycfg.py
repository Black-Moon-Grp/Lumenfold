"""Pure Xray config builders. The server config holds upstreams; the client config does not."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any


@dataclass
class BuiltExit:
    id: int
    outbound: dict[str, Any]


@dataclass
class BuiltUser:
    email: str
    password: str
    exit_tag: str | None


def _relay_stream(relay_host: str, tls: bool, pin_sha256: list[str] | None) -> dict[str, Any]:
    stream: dict[str, Any] = {"network": "tcp", "security": "tls" if tls else "none"}
    if not tls:
        return stream
    tls_settings: dict[str, Any] = {"serverName": relay_host}
    if pin_sha256:
        # Xray v26.11.9 decodes this as comma-separated hex, not a Base64 array.
        tls_settings["pinnedPeerCertSha256"] = ",".join(pin_sha256)
    stream["tlsSettings"] = tls_settings
    return stream


def build_singbox_config(*, socks_port: int) -> dict[str, Any]:
    """Desktop TUN in front of the local Xray SOCKS port. Iran names and private nets stay direct."""
    return {
        "log": {"level": "warn"},
        "inbounds": [
            {
                "type": "tun",
                "tag": "tun-in",
                "address": ["172.19.0.1/30"],
                "auto_route": True,
                "strict_route": True,
            }
        ],
        "outbounds": [
            {"type": "socks", "tag": "xray", "server": "127.0.0.1", "server_port": socks_port},
            {"type": "direct", "tag": "direct"},
        ],
        "dns": {
            "servers": [
                {"tag": "remote", "address": "1.1.1.1", "detour": "xray"},
                {"tag": "direct-dns", "address": "1.1.1.1", "detour": "direct"},
            ],
            "rules": [{"domain_suffix": [".ir"], "server": "direct-dns"}],
            "final": "remote",
        },
        "route": {
            "rules": [
                {"port": 53, "action": "hijack-dns"},
                {"ip_is_private": True, "outbound": "direct"},
                {"domain_suffix": [".ir", "ir"], "outbound": "direct"},
            ],
            "final": "xray",
        },
    }


def lease_email(user_id: int, lease_id: int) -> str:
    return f"u{user_id}.s{lease_id}@relay.local"


def build_server_config(
    *,
    listen: str,
    relay_port: int,
    api_port: int,
    tls: bool,
    cert_file: str,
    key_file: str,
    conn_limit: int,
    exits: list[BuiltExit],
    users: list[BuiltUser],
) -> dict[str, Any]:
    clients = [{"password": user.password, "email": user.email, "level": 0} for user in users]
    stream: dict[str, Any] = {"network": "tcp", "security": "none"}
    if tls and cert_file and key_file:
        stream = {
            "network": "tcp",
            "security": "tls",
            "tlsSettings": {"certificates": [{"certificateFile": cert_file, "keyFile": key_file}]},
        }
    outbounds: list[dict[str, Any]] = [
        {"tag": "direct", "protocol": "freedom", "settings": {}},
        {"tag": "block", "protocol": "blackhole", "settings": {}},
    ]
    for exit_node in exits:
        outbound = dict(exit_node.outbound)
        outbound["tag"] = f"exit-{exit_node.id}"
        outbounds.append(outbound)
    rules: list[dict[str, Any]] = [
        {"type": "field", "inboundTag": ["api-in"], "outboundTag": "api"},
    ]
    for user in users:
        if user.exit_tag:
            rules.append({"type": "field", "user": [user.email], "outboundTag": user.exit_tag})
    rules.append({"type": "field", "inboundTag": ["relay-in"], "outboundTag": "block"})
    return {
        "log": {"loglevel": "warning", "access": "none"},
        "stats": {},
        "api": {"tag": "api", "services": ["HandlerService", "StatsService"]},
        "policy": {
            "levels": {
                "0": {
                    "conn": max(1, conn_limit),
                    "statsUserUplink": True,
                    "statsUserDownlink": True,
                }
            },
            "system": {"statsInboundUplink": True, "statsInboundDownlink": True},
        },
        "inbounds": [
            {
                "tag": "relay-in",
                "listen": listen,
                "port": relay_port,
                "protocol": "trojan",
                "settings": {"clients": clients},
                "streamSettings": stream,
                "sniffing": {"enabled": True, "destOverride": ["http", "tls"]},
            },
            {
                "tag": "api-in",
                "listen": "127.0.0.1",
                "port": api_port,
                "protocol": "dokodemo-door",
                "settings": {"address": "127.0.0.1"},
            },
        ],
        "outbounds": outbounds,
        "routing": {"domainStrategy": "AsIs", "rules": rules},
    }


def build_client_config(
    *,
    relay_host: str,
    relay_port: int,
    password: str,
    socks_port: int = 10821,
    http_port: int = 10822,
    tls: bool = False,
    geo_assets: bool = True,
    pin_sha256: list[str] | None = None,
) -> dict[str, Any]:
    """Local client config. Only the relay endpoint, its pin, and the relay-issued password."""
    ip_rules = ["geoip:private"]
    domain_rules = ["domain:.ir"]
    if geo_assets:
        ip_rules.append("geoip:ir")
        domain_rules.insert(0, "geosite:category-ir")
    return {
        "log": {"loglevel": "warning", "access": "none"},
        "inbounds": [
            {
                "tag": "socks-in",
                "listen": "127.0.0.1",
                "port": socks_port,
                "protocol": "socks",
                "settings": {"udp": True},
                "sniffing": {"enabled": True, "destOverride": ["http", "tls"]},
            },
            {
                "tag": "http-in",
                "listen": "127.0.0.1",
                "port": http_port,
                "protocol": "http",
                "sniffing": {"enabled": True, "destOverride": ["http", "tls"]},
            },
        ],
        "outbounds": [
            {
                "tag": "relay",
                "protocol": "trojan",
                "settings": {"servers": [{"address": relay_host, "port": relay_port, "password": password}]},
                "streamSettings": _relay_stream(relay_host, tls, pin_sha256),
            },
            {"tag": "direct", "protocol": "freedom", "settings": {}},
            {"tag": "block", "protocol": "blackhole", "settings": {}},
        ],
        "routing": {
            "domainStrategy": "IPIfNonMatch",
            "rules": [
                {"type": "field", "ip": ip_rules, "outboundTag": "direct"},
                {"type": "field", "domain": domain_rules, "outboundTag": "direct"},
                {"type": "field", "network": "tcp,udp", "outboundTag": "relay"},
            ],
        },
    }
