import base64
import json

import pytest

from lumenfold.parsers import parse_bulk, parse_link


def _vmess(payload: dict) -> str:
    raw = base64.b64encode(json.dumps(payload).encode()).decode()
    return "vmess://" + raw


def test_empty_and_comments_are_ignored():
    parsed, rejected = parse_bulk("\n\n  \n# comment\n// also\n\n")
    assert parsed == []
    assert rejected == []


def test_vless_reality_ws_and_transports():
    link = (
        "vless://aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee@198.51.100.23:443"
        "?encryption=none&security=reality&sni=www.example.com&fp=chrome"
        "&pbk=PubkeyNeedleValue123456&sid=abcd1234&type=ws&path=/ws&host=www.example.com"
        "#198.51.100.23"
    )
    item = parse_link(link)
    assert item.protocol == "vless"
    assert item.transport == "ws"
    assert item.security == "reality"
    assert item.host == "198.51.100.23"
    assert item.outbound["streamSettings"]["network"] == "ws"
    assert item.outbound["streamSettings"]["realitySettings"]["publicKey"] == "PubkeyNeedleValue123456"

    grpc = parse_link(
        "vless://11111111-1111-4111-8111-111111111111@grpc.example:443"
        "?type=grpc&security=tls&serviceName=svc&mode=multi#grpc"
    )
    assert grpc.transport == "grpc"
    assert grpc.outbound["streamSettings"]["grpcSettings"]["multiMode"] is True

    h2 = parse_link(
        "vless://11111111-1111-4111-8111-111111111111@h2.example:443?type=http&security=tls&path=/h2&host=h2.example#h2"
    )
    assert h2.transport == "h2"
    assert h2.outbound["streamSettings"]["network"] == "h2"

    upgrade = parse_link(
        "vless://11111111-1111-4111-8111-111111111111@up.example:443?type=httpupgrade&security=tls&path=/up#up"
    )
    assert upgrade.transport == "httpupgrade"

    xhttp = parse_link(
        "vless://11111111-1111-4111-8111-111111111111@xh.example:443?type=xhttp&security=tls&path=/xh&mode=stream-one#xh"
    )
    assert xhttp.transport == "xhttp"
    assert xhttp.outbound["streamSettings"]["xhttpSettings"]["mode"] == "stream-one"


def test_vmess_trojan_and_shadowsocks():
    vmess = parse_link(
        _vmess(
            {
                "v": "2",
                "ps": "vmess-node",
                "add": "203.0.113.10",
                "port": "443",
                "id": "bbbbbbbb-cccc-4ddd-8eee-ffffffffffff",
                "aid": "0",
                "scy": "auto",
                "net": "ws",
                "host": "cdn.example",
                "path": "/vmess",
                "tls": "tls",
                "sni": "cdn.example",
            }
        )
    )
    assert vmess.protocol == "vmess"
    assert vmess.transport == "ws"
    assert vmess.security == "tls"
    assert vmess.host == "203.0.113.10"

    trojan = parse_link("trojan://UpstreamSecretValue99@198.51.100.24:8443?security=tls&type=tcp#Frankfurt")
    assert trojan.protocol == "trojan"
    assert trojan.port == 8443
    assert trojan.outbound["settings"]["servers"][0]["password"] == "UpstreamSecretValue99"

    user = base64.urlsafe_b64encode(b"aes-256-gcm:ss-secret-value").decode().rstrip("=")
    sip = parse_link(f"ss://{user}@203.0.113.20:8388#ssnode")
    assert sip.protocol == "shadowsocks"
    assert sip.outbound["settings"]["servers"][0]["method"] == "aes-256-gcm"
    assert sip.host == "203.0.113.20"

    legacy_raw = base64.b64encode(b"aes-256-gcm:ss-secret-value@203.0.113.21:8388").decode()
    legacy = parse_link(f"ss://{legacy_raw}#legacy")
    assert legacy.host == "203.0.113.21"
    assert legacy.port == 8388


def test_malformed_lines_do_not_raise_and_do_not_echo_secrets():
    text = "\n".join(
        [
            "not-a-link",
            "vless://not a valid uri",
            "trojan://UpstreamSecretValue99@bad host",
            "vmess://%%%not-base64%%%",
            "ss://!!!!",
            "vless://11111111-1111-4111-8111-111111111111@203.0.113.9:443#ok",
        ]
    )
    parsed, rejected = parse_bulk(text)
    assert len(parsed) == 1
    assert len(rejected) == 5
    blob = json.dumps(rejected)
    assert "UpstreamSecretValue99" not in blob
    assert "vless://" not in blob
    assert "trojan://" not in blob
    assert all(code in {"scheme", "address", "vmess", "ss", "malformed", "user_id", "port"} for _, code in rejected)


def test_ipv6_and_unknown_scheme():
    item = parse_link("vless://11111111-1111-4111-8111-111111111111@[2001:db8::10]:443?security=tls#v6")
    assert item.host == "2001:db8::10"
    with pytest.raises(Exception) as caught:
        parse_link("http://example.com")
    assert getattr(caught.value, "code", "") == "scheme"
