import asyncio
import socket

from lumenfold.health import ProbeTarget, tcp_tls_probe
from lumenfold.xraycfg import BuiltExit, BuiltUser, build_server_config


def _closed_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def test_tcp_and_tls_probe_against_local_socket():
    async def scenario():
        async def handle(reader, writer):
            await asyncio.sleep(0.2)
            writer.close()

        server = await asyncio.start_server(handle, "127.0.0.1", 0)
        port = server.sockets[0].getsockname()[1]
        ok = await tcp_tls_probe(ProbeTarget("127.0.0.1", port, "none", ""), 2)
        failed_tls = await tcp_tls_probe(ProbeTarget("127.0.0.1", port, "tls", "localhost"), 2)
        refused = await tcp_tls_probe(ProbeTarget("127.0.0.1", _closed_port(), "none", ""), 2)
        server.close()
        await server.wait_closed()
        return ok, failed_tls, refused

    ok, failed_tls, refused = asyncio.run(scenario())
    assert ok.ok and ok.stage == "tcp"
    assert not failed_tls.ok and failed_tls.error_code == "tls_failed"
    assert not refused.ok and refused.error_code == "tcp_failed"


def test_server_config_routes_session_to_selected_exit_only():
    outbound = {
        "protocol": "trojan",
        "settings": {"servers": [{"address": "198.51.100.23", "port": 443, "password": "upstream"}]},
    }
    config = build_server_config(
        listen="0.0.0.0",
        relay_port=4430,
        api_port=10085,
        tls=False,
        cert_file="",
        key_file="",
        conn_limit=64,
        exits=[BuiltExit(7, outbound)],
        users=[BuiltUser("u1.s2@relay.local", "abc123session", "exit-7")],
    )
    rules = config["routing"]["rules"]
    assert rules[1]["user"] == ["u1.s2@relay.local"]
    assert rules[1]["outboundTag"] == "exit-7"
    assert rules[-1]["outboundTag"] == "block"
    assert config["inbounds"][0]["protocol"] == "trojan"
    assert config["inbounds"][0]["settings"]["clients"][0]["password"] == "abc123session"
    assert config["policy"]["levels"]["0"]["conn"] == 64
    assert "198.51.100.23" in json_of(config)


def json_of(value) -> str:
    import json

    return json.dumps(value)
