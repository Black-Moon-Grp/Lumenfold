# Remediation of the security audit

Audit HEAD: `8e45dc06253561d51cfce172863e5b7947627f99`. This file maps each finding to the change and the test that locks it in.

| ID | What changed | Test |
| --- | --- | --- |
| F-01 | No default admin password, JWT secret, or Fernet key. Outside tests, `assert_runtime_secrets` exits if any of them is empty, shorter than the minimum, or a known placeholder (`change-me` included). API bind defaults to `127.0.0.1`. The installer writes random secrets into `/etc/lumenfold/lumenfold.env` (mode 0600) and prints the admin password once. Relay TLS is on in that installer. | `tests/test_hardening.py::test_refuses_weak_secrets_outside_tests` |
| F-02 | `server/lumenfold/stats.py` polls `xray api statsquery` (StatsService) on an interval, adds uplink and downlink into `used_bytes`, sets `enabled` false, and deletes leases when the quota or the expiry is crossed. Resetting traffic turns the account back on. | `test_quota_stats_disable_the_account_and_drop_leases`, `test_expiry_enforcement_drops_leases` |
| F-03 | `netguard.assess_destination` resolves names when probes are live and blocks loopback, link-local, private (including this interpreter's documentation ranges), multicast, unspecified, and metadata addresses. `LUMENFOLD_PROBE_ALLOWLIST` is an explicit CIDR opt-in. A blocked target is quarantined and never dialed. | `test_ssrf_ranges_and_allowlist`, `test_import_blocks_loopback_without_dialing`, `test_allowlist_opts_in_to_a_private_target` |
| F-04 | `offline_probes` is `not probe_live`. `LUMENFOLD_PROBE_LIVE=0` skips live dials even when `LUMENFOLD_TESTING` is false. | `test_probe_live_flag_is_independent_of_testing` |
| F-05 | Client configs no longer set `allowInsecure`. A self-signed relay certificate is pinned with Xray's `pinnedPeerCertSha256` (the field v26.11.9 actually reads; see the note below). The pin is returned on the authenticated session response as `relay_pins`. Public ACME chains are verified normally. The installer runs certbot when `--domain` and `--email` are set, otherwise it writes a self-signed certificate and still enables relay TLS. | `test_self_signed_relay_pin_is_delivered_and_used`; `client/test/config_builder_test.dart` |
| F-06 | `requirements.lock` and `requirements-dev.lock` are pip-compile output with hashes. CI and the installer install with `--require-hashes`. Xray is pinned to `v26.11.9` with SHA-256 values in `deploy/pins.json`. Geo files are checked against pins in that same file and the install stops if the digest is missing or wrong. | Installer scripts read the pin file; a missing pin exits 1 (`deploy/fetch-xray.sh`). |
| F-07 | JWT signing and Fernet encryption use `LUMENFOLD_JWT_SECRET` and `LUMENFOLD_FERNET_KEY` separately. | Covered by F-01's startup check and by session encryption tests that still round-trip. |
| F-08 | Login rate limit key is `ip\|username`. | Existing login rate-limit test still expects the third attempt to be 429. |
| F-09 | Probe TLS verification is on unless `LUMENFOLD_PROBE_INSECURE_TLS=1`. | `tcp_tls_probe` default in `tests/test_probe.py` still expects a plain socket to fail the handshake. |
| F-10 | The systemd unit sets `ProtectSystem=strict`, `ProtectHome`, `PrivateDevices`, `RestrictAddressFamilies`, and `ReadWritePaths=/var/lib/lumenfold`. | Review of `deploy/lumenfold-server.service`. |
| F-11 | Aliases containing `<` or `>` are rejected before they are stored. The admin page still escapes text it renders. | `test_markup_alias_is_rejected` |
| F-12 | Session passwords are registered on a log-only set (so they are redacted in logs and are not treated as upstream needles in client responses). IPv4 addresses in log lines are rewritten to `[redacted-ip]`. | `tests/test_guard.py::test_redaction_filter_strips_uri_uuid_and_needles` |
| F-13 | `/healthz` is unchanged. It still reports only `status` and whether the relay process is up. | `test_health_headers_and_migration` |
| F-14 | The CLI rejects a `--server` URL that is not `http` or `https`. Xray is still started as an argument list, not a shell. | Code in `cli/lumenfold_cli.py` `_check_server`. |
| Tokens | Client tokens are `lf_` plus `token_urlsafe(32)` (256 bits) and are compared with `hmac.compare_digest`, including when the token does not exist. | `test_client_token_has_128_bits_and_compare_digest_runs` |
| Desktop TUN | `build_singbox_config` and the Flutter/CLI TUN mode start sing-box (or tun2socks) in front of local Xray. Private addresses and `.ir` names stay direct; other traffic uses the local proxy, which still applies `geoip:ir` and `geosite:category-ir`. | `test_tun_config_keeps_iran_and_private_direct` |

## Pin field name

The audit asked for `pinnedPeerCertificateChainSha256`. Xray **v26.11.9** (the version pinned in this repo) does not have that JSON field. Its TLS config uses `pinnedPeerCertSha256`. The Go type is a string, not an array: comma-separated hex, colons optional, 32 bytes after decoding. A JSON array, or Base64, makes `xray run -test` exit 23. The server, the Flutter client, and the CLI emit lowercase hex. A matching leaf hash returns success without a trusted CA. CI runs the pinned binary against the generated configs (`scripts/xray_pin_check.py`).

## Second review (N-1 through N-11)

| ID | What changed | Test |
| --- | --- | --- |
| N-1 | Probes resolve first and dial only that IP. `reconcile` resolves again before an exit is written into `xray.json`. A name that then answers with a non-global address is quarantined and left out of the file. The stored hostname is kept so the next reconcile checks DNS again; the generated outbound address is the validated IP, and SNI stays the original name. Xray 26.11.9 refuses plaintext VLESS or Trojan to a public IP, and the rewritten address is an IP, so those exits are quarantined (`vless_requires_tls`, `trojan_requires_tls`) instead of being written into a file the binary will not load. Private allowlisted addresses are unchanged. | `test_n1_probe_dials_only_the_address_it_validated`, `test_n1_reconcile_drops_an_exit_whose_dns_moves_to_loopback`, `test_plaintext_public_vless_is_quarantined_so_xray_can_load` |
| N-2 | A destination is resolved in every mode, including `probe_live=0`. Decimal, octal, hex, dotted inet_aton, and IPv6-mapped forms are normalized before the global-address check. `localtest.me` and any name that answers with a non-global address stay quarantined, so Xray never dials them. | `test_n2_non_global_literals_and_names_never_publish` |
| N-3 | `pinnedPeerCertSha256` is a lowercase hex string in the server pin helper, `build_client_config`, and the Flutter builder. CI downloads the pinned `v26.11.9` binary and runs `xray run -test` on a generated server config and a generated client config. A pin array is rejected. A live wrong pin does not log `tunneling request`; the matching pin does. | `test_n3_pin_is_a_hex_string_not_a_base64_array`, `test_n3_xray_run_test_accepts_generated_configs`, `scripts/xray_pin_check.py` |
| N-4 | `revoke_stale` runs at startup reconcile, on session open, on heartbeat, and on the session loop. An expired or over-quota account is disabled and its lease is removed before the config is written, including when authentication rejects the heartbeat. A lease past `session_ttl_sec` is deleted on that same heartbeat. | `test_n4_heartbeat_revokes_an_expired_lease_before_the_stats_tick`, `test_n4_heartbeat_drops_a_lease_past_its_ttl` |
| N-5 | `python -m lumenfold` starts uvicorn with `proxy_headers=False` and an empty `forwarded_allow_ips`. The login and client limiters key on the TCP peer from the ASGI scope. `LUMENFOLD_TRUSTED_PROXIES` is the only way a proxy's `X-Forwarded-For` is consulted, and only when the TCP peer is on that list. | `test_n5_forwarded_for_does_not_reset_the_login_limiter` |
| N-6 | Parsers never set `allowInsecure`. `rewrite_outbound_address` removes it from an outbound that was stored before this change, so one imported link cannot make `xray run -test` reject the whole file. | `test_n6_allow_insecure_is_stripped_before_it_can_reach_xray`; the xray script also expects a config that still contains it to fail `-test` |
| N-7 | sing-box configs (Python and Flutter) set `strict_route` and hijack port 53 into a DNS server that detours through the local Xray port. `tun2socks` arguments use the numeric port. Flutter keeps the helper `Process` and kills it from `stopDesktopTun` and from local-proxy stop. The CLI writes `tun.pid` and `disconnect` signals it. The remaining leak is documented in `docs/PLATFORMS.md`: DNS over HTTPS, a resolver on a private address, and tun2socks itself, which does not hijack port 53. | `test_tun_config_keeps_iran_and_private_direct`, `client/test/config_builder_test.dart`, `test_n7_cli_disconnect_kills_the_tun_helper` |
| N-8 | A secret containing `change-me` or `changeme` is rejected, not only an exact placeholder. `TESTING=1` skips the gate only when the API host is `127.0.0.1`, `::1`, or `localhost`. | `test_n8_placeholder_secrets_fail_off_loopback_even_in_tests` |
| N-9 | Log redaction replaces IPv6 and IPv4-mapped addresses as well as IPv4. Round 3 attaches that filter to handlers, because a filter on the root logger does not see `lumenfold.*` records, and matches `::ffff:` plus a dotted quad before the generic IPv6 pattern. | `test_n9_redacts_ipv6`, `test_r3_child_logger_redacts_ipv4_ipv6_and_mapped`, `test_r3_mapped_ipv4_is_redacted_completely` |
| N-10 | The extra `}` after the Windows checksum check is gone. CI parses `deploy/install-windows-client.ps1` with PowerShell's language parser. | `test_n10_windows_installer_has_balanced_braces`, `test_n10_powershell_parses_when_pwsh_exists` |
| N-11 | A literal is blocked when `is_global` is false, unless it is on `LUMENFOLD_PROBE_ALLOWLIST`. That covers `100.64.0.0/10`, the documentation ranges, and the other reserved ranges the earlier private-only check missed. | `test_n11_cgnat_is_not_global`, `test_ssrf_ranges_and_allowlist` |

## Third review

| ID | What changed | Test |
| --- | --- | --- |
| R3-1 | `RedactionFilter` is added to every logging handler, including handlers attached later. Records from `lumenfold` and its children are redacted on the way to the handler. IPv4, IPv6, and IPv4-mapped addresses are covered. | `test_r3_child_logger_redacts_ipv4_ipv6_and_mapped` |
| R3-2 | `::ffff:` followed by a dotted quad is replaced as one address before the generic IPv6 expression runs, so the tail of the quad is not left in the line. | `test_r3_mapped_ipv4_is_redacted_completely` |
| R3-3 | Admin test and speed resolve the stored host before Xray is started. The generated probe config dials that IP. A non-global answer skips the process and the response is `blocked_address`. | `test_r3_test_and_speed_dial_the_validated_ip` |

## Fourth review

| ID | What changed | Test |
| --- | --- | --- |
| R4-1 | `RedactionFilter` no longer replaces `record.args` with an empty tuple. It redacts string arguments in place and leaves the argument count and non-string values alone, so Uvicorn's access formatter can still unpack client, method, path, version, and status. Literal addresses in `record.msg` are still redacted, including IPv4, IPv6, and `::ffff:` mapped forms. | `test_r4_uvicorn_access_formatter_keeps_its_arguments`; the R3-1 child-logger test still covers plain messages |

## What is still limited

- The stats poller needs the `xray` binary and a running API on `127.0.0.1:$LUMENFOLD_XRAY_API_PORT`. Expiry and the lease TTL are enforced at reconcile and on heartbeat even when that binary is absent. Byte quotas still wait for a stats sample.
- Desktop TUN is not bundled. It needs `sing-box` or `tun2socks` and permission to create a tun device. DNS over HTTPS, and plaintext DNS sent to a resolver on a private address, can still leave the tunnel. tun2socks does not hijack port 53. See `docs/PLATFORMS.md`.
- iOS still needs a paid developer account and an libXray xcframework before the packet tunnel can run. Android TUN still needs the AAR.
- Geo pins are the checksums observed when this change was made. A newer geo file from the same "latest" URL will fail the install until `deploy/pins.json` is updated. That is intentional.
- `pinnedPeerCertificateChainSha256` is still not a field in Xray v26.11.9. Emitting it would not pin the certificate. The hex `pinnedPeerCertSha256` string is the field that binary enforces.
