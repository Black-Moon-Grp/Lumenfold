# KianGate, reviewed

Reviewed from a read-only clone of https://github.com/Black-Moon-Grp/KianGate at commit `e799675f9af0bff2443e1e9221634f893e96295e` (default branch `main`, pushed 2026-12-02). The tree is a Python FastAPI server, a Python local client, installers, and one test module. There is no Flutter app, no Alembic tree, and no license file.

## What it is

KianGate imports `vless://`, `vmess://`, `trojan://`, and `ss://` links and turns each enabled row into its own VLESS inbound on `0.0.0.0`, starting at port 21000. Every client account is the same VLESS user, copied onto every inbound. A routing rule pins `in-exit-{id}` to outbound `exit-{id}`. Iran and private ranges are also routed to `freedom` on the server. A background poll reads Xray user stats and disables accounts that pass a quota or an expiry.

The client is another FastAPI process with a browser UI. It logs in with a bearer token, learns a per-account UUID plus one port per exit, writes an Xray JSON file, and optionally sets the OS proxy. iOS is a PAC file served by that desktop client.

## Request path

1. Admin login returns a JWT (`server/main.py`). Passwords are PBKDF2 and compared with `hmac.compare_digest` (`server/security.py`). That part is sound.
2. Import parses links (`server/link_parser.py`), stores `raw_link` and `xray_outbound_json` in plaintext (`server/models.py`), and assigns `exit_port`.
3. `KianGateXrayEngine.build_and_reload` rewrites `xray_server.json` and restarts the process (`server/xray_engine.py`).
4. `POST /api/client-portal/auth` checks header `X-KianGate-Client: 1`, hashes the token, and returns `xray_uuid`, `server_host`, `exit_port`, and `protocol` for every enabled exit.

## Where it leaks

The browser UI hides `server_host` and the UUID (`client/kiangate_client.py`, `sanitized_portal`). The process next to the browser does not.

- The portal response includes `xray_uuid`. That UUID is permanent, shared by every exit port, and enough to speak VLESS to the relay without calling the API again.
- `ClientAccount.token_enc` is a Fernet blob of the raw token, keyed from `JWT_SECRET`. A copy of the database plus the secret restores every token. The hash is not the only copy.
- `ExitConfig.raw_link` and `xray_outbound_json` are plaintext. `ExitConfigResponse` returns `address` and `port` to any authenticated admin caller, and `last_error` can store raw Xray stderr (truncated to 240 characters), which often contains the outbound that failed.
- Parser errors interpolate the bad host (`Invalid server address: {host!r}` in `link_parser.py`).
- The client writes `~/.kiangate_client_state.json` with the token, the UUID, and `exits_internal` (relay host and exit port), and writes the live Xray JSON under `tempfile.gettempdir()`, which is usually world-writable except for the sticky bit.
- `public_host` is auto-detected via `api.ipify.org` and sent back as `server_host`. A client that was given a name learns the origin address.
- The repo also contains `Conversation Log.docx` and the Word lock file `~$nversation Log.docx`.

## Where the controls do not hold

- “Maximum 1 concurrent session” is a row update. If `active_session_at` is older than 45 seconds, another device may log in. Xray itself never hears about it: every inbound still accepts the UUID from any source address. A second device that already has the UUID connects straight to `exit_port`.
- `X-KianGate-Client: 1` is not a credential.
- There is no CSRF cookie. The admin API is bearer-only, which is fine for a non-browser client and weak for the bundled admin page if a token is ever placed where script can read it.
- Defaults are `admin` / `admin123` and a literal JWT secret in `server/config.py`.
- `is_alive` exists on the model and is never set by a probe. Dead nodes stay enabled and are offered to clients. There is no quarantine, no file upload, no speed test, and no periodic recheck.
- Session count is hard-coded to one. It is not an admin setting, and Xray `policy.levels` is not given a connection cap tied to that setting.
- If the Xray process dies after the initial start, nothing restarts it. `build_and_reload` stops and starts once.
- Subscription import (`fetch_subscription`) will GET any http(s) URL the admin supplies and follow redirects. That is an SSRF from the server.
- Iran bypass on the **server** sends matching traffic out of the relay host with `freedom`. That is not the same as the user bypassing the relay. When `geoip.dat` is missing, the rule silently shrinks to private CIDRs plus `domain:.ir`.
- SQLite is created with `create_all` plus ad hoc `ALTER TABLE`. There is no Alembic revision and no Postgres URL.
- The client is Python, not Flutter. iOS is a PAC URL pointed at a desktop on the same LAN.

## What Lumenfold changes

| KianGate | Lumenfold |
| --- | --- |
| One durable UUID on every exit port | One short-lived Trojan password per session lease; Xray drops the user when the lease ends |
| Session cap is an API flag | `max_concurrent_sessions` is enforced by how many leases exist, because each lease is a distinct inbound user |
| Upstream URI stored and partly returned | Encrypted outbound blob; client JSON is key-allow-listed and scanned |
| Token recoverable from the database | SHA-256 of a high-entropy token only; the admin sees it once |
| No health split | TCP/TLS probe on import; failures go to quarantine and are omitted from client lists |
| Advisory header as “client auth” | Bearer token, constant-time compare against the stored digest or a dummy digest |
| Server-side Iran `freedom` rule | Iran bypass is only in the client config, so that traffic never enters the relay |
| Python client, PAC for iOS | Flutter client plus a headless CLI; platform limits are written down |
