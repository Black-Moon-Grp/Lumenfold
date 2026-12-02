# Architecture

Source: https://github.com/Black-Moon-Grp/Lumenfold

Lumenfold is one FastAPI process and one local Xray process on the server, plus a client that only knows the relay.

```mermaid
flowchart LR
  subgraph clientHost [Client device]
    UI[Flutter or CLI]
    Local[Local Xray]
    UI --> Local
  end
  subgraph relayHost [Relay host]
    API[FastAPI]
    DB[(SQLite or Postgres)]
    Xray[Xray-core]
    API --> DB
    API --> Xray
  end
  Upstream[Upstream exits]
  UI -->|token, exit id, heartbeat| API
  Local -->|Trojan session password| Xray
  Xray --> Upstream
```

## Zero-leak boundary

Upstream material crosses this boundary in one direction: into the server. It does not cross back out to a client.

```mermaid
flowchart TB
  Import[Paste or txt upload] --> Parse[Parser]
  Parse --> Vault[Encrypted outbound blob]
  Parse --> Needles[In-memory secret registry]
  Vault --> XrayFile[xray.json mode 0600]
  XrayFile --> Process[Xray process]
  API[Client API] --> Guard[Key allow-list and scanners]
  Needles --> Guard
  Guard --> Phone[Alias, status, latency, relay password]
```

Allowed client JSON keys are the set `CLIENT_KEYS` in `server/lumenfold/leakguard.py`. The middleware on `/api/v1/client` rewrites a violating response to `{"detail":"Response blocked"}` and does not log the body. Validation errors on those routes do not echo the submitted body.

What a client is given:

- Exit id, alias, location, status (`active` only), and the relay’s own latency measurement.
- A session id and a relay Trojan password (`token_hex`, so it cannot look like a UUID).
- The relay port and whether the relay itself expects TLS.

What a client is not given: share-link schemes, upstream addresses, upstream UUIDs, Reality keys, or the raw line that was pasted. The admin UI may show a masked host (`198.51.*.*` or `e***.example.com`) and a protocol name. It never shows the raw link. Labels that contain an address, a UUID, or a known secret are rejected so they cannot ride back out as an alias.

The on-disk server config holds upstreams because Xray has to dial them. It is created with mode `0600` under the data directory and is not mounted by StaticFiles. Client config builders (`build_client_config` in Python and Dart) take only the relay host, port, and session password, and they always include:

- `geoip:private` and `geoip:ir`
- `geosite:category-ir` and `domain:.ir`

Those rules are on the client so matching traffic never enters the relay. The server does not add a `freedom` shortcut for them; doing that would still hairpin the packets through the relay host.

## Session control

```mermaid
sequenceDiagram
  participant C as Client
  participant A as API
  participant X as Xray
  C->>A: POST /session device id, bearer token
  A->>A: sweep stale leases, check quota and expiry
  A->>A: reject if live leases already equal the cap
  A->>X: reconcile, add Trojan user for this lease
  A-->>C: session id, relay password, exit list
  C->>A: POST /select exit id
  A->>X: route this user email to exit-id
  loop every heartbeat
    C->>A: POST /heartbeat
    A->>A: refresh last_seen
  end
  Note over A,X: missed heartbeats past TTL remove the user
```

Each lease is one Trojan user, email `u{userId}.s{leaseId}@relay.local`. Xray’s routing `user` field sends that email to `exit-{id}` after the client selects an exit. With no selection, the inbound falls through to `blackhole`. A second device needs a second lease. When `max_concurrent_sessions` is already reached, the API returns 409 and no new password is minted, so the extra device has nothing Xray will accept.

Limits, stated plainly:

- The cap is on leases, not on TCP connections inside one lease. `policy.levels.0.conn` (default 128, `LUMENFOLD_CONN_PER_SESSION`) caps connections per email so one session cannot open an unbounded fan-out.
- A copied session password works until the lease expires or the owner logs out. Heartbeats from the original client keep that same lease alive. Short TTL (default 90 seconds) and logout are the revocation tools. Source IP is not pinned; mobile networks change addresses too often for that to be honest.
- Official and modified clients are the same at the data plane. There is no magic header. You have a live password or you do not.
- While Xray is restarting to apply a new config, existing tunnels drop. If the binary is missing, leases still exist in the API and the relay status stays idle. Clients are not handed an upstream as a fallback.
- One OS process owns the Xray supervisor and the in-memory rate limit. Do not run multiple Uvicorn workers.
- SQLite serializes writers. The lease check and insert happen in one transaction opened with `BEGIN IMMEDIATE`. Two racing session calls on Postgres should still be wrapped by the same transaction; a deployment that needs harder guarantees can take a row lock on the user. The API test covers the sequential case: N succeeds, N+1 is rejected, logout frees a slot, and a TTL sweep drops stale rows.

Quota and expiry are checked on session open and on heartbeat. A stats snapshot (`user>>>u12.s3@relay.local>>>traffic>>>uplink`) can be applied by the admin accounting endpoint, which is also what an operator can run when Xray’s `statsquery` output is available. Crossing the quota deletes the user’s leases and the next reconcile removes those Trojan users.

Tokens are random (`lf_` plus 32 url-safe bytes) and stored as SHA-256. Lookup compares the digest to the stored digest or to a dummy digest with `hmac.compare_digest`, so a missing user still does a compare. Passwords for the admin are PBKDF2-HMAC-SHA256. Changing the admin password bumps `token_version` and old JWTs stop verifying. Cookie sessions also require a double-submit CSRF token. Bearer admin calls used by scripts skip CSRF because the browser will not attach that header by itself.

## Health pipeline

```mermaid
flowchart TD
  Line[One input line] --> Ok{Parse}
  Ok -->|no| Reject[Line number and a fixed reason]
  Ok -->|yes| Probe[TCP, then TLS if the link asks for TLS]
  Probe -->|fail| Quar[Quarantine]
  Probe -->|ok| Pool[Active pool]
  Quar --> Hidden[Hidden from clients]
  Pool --> Visible[Visible as alias]
  Clock[Periodic recheck] --> Probe
  Admin[Retest or full probe] --> Probe
```

Import probes with a bounded semaphore (`LUMENFOLD_PROBE_CONCURRENCY`). Reality links are published on a successful TCP connect; a full Reality handshake needs the Xray stack and is reported by the admin “Test” action when a binary is installed. If Xray is not installed, the HTTP probe returns `xray_unavailable` and does not override a successful TCP result. When it is installed and the HTTP fetch fails outside of tests, the exit moves to quarantine.

Speed tests open a short-lived Xray with a single outbound and a loopback SOCKS port, then download and upload through it. The temporary file is mode `0600` and deleted afterwards. The measured rates stay on the admin record.

A disabled exit is left alone by the periodic job until an operator asks to restore it.

## Client integration

```mermaid
flowchart TB
  subgraph desktop [Linux macOS Windows]
    Dart[Flutter or CLI]
    Bin[xray binary subprocess]
    Dart --> Bin
  end
  subgraph android [Android]
    Vpn[VpnService]
    Lib[libXray AAR via reflection]
    Vpn --> Lib
  end
  subgraph ios [iOS]
    NE[NEPacketTunnelProvider]
    Xc[libXray xcframework]
    NE --> Xc
  end
```

Desktop is the path that runs without extra signing: the app or CLI writes a relay-only JSON file and starts `xray`. Android prepares `VpnService` and looks up `libXray.LibXray`, `libv2ray.Libv2ray`, or `mobile.Mobile`. If none of those classes are on the classpath, it refuses to bring the tunnel up. iOS ships the provider source and entitlements; a Network Extension target, a paid developer account, and an xcframework still have to be added in Xcode. See [PLATFORMS.md](PLATFORMS.md).

Routing modes:

- **Split.** Local SOCKS `10821` and HTTP `10822` on `127.0.0.1`.
- **System.** Windows Internet Settings, macOS `networksetup`, or GNOME `gsettings`. Apps that ignore the system proxy are unaffected.
- **TUN.** Android VpnService and, once provisioned, the iOS packet tunnel. Desktop builds say so instead of pretending a TUN device exists. Xray-core has no first-class TUN inbound; a full-device tunnel needs the platform VPN API or an external tun2socks, which is not bundled.

The shell toggle writes `~/.config/lumenfold/proxy-env.sh` and a source line in the shell rc files. `no_proxy` includes `.ir`. Turning it off deletes the snippet. The same switch exists on the CLI (`lumenfold shell on|off`).

Only the user’s own relay token is stored (file mode `0600` on desktop, Android Keystore on Android, Keychain on iOS). The session password lives in memory and in the local Xray file while connected, and that file is removed on disconnect.

## Portability

Core code uses `pathlib`, `asyncio` subprocesses, and SQLAlchemy. It does not call `fork`, `fcntl`, or `os.uname`. Windows can run `python -m lumenfold` under a service wrapper; the installer in this tree is systemd because that is the primary target. Shell rc files and `networksetup` are platform-specific and live in the client, not in the relay core.

## Operations

| Variable | Role |
| --- | --- |
| `LUMENFOLD_JWT_SECRET` | Admin JWT signing key. Required outside tests |
| `LUMENFOLD_FERNET_KEY` | Encryption key for upstream blobs and session passwords. Separate from the JWT secret |
| `LUMENFOLD_HOST` | API bind address. Default `127.0.0.1` |
| `LUMENFOLD_DATABASE_URL` | Empty for SQLite; `postgresql+asyncpg://` for Postgres |
| `LUMENFOLD_RELAY_PORT` | Trojan listen port, default 4430 |
| `LUMENFOLD_SESSION_TTL_SEC` | Heartbeat deadline, default 90 |
| `LUMENFOLD_PROBE_LIVE` | `1` in production so probes dial the network |

Admin login is rate-limited. Client session calls are rate-limited. `X-Forwarded-For` is not trusted. `/healthz` reports whether the Xray process is up and nothing else.
