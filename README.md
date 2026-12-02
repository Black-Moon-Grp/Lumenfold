# Lumenfold

Source: https://github.com/Black-Moon-Grp/Lumenfold

Lumenfold is a zero-leak multi-exit relay. Operators fold upstream tunnels into private exits; clients only ever see an alias, a status, and a latency.

![Lumenfold](assets/logo.png)

The mark is a folded sheet: three bands and a small aperture. Pine, paper, and brass. The source is `assets/logo.svg`. Regenerate the PNG with `python3 scripts/render_logo.py` (needs `rsvg-convert` or cairosvg).

## What it does

An operator pastes or uploads VLESS, VMess, Trojan, and Shadowsocks links. The server probes them, publishes the ones that answer, and hides the rest in quarantine. A person using the Flutter app or the headless CLI authenticates with a token, picks an exit by alias, and sends traffic to **this** relay. The relay maps that session to the chosen upstream. The client never receives the upstream URI, address, UUID, or password.

## Run the relay locally

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements-dev.txt
export LUMENFOLD_JWT_SECRET="$(python3 -c 'import secrets; print(secrets.token_hex(32))')"
export LUMENFOLD_FERNET_KEY="$(python3 -c 'import secrets; print(secrets.token_hex(32))')"
export LUMENFOLD_ADMIN_PASSWORD="$(python3 -c 'import secrets; print(secrets.token_urlsafe(18))')"
export LUMENFOLD_DATA_DIR="$PWD/data"
export LUMENFOLD_PROBE_LIVE=1
export PYTHONPATH=server
python3 -m lumenfold
```

The admin API binds to **127.0.0.1:8741** unless `LUMENFOLD_HOST` says otherwise. The process exits immediately if the admin password, JWT secret, or Fernet key is empty or still a placeholder. The data plane (Trojan) listens on **4430**.

Copy `.env.example` to `.env` and fill the three secrets. `deploy/install-server.sh` generates them, turns relay TLS on, and prints the admin password once.

### Tests

```bash
PYTHONPATH=server pytest -q
ruff check server tests cli
```

## Linux server install

On Ubuntu or Debian, clone the repository and run the installer as root:

```bash
git clone https://github.com/Black-Moon-Grp/Lumenfold.git
cd Lumenfold
sudo bash deploy/install-server.sh
```

The script is also published at https://raw.githubusercontent.com/Black-Moon-Grp/Lumenfold/main/deploy/install-server.sh. It copies the server tree from the directory beside it, so run it from the clone.

Add `--tls` to mint a self-signed certificate for the relay port. The installer verifies the Xray zip against the SHA256 digest published beside the release, creates a systemd service, and prints a one-time admin password. Details are in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

Postgres is selected with `LUMENFOLD_DATABASE_URL=postgresql+asyncpg://user:pass@host:5432/lumenfold`. An empty URL keeps SQLite in the data directory. Schema changes ship as Alembic revisions and run on startup.

## Clients

Headless, after the platform installer (or with `PYTHONPATH=server` from this tree):

```bash
python3 cli/lumenfold_cli.py login --server http://127.0.0.1:8741 --token lf_...
python3 cli/lumenfold_cli.py exits
python3 cli/lumenfold_cli.py connect --exit 1 --mode split
python3 cli/lumenfold_cli.py shell on
python3 cli/lumenfold_cli.py ping --all
python3 cli/lumenfold_cli.py speed --exit 1
python3 cli/lumenfold_cli.py disconnect
```

| Platform | Installer |
| --- | --- |
| Linux | `git clone https://github.com/Black-Moon-Grp/Lumenfold.git && bash Lumenfold/deploy/install-linux-client.sh` |
| macOS | `git clone https://github.com/Black-Moon-Grp/Lumenfold.git && bash Lumenfold/deploy/install-macos-client.sh` |
| Windows | `git clone https://github.com/Black-Moon-Grp/Lumenfold.git` then `powershell -ExecutionPolicy Bypass -File Lumenfold\deploy\install-windows-client.ps1` |

Raw copies of those scripts: https://raw.githubusercontent.com/Black-Moon-Grp/Lumenfold/main/deploy/install-linux-client.sh, https://raw.githubusercontent.com/Black-Moon-Grp/Lumenfold/main/deploy/install-macos-client.sh, and https://raw.githubusercontent.com/Black-Moon-Grp/Lumenfold/main/deploy/install-windows-client.ps1. They expect the rest of the clone next to `deploy/`.

The Flutter app lives in `client/`. Desktop builds start a local `xray` binary. Android and iOS glue is in the tree; store signing and the iOS Network Extension target still need your Apple or Play credentials. Read [docs/PLATFORMS.md](docs/PLATFORMS.md) before promising TUN on a phone.

```bash
cd client
flutter pub get
flutter analyze
flutter test
flutter run -d linux   # or windows, macos, chrome is not a target
```

## How the zero-leak rule is enforced

Client JSON is allow-listed by key. A response scanner rejects URI schemes, UUIDs, IP addresses, and any secret observed at import. Logs pass through a redaction filter. Upstream blobs are encrypted at rest. Quarantined exits are absent from client payloads. The checks live in `server/lumenfold/leakguard.py` and `tests/test_api.py`.

## Documents

- [docs/BRAND.md](docs/BRAND.md) — name and mark
- [docs/ANALYSIS.md](docs/ANALYSIS.md) — what KianGate did, and where it leaked
- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) — components, data flow, sessions, health
- [docs/PLATFORMS.md](docs/PLATFORMS.md) — desktop, Android, iOS, and the limits

## License

MIT. See [LICENSE](LICENSE).
