"""Shell proxy snippet. Iranian names stay out of the proxy via no_proxy."""

from __future__ import annotations

import os
from pathlib import Path

MARKER = "lumenfold/proxy-env.sh"


def snippet(http_port: int, socks_port: int) -> str:
    return "\n".join(
        [
            "# >>> lumenfold >>>",
            f"export http_proxy=http://127.0.0.1:{http_port}",
            f"export https_proxy=http://127.0.0.1:{http_port}",
            f"export all_proxy=socks5://127.0.0.1:{socks_port}",
            "export no_proxy=localhost,127.0.0.1,.ir",
            "# <<< lumenfold <<<",
            "",
        ]
    )


def enable(home: Path, http_port: int, socks_port: int) -> Path:
    directory = home / ".config" / "lumenfold"
    directory.mkdir(parents=True, exist_ok=True)
    script = directory / "proxy-env.sh"
    script.write_text(snippet(http_port, socks_port), encoding="utf-8")
    if os.name != "nt":
        script.chmod(0o600)
    source = f'. "{script}"'
    for name in (".bashrc", ".zshrc", ".profile"):
        rc = home / name
        if name != ".bashrc" and not rc.exists():
            continue
        current = rc.read_text(encoding="utf-8") if rc.exists() else ""
        if source not in current:
            if current and not current.endswith("\n"):
                current += "\n"
            rc.write_text(current + source + "\n", encoding="utf-8")
    return script


def disable(home: Path) -> None:
    script = home / ".config" / "lumenfold" / "proxy-env.sh"
    if script.exists():
        script.unlink()
    for name in (".bashrc", ".zshrc", ".profile"):
        rc = home / name
        if not rc.exists():
            continue
        kept = [line for line in rc.read_text(encoding="utf-8").splitlines() if MARKER not in line]
        text = "\n".join(kept)
        rc.write_text(text + ("\n" if text else ""), encoding="utf-8")
