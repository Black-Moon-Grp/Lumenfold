"""Runtime configuration. Environment variables use the LUMENFOLD_ prefix."""

from functools import lru_cache
from pathlib import Path

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="LUMENFOLD_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    app_name: str = "Lumenfold"
    host: str = "127.0.0.1"
    port: int = 8741
    data_dir: str = "./data"
    database_url: str = ""
    jwt_secret: str = ""
    fernet_key: str = ""
    testing: bool = False
    debug: bool = False

    admin_user: str = "admin"
    admin_password: str = ""
    pbkdf2_iterations: int = 200_000
    jwt_expire_hours: int = 12
    cookie_secure: bool = False

    relay_listen: str = "0.0.0.0"
    relay_port: int = 4430
    relay_tls: bool = False
    relay_cert: str = ""
    relay_key: str = ""
    xray_bin: str = "xray"
    xray_assets_dir: str = ""
    xray_api_port: int = 10085
    conn_per_session: int = 128

    session_ttl_sec: int = 90
    health_interval_sec: int = 300
    probe_concurrency: int = 8
    probe_timeout_sec: float = 4.0
    probe_live: bool = False
    probe_allowlist: str = ""
    probe_insecure_tls: bool = False
    stats_interval_sec: int = 15
    relay_pin_sha256: str = ""

    trusted_proxies: str = ""
    login_rate_limit: int = 10
    login_rate_window_sec: int = 60
    client_rate_limit: int = 30
    client_rate_window_sec: int = 60

    def resolved_database_url(self) -> str:
        if self.database_url.strip():
            return self.database_url.strip()
        path = Path(self.data_dir) / "lumenfold.db"
        return f"sqlite+aiosqlite:///{path.as_posix()}"

    def data_path(self) -> Path:
        return Path(self.data_dir)

    @property
    def offline_probes(self) -> bool:
        """True when live dials are disabled. Independent of the testing flag."""
        return not self.probe_live


@lru_cache
def get_settings() -> Settings:
    return Settings()
