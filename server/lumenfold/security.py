"""Password hashing, token digests, field encryption, and admin JWTs."""

from __future__ import annotations

import base64
import hashlib
import hmac
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import jwt
from cryptography.fernet import Fernet, InvalidToken

from lumenfold.config import Settings


def hash_password(password: str, iterations: int) -> str:
    salt = os.urandom(16)
    derived = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
    return f"pbkdf2_sha256${iterations}${salt.hex()}${derived.hex()}"


def verify_password(password: str, stored: str) -> bool:
    try:
        algo, iter_str, salt_hex, hash_hex = stored.split("$", 3)
        if algo != "pbkdf2_sha256":
            return False
        derived = hashlib.pbkdf2_hmac(
            "sha256",
            password.encode("utf-8"),
            bytes.fromhex(salt_hex),
            int(iter_str),
        )
        return hmac.compare_digest(derived, bytes.fromhex(hash_hex))
    except (ValueError, TypeError):
        return False


def hash_token(token: str) -> str:
    """SHA-256 of a high-entropy bearer token. The preimage is not recoverable."""
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def dummy_token_hash(secret: str) -> str:
    return hashlib.sha256(f"lumenfold-dummy:{secret}".encode("utf-8")).hexdigest()


def fingerprint(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _fernet(secret: str) -> Fernet:
    key = base64.urlsafe_b64encode(hashlib.sha256(secret.encode("utf-8")).digest())
    return Fernet(key)


def encrypt_text(secret: str, plaintext: str) -> str:
    return _fernet(secret).encrypt(plaintext.encode("utf-8")).decode("ascii")


def decrypt_text(secret: str, token: str) -> str:
    try:
        return _fernet(secret).decrypt(token.encode("ascii")).decode("utf-8")
    except (InvalidToken, ValueError, TypeError) as exc:
        raise ValueError("decrypt_failed") from exc


WEAK_SECRETS = {
    "",
    "change-me",
    "changeme",
    "password",
    "admin",
    "replace-with-a-long-random-string",
    "replace-with-a-long-password",
}


def _is_weak(value: str, minimum: int) -> bool:
    text = (value or "").strip().lower()
    if len(text) < minimum:
        return True
    if "change-me" in text or "changeme" in text:
        return True
    return text in WEAK_SECRETS


def _binds_off_loopback(host: str) -> bool:
    return host.strip().lower() not in {"127.0.0.1", "::1", "localhost"}


def assert_runtime_secrets(settings: Settings) -> None:
    """Refuse weak secrets. Testing skips the check only while the API stays on loopback."""
    if settings.testing and not _binds_off_loopback(settings.host):
        return
    weak = []
    if _is_weak(settings.admin_password, 12):
        weak.append("LUMENFOLD_ADMIN_PASSWORD")
    if _is_weak(settings.jwt_secret, 32):
        weak.append("LUMENFOLD_JWT_SECRET")
    if _is_weak(settings.fernet_key, 32):
        weak.append("LUMENFOLD_FERNET_KEY")
    if weak:
        raise SystemExit("Refusing to start. Set strong values for " + ", ".join(weak) + ".")


def token_entropy_bits(token: str) -> int:
    raw = token[3:] if token.startswith("lf_") else token
    padding = "=" * ((4 - len(raw) % 4) % 4)
    try:
        decoded = base64.urlsafe_b64decode(raw + padding)
    except Exception:
        return 0
    return len(decoded) * 8


def load_certificates(pem_path: str):
    from cryptography import x509

    data = Path(pem_path).read_bytes()
    certs = []
    for block in data.split(b"-----END CERTIFICATE-----"):
        if b"BEGIN CERTIFICATE" not in block:
            continue
        blob = block.strip() + b"\n-----END CERTIFICATE-----\n"
        certs.append(x509.load_pem_x509_certificate(blob))
    return certs


def peer_address(request: object, trusted: str) -> str:
    """Rate-limit key. The TCP peer wins unless that peer is an explicit trusted proxy."""
    scope = getattr(request, "scope", {}) or {}
    client = scope.get("client")
    if isinstance(client, (list, tuple)) and client:
        peer = str(client[0])
    else:
        fallback = getattr(request, "client", None)
        peer = str(getattr(fallback, "host", "") or "unknown")
    allow = {item.strip() for item in (trusted or "").split(",") if item.strip()}
    if peer not in allow:
        return peer
    headers = getattr(request, "headers", {}) or {}
    forwarded = headers.get("x-forwarded-for", "")
    for part in reversed([item.strip() for item in str(forwarded).split(",") if item.strip()]):
        if part not in allow:
            return part
    return peer


def certificate_chain_sha256(pem_path: str) -> list[str]:
    """Lowercase hex SHA-256 of each certificate. Xray reads pinnedPeerCertSha256 as hex."""
    from cryptography.hazmat.primitives import hashes

    pins = []
    for cert in load_certificates(pem_path):
        pins.append(cert.fingerprint(hashes.SHA256()).hex())
    return pins


def relay_pin_list(settings: Settings) -> list[str]:
    """Pins for a self-signed relay cert. A publicly trusted chain is verified normally."""
    if not settings.relay_tls:
        return []
    explicit = [item.strip() for item in settings.relay_pin_sha256.split(",") if item.strip()]
    if explicit:
        return explicit
    if not settings.relay_cert or not Path(settings.relay_cert).is_file():
        return []
    certs = load_certificates(settings.relay_cert)
    if not certs or certs[0].issuer != certs[0].subject:
        return []
    return certificate_chain_sha256(settings.relay_cert)


def create_admin_token(settings: Settings, username: str, token_version: int) -> str:
    expire = datetime.now(timezone.utc) + timedelta(hours=settings.jwt_expire_hours)
    payload: dict[str, Any] = {"sub": username, "tv": token_version, "exp": expire}
    return jwt.encode(payload, settings.jwt_secret, algorithm="HS256")


def decode_admin_token(settings: Settings, token: str) -> dict[str, Any] | None:
    try:
        payload = jwt.decode(token, settings.jwt_secret, algorithms=["HS256"])
    except jwt.PyJWTError:
        return None
    if not payload.get("sub"):
        return None
    return payload
