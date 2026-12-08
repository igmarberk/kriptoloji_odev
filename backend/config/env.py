"""
config/env.py
=============

Ortam değişkeni yardımcıları (ek paket kullanmadan).

- load_env_file : backend/.env dosyasındaki ANAHTAR=DEĞER satırlarını okur.
                  Gerçek ortam değişkenleri her zaman önceliklidir.
- parse_database_url : DATABASE_URL değerini Django DATABASES sözlüğüne çevirir.
                  Örn. postgres://kullanici:parola@localhost:5432/cryptobook
"""

from __future__ import annotations

import os
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlparse


def load_env_file(path: Path) -> None:
    if not path.exists():
        return
    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        os.environ.setdefault(key.strip(), value.strip().strip('"').strip("'"))


def env_str(name: str, default: str) -> str:
    return os.environ.get(name, default)


def env_bool(name: str, default: bool) -> bool:
    value = os.environ.get(name)
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "on", "evet"}


def env_int(name: str, default: int) -> int:
    value = os.environ.get(name)
    return int(value) if value else default


def env_list(name: str, default: str) -> list[str]:
    return [item.strip() for item in os.environ.get(name, default).split(",") if item.strip()]


def parse_database_url(url: str, base_dir: Path) -> dict:
    """
    Desteklenen biçimler:
        postgres://USER:PASSWORD@HOST:PORT/NAME   (veya postgresql://)
        postgres://...?sslmode=require            (dış bağlantıda TLS zorunluysa)
        sqlite:///dosya.sqlite3                   (yalnızca yerel deneme/test için)
    """
    parsed = urlparse(url)

    if parsed.scheme in {"postgres", "postgresql"}:
        config = {
            "ENGINE": "django.db.backends.postgresql",
            "NAME": unquote(parsed.path.lstrip("/")),
            "USER": unquote(parsed.username or ""),
            "PASSWORD": unquote(parsed.password or ""),
            "HOST": parsed.hostname or "localhost",
            "PORT": str(parsed.port or 5432),
            "CONN_MAX_AGE": 60,
            "CONN_HEALTH_CHECKS": True,
        }
        sslmode = parse_qs(parsed.query).get("sslmode")
        if sslmode:
            config["OPTIONS"] = {"sslmode": sslmode[0]}
        return config

    if parsed.scheme == "sqlite":
        name = parsed.path.lstrip("/") or "db.sqlite3"
        return {"ENGINE": "django.db.backends.sqlite3", "NAME": str(base_dir / name)}

    raise ValueError(f"Desteklenmeyen DATABASE_URL şeması: {parsed.scheme!r}")
