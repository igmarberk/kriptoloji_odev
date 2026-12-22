"""
config/settings.py
==================

CryptoBook backend ayarları (Django + Django REST Framework + PostgreSQL).

Gizli değerler koda yazılmaz; backend/.env dosyasından veya sunucunun ortam
değişkenlerinden okunur (bkz. .env.example).
"""

import os
from pathlib import Path

from django.core.exceptions import ImproperlyConfigured

from .env import env_bool, env_int, env_list, env_str, load_env_file, parse_database_url

BASE_DIR = Path(__file__).resolve().parent.parent
load_env_file(BASE_DIR / ".env")

# -----------------------------------------------------------------------------
# Temel ayarlar
# -----------------------------------------------------------------------------
_DEV_SECRET_KEY = "yalnizca-gelistirme-icin-guvensiz-anahtar-degistirin"
SECRET_KEY = env_str("SECRET_KEY", _DEV_SECRET_KEY)
DEBUG = env_bool("DEBUG", True)
ALLOWED_HOSTS = env_list("ALLOWED_HOSTS", "localhost,127.0.0.1")

# Render, servisin kendi alan adını (örn. cryptobook-api.onrender.com) bu
# değişkenle verir; elle ALLOWED_HOSTS'a yazmaya gerek kalmaz.
_render_host = os.environ.get("RENDER_EXTERNAL_HOSTNAME")
if _render_host and _render_host not in ALLOWED_HOSTS:
    ALLOWED_HOSTS.append(_render_host)

# Canlı ortamda (DEBUG=False) geliştirme anahtarıyla çalışmayı reddet: imzalı
# token'lar ve gizli anahtar kasası bu sırlara dayanır.
if not DEBUG:
    if SECRET_KEY == _DEV_SECRET_KEY or len(SECRET_KEY) < 32:
        raise ImproperlyConfigured("Canlı ortamda en az 32 karakterlik gerçek bir SECRET_KEY tanımlanmalıdır.")
    if not os.environ.get("PRIVATE_KEY_VAULT_SECRET"):
        raise ImproperlyConfigured("Canlı ortamda PRIVATE_KEY_VAULT_SECRET ortam değişkeni tanımlanmalıdır.")

INSTALLED_APPS = [
    "django.contrib.contenttypes",
    "django.contrib.auth",          # DRF'nin iç bağımlılığı; uygulama kendi Users tablosunu kullanır
    "corsheaders",
    "rest_framework",
    "messaging",
]

MIDDLEWARE = [
    "django.middleware.security.SecurityMiddleware",
    "corsheaders.middleware.CorsMiddleware",
    "django.middleware.common.CommonMiddleware",
    "django.middleware.clickjacking.XFrameOptionsMiddleware",
]

ROOT_URLCONF = "config.urls"
WSGI_APPLICATION = "config.wsgi.application"
ASGI_APPLICATION = "config.asgi.application"

TEMPLATES = [
    {
        "BACKEND": "django.template.backends.django.DjangoTemplates",
        "DIRS": [],
        "APP_DIRS": True,
        "OPTIONS": {"context_processors": []},
    }
]

# -----------------------------------------------------------------------------
# Veritabanı: PostgreSQL (DATABASE_URL ile)
# -----------------------------------------------------------------------------
DATABASES = {
    "default": parse_database_url(
        env_str("DATABASE_URL", "postgres://cryptobook:cryptobook@localhost:5432/cryptobook"),
        BASE_DIR,
    )
}
DEFAULT_AUTO_FIELD = "django.db.models.BigAutoField"

LANGUAGE_CODE = "tr"
TIME_ZONE = "Europe/Istanbul"
USE_I18N = True
USE_TZ = True

# -----------------------------------------------------------------------------
# REST API
# -----------------------------------------------------------------------------
REST_FRAMEWORK = {
    "DEFAULT_AUTHENTICATION_CLASSES": ["messaging.authentication.BearerTokenAuthentication"],
    "DEFAULT_PERMISSION_CLASSES": ["rest_framework.permissions.IsAuthenticated"],
    # Yalnızca JSON: Tarayıcıdan gezilebilir HTML API kapatılır (form verisi sayfaya yansımasın).
    "DEFAULT_RENDERER_CLASSES": ["rest_framework.renderers.JSONRenderer"],
    "DEFAULT_PARSER_CLASSES": ["rest_framework.parsers.JSONParser"],
    "UNAUTHENTICATED_USER": None,
}

CORS_ALLOWED_ORIGINS = env_list("CORS_ALLOWED_ORIGINS", "http://localhost:4200,http://127.0.0.1:4200")

# -----------------------------------------------------------------------------
# Canlı ortam (HTTPS) güvenlik ayarları
# -----------------------------------------------------------------------------
if not DEBUG:
    # Render/Railway TLS'i kendi vekil sunucusunda sonlandırır ve isteği
    # X-Forwarded-Proto: https başlığıyla iletir.
    SECURE_PROXY_SSL_HEADER = ("HTTP_X_FORWARDED_PROTO", "https")
    SECURE_SSL_REDIRECT = env_bool("SECURE_SSL_REDIRECT", True)
    # Sağlık kontrolü platformun iç ağından düz HTTP ile gelebilir.
    SECURE_REDIRECT_EXEMPT = [r"^api/health/$"]
    SECURE_HSTS_SECONDS = env_int("SECURE_HSTS_SECONDS", 60 * 60 * 24)
    SECURE_CONTENT_TYPE_NOSNIFF = True
    SECURE_REFERRER_POLICY = "same-origin"
    X_FRAME_OPTIONS = "DENY"

# check --deploy uyarılarından bilerek susturulanlar:
# - csrf.W003: API çerez/oturum kullanmaz; kimlik doğrulama yalnızca
#   Authorization: Bearer başlığıyla yapılır, bu yüzden CSRF saldırı yüzeyi yoktur.
# - W005/W021: HSTS alt alan/preload ayarları onrender.com gibi bize ait
#   olmayan bir alan adında açılmamalıdır.
SILENCED_SYSTEM_CHECKS = ["security.W003", "security.W005", "security.W021"]

# -----------------------------------------------------------------------------
# CryptoBook kriptografi ayarları
# -----------------------------------------------------------------------------
CRYPTOBOOK = {
    # README2: hızlı kayıt için 1024 bit RSA (kullanıcı tercihi).
    "RSA_KEY_SIZE": env_int("RSA_KEY_SIZE", 1024),
    # Sıfırdan yazılmış PBKDF2-HMAC-SHA256 tekrar sayısı (~0,9 sn).
    "PASSWORD_HASH_ITERATIONS": env_int("PASSWORD_HASH_ITERATIONS", 2000),
    # Users.rsa_private_d sütununu şifreleyen ana sır. Veritabanında DEĞİL,
    # yalnızca sunucu ortamında tutulur.
    "PRIVATE_KEY_VAULT_SECRET": env_str("PRIVATE_KEY_VAULT_SECRET", SECRET_KEY),
    "TOKEN_TTL_SECONDS": env_int("TOKEN_TTL_SECONDS", 12 * 60 * 60),
    "MAX_MESSAGE_LENGTH": env_int("MAX_MESSAGE_LENGTH", 2000),
    "NETWORK_FEED_LIMIT": env_int("NETWORK_FEED_LIMIT", 50),
}

# -----------------------------------------------------------------------------
# Loglama: Yalnızca şifreli içerik ve IV loglanır
# -----------------------------------------------------------------------------
LOG_DIR = BASE_DIR / "logs"
LOG_DIR.mkdir(exist_ok=True)

LOGGING = {
    "version": 1,
    "disable_existing_loggers": False,
    "filters": {
        # Parola, düz metin, oturum anahtarı gibi alanları log kaydına girmeden maskeler.
        "redact_sensitive": {"()": "messaging.logging_filters.SensitiveDataFilter"},
    },
    "formatters": {
        "standard": {"format": "{asctime} [{levelname}] {name}: {message}", "style": "{"},
    },
    "handlers": {
        "console": {
            "class": "logging.StreamHandler",
            "formatter": "standard",
            "filters": ["redact_sensitive"],
        },
        "file": {
            "class": "logging.handlers.RotatingFileHandler",
            "filename": str(LOG_DIR / "backend.log"),
            "maxBytes": 2 * 1024 * 1024,
            "backupCount": 3,
            "encoding": "utf-8",
            "formatter": "standard",
            "filters": ["redact_sensitive"],
        },
    },
    "loggers": {
        "cryptobook": {"handlers": ["console", "file"], "level": "INFO", "propagate": False},
        "django": {"handlers": ["console", "file"], "level": "INFO", "propagate": False},
    },
}
