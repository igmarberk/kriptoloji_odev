"""
messaging/logging_filters.py
============================

Loglara düz metin sızmasını önleyen filtre (Kriter 3: Backend log güvenliği).

Uygulamanın kendi log satırları zaten yalnızca IV ve şifreli metin içerir.
Bu filtre ikinci bir savunma hattıdır: Bir geliştirici yanlışlıkla
    logger.info("...", extra={"text": düz_metin})
veya
    logger.info("%(password)s", {"password": parola})
yazsa bile hassas alanlar log dosyasına ulaşmadan "[GİZLENDİ]" ile değiştirilir.
"""

from __future__ import annotations

import logging

REDACTED = "[GİZLENDİ]"
SENSITIVE_KEYS = frozenset(
    {
        "password",
        "password_hash",
        "text",
        "plaintext",
        "session_key",
        "private_key",
        "rsa_private_d",
    }
)


class SensitiveDataFilter(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        # 1) Sözlük biçimindeki argümanlar: logger.info("%(text)s", {"text": ...})
        if isinstance(record.args, dict):
            record.args = {
                key: (REDACTED if str(key).lower() in SENSITIVE_KEYS else value)
                for key, value in record.args.items()
            }

        # 2) extra={...} ile eklenen alanlar kayda öznitelik olarak eklenir.
        for key in SENSITIVE_KEYS:
            if key in record.__dict__:
                setattr(record, key, REDACTED)

        return True  # Kayıt engellenmez, yalnızca temizlenir.
