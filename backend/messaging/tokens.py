"""
messaging/tokens.py
===================

Giriş (Login) sonrası verilen imzalı erişim belirteci (token).

Biçim:   <yük_base64url>.<imza_base64url>
    yük  = {"sub": "<kullanıcı UUID>", "exp": <son geçerlilik zamanı (Unix)>}
    imza = HMAC-SHA256(sunucu_anahtarı, yük_base64url)   (sıfırdan yazılmış HMAC)

Sunucu veritabanında token saklamaz; her istekte imzayı yeniden hesaplayıp
sabit zamanlı karşılaştırır. İmza tutmazsa (ör. yük değiştirilip başka bir
kullanıcının kimliği yazıldıysa) istek reddedilir.
"""

from __future__ import annotations

import base64
import binascii
import json
import time

from django.conf import settings

from crypto_engine.sha256 import HMACSHA256, constant_time_equals

TOKEN_CONTEXT = b"cryptobook/auth-token/v1"


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


class TokenService:
    def __init__(self, secret: str, ttl_seconds: int):
        # Token imza anahtarı ana sırdan türetilir (diğer amaçlarla karışmasın diye).
        self._signing_key = HMACSHA256.compute(secret.encode("utf-8"), TOKEN_CONTEXT)
        self._ttl = ttl_seconds

    @classmethod
    def from_settings(cls) -> "TokenService":
        return cls(settings.SECRET_KEY, settings.CRYPTOBOOK["TOKEN_TTL_SECONDS"])

    def _sign(self, payload_part: str) -> str:
        return _b64url_encode(HMACSHA256.compute(self._signing_key, payload_part.encode("ascii")))

    def issue(self, user_id: str) -> str:
        payload = {"sub": str(user_id), "exp": int(time.time()) + self._ttl}
        payload_part = _b64url_encode(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
        return f"{payload_part}.{self._sign(payload_part)}"

    def verify(self, token: str) -> str | None:
        """Geçerliyse kullanıcı kimliğini, değilse None döndürür."""
        try:
            payload_part, signature_part = token.split(".")
            expected = self._sign(payload_part)
            if not constant_time_equals(signature_part.encode("ascii"), expected.encode("ascii")):
                return None
            payload = json.loads(_b64url_decode(payload_part))
        except (ValueError, UnicodeError, binascii.Error):
            return None

        if not isinstance(payload, dict) or int(payload.get("exp", 0)) < time.time():
            return None
        subject = payload.get("sub")
        return subject if isinstance(subject, str) else None
