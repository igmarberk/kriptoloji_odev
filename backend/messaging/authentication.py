"""
messaging/authentication.py
===========================

DRF kimlik doğrulama sınıfı: "Authorization: Bearer <token>" başlığını okur.
"""

from __future__ import annotations

from django.core.exceptions import ValidationError
from rest_framework.authentication import BaseAuthentication
from rest_framework.exceptions import AuthenticationFailed

from .models import User
from .tokens import TokenService


class BearerTokenAuthentication(BaseAuthentication):
    keyword = "Bearer"

    def authenticate(self, request):
        header = request.headers.get("Authorization", "")
        if not header:
            return None  # Başlık yoksa: kimliği belirsiz istek (izin sınıfı karar verir)

        parts = header.split()
        if len(parts) != 2 or parts[0] != self.keyword:
            raise AuthenticationFailed("Geçersiz yetkilendirme başlığı.")

        user_id = TokenService.from_settings().verify(parts[1])
        if user_id is None:
            raise AuthenticationFailed("Oturum geçersiz veya süresi dolmuş.")

        try:
            user = User.objects.get(id=user_id)
        except (User.DoesNotExist, ValidationError, ValueError):
            raise AuthenticationFailed("Kullanıcı bulunamadı.")
        return user, None

    def authenticate_header(self, request) -> str:
        # 401 yanıtında WWW-Authenticate başlığı için kullanılır.
        return f'{self.keyword} realm="api"'
