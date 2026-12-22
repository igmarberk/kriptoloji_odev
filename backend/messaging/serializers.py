"""
messaging/serializers.py
========================

Girdi doğrulama ve JSON çıktı biçimleri.
"""

from __future__ import annotations

from django.conf import settings
from rest_framework import serializers

from .models import User
from .services import KeyService


class RegisterSerializer(serializers.Serializer):
    username = serializers.RegexField(
        regex=r"^[A-Za-z0-9_.-]{3,50}$",
        error_messages={"invalid": "Kullanıcı adı 3-50 karakter olmalı; harf, rakam, _ . - içerebilir."},
    )
    password = serializers.CharField(min_length=6, max_length=128, write_only=True, trim_whitespace=False)


class LoginSerializer(serializers.Serializer):
    username = serializers.CharField(max_length=50)
    password = serializers.CharField(max_length=128, write_only=True, trim_whitespace=False)


class SendMessageSerializer(serializers.Serializer):
    text = serializers.CharField(allow_blank=False, trim_whitespace=True)

    def validate_text(self, value: str) -> str:
        limit = settings.CRYPTOBOOK["MAX_MESSAGE_LENGTH"]
        if len(value) > limit:
            raise serializers.ValidationError(f"Mesaj en fazla {limit} karakter olabilir.")
        return value


class UserSerializer(serializers.ModelSerializer):
    """Kullanıcının herkese açık bilgileri. Parola özeti ve gizli anahtar ASLA dönmez."""

    public_key_fingerprint = serializers.SerializerMethodField()
    rsa_key_size = serializers.SerializerMethodField()

    class Meta:
        model = User
        fields = ["id", "username", "public_key_fingerprint", "rsa_key_size", "rsa_public_e", "rsa_public_n", "created_at"]

    def get_public_key_fingerprint(self, user: User) -> str:
        return KeyService.fingerprint(user)

    def get_rsa_key_size(self, user: User) -> int:
        return int(user.rsa_public_n, 16).bit_length()


def serialize_user_brief(user: User) -> dict:
    return {"id": str(user.id), "username": user.username}


def serialize_conversation_message(item, viewer: User) -> dict:
    """İkili üyesine dönen mesaj: düz metin + (eğitim amaçlı) şifreli hâli."""
    message = item.message
    return {
        "id": str(message.id),
        "sender": serialize_user_brief(message.sender),
        "is_mine": message.sender_id == viewer.id,
        "text": item.text,
        "decrypted": item.text is not None,
        "iv": message.iv,
        "ciphertext": message.ciphertext,
        "created_at": message.created_at.isoformat(),
    }


def serialize_feed_item(item: dict) -> dict:
    """Ağ izleme akışı: yalnızca şifreli veri. 'text' alanı bilerek yoktur."""
    message = item["message"]
    session = item["session"]
    return {
        "id": str(message.id),
        "session_id": str(session.id),
        "pair": [serialize_user_brief(session.user1), serialize_user_brief(session.user2)],
        "sender": serialize_user_brief(message.sender),
        "iv": message.iv,
        "ciphertext_hex": message.ciphertext,
        "ciphertext_base64": item["ciphertext_base64"],
        "decryption_attempt": {
            "succeeded": item["decryption_succeeded"],
            "detail": (
                "Bu ikilinin AES-128 anahtarı yalnızca iki üyenin RSA açık anahtarıyla "
                "şifrelenmiştir; sizin RSA gizli anahtarınızla açılamadı."
                if not item["decryption_succeeded"]
                else "Beklenmeyen durum: anahtar açıldı."
            ),
        },
        "created_at": message.created_at.isoformat(),
    }
