"""
messaging/models.py
===================

README2'deki üç tablo: users, pair_sessions, messages.

Hiçbir tabloda düz metin mesaj, düz metin parola veya düz metin AES anahtarı
sütunu YOKTUR:
    - users.password_hash      : PBKDF2-HMAC-SHA256 (sıfırdan SHA-256) + tuz
    - users.rsa_private_d      : AES-128-CBC + HMAC ile şifrelenmiş gizli üs (d)
    - pair_sessions.enc_aes_*  : İkili AES anahtarının RSA ile şifrelenmiş kopyaları
    - messages.ciphertext / iv : AES-128-CBC şifreli metin ve rastgele IV (hex)
"""

import uuid

from django.db import models
from django.db.models import F, Q


class User(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    username = models.CharField(max_length=50, unique=True)
    password_hash = models.TextField(help_text="Tuzlanmış parola özeti (pbkdf2_sha256$tekrar$tuz$özet)")
    rsa_public_e = models.TextField(help_text="RSA açık üs e (hex)")
    rsa_public_n = models.TextField(help_text="RSA modülü n (hex)")
    rsa_private_d = models.TextField(help_text="RSA gizli üs d - sunucu anahtarıyla şifreli (iv:şifreli:hmac)")
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        db_table = "users"
        ordering = ["username"]

    # Django REST Framework'ün IsAuthenticated izni bu özniteliği kontrol eder.
    is_authenticated = True
    is_anonymous = False

    def __str__(self) -> str:
        return self.username


class PairSession(models.Model):
    """
    Bir kullanıcı ikilisine (A-B, A-C, B-C) ait oturum.

    Aynı ikili için tek kayıt olması adına kullanıcılar kimliklerine göre
    sıralanarak saklanır (user1.id < user2.id) ve benzersizlik kısıtı konur.
    """

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    user1 = models.ForeignKey(User, on_delete=models.CASCADE, related_name="sessions_as_user1")
    user2 = models.ForeignKey(User, on_delete=models.CASCADE, related_name="sessions_as_user2")
    enc_aes_key_user1 = models.TextField(help_text="AES-128 oturum anahtarı, user1'in RSA açık anahtarıyla şifreli (hex)")
    enc_aes_key_user2 = models.TextField(help_text="AES-128 oturum anahtarı, user2'nin RSA açık anahtarıyla şifreli (hex)")

    class Meta:
        db_table = "pair_sessions"
        constraints = [
            models.UniqueConstraint(fields=["user1", "user2"], name="unique_pair_session"),
            models.CheckConstraint(condition=~Q(user1=F("user2")), name="pair_session_distinct_users"),
        ]

    def has_member(self, user: User) -> bool:
        return user.id in (self.user1_id, self.user2_id)

    def __str__(self) -> str:
        return f"{self.user1} - {self.user2}"


class Message(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    session = models.ForeignKey(PairSession, on_delete=models.CASCADE, related_name="messages")
    sender = models.ForeignKey(User, on_delete=models.CASCADE, related_name="sent_messages")
    ciphertext = models.TextField(help_text="AES-128-CBC şifreli mesaj (hex)")
    iv = models.CharField(max_length=64, help_text="Mesaja özel rastgele IV (hex)")
    created_at = models.DateTimeField(auto_now_add=True, db_index=True)

    class Meta:
        db_table = "messages"
        ordering = ["created_at"]

    def __str__(self) -> str:
        return f"Mesaj {self.id} ({self.sender})"
