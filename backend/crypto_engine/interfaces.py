"""
crypto_engine/interfaces.py
===========================

Kriptografik bileşenlerin soyut arayüzleri.

SOLID ilkeleriyle ilişkisi:
    - Tek Sorumluluk (S): Her arayüz yalnızca tek bir işi tanımlar
      (blok şifreleme, dolgu, asimetrik şifreleme).
    - Açık/Kapalı (O): Yeni bir blok şifre (ör. AES-256) eklemek için mevcut
      CBC kodunu değiştirmek gerekmez; yeni sınıf BlockCipher'dan türetilir.
    - Liskov (L): BlockCipher'dan türeyen her sınıf CBCMode içinde sorunsuz
      kullanılabilir.
    - Arayüz Ayrımı (I): Arayüzler küçük tutulmuştur; bir sınıf ihtiyacı
      olmayan metotları uygulamak zorunda kalmaz.
    - Bağımlılıkların Tersine Çevrilmesi (D): CBCMode somut AES128 sınıfına
      değil, BlockCipher soyutlamasına bağımlıdır.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any


class BlockCipher(ABC):
    """Sabit uzunluktaki tek bir bloğu şifreleyen/çözen algoritmaların arayüzü."""

    #: Blok uzunluğu (bayt cinsinden). AES için her zaman 16 bayttır (128 bit).
    block_size: int = 16

    @abstractmethod
    def encrypt_block(self, block: bytes) -> bytes:
        """Tam olarak block_size uzunluğundaki bir bloğu şifreler."""

    @abstractmethod
    def decrypt_block(self, block: bytes) -> bytes:
        """Tam olarak block_size uzunluğundaki bir şifreli bloğu çözer."""


class PaddingScheme(ABC):
    """Veriyi blok uzunluğunun katına tamamlayan dolgu şemalarının arayüzü."""

    @abstractmethod
    def pad(self, data: bytes) -> bytes:
        """Veriye dolgu ekler."""

    @abstractmethod
    def unpad(self, data: bytes) -> bytes:
        """Dolguyu doğrulayıp kaldırır; geçersizse hata fırlatır."""


class AsymmetricCipher(ABC):
    """Açık/gizli anahtar çifti kullanan algoritmaların (ör. RSA) arayüzü."""

    @abstractmethod
    def generate_key_pair(self) -> Any:
        """Yeni bir açık/gizli anahtar çifti üretir."""

    @abstractmethod
    def encrypt(self, plaintext: bytes, public_key: Any) -> bytes:
        """Açık anahtarla şifreler."""

    @abstractmethod
    def decrypt(self, ciphertext: bytes, private_key: Any) -> bytes:
        """Gizli anahtarla çözer."""
