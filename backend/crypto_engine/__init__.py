"""
crypto_engine paketi
====================

Bu paket, güvenli mesajlaşma uygulamasının tüm kriptografik işlemlerini
uygulamanın diğer katmanlarından (Django modelleri, REST API, Angular arayüzü)
tamamen izole edilmiş şekilde barındırır.

Kural: Bu paketin içinde HİÇBİR hazır şifreleme kütüphanesi (cryptography,
PyCryptodome, rsa vb.) kullanılmaz. Yalnızca Python standart kütüphanesi
(secrets, base64, dataclasses, abc) kullanılır ve tüm algoritmalar matematiksel
olarak sıfırdan yazılmıştır.

Modüller:
    interfaces.py -> Soyut sınıflar (SOLID: Bağımlılıkların Tersine Çevrilmesi)
    exceptions.py -> Pakete özel hata sınıfları
    rsa.py        -> RSA (Miller-Rabin, Genişletilmiş Öklid, PKCS#1 v1.5 dolgu)
    aes.py        -> AES-128 (S-Box, SubBytes, ShiftRows, MixColumns,
                     AddRoundKey, Key Expansion), PKCS#7 dolgu ve CBC modu
    hybrid.py     -> RSA + AES-128 hibrit yapısını birleştiren servis
    sha256.py     -> SHA-256, HMAC-SHA256, PBKDF2-HMAC-SHA256 (hashlib/hmac kullanılmadan)
    password_hasher.py -> Parola özeti (SHA-256 + tuz)
    key_vault.py  -> RSA gizli üssünün (d) veritabanında şifreli saklanması
"""

from .aes import AES128, AES128CBC, CBCMode, PKCS7Padding
from .exceptions import CryptoError, DecryptionError, InvalidKeyError
from .hybrid import EncryptedMessage, HybridCryptoService
from .key_vault import PrivateKeyVault
from .password_hasher import PasswordHasher
from .rsa import RSA, RSAKeyPair, RSAPrivateKey, RSAPublicKey
from .sha256 import SHA256, HMACSHA256, pbkdf2_hmac_sha256

__all__ = [
    "SHA256",
    "HMACSHA256",
    "pbkdf2_hmac_sha256",
    "PasswordHasher",
    "PrivateKeyVault",
    "AES128",
    "AES128CBC",
    "CBCMode",
    "PKCS7Padding",
    "RSA",
    "RSAKeyPair",
    "RSAPublicKey",
    "RSAPrivateKey",
    "HybridCryptoService",
    "EncryptedMessage",
    "CryptoError",
    "DecryptionError",
    "InvalidKeyError",
]
