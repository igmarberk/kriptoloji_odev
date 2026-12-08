"""
crypto_engine/key_vault.py
==========================

Kullanıcıların RSA gizli üssü (d) için "anahtar kasası".

Sorun:
    README2'ye göre Users tablosunda `rsa_private_d` sütunu bulunur. d düz metin
    olarak saklanırsa veritabanını görüntüleyen herkes (ör. PostgreSQL yönetim
    paneli) A-B oturum anahtarını açıp tüm mesajları çözebilir.

Çözüm (sunucu tarafı "durağan veri şifrelemesi" / encryption at rest):
    - Sunucunun ortam değişkeninde tutulan bir ana sırdan (master secret)
      HMAC-SHA256 ile iki ayrı anahtar türetilir:
          şifreleme anahtarı (AES-128, 16 bayt)
          bütünlük anahtarı  (HMAC-SHA256, 32 bayt)
      Aynı anahtarı iki farklı amaçla kullanmamak iyi bir kriptografik
      uygulamadır (anahtar ayrımı / key separation).
    - d, AES-128-CBC + rastgele IV ile şifrelenir.
    - Ardından IV || şifreli metin üzerine HMAC etiketi hesaplanır
      ("önce şifrele, sonra MAC'le" / Encrypt-then-MAC). Böylece veritabanındaki
      değer değiştirilirse çözmeden önce fark edilir.
    - Sütuna yazılan biçim:  <iv_hex>:<şifreli_hex>:<hmac_hex>

Ana sır veritabanında değil, sunucu ortamında (ör. .env / Render ortam
değişkeni) durduğu için yalnızca veritabanına erişen biri d'yi elde edemez.
"""

from __future__ import annotations

from .aes import AES128CBC
from .exceptions import DecryptionError, InvalidKeyError
from .sha256 import HMACSHA256, constant_time_equals


class PrivateKeyVault:
    ENCRYPTION_CONTEXT = b"cryptobook/rsa-private-key/aes-128/v1"
    MAC_CONTEXT = b"cryptobook/rsa-private-key/hmac-sha256/v1"

    def __init__(self, master_secret: str | bytes):
        if isinstance(master_secret, str):
            master_secret = master_secret.encode("utf-8")
        if len(master_secret) < 16:
            raise InvalidKeyError("Anahtar kasası ana sırrı en az 16 karakter olmalıdır.")

        # Anahtar türetme: HMAC(ana_sır, bağlam). Farklı bağlam -> bağımsız anahtar.
        self._encryption_key = HMACSHA256.compute(master_secret, self.ENCRYPTION_CONTEXT)[:16]
        self._mac_key = HMACSHA256.compute(master_secret, self.MAC_CONTEXT)

    def encrypt_int(self, value: int) -> str:
        """Büyük bir tam sayıyı (ör. RSA d) şifreleyip saklanabilir metne çevirir."""
        if value < 0:
            raise ValueError("Yalnızca negatif olmayan tam sayılar şifrelenebilir.")
        data = value.to_bytes(max(1, (value.bit_length() + 7) // 8), "big")
        iv, ciphertext = AES128CBC(self._encryption_key).encrypt(data)
        tag = HMACSHA256.compute(self._mac_key, iv + ciphertext)
        return f"{iv.hex()}:{ciphertext.hex()}:{tag.hex()}"

    def decrypt_int(self, token: str) -> int:
        """encrypt_int çıktısını doğrular ve tam sayıyı geri elde eder."""
        try:
            iv_hex, ciphertext_hex, tag_hex = token.split(":")
            iv = bytes.fromhex(iv_hex)
            ciphertext = bytes.fromhex(ciphertext_hex)
            tag = bytes.fromhex(tag_hex)
        except (ValueError, AttributeError) as exc:
            raise DecryptionError() from exc

        # Önce bütünlük: Etiket tutmuyorsa veri değiştirilmiştir, çözmeye bile girilmez.
        expected_tag = HMACSHA256.compute(self._mac_key, iv + ciphertext)
        if not constant_time_equals(tag, expected_tag):
            raise DecryptionError()

        data = AES128CBC(self._encryption_key).decrypt(iv, ciphertext)
        return int.from_bytes(data, "big")
