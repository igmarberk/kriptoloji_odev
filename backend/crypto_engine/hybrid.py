"""
crypto_engine/hybrid.py
=======================

RSA + AES-128 hibrit şifreleme servisi.

Neden hibrit yapı?
    - RSA (asimetrik) anahtar dağıtımını çözer: Ortak bir sır önceden
      paylaşılmadan, yalnızca alıcının açık anahtarıyla şifreleme yapılabilir.
      Ancak yavaştır ve tek seferde en fazla (k - 11) bayt şifreleyebilir.
    - AES (simetrik) çok hızlıdır ve sınırsız uzunlukta veriyi şifreler; ancak
      iki tarafın aynı gizli anahtara sahip olması gerekir.
    Hibrit yapıda her iki algoritmanın güçlü yanı birleştirilir:

        1. Her kullanıcı ikilisi (A-B, A-C, B-C) için rastgele 16 baytlık bir
           AES-128 oturum anahtarı üretilir.
        2. Bu oturum anahtarı, YALNIZCA o ikilideki iki kullanıcının RSA açık
           anahtarlarıyla ayrı ayrı şifrelenir ("anahtar sarmalama" / key wrapping).
           A-B anahtarı -> A'nın açık anahtarıyla bir kopya, B'nin açık
           anahtarıyla bir kopya. C için hiçbir kopya yoktur.
        3. Mesajlar bu oturum anahtarıyla AES-128-CBC (her mesajda rastgele IV)
           kullanılarak şifrelenir.
        4. Alıcı, kendi gizli RSA anahtarıyla oturum anahtarını açar ve mesajı çözer.

    C kullanıcısının A-B oturum anahtarına erişmesinin tek yolu A'nın veya B'nin
    gizli RSA anahtarına sahip olmaktır. Bu nedenle C, A-B mesajlarını yalnızca
    şifreli (Hex/Base64) hâliyle görebilir.

Bu modül Django'dan, veritabanından ve HTTP'den tamamen bağımsızdır; üst
katmanlar yalnızca bu servisin metotlarını çağırır.
"""

from __future__ import annotations

import base64
import binascii
from dataclasses import dataclass

from .aes import AES128CBC
from .exceptions import DecryptionError, InvalidKeyError
from .rsa import RSA, RSAPrivateKey, RSAPublicKey


@dataclass(frozen=True)
class EncryptedMessage:
    """
    Veritabanında saklanacak şifreli mesaj: yalnızca IV ve şifreli metin.

    Düz metin bu yapıda HİÇBİR ZAMAN bulunmaz.
    """

    iv: bytes
    ciphertext: bytes

    @property
    def iv_hex(self) -> str:
        return self.iv.hex()

    @property
    def ciphertext_hex(self) -> str:
        return self.ciphertext.hex()

    @property
    def ciphertext_base64(self) -> str:
        return base64.b64encode(self.ciphertext).decode("ascii")

    def to_dict(self) -> dict[str, str]:
        """JSON / veritabanı için metin gösterimi (Hex)."""
        return {"iv": self.iv_hex, "ciphertext": self.ciphertext_hex}

    @classmethod
    def from_dict(cls, data: dict[str, str]) -> "EncryptedMessage":
        try:
            return cls(iv=bytes.fromhex(data["iv"]), ciphertext=bytes.fromhex(data["ciphertext"]))
        except (KeyError, ValueError, binascii.Error) as exc:
            raise DecryptionError("Şifreli mesaj biçimi geçersiz.") from exc


class HybridCryptoService:
    """RSA ile anahtar sarmalama + AES-128-CBC ile mesaj şifreleme servisi."""

    SESSION_KEY_SIZE = AES128CBC.KEY_SIZE  # 16 bayt = 128 bit

    def __init__(self, rsa: RSA | None = None):
        # Bağımlılık enjeksiyonu: Testlerde daha küçük anahtar boyutlu RSA verilebilir.
        self._rsa = rsa or RSA()

    # ------------------------------------------------------------------
    # Anahtar yönetimi
    # ------------------------------------------------------------------
    def generate_user_key_pair(self):
        """Bir kullanıcı (A, B veya C) için RSA anahtar çifti üretir."""
        return self._rsa.generate_key_pair()

    def generate_session_key(self) -> bytes:
        """Bir kullanıcı ikilisi için yeni, rastgele AES-128 oturum anahtarı üretir."""
        return AES128CBC.generate_key()

    def wrap_session_key(self, session_key: bytes, public_key: RSAPublicKey) -> bytes:
        """Oturum anahtarını bir kullanıcının RSA AÇIK anahtarıyla şifreler."""
        if len(session_key) != self.SESSION_KEY_SIZE:
            raise InvalidKeyError("Oturum anahtarı 16 bayt (AES-128) olmalıdır.")
        return self._rsa.encrypt(session_key, public_key)

    def unwrap_session_key(self, wrapped_key: bytes, private_key: RSAPrivateKey) -> bytes:
        """
        Sarmalanmış oturum anahtarını kullanıcının RSA GİZLİ anahtarıyla açar.

        Yanlış kullanıcının gizli anahtarı kullanılırsa RSA dolgusu bozuk çıkar
        ve DecryptionError fırlatılır. Ek güvence olarak çözülen anahtarın
        uzunluğu da kontrol edilir.
        """
        session_key = self._rsa.decrypt(wrapped_key, private_key)
        if len(session_key) != self.SESSION_KEY_SIZE:
            raise DecryptionError()
        return session_key

    # ------------------------------------------------------------------
    # Mesaj şifreleme
    # ------------------------------------------------------------------
    def encrypt_message(self, plaintext: str, session_key: bytes) -> EncryptedMessage:
        """
        UTF-8 metni AES-128-CBC ile şifreler. Her çağrıda yeni rastgele IV kullanılır.
        Türkçe karakterler (ç, ğ, ı, ö, ş, ü) UTF-8 ile baytlara çevrildiği için
        sorunsuz şifrelenir.
        """
        iv, ciphertext = AES128CBC(session_key).encrypt(plaintext.encode("utf-8"))
        return EncryptedMessage(iv=iv, ciphertext=ciphertext)

    def decrypt_message(self, message: EncryptedMessage, session_key: bytes) -> str:
        """
        Şifreli mesajı çözer. Yanlış oturum anahtarıyla çözme denemesi büyük
        olasılıkla dolgu veya UTF-8 kontrolünde başarısız olur ve
        DecryptionError fırlatılır.
        """
        plaintext_bytes = AES128CBC(session_key).decrypt(message.iv, message.ciphertext)
        try:
            return plaintext_bytes.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise DecryptionError() from exc
