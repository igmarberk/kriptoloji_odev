"""
crypto_engine/password_hasher.py
================================

Parolaların "SHA-256 + Tuz (Salt)" ile özetlenmesi (README2, Users tablosu).

Parola veritabanına HİÇBİR ZAMAN düz metin olarak yazılmaz. Bunun yerine:
    1. 16 baytlık rastgele bir tuz üretilir (her kullanıcı için farklı).
    2. PBKDF2-HMAC-SHA256 (sıfırdan yazılmış SHA-256 üzerinde) ile parola ve
       tuzdan 32 baytlık özet türetilir; işlem `iterations` kez tekrarlanır.
    3. Veritabanına şu biçimde tek bir metin yazılır:
           pbkdf2_sha256$<tekrar>$<tuz_hex>$<özet_hex>

Girişte (Login) aynı tuz ve tekrar sayısıyla özet yeniden hesaplanır ve kayıtlı
özetle SABİT ZAMANDA karşılaştırılır.

Not: Sıfırdan yazılmış SHA-256 saf Python olduğu için yavaştır; bu yüzden
varsayılan tekrar sayısı hazır kütüphanelerin önerdiği değerlerden düşüktür.
Bu durum raporda bir kısıt olarak belirtilmelidir.
"""

from __future__ import annotations

import secrets

from .sha256 import constant_time_equals, pbkdf2_hmac_sha256


class PasswordHasher:
    ALGORITHM = "pbkdf2_sha256"
    DEFAULT_ITERATIONS = 2000
    SALT_SIZE = 16       # bayt
    HASH_SIZE = 32       # bayt

    def __init__(self, iterations: int = DEFAULT_ITERATIONS):
        if iterations < 1:
            raise ValueError("Tekrar sayısı en az 1 olmalıdır.")
        self.iterations = iterations

    def hash(self, password: str) -> str:
        """Parolayı tuzlayıp özetler; veritabanına yazılacak metni döndürür."""
        salt = secrets.token_bytes(self.SALT_SIZE)
        derived = pbkdf2_hmac_sha256(password.encode("utf-8"), salt, self.iterations, self.HASH_SIZE)
        return f"{self.ALGORITHM}${self.iterations}${salt.hex()}${derived.hex()}"

    def verify(self, password: str, encoded: str) -> bool:
        """Girilen parolanın kayıtlı özetle eşleşip eşleşmediğini kontrol eder."""
        try:
            algorithm, iterations_text, salt_hex, hash_hex = encoded.split("$")
            if algorithm != self.ALGORITHM:
                return False
            iterations = int(iterations_text)
            salt = bytes.fromhex(salt_hex)
            expected = bytes.fromhex(hash_hex)
        except (ValueError, AttributeError):
            return False

        # Kayıtta yazılı tekrar sayısı kullanılır; böylece ayar değişse bile
        # eski kullanıcılar giriş yapabilir.
        derived = pbkdf2_hmac_sha256(password.encode("utf-8"), salt, iterations, len(expected))
        return constant_time_equals(derived, expected)
