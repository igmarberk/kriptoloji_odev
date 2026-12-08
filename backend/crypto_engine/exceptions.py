"""
crypto_engine/exceptions.py
===========================

Kriptografik katmana özel hata sınıfları.

Neden ayrı hata sınıfları?
    Üst katmanlar (ileride Django servisleri) "şifre çözülemedi" durumunu
    diğer programlama hatalarından ayırt edebilmelidir. Örneğin C kullanıcısı
    A-B sohbetini açmaya çalıştığında DecryptionError yakalanır ve arayüze
    mesajın yalnızca şifreli hâli gönderilir.
"""


class CryptoError(Exception):
    """Paketteki tüm kriptografik hataların ortak atası."""


class InvalidKeyError(CryptoError, ValueError):
    """Anahtar boyutu veya biçimi geçersiz olduğunda fırlatılır."""


class DecryptionError(CryptoError, ValueError):
    """
    Şifre çözme başarısız olduğunda fırlatılır.

    Güvenlik notu: Hata mesajı bilerek genel tutulur. "Dolgu hatalı",
    "anahtar yanlış" gibi ayrıntılı mesajlar saldırgana bilgi sızdırabilir
    (Padding Oracle saldırısı). Bu yüzden tüm çözme hataları tek bir
    genel mesajla bildirilir.
    """

    def __init__(self, message: str = "Şifre çözme başarısız: anahtar veya veri geçersiz."):
        super().__init__(message)
