"""
crypto_engine/demo.py
=====================

1. Aşama gösterimi: A, B ve C kullanıcıları arasında hibrit şifreleme senaryosu.

Çalıştırma (backend klasöründen):
    python -m crypto_engine.demo

Senaryo:
    1. A, B, C için RSA-2048 anahtar çiftleri üretilir.
    2. A-B, A-C, B-C ikilileri için birbirinden bağımsız AES-128 oturum
       anahtarları üretilir ve yalnızca ilgili iki kullanıcının açık
       anahtarlarıyla sarmalanır.
    3. A, B'ye mesaj gönderir; B mesajı çözer.
    4. C, A-B mesajını çözmeye çalışır ve başaramaz; yalnızca şifreli
       (Hex/Base64) hâlini görür.
"""

from __future__ import annotations

import time

from .aes import SBOX
from .exceptions import DecryptionError
from .hybrid import HybridCryptoService
from .rsa import RSA


def _line(title: str) -> None:
    print()
    print("=" * 72)
    print(title)
    print("=" * 72)


def main(key_size: int = 2048) -> None:
    service = HybridCryptoService(RSA(key_size=key_size))
    users = ("A", "B", "C")

    _line("AES S-Box (matematiksel olarak üretildi) - ilk satır")
    print(" ".join(f"{value:02x}" for value in SBOX[:16]))

    # ------------------------------------------------------------------
    _line(f"1) Kullanıcılar için RSA-{key_size} anahtar çiftleri üretiliyor")
    key_pairs = {}
    for user in users:
        started = time.perf_counter()
        key_pairs[user] = service.generate_user_key_pair()
        elapsed = time.perf_counter() - started
        n_hex = format(key_pairs[user].public_key.n, "x")
        print(f"  {user}: n = {n_hex[:32]}...  ({elapsed:.2f} sn)")

    # ------------------------------------------------------------------
    _line("2) Her ikili için bağımsız AES-128 oturum anahtarı ve RSA ile sarmalama")
    pairs = (("A", "B"), ("A", "C"), ("B", "C"))
    # wrapped_keys[(ikili, kullanıcı)] = o kullanıcının açık anahtarıyla şifrelenmiş oturum anahtarı
    wrapped_keys: dict[tuple[tuple[str, str], str], bytes] = {}
    for pair in pairs:
        session_key = service.generate_session_key()
        for member in pair:
            wrapped_keys[(pair, member)] = service.wrap_session_key(
                session_key, key_pairs[member].public_key
            )
        # Düz oturum anahtarı bellekte tutulmaz; yalnızca sarmalanmış kopyalar kalır.
        print(f"  {pair[0]}-{pair[1]}: sarmalanmış kopyalar -> {', '.join(pair)}  (C'ye kopya: "
              f"{'VAR' if 'C' in pair else 'YOK'})")
        del session_key

    # ------------------------------------------------------------------
    _line("3) A, B'ye mesaj gönderiyor")
    plaintext = "Merhaba B! Yarın saat 14:00'te kütüphanede buluşalım. Şifre: ğüşiöç"
    ab = ("A", "B")
    key_for_a = service.unwrap_session_key(wrapped_keys[(ab, "A")], key_pairs["A"].private_key)
    encrypted = service.encrypt_message(plaintext, key_for_a)
    print(f"  Düz metin (yalnızca A'nın ekranında): {plaintext}")
    print(f"  IV (hex)         : {encrypted.iv_hex}")
    print(f"  Şifreli (hex)    : {encrypted.ciphertext_hex}")
    print(f"  Şifreli (base64) : {encrypted.ciphertext_base64}")

    same_again = service.encrypt_message(plaintext, key_for_a)
    print(f"  Aynı mesaj tekrar şifrelendi, farklı mı? "
          f"{'EVET' if same_again.ciphertext != encrypted.ciphertext else 'HAYIR'} (rastgele IV)")

    # ------------------------------------------------------------------
    _line("4) B mesajı kendi gizli RSA anahtarıyla çözüyor")
    key_for_b = service.unwrap_session_key(wrapped_keys[(ab, "B")], key_pairs["B"].private_key)
    print(f"  B'nin gördüğü: {service.decrypt_message(encrypted, key_for_b)}")

    # ------------------------------------------------------------------
    _line("5) C, A-B mesajını çözmeye çalışıyor")
    print(f"  C için A-B anahtarının sarmalanmış kopyası var mı? "
          f"{'EVET' if (ab, 'C') in wrapped_keys else 'HAYIR'}")

    # Deneme 1: A'ya ait sarmalanmış anahtarı C'nin gizli anahtarıyla açmak
    try:
        service.unwrap_session_key(wrapped_keys[(ab, "A")], key_pairs["C"].private_key)
        print("  Deneme 1: BEKLENMEYEN SONUÇ - anahtar açıldı!")
    except DecryptionError:
        print("  Deneme 1 (A'nın kopyasını C'nin gizli anahtarıyla açma): BAŞARISIZ")

    # Deneme 2: C'nin elindeki A-C anahtarıyla A-B mesajını çözmek
    key_ac_for_c = service.unwrap_session_key(wrapped_keys[(("A", "C"), "C")], key_pairs["C"].private_key)
    try:
        result = service.decrypt_message(encrypted, key_ac_for_c)
        outcome = "BAŞARISIZ (anlamsız çıktı)" if result != plaintext else "BEKLENMEYEN SONUÇ!"
    except DecryptionError:
        outcome = "BAŞARISIZ"
    print(f"  Deneme 2 (A-C anahtarıyla A-B mesajını çözme): {outcome}")

    print(f"  C'nin ekranında görünen: {encrypted.ciphertext_hex}")


if __name__ == "__main__":
    main()
