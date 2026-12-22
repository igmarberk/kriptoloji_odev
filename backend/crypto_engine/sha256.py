"""
crypto_engine/sha256.py
=======================

SHA-256 özet fonksiyonu (FIPS 180-4), HMAC-SHA256 (RFC 2104) ve
PBKDF2-HMAC-SHA256 (RFC 8018) algoritmalarının hazır kütüphane (hashlib, hmac)
kullanılmadan sıfırdan gerçeklenmesi.

Özet (hash) fonksiyonu nedir?
    Her uzunluktaki veriyi sabit uzunlukta (SHA-256 için 32 bayt) bir "parmak
    izine" dönüştüren TEK YÖNLÜ fonksiyondur:
        - Aynı girdi her zaman aynı özeti verir.
        - Özetten girdiyi geri elde etmek pratikte imkânsızdır.
        - Girdideki tek bir bit değişikliği özetin yaklaşık yarısını değiştirir
          (çığ etkisi / avalanche effect).

Projede kullanım yerleri:
    - Parola özeti (PBKDF2-HMAC-SHA256 + tuz)           -> password_hasher.py
    - Giriş belirteci (token) imzası (HMAC-SHA256)        -> messaging/tokens.py
    - Gizli anahtar kasası bütünlük etiketi (HMAC)        -> key_vault.py
    - RSA açık anahtar parmak izi (SHA-256)               -> arayüzde gösterim
"""

from __future__ import annotations

import math

MASK32 = 0xFFFFFFFF  # 32 bitlik kelimelerde taşmayı kesmek için maske


# =============================================================================
# 1) SABİTLERİN MATEMATİKSEL ÜRETİMİ
# =============================================================================
def _first_primes(count: int) -> list[int]:
    """İlk `count` adet asal sayıyı deneme bölmesiyle üretir (2, 3, 5, 7, ...)."""
    primes: list[int] = []
    candidate = 2
    while len(primes) < count:
        if all(candidate % p for p in primes if p * p <= candidate):
            primes.append(candidate)
        candidate += 1
    return primes


def _integer_cube_root(x: int) -> int:
    """
    r³ ≤ x koşulunu sağlayan en büyük r tam sayısını Newton yöntemiyle bulur.

    Kayan noktalı (float) sayılar 96 bitlik değerlerde hassasiyet kaybettiği
    için tamamen tam sayı aritmetiği kullanılır.
    """
    if x == 0:
        return 0
    r = 1 << ((x.bit_length() + 2) // 3)      # Gerçek kökten büyük bir başlangıç
    while True:
        s = (2 * r + x // (r * r)) // 3      # Newton adımı: r - (r³ - x) / (3r²)
        if s >= r:
            break
        r = s
    while r ** 3 > x:                         # Güvenlik düzeltmeleri
        r -= 1
    while (r + 1) ** 3 <= x:
        r += 1
    return r


def _build_constants() -> tuple[tuple[int, ...], tuple[int, ...]]:
    """
    SHA-256 sabitlerini standarttaki tanımlarından hesaplar.

    - Başlangıç değerleri H0..H7: İlk 8 asalın KAREKÖKLERİNİN kesirli
      kısımlarının ilk 32 biti.
            frac(√p) * 2³² = √(p * 2⁶⁴) mod 2³²
    - Tur sabitleri K0..K63: İlk 64 asalın KÜPKÖKLERİNİN kesirli kısımlarının
      ilk 32 biti.
            frac(∛p) * 2³² = ∛(p * 2⁹⁶) mod 2³²

    Bu sabitler "kolum boş" (nothing-up-my-sleeve) sayılardır: Herkesin
    hesaplayabileceği doğal sayılardan türetildikleri için tasarımcının gizli
    bir arka kapı koymadığı gösterilmiş olur.

    Doğrulama: H0 = 0x6a09e667, K0 = 0x428a2f98 (testlerde kontrol edilir).
    """
    primes = _first_primes(64)
    initial_hash = tuple(math.isqrt(p << 64) & MASK32 for p in primes[:8])
    round_constants = tuple(_integer_cube_root(p << 96) & MASK32 for p in primes)
    return initial_hash, round_constants


INITIAL_HASH, ROUND_CONSTANTS = _build_constants()


def _rotr(x: int, n: int) -> int:
    """32 bitlik x değerini n bit SAĞA dairesel döndürür (ROTR)."""
    return ((x >> n) | (x << (32 - n))) & MASK32


# =============================================================================
# 2) SHA-256
# =============================================================================
class SHA256:
    """
    SHA-256 özet fonksiyonu.

    Genel akış (Merkle-Damgård yapısı):
        1. Mesaj dolgulanır: sonuna 1 biti, ardından sıfırlar ve en sona
           mesajın bit uzunluğu (64 bit) eklenir; toplam uzunluk 512'nin katı olur.
        2. Mesaj 512 bitlik (64 baytlık) bloklara bölünür.
        3. 256 bitlik ara durum (H0..H7), her blokla "sıkıştırma fonksiyonu"ndan
           geçirilerek güncellenir.
        4. Son durum, 32 baytlık özettir.

    Kullanım: SHA256(b"abc").hexdigest()  veya  h = SHA256(); h.update(...); h.digest()
    """

    block_size = 64    # bayt (512 bit)
    digest_size = 32   # bayt (256 bit)

    def __init__(self, data: bytes = b""):
        self._state = list(INITIAL_HASH)
        self._buffer = b""        # Henüz 64 bayta ulaşmamış veri
        self._length = 0          # Şimdiye kadar işlenen toplam bayt sayısı
        if data:
            self.update(data)

    def update(self, data: bytes) -> "SHA256":
        """Veriyi özete ekler. Birden çok kez çağrılabilir (akış hâlinde özetleme)."""
        data = bytes(data)
        self._length += len(data)
        buffer = self._buffer + data
        full_blocks_end = len(buffer) - (len(buffer) % self.block_size)
        for offset in range(0, full_blocks_end, self.block_size):
            self._state = self._compress(self._state, buffer[offset: offset + self.block_size])
        self._buffer = buffer[full_blocks_end:]
        return self

    def copy(self) -> "SHA256":
        """Mevcut ara durumun bağımsız bir kopyasını döndürür (HMAC hızlandırması için)."""
        clone = SHA256.__new__(SHA256)
        clone._state = list(self._state)
        clone._buffer = self._buffer
        clone._length = self._length
        return clone

    def digest(self) -> bytes:
        """
        Dolgu ekleyip son özeti döndürür. Nesnenin kendisi değişmez; ardından
        update() çağrılmaya devam edilebilir.

        Dolgu: 0x80 (yani tek bir 1 biti + 7 sıfır) + k adet 0x00 + 8 baytlık uzunluk.
        k, (uzunluk + 1 + k) ≡ 56 (mod 64) olacak şekilde seçilir.
        """
        bit_length = self._length * 8
        zero_count = (55 - self._length) % self.block_size
        padding = b"\x80" + b"\x00" * zero_count + bit_length.to_bytes(8, "big")

        state = list(self._state)
        tail = self._buffer + padding        # Uzunluğu 64 veya 128 bayt olur
        for offset in range(0, len(tail), self.block_size):
            state = self._compress(state, tail[offset: offset + self.block_size])
        return b"".join(word.to_bytes(4, "big") for word in state)

    def hexdigest(self) -> str:
        return self.digest().hex()

    @staticmethod
    def _compress(state: list[int], block: bytes) -> list[int]:
        """
        Sıkıştırma fonksiyonu: 256 bitlik durumu bir 512 bitlik blokla karıştırır.

        Adım 1 - Mesaj çizelgesi (message schedule) W[0..63]:
            W[0..15]  : Bloğun 16 adet 32 bitlik kelimesi
            W[16..63] : W[t] = σ1(W[t-2]) + W[t-7] + σ0(W[t-15]) + W[t-16]
                σ0(x) = ROTR⁷(x) ⊕ ROTR¹⁸(x) ⊕ SHR³(x)
                σ1(x) = ROTR¹⁷(x) ⊕ ROTR¹⁹(x) ⊕ SHR¹⁰(x)

        Adım 2 - 64 tur. Her turda a..h çalışma değişkenleri güncellenir:
            Σ1  = ROTR⁶(e) ⊕ ROTR¹¹(e) ⊕ ROTR²⁵(e)
            Ch  = (e ∧ f) ⊕ (¬e ∧ g)        -> "e ise f, değilse g" seçimi
            T1  = h + Σ1 + Ch + K[t] + W[t]
            Σ0  = ROTR²(a) ⊕ ROTR¹³(a) ⊕ ROTR²²(a)
            Maj = (a ∧ b) ⊕ (a ∧ c) ⊕ (b ∧ c) -> üç bitten çoğunluk
            T2  = Σ0 + Maj
            (h, g, f, e, d, c, b, a) = (g, f, e, d + T1, c, b, a, T1 + T2)

        Adım 3 - Sonuç önceki duruma eklenir (mod 2³²).
        Tüm toplamalar mod 2³² yapılır (MASK32 ile).
        """
        w = [int.from_bytes(block[i: i + 4], "big") for i in range(0, 64, 4)]
        for t in range(16, 64):
            x, y = w[t - 15], w[t - 2]
            sigma0 = _rotr(x, 7) ^ _rotr(x, 18) ^ (x >> 3)
            sigma1 = _rotr(y, 17) ^ _rotr(y, 19) ^ (y >> 10)
            w.append((w[t - 16] + sigma0 + w[t - 7] + sigma1) & MASK32)

        a, b, c, d, e, f, g, h = state
        for t in range(64):
            big_sigma1 = _rotr(e, 6) ^ _rotr(e, 11) ^ _rotr(e, 25)
            choose = (e & f) ^ (~e & g)
            temp1 = (h + big_sigma1 + choose + ROUND_CONSTANTS[t] + w[t]) & MASK32
            big_sigma0 = _rotr(a, 2) ^ _rotr(a, 13) ^ _rotr(a, 22)
            majority = (a & b) ^ (a & c) ^ (b & c)
            temp2 = (big_sigma0 + majority) & MASK32

            h, g, f = g, f, e
            e = (d + temp1) & MASK32
            d, c, b = c, b, a
            a = (temp1 + temp2) & MASK32

        return [(old + new) & MASK32 for old, new in zip(state, (a, b, c, d, e, f, g, h))]


# =============================================================================
# 3) HMAC-SHA256
# =============================================================================
class HMACSHA256:
    """
    HMAC (Hash-based Message Authentication Code), RFC 2104.

        HMAC(K, m) = H( (K' ⊕ opad) || H( (K' ⊕ ipad) || m ) )

        K'   : Anahtar 64 bayttan uzunsa önce özetlenir, sonra 64 bayta sıfırla tamamlanır.
        ipad : 0x36 baytının 64 kez tekrarı
        opad : 0x5C baytının 64 kez tekrarı

    Amaç: Mesajın gizli anahtarı bilen biri tarafından üretildiğini ve yolda
    DEĞİŞTİRİLMEDİĞİNİ doğrulamak (bütünlük + kimlik doğrulama).
    Neden yalnızca H(K || m) değil? Merkle-Damgård yapısındaki "uzunluk
    uzatma" (length extension) saldırısı yüzünden; iç içe iki özet bunu önler.
    """

    block_size = SHA256.block_size
    digest_size = SHA256.digest_size

    def __init__(self, key: bytes, message: bytes = b""):
        key = bytes(key)
        if len(key) > self.block_size:
            key = SHA256(key).digest()
        key = key.ljust(self.block_size, b"\x00")

        # İç ve dış özetlerin anahtar kısmı bir kez işlenip saklanır; böylece
        # PBKDF2 gibi binlerce kez HMAC hesaplanan yerlerde iş yükü yarıya iner.
        self._inner = SHA256(bytes(b ^ 0x36 for b in key))
        self._outer = SHA256(bytes(b ^ 0x5C for b in key))
        if message:
            self._inner.update(message)

    def update(self, message: bytes) -> "HMACSHA256":
        self._inner.update(message)
        return self

    def copy(self) -> "HMACSHA256":
        clone = HMACSHA256.__new__(HMACSHA256)
        clone._inner = self._inner.copy()
        clone._outer = self._outer.copy()
        return clone

    def digest(self) -> bytes:
        outer = self._outer.copy()
        outer.update(self._inner.digest())
        return outer.digest()

    def hexdigest(self) -> str:
        return self.digest().hex()

    @classmethod
    def compute(cls, key: bytes, message: bytes) -> bytes:
        """Tek satırda HMAC hesaplamak için yardımcı."""
        return cls(key, message).digest()


# =============================================================================
# 4) PBKDF2-HMAC-SHA256 VE SABİT ZAMANLI KARŞILAŞTIRMA
# =============================================================================
def pbkdf2_hmac_sha256(password: bytes, salt: bytes, iterations: int, length: int = 32) -> bytes:
    """
    PBKDF2 (RFC 8018, Bölüm 5.2) ile paroladen anahtar/özet türetir.

        U1 = HMAC(P, S || INT(i))
        U2 = HMAC(P, U1)
        ...
        Uc = HMAC(P, U(c-1))
        T_i = U1 ⊕ U2 ⊕ ... ⊕ Uc

    - Tuz (salt): Aynı parolaya sahip iki kullanıcının özetini farklı kılar ve
      önceden hesaplanmış "gökkuşağı tablosu" (rainbow table) saldırılarını önler.
    - Tekrar sayısı (iterations): Tek bir tahmini binlerce kat pahalı yapar;
      kaba kuvvet (brute force) saldırısını yavaşlatır ("anahtar germe").
    """
    if iterations < 1:
        raise ValueError("PBKDF2 tekrar sayısı en az 1 olmalıdır.")
    if length < 1:
        raise ValueError("Türetilecek uzunluk en az 1 bayt olmalıdır.")

    base = HMACSHA256(password)        # Parola (anahtar) kısmı bir kez işlenir
    block_count = -(-length // HMACSHA256.digest_size)   # Yukarı yuvarlanmış bölme
    output = bytearray()

    for block_index in range(1, block_count + 1):
        mac = base.copy()
        mac.update(salt + block_index.to_bytes(4, "big"))
        u = mac.digest()
        accumulated = int.from_bytes(u, "big")
        for _ in range(iterations - 1):
            mac = base.copy()
            mac.update(u)
            u = mac.digest()
            accumulated ^= int.from_bytes(u, "big")
        output += accumulated.to_bytes(HMACSHA256.digest_size, "big")

    return bytes(output[:length])


def constant_time_equals(a: bytes, b: bytes) -> bool:
    """
    İki bayt dizisini SABİT ZAMANDA karşılaştırır.

    Normal `==` ilk farklı baytta durur; saldırgan cevap süresini ölçerek
    doğru özeti bayt bayt tahmin edebilir (zamanlama saldırısı / timing attack).
    Burada tüm baytlar her durumda karşılaştırılır.
    """
    if len(a) != len(b):
        return False
    difference = 0
    for x, y in zip(a, b):
        difference |= x ^ y
    return difference == 0
