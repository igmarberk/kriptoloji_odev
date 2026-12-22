"""
crypto_engine/rsa.py
====================

RSA asimetrik şifreleme algoritmasının hiçbir hazır kriptografi kütüphanesi
kullanılmadan, yalnızca Python standart kütüphanesiyle sıfırdan gerçeklenmesi.

RSA'nın matematiksel özeti
--------------------------
1. Çok büyük iki farklı asal sayı seçilir: p ve q.
2. Modül hesaplanır:                n = p * q
3. Euler totient fonksiyonu:        φ(n) = (p - 1) * (q - 1)
4. Açık üs seçilir:                 e   (1 < e < φ(n) ve EBOB(e, φ(n)) = 1)
                                    Pratikte e = 65537 kullanılır.
5. Gizli üs hesaplanır:             d = e⁻¹ mod φ(n)
                                    (Genişletilmiş Öklid algoritması ile)
6. Açık anahtar = (n, e), Gizli anahtar = (n, d)

Şifreleme:   c = mᵉ mod n
Deşifreleme: m = cᵈ mod n

Neden çalışır? Euler teoremine göre m^(e·d) ≡ m (mod n) olur, çünkü
e·d ≡ 1 (mod φ(n)) seçilmiştir.

Bu dosyadaki sınıflar (Tek Sorumluluk ilkesine göre ayrılmıştır)
----------------------------------------------------------------
- NumberTheory   : EBOB, Genişletilmiş Öklid, modüler ters, modüler üs alma
- PrimeGenerator : Miller-Rabin olasılıksal asallık testi ve asal üretimi
- RSAPublicKey / RSAPrivateKey / RSAKeyPair : Anahtar veri yapıları
- RSA            : Anahtar üretimi, PKCS#1 v1.5 dolgu, şifreleme, deşifreleme

Rastgelelik kaynağı olarak `secrets` modülü kullanılır. `random` modülü
tahmin edilebilir (Mersenne Twister) olduğu için kriptografide KULLANILMAZ;
`secrets` ise işletim sisteminin kriptografik olarak güvenli rastgele sayı
üretecini (CSPRNG) kullanır.
"""

from __future__ import annotations

import secrets
from dataclasses import dataclass

from .exceptions import DecryptionError, InvalidKeyError
from .interfaces import AsymmetricCipher


# =============================================================================
# 1) SAYILAR TEORİSİ YARDIMCILARI
# =============================================================================
class NumberTheory:
    """RSA'nın ihtiyaç duyduğu temel sayılar teorisi işlemleri."""

    @staticmethod
    def gcd(a: int, b: int) -> int:
        """
        Öklid algoritması ile EBOB(a, b) hesaplar.

        Temel fikir: EBOB(a, b) = EBOB(b, a mod b) ve EBOB(a, 0) = a.
        Örnek: EBOB(48, 18) -> EBOB(18, 12) -> EBOB(12, 6) -> EBOB(6, 0) = 6
        """
        while b != 0:
            a, b = b, a % b
        return abs(a)

    @staticmethod
    def extended_gcd(a: int, b: int) -> tuple[int, int, int]:
        """
        Genişletilmiş Öklid algoritması.

        a*x + b*y = EBOB(a, b) eşitliğini sağlayan (EBOB, x, y) üçlüsünü döndürür.
        Bu x değeri, a'nın mod b'ye göre tersini bulmak için kullanılır.

        Yinelemeli (iterative) yapı kullanılır; çünkü 2048 bitlik sayılarda
        özyinelemeli (recursive) sürüm Python'un özyineleme sınırına takılabilir.

        Her adımda şu değişmezler (invariant) korunur:
            old_r = a*old_s + b*old_t
                r = a*s     + b*t
        Döngü bittiğinde old_r = EBOB(a, b) olur ve (old_s, old_t) katsayılardır.
        """
        old_r, r = a, b      # Kalanlar dizisi
        old_s, s = 1, 0      # a'nın katsayıları
        old_t, t = 0, 1      # b'nin katsayıları

        while r != 0:
            q = old_r // r                       # Bölüm
            old_r, r = r, old_r - q * r          # Klasik Öklid adımı
            old_s, s = s, old_s - q * s          # Katsayıları da aynı şekilde güncelle
            old_t, t = t, old_t - q * t

        return old_r, old_s, old_t

    @classmethod
    def mod_inverse(cls, a: int, m: int) -> int:
        """
        a'nın mod m'ye göre çarpımsal tersini bulur: (a * x) ≡ 1 (mod m).

        Genişletilmiş Öklid ile a*x + m*y = 1 bulunursa, her iki tarafın mod m'si
        alındığında a*x ≡ 1 (mod m) olur; yani aranan ters x'tir.
        Ters yalnızca EBOB(a, m) = 1 ise vardır.
        """
        g, x, _ = cls.extended_gcd(a % m, m)
        if g != 1:
            raise ValueError(f"{a} sayısının mod {m}'ye göre tersi yoktur (EBOB = {g}).")
        return x % m  # x negatif çıkabilir; [0, m) aralığına taşınır.

    @staticmethod
    def mod_pow(base: int, exponent: int, modulus: int) -> int:
        """
        Modüler üs alma: (base ^ exponent) mod modulus.

        "Kare al ve çarp" (square-and-multiply) yöntemi kullanılır.
        Üs ikili (binary) tabanda düşünülür; üssün her biti için taban
        karesi alınır, bit 1 ise sonuç tabanla çarpılır. Her adımda mod
        alındığı için sayılar asla modülden büyük olmaz.

        Örnek: 3^13 mod 7, 13 = 1101₂
            bit=1 -> sonuç = 3,       taban = 3² = 9 ≡ 2
            bit=0 ->                  taban = 2² = 4
            bit=1 -> sonuç = 3*4 ≡ 5, taban = 4² = 16 ≡ 2
            bit=1 -> sonuç = 5*2 ≡ 3  => 3^13 mod 7 = 3

        Karmaşıklık: O(log exponent) çarpma. 2048 bitlik üs için yaklaşık
        2048 kare alma + ~1024 çarpma; doğrudan 3^13 hesaplamak ise imkânsızdır.
        """
        if modulus == 1:
            return 0
        if exponent < 0:
            raise ValueError("Negatif üs desteklenmez; önce modüler ters alınmalıdır.")

        result = 1
        base %= modulus
        while exponent > 0:
            if exponent & 1:                       # Üssün en düşük biti 1 mi?
                result = (result * base) % modulus
            base = (base * base) % modulus         # Tabanın karesini al
            exponent >>= 1                         # Bir sonraki bite geç
        return result


# =============================================================================
# 2) ASAL SAYI ÜRETİMİ (MILLER-RABIN)
# =============================================================================
class PrimeGenerator:
    """
    Kriptografik büyüklükte (ör. 1024 bit) olası asal sayılar üretir.

    Yöntem:
        1. İstenen bit uzunluğunda rastgele tek sayı seçilir.
        2. Küçük asallara bölünebilirlik kontrolü yapılır (hızlı eleme).
        3. Miller-Rabin testi `rounds` kez farklı rastgele tabanlarla uygulanır.
        4. Tüm testleri geçen sayı "olası asal" kabul edilir.

    Hata olasılığı: Her Miller-Rabin turunda bileşik bir sayının testi geçme
    olasılığı en fazla 1/4'tür. 40 turda bu olasılık ≤ (1/4)^40 ≈ 10^-24'tür.
    """

    DEFAULT_ROUNDS = 40
    SMALL_PRIME_LIMIT = 2000

    def __init__(self, rounds: int = DEFAULT_ROUNDS, small_prime_limit: int = SMALL_PRIME_LIMIT):
        if rounds < 1:
            raise ValueError("Miller-Rabin tur sayısı en az 1 olmalıdır.")
        self._rounds = rounds
        self._small_primes = self._sieve_of_eratosthenes(small_prime_limit)

    @staticmethod
    def _sieve_of_eratosthenes(limit: int) -> tuple[int, ...]:
        """
        Eratosthenes Kalburu ile `limit` değerine kadar olan asalları üretir.

        2'den başlayarak her asalın katları "asal değil" olarak işaretlenir.
        İşaretlenmeden kalan sayılar asaldır.
        """
        is_prime = [True] * (limit + 1)
        is_prime[0] = is_prime[1] = False
        i = 2
        while i * i <= limit:
            if is_prime[i]:
                # i'nin i*i'den başlayan tüm katları bileşiktir
                # (daha küçük katlar zaten daha küçük asallarca işaretlendi).
                for multiple in range(i * i, limit + 1, i):
                    is_prime[multiple] = False
            i += 1
        return tuple(n for n, prime in enumerate(is_prime) if prime)

    def is_probable_prime(self, n: int) -> bool:
        """
        Miller-Rabin olasılıksal asallık testi.

        Matematiksel temel:
            n tek bir asal ise, n - 1 = 2^s * d (d tek) yazılabilir ve
            her a tabanı için şu iki durumdan biri MUTLAKA sağlanır:
                (i)  a^d ≡ 1 (mod n)
                (ii) bir r ∈ [0, s-1] için a^(2^r * d) ≡ -1 (mod n)
            Bu koşulların hiçbiri sağlanmıyorsa, a "tanık"tır ve n kesinlikle
            bileşiktir.
        """
        if n < 2:
            return False

        # --- Adım 1: Küçük asallarla hızlı eleme --------------------------
        # Rastgele sayıların büyük çoğunluğu küçük bir asala bölünür;
        # pahalı Miller-Rabin testine girmeden bunlar elenir.
        for p in self._small_primes:
            if n == p:
                return True
            if n % p == 0:
                return False

        # --- Adım 2: n - 1 = 2^s * d ayrıştırması --------------------------
        d = n - 1
        s = 0
        while d % 2 == 0:
            d //= 2
            s += 1

        # --- Adım 3: Rastgele tabanlarla Miller-Rabin turları --------------
        for _ in range(self._rounds):
            a = secrets.randbelow(n - 3) + 2            # a ∈ [2, n-2]
            x = NumberTheory.mod_pow(a, d, n)           # x = a^d mod n

            if x == 1 or x == n - 1:                    # Koşul (i) veya r=0 için (ii)
                continue                                # Bu taban tanık değil

            for _ in range(s - 1):
                x = (x * x) % n                          # x = a^(2^r * d) mod n
                if x == n - 1:                           # Koşul (ii) sağlandı
                    break
            else:
                # Döngü break olmadan bittiyse hiçbir koşul sağlanmadı:
                # a bir tanıktır, n kesinlikle bileşiktir.
                return False

        return True  # Tüm turları geçti: n çok yüksek olasılıkla asaldır.

    def generate_prime(self, bits: int) -> int:
        """
        Tam olarak `bits` bit uzunluğunda olası bir asal üretir.

        Aday sayıya üç bit zorla 1 yapılır:
            - En yüksek bit  : Sayının gerçekten `bits` bit uzunluğunda olmasını sağlar.
            - İkinci yüksek bit: İki asalın çarpımı (n) tam olarak 2*bits bit olur.
            - En düşük bit   : Sayı tek olur (2 hariç çift sayılar asal değildir).
        """
        if bits < 16:
            raise ValueError("Asal bit uzunluğu en az 16 olmalıdır.")

        while True:
            candidate = secrets.randbits(bits)
            candidate |= (1 << (bits - 1)) | (1 << (bits - 2)) | 1
            if self.is_probable_prime(candidate):
                return candidate


# =============================================================================
# 3) ANAHTAR VERİ YAPILARI
# =============================================================================
@dataclass(frozen=True)
class RSAPublicKey:
    """Açık anahtar (n, e). Herkesle paylaşılabilir."""

    n: int
    e: int

    @property
    def size_in_bytes(self) -> int:
        """Modülün bayt uzunluğu (k). Şifreli metin her zaman k bayttır."""
        return (self.n.bit_length() + 7) // 8

    def to_dict(self) -> dict[str, str]:
        """Veritabanında saklamak için onaltılık (hex) metin biçimine çevirir."""
        return {"n": format(self.n, "x"), "e": format(self.e, "x")}

    @classmethod
    def from_dict(cls, data: dict[str, str]) -> "RSAPublicKey":
        return cls(n=int(data["n"], 16), e=int(data["e"], 16))


@dataclass(frozen=True)
class RSAPrivateKey:
    """
    Gizli anahtar. Yalnızca sahibi tarafından bilinmelidir.

    Zorunlu alanlar yalnızca (n, d)'dir; README2'deki veritabanı şeması da
    kullanıcı için yalnızca n ve d'yi saklar.

    Anahtar yeni üretildiğinde ayrıca CRT (Çin Kalan Teoremi) parametreleri
    de doldurulur:
        d_p   = d mod (p - 1)
        d_q   = d mod (q - 1)
        q_inv = q⁻¹ mod p
    Bunlar varsa deşifreleme yaklaşık 3-4 kat hızlanır; yoksa (anahtar
    veritabanından yalnızca n ve d ile yüklendiyse) doğrudan cᵈ mod n
    hesaplanır. İki yol da matematiksel olarak aynı sonucu verir.
    """

    n: int
    d: int
    p: int | None = None
    q: int | None = None
    d_p: int | None = None
    d_q: int | None = None
    q_inv: int | None = None

    @property
    def size_in_bytes(self) -> int:
        return (self.n.bit_length() + 7) // 8

    @property
    def has_crt_parameters(self) -> bool:
        """CRT ile hızlı deşifreleme için gereken tüm değerler mevcut mu?"""
        return None not in (self.p, self.q, self.d_p, self.d_q, self.q_inv)

    def to_dict(self) -> dict[str, str]:
        return {
            name: format(value, "x")
            for name in ("n", "d", "p", "q", "d_p", "d_q", "q_inv")
            if (value := getattr(self, name)) is not None
        }

    @classmethod
    def from_dict(cls, data: dict[str, str]) -> "RSAPrivateKey":
        return cls(**{name: int(value, 16) for name, value in data.items()})

    def __repr__(self) -> str:
        # Gizli değerlerin yanlışlıkla log'lara veya konsola basılmasını önler.
        return f"RSAPrivateKey(bits={self.n.bit_length()}, <gizli değerler gösterilmez>)"


@dataclass(frozen=True)
class RSAKeyPair:
    """Bir kullanıcıya ait açık + gizli anahtar çifti."""

    public_key: RSAPublicKey
    private_key: RSAPrivateKey


# =============================================================================
# 4) RSA ALGORİTMASI
# =============================================================================
class RSA(AsymmetricCipher):
    """
    RSA anahtar üretimi, şifreleme ve deşifreleme.

    Neden dolgu (padding) kullanılır?
        "Ders kitabı RSA"da (c = mᵉ mod n) aynı mesaj her zaman aynı şifreli
        metni üretir (deterministik). Saldırgan olası mesajları kendisi
        şifreleyip karşılaştırarak içeriği tahmin edebilir. Ayrıca küçük
        mesajlarda mᵉ < n olabilir ve mod işlemi hiç devreye girmez.
        PKCS#1 v1.5 dolgusu mesajın önüne en az 8 baytlık RASTGELE veri
        ekler; böylece aynı AES anahtarı her şifrelendiğinde farklı bir
        şifreli metin oluşur.

    PKCS#1 v1.5 (şifreleme, tip 2) blok yapısı (k = modül bayt uzunluğu):
        EM = 0x00 || 0x02 || PS (≥ 8 bayt, sıfır olmayan rastgele) || 0x00 || M
    """

    DEFAULT_KEY_SIZE = 2048
    DEFAULT_PUBLIC_EXPONENT = 65537   # 2^16 + 1: asal, ikili gösteriminde yalnızca iki 1 biti var -> hızlı
    MIN_PADDING_LENGTH = 8            # PKCS#1 v1.5 standardının istediği en az rastgele bayt
    PADDING_OVERHEAD = 3 + MIN_PADDING_LENGTH  # 0x00 + 0x02 + PS(8) + 0x00 = 11 bayt

    def __init__(
        self,
        key_size: int = DEFAULT_KEY_SIZE,
        public_exponent: int = DEFAULT_PUBLIC_EXPONENT,
        prime_generator: PrimeGenerator | None = None,
    ):
        if key_size < 512 or key_size % 2 != 0:
            raise InvalidKeyError("RSA anahtar boyutu çift sayı ve en az 512 bit olmalıdır.")
        if public_exponent < 3 or public_exponent % 2 == 0:
            raise InvalidKeyError("Açık üs (e) 3'ten büyük tek bir sayı olmalıdır.")

        self.key_size = key_size
        self.public_exponent = public_exponent
        # Bağımlılık enjeksiyonu: Testlerde farklı bir asal üretici verilebilir.
        self._prime_generator = prime_generator or PrimeGenerator()

    # ------------------------------------------------------------------
    # Anahtar üretimi
    # ------------------------------------------------------------------
    def generate_key_pair(self) -> RSAKeyPair:
        """
        Yeni bir RSA anahtar çifti üretir.

        Adımlar:
            1. key_size/2 bitlik iki farklı asal p ve q üret (Miller-Rabin).
            2. n = p * q
            3. φ(n) = (p - 1)(q - 1)
            4. EBOB(e, φ(n)) = 1 olduğunu doğrula (değilse yeni asal seç).
            5. d = e⁻¹ mod φ(n)  (Genişletilmiş Öklid)
            6. CRT parametrelerini hesapla.
        """
        e = self.public_exponent
        half_bits = self.key_size // 2

        while True:
            p = self._prime_generator.generate_prime(half_bits)
            q = self._prime_generator.generate_prime(half_bits)

            if p == q:
                continue  # Aynı asal seçilirse n = p² olur ve kolayca kırılır.

            n = p * q
            if n.bit_length() != self.key_size:
                continue  # Güvence amaçlı; üst iki bit 1 olduğundan normalde olmaz.

            phi = (p - 1) * (q - 1)
            if NumberTheory.gcd(e, phi) != 1:
                continue  # e ile φ(n) aralarında asal değilse d hesaplanamaz.

            d = NumberTheory.mod_inverse(e, phi)
            break

        private_key = RSAPrivateKey(
            n=n,
            d=d,
            p=p,
            q=q,
            d_p=d % (p - 1),
            d_q=d % (q - 1),
            q_inv=NumberTheory.mod_inverse(q, p),
        )
        return RSAKeyPair(public_key=RSAPublicKey(n=n, e=e), private_key=private_key)

    # ------------------------------------------------------------------
    # Ders kitabı RSA çekirdeği (tam sayılar üzerinde)
    # ------------------------------------------------------------------
    @staticmethod
    def raw_encrypt(m: int, public_key: RSAPublicKey) -> int:
        """
        Ders kitabı RSA şifrelemesi: c = mᵉ mod n.

        Doğrudan kullanılmamalıdır (dolgu yoktur); encrypt() bunu dolgu ile çağırır.
        """
        if not 0 <= m < public_key.n:
            raise ValueError("Mesaj tam sayısı 0 ≤ m < n aralığında olmalıdır.")
        return NumberTheory.mod_pow(m, public_key.e, public_key.n)

    @staticmethod
    def raw_decrypt(c: int, private_key: RSAPrivateKey) -> int:
        """
        Ders kitabı RSA deşifrelemesi: m = cᵈ mod n.

        Anahtar yalnızca (n, d) içeriyorsa doğrudan cᵈ mod n hesaplanır.

        CRT parametreleri mevcutsa Çin Kalan Teoremi (CRT) kullanılır:
            m1 = c^(d_p) mod p           (p modülünde, yarı boyutlu sayılarla)
            m2 = c^(d_q) mod q           (q modülünde)
            h  = q_inv * (m1 - m2) mod p
            m  = m2 + h * q
        Sonuç cᵈ mod n ile birebir aynıdır; ancak sayılar yarı boyutta
        olduğu için işlem yaklaşık 3-4 kat daha hızlıdır.

        Neden d_p = d mod (p-1) yeterli? Fermat'ın küçük teoremine göre
        c^(p-1) ≡ 1 (mod p) olduğundan üs (p-1)'e göre indirgenebilir.
        """
        if not 0 <= c < private_key.n:
            raise DecryptionError()
        if not private_key.has_crt_parameters:
            return NumberTheory.mod_pow(c, private_key.d, private_key.n)

        m1 = NumberTheory.mod_pow(c, private_key.d_p, private_key.p)
        m2 = NumberTheory.mod_pow(c, private_key.d_q, private_key.q)
        h = (private_key.q_inv * (m1 - m2)) % private_key.p
        return m2 + h * private_key.q

    # ------------------------------------------------------------------
    # PKCS#1 v1.5 dolgu işlemleri
    # ------------------------------------------------------------------
    def _pad(self, message: bytes, k: int) -> bytes:
        """
        EM = 0x00 || 0x02 || PS || 0x00 || M

        - Baştaki 0x00: EM'nin tam sayı değerinin n'den küçük olmasını garanti eder.
        - 0x02       : "Şifreleme amaçlı dolgu" tipini belirtir.
        - PS         : Sıfır İÇERMEYEN rastgele baytlar (en az 8 adet). Sıfır
                       içermemesi gerekir, çünkü ayraç olarak 0x00 kullanılır.
        - 0x00       : PS ile asıl mesajı ayıran ayraç.
        """
        max_message_length = k - self.PADDING_OVERHEAD
        if len(message) > max_message_length:
            raise ValueError(
                f"Mesaj çok uzun: en fazla {max_message_length} bayt şifrelenebilir, "
                f"{len(message)} bayt verildi."
            )

        padding_length = k - len(message) - 3
        # Her bayt 1-255 aralığından seçilir (0 hariç).
        padding = bytes(secrets.randbelow(255) + 1 for _ in range(padding_length))
        return b"\x00\x02" + padding + b"\x00" + message

    def _unpad(self, encoded: bytes, k: int) -> bytes:
        """
        Dolguyu doğrular ve asıl mesajı çıkarır.

        Herhangi bir kontrol başarısız olursa genel bir DecryptionError fırlatılır
        (hangi kontrolün başarısız olduğu bilgisi bilerek gizlenir).
        """
        if len(encoded) != k or encoded[0] != 0x00 or encoded[1] != 0x02:
            raise DecryptionError()

        separator_index = encoded.find(b"\x00", 2)
        # Ayraç bulunamadıysa veya rastgele kısım 8 bayttan kısaysa dolgu geçersizdir.
        if separator_index == -1 or separator_index < 2 + self.MIN_PADDING_LENGTH:
            raise DecryptionError()

        return encoded[separator_index + 1:]

    # ------------------------------------------------------------------
    # Bayt düzeyinde şifreleme / deşifreleme
    # ------------------------------------------------------------------
    def encrypt(self, plaintext: bytes, public_key: RSAPublicKey) -> bytes:
        """
        Kısa bir bayt dizisini (ör. 16 baytlık AES oturum anahtarı) şifreler.

        Akış: bayt -> dolgu -> tam sayı -> mᵉ mod n -> k baytlık şifreli metin
        """
        k = public_key.size_in_bytes
        encoded = self._pad(bytes(plaintext), k)
        m = int.from_bytes(encoded, "big")          # Baytları büyük tam sayıya çevir
        c = self.raw_encrypt(m, public_key)
        return c.to_bytes(k, "big")                 # Sabit uzunlukta (k bayt) döndür

    def decrypt(self, ciphertext: bytes, private_key: RSAPrivateKey) -> bytes:
        """
        Şifreli metni çözer.

        Akış: k bayt -> tam sayı -> cᵈ mod n -> bayt -> dolgu doğrulama -> mesaj
        Yanlış gizli anahtar kullanılırsa dolgu yapısı bozuk çıkar ve
        DecryptionError fırlatılır.
        """
        k = private_key.size_in_bytes
        if len(ciphertext) != k:
            raise DecryptionError()

        c = int.from_bytes(ciphertext, "big")
        m = self.raw_decrypt(c, private_key)
        encoded = m.to_bytes(k, "big")
        return self._unpad(encoded, k)
