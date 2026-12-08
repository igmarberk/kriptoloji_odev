"""
crypto_engine/aes.py
====================

AES-128 (Advanced Encryption Standard, FIPS-197) blok şifresinin, PKCS#7
dolgusunun ve CBC (Cipher Block Chaining) modunun hiçbir hazır kriptografi
kütüphanesi kullanılmadan sıfırdan gerçeklenmesi.

AES-128 genel yapısı
--------------------
- Blok uzunluğu : 128 bit (16 bayt)
- Anahtar uzunluğu: 128 bit (16 bayt)
- Tur sayısı    : 10

16 baytlık blok, 4x4'lük bir bayt matrisi ("durum" / state) olarak düşünülür.
Baytlar matrise SÜTUN SÜTUN yerleştirilir:

        girdi: b0 b1 b2 ... b15

        | b0  b4  b8  b12 |      satır 0
        | b1  b5  b9  b13 |      satır 1
        | b2  b6  b10 b14 |      satır 2
        | b3  b7  b11 b15 |      satır 3

Bu kodda durum düz bir liste olarak tutulur; (satır r, sütun c) elemanı
state[r + 4*c] indeksindedir.

Şifreleme akışı:
    AddRoundKey(K0)
    9 kez:  SubBytes -> ShiftRows -> MixColumns -> AddRoundKey(Ki)
    Son tur: SubBytes -> ShiftRows -> AddRoundKey(K10)     (MixColumns YOK)

Deşifreleme bu adımların tersini ters sırayla uygular.

Bu dosyadaki sınıflar
---------------------
- GaloisField256 : GF(2^8) sonlu cisim aritmetiği (çarpma, ters alma)
- AESTables      : S-Box, Ters S-Box, Rcon ve MixColumns çarpım tabloları
- AES128         : Tek blok şifreleme/çözme ve anahtar genişletme
- PKCS7Padding   : PKCS#7 dolgu şeması
- CBCMode        : Herhangi bir blok şifreyle çalışan CBC modu
- AES128CBC      : AES-128 + CBC + PKCS#7 + rastgele IV kolaylık sınıfı
"""

from __future__ import annotations

import secrets

from .exceptions import DecryptionError, InvalidKeyError
from .interfaces import BlockCipher, PaddingScheme


# =============================================================================
# 1) GF(2^8) SONLU CİSİM ARİTMETİĞİ
# =============================================================================
class GaloisField256:
    """
    AES'in tüm bayt işlemleri GF(2^8) sonlu cisminde yapılır.

    - Bir bayt, katsayıları 0/1 olan 7. dereceden bir polinomdur.
      Örn. 0x57 = 0101 0111 = x^6 + x^4 + x^2 + x + 1
    - Toplama = XOR (katsayılar mod 2 toplanır).
    - Çarpma  = polinom çarpımı, sonra indirgenemez polinoma göre mod alma:
                m(x) = x^8 + x^4 + x^3 + x + 1  (= 0x11B)
    """

    IRREDUCIBLE_POLYNOMIAL = 0x11B

    @classmethod
    def xtime(cls, a: int) -> int:
        """
        Bir baytı x ile (yani 0x02 ile) çarpar.

        Sola 1 bit kaydırmak polinomu x ile çarpmaktır. Sonuç 8 biti aşarsa
        (x^8 terimi oluşursa) m(x) ile XOR'lanarak indirgenir.
        Örnek: xtime(0x57) = 0xAE, xtime(0xAE) = 0x47
        """
        a <<= 1
        if a & 0x100:
            a ^= cls.IRREDUCIBLE_POLYNOMIAL
        return a & 0xFF

    @classmethod
    def multiply(cls, a: int, b: int) -> int:
        """
        GF(2^8) içinde a * b ("Rus köylüsü" çarpma yöntemi).

        b'nin her bitine bakılır: bit 1 ise o anki a sonuca XOR'lanır;
        her adımda a, xtime ile x'e çarpılır.
        Örnek (FIPS-197): 0x57 * 0x83 = 0xC1
        """
        result = 0
        while b:
            if b & 1:
                result ^= a
            a = cls.xtime(a)
            b >>= 1
        return result

    @classmethod
    def inverse(cls, a: int) -> int:
        """
        GF(2^8) içinde çarpımsal ters.

        Cismin sıfırdan farklı 255 elemanı çarpma altında bir grup oluşturur,
        bu yüzden a^255 = 1 ve dolayısıyla a^-1 = a^254 olur.
        a^254, kare al ve çarp yöntemiyle hesaplanır. AES tanımı gereği 0'ın
        tersi 0 kabul edilir.
        """
        if a == 0:
            return 0
        result, base, exponent = 1, a, 254
        while exponent:
            if exponent & 1:
                result = cls.multiply(result, base)
            base = cls.multiply(base, base)
            exponent >>= 1
        return result


# =============================================================================
# 2) AES TABLOLARI (S-BOX, RCON, ÇARPIM TABLOLARI)
# =============================================================================
class AESTables:
    """
    AES'in sabit tabloları.

    S-Box ezbere yazılmış bir tablo olarak değil, FIPS-197'deki matematiksel
    tanımından üretilir. Böylece hem yazım hatası riski ortadan kalkar hem de
    tablonun nasıl oluştuğu açıkça görülür. Üretilen tablonun doğruluğu
    testlerde standarttaki değerlerle karşılaştırılır.

    S-Box'ın ilk satırı (referans): 63 7c 77 7b f2 6b 6f c5 30 01 67 2b fe d7 ab 76
    """

    @staticmethod
    def _rotate_left_8(value: int, shift: int) -> int:
        """8 bitlik bir değeri `shift` bit sola döndürür (dairesel kaydırma)."""
        return ((value << shift) | (value >> (8 - shift))) & 0xFF

    @classmethod
    def build_sbox(cls) -> tuple[tuple[int, ...], tuple[int, ...]]:
        """
        S-Box ve Ters S-Box'ı üretir.

        Her x baytı için:
            1. b = x⁻¹  (GF(2^8) içinde çarpımsal ters; 0 -> 0)
               -> Doğrusal olmama (non-linearity) sağlar; diferansiyel ve
                  doğrusal kriptanalize karşı direnç kazandırır.
            2. Afin dönüşüm:
               s = b ⊕ rotl(b,1) ⊕ rotl(b,2) ⊕ rotl(b,3) ⊕ rotl(b,4) ⊕ 0x63
               -> Sabit noktaları (S(x) = x) ve basit cebirsel yapıyı yok eder.

        Ters S-Box: S[x] = y ise InvS[y] = x.
        """
        sbox = [0] * 256
        for x in range(256):
            b = GaloisField256.inverse(x)
            s = (
                b
                ^ cls._rotate_left_8(b, 1)
                ^ cls._rotate_left_8(b, 2)
                ^ cls._rotate_left_8(b, 3)
                ^ cls._rotate_left_8(b, 4)
                ^ 0x63
            )
            sbox[x] = s

        inverse_sbox = [0] * 256
        for x, s in enumerate(sbox):
            inverse_sbox[s] = x

        return tuple(sbox), tuple(inverse_sbox)

    @staticmethod
    def build_rcon(count: int = 10) -> tuple[int, ...]:
        """
        Anahtar genişletmede kullanılan tur sabitleri (Round Constants).

        Rcon[i] = x^(i) GF(2^8) içinde: 01, 02, 04, 08, 10, 20, 40, 80, 1B, 36
        (0x80 * 2 = 0x100 taşar, 0x11B ile indirgenince 0x1B olur.)
        """
        rcon = []
        value = 0x01
        for _ in range(count):
            rcon.append(value)
            value = GaloisField256.xtime(value)
        return tuple(rcon)

    @staticmethod
    def build_multiplication_table(factor: int) -> tuple[int, ...]:
        """
        MixColumns için sabit bir çarpanla (2, 3, 9, 11, 13, 14) çarpım tablosu.

        Her bayt için GF çarpımını her seferinde hesaplamak yerine 256 elemanlı
        tablo bir kez hesaplanır; böylece şifreleme belirgin şekilde hızlanır.
        """
        return tuple(GaloisField256.multiply(x, factor) for x in range(256))


# Tablolar modül yüklenirken bir kez hesaplanır ve sonra yalnızca okunur.
SBOX, INV_SBOX = AESTables.build_sbox()
RCON = AESTables.build_rcon()
MUL2 = AESTables.build_multiplication_table(0x02)
MUL3 = AESTables.build_multiplication_table(0x03)
MUL9 = AESTables.build_multiplication_table(0x09)
MUL11 = AESTables.build_multiplication_table(0x0B)
MUL13 = AESTables.build_multiplication_table(0x0D)
MUL14 = AESTables.build_multiplication_table(0x0E)


# =============================================================================
# 3) AES-128 BLOK ŞİFRESİ
# =============================================================================
class AES128(BlockCipher):
    """Tek bir 16 baytlık bloğu AES-128 ile şifreleyen/çözen sınıf."""

    block_size = 16
    KEY_SIZE = 16      # 128 bit
    ROUNDS = 10        # AES-128 için Nr = 10
    _NK = 4            # Anahtardaki 32 bitlik kelime sayısı (128 / 32)

    def __init__(self, key: bytes):
        if not isinstance(key, (bytes, bytearray)) or len(key) != self.KEY_SIZE:
            raise InvalidKeyError("AES-128 anahtarı tam olarak 16 bayt olmalıdır.")
        # Tur anahtarları yalnızca bir kez hesaplanır ve her blokta yeniden kullanılır.
        self._round_keys = self._expand_key(bytes(key))

    # ------------------------------------------------------------------
    # Anahtar Genişletme (Key Expansion)
    # ------------------------------------------------------------------
    @classmethod
    def _expand_key(cls, key: bytes) -> list[list[int]]:
        """
        16 baytlık ana anahtardan 11 adet 16 baytlık tur anahtarı üretir.

        Anahtar 4 baytlık kelimeler (word) olarak ele alınır: w[0..43].
            - w[0..3] doğrudan ana anahtardır.
            - i ≥ 4 için:
                temp = w[i-1]
                i, 4'ün katıysa:
                    temp = SubWord(RotWord(temp)) ⊕ Rcon[i/4]
                w[i] = w[i-4] ⊕ temp

        RotWord : [a0,a1,a2,a3] -> [a1,a2,a3,a0] (bir bayt sola döndürme)
        SubWord : Kelimenin her baytı S-Box'tan geçirilir (doğrusal olmama).
        Rcon    : Her turun anahtarını farklı kılan sabit; simetriyi bozar.
        """
        total_words = 4 * (cls.ROUNDS + 1)                    # 44 kelime
        words = [list(key[4 * i: 4 * i + 4]) for i in range(cls._NK)]

        for i in range(cls._NK, total_words):
            temp = list(words[i - 1])
            if i % cls._NK == 0:
                temp = temp[1:] + temp[:1]                    # RotWord
                temp = [SBOX[b] for b in temp]                # SubWord
                temp[0] ^= RCON[i // cls._NK - 1]             # Rcon XOR (yalnızca ilk bayt)
            words.append([words[i - cls._NK][j] ^ temp[j] for j in range(4)])

        # Her 4 kelime bir tur anahtarı oluşturur. Kelime c, durum matrisinin
        # c. sütunudur; bu yüzden düz listede indeks r + 4c'ye denk gelir.
        return [
            [byte for word in words[4 * r: 4 * r + 4] for byte in word]
            for r in range(cls.ROUNDS + 1)
        ]

    # ------------------------------------------------------------------
    # Tur dönüşümleri
    # ------------------------------------------------------------------
    @staticmethod
    def _add_round_key(state: list[int], round_key: list[int]) -> list[int]:
        """
        AddRoundKey: Durumun her baytı tur anahtarının karşılık gelen baytıyla XOR'lanır.
        Anahtar materyalinin şifrelemeye katıldığı TEK adımdır. XOR kendi
        tersi olduğu için deşifrelemede de aynı işlem kullanılır.
        """
        return [s ^ k for s, k in zip(state, round_key)]

    @staticmethod
    def _sub_bytes(state: list[int]) -> list[int]:
        """SubBytes: Her bayt S-Box'taki karşılığıyla değiştirilir (karışıklık / confusion)."""
        return [SBOX[b] for b in state]

    @staticmethod
    def _inv_sub_bytes(state: list[int]) -> list[int]:
        """InvSubBytes: Her bayt Ters S-Box'tan geçirilir."""
        return [INV_SBOX[b] for b in state]

    @staticmethod
    def _shift_rows(state: list[int]) -> list[int]:
        """
        ShiftRows: r. satır r bayt SOLA dairesel kaydırılır.

            satır 0: kaydırma yok
            satır 1: 1 sola
            satır 2: 2 sola
            satır 3: 3 sola

        Amaç: Bir sütundaki baytları farklı sütunlara dağıtmak (yayılma / diffusion).
        Yeni (r, c) elemanı = eski (r, (c + r) mod 4) elemanı.
        """
        result = [0] * 16
        for c in range(4):
            for r in range(4):
                result[r + 4 * c] = state[r + 4 * ((c + r) % 4)]
        return result

    @staticmethod
    def _inv_shift_rows(state: list[int]) -> list[int]:
        """InvShiftRows: r. satır r bayt SAĞA dairesel kaydırılır."""
        result = [0] * 16
        for c in range(4):
            for r in range(4):
                result[r + 4 * ((c + r) % 4)] = state[r + 4 * c]
        return result

    @staticmethod
    def _mix_columns(state: list[int]) -> list[int]:
        """
        MixColumns: Her sütun GF(2^8) içinde sabit bir matrisle çarpılır.

            | s0' |   | 02 03 01 01 |   | s0 |
            | s1' | = | 01 02 03 01 | x | s1 |
            | s2' |   | 01 01 02 03 |   | s2 |
            | s3' |   | 03 01 01 02 |   | s3 |

        (Çarpma = GF çarpımı, toplama = XOR.)
        Bir girdi baytındaki tek bit değişikliği sütunun 4 baytının tamamını
        etkiler; ShiftRows ile birlikte 2 turda tam yayılma sağlanır.
        """
        result = [0] * 16
        for c in range(4):
            i = 4 * c
            a0, a1, a2, a3 = state[i], state[i + 1], state[i + 2], state[i + 3]
            result[i] = MUL2[a0] ^ MUL3[a1] ^ a2 ^ a3
            result[i + 1] = a0 ^ MUL2[a1] ^ MUL3[a2] ^ a3
            result[i + 2] = a0 ^ a1 ^ MUL2[a2] ^ MUL3[a3]
            result[i + 3] = MUL3[a0] ^ a1 ^ a2 ^ MUL2[a3]
        return result

    @staticmethod
    def _inv_mix_columns(state: list[int]) -> list[int]:
        """
        InvMixColumns: MixColumns matrisinin GF(2^8) içindeki tersiyle çarpım.

            | 0E 0B 0D 09 |
            | 09 0E 0B 0D |
            | 0D 09 0E 0B |
            | 0B 0D 09 0E |
        """
        result = [0] * 16
        for c in range(4):
            i = 4 * c
            a0, a1, a2, a3 = state[i], state[i + 1], state[i + 2], state[i + 3]
            result[i] = MUL14[a0] ^ MUL11[a1] ^ MUL13[a2] ^ MUL9[a3]
            result[i + 1] = MUL9[a0] ^ MUL14[a1] ^ MUL11[a2] ^ MUL13[a3]
            result[i + 2] = MUL13[a0] ^ MUL9[a1] ^ MUL14[a2] ^ MUL11[a3]
            result[i + 3] = MUL11[a0] ^ MUL13[a1] ^ MUL9[a2] ^ MUL14[a3]
        return result

    # ------------------------------------------------------------------
    # Tek blok şifreleme / çözme
    # ------------------------------------------------------------------
    def _check_block(self, block: bytes) -> None:
        if len(block) != self.block_size:
            raise ValueError("AES blok uzunluğu tam olarak 16 bayt olmalıdır.")

    def encrypt_block(self, block: bytes) -> bytes:
        """16 baytlık bir düz metin bloğunu şifreler (FIPS-197, Bölüm 5.1)."""
        self._check_block(block)
        state = self._add_round_key(list(block), self._round_keys[0])   # Başlangıç turu

        for round_number in range(1, self.ROUNDS):                     # 1..9. turlar
            state = self._sub_bytes(state)
            state = self._shift_rows(state)
            state = self._mix_columns(state)
            state = self._add_round_key(state, self._round_keys[round_number])

        # Son tur (10. tur): MixColumns uygulanmaz. Bu sayede şifreleme ve
        # deşifreleme yapıları simetrik hâle gelir; güvenliğe bir katkısı yoktur.
        state = self._sub_bytes(state)
        state = self._shift_rows(state)
        state = self._add_round_key(state, self._round_keys[self.ROUNDS])
        return bytes(state)

    def decrypt_block(self, block: bytes) -> bytes:
        """16 baytlık bir şifreli bloğu çözer (FIPS-197, Bölüm 5.3 - Ters Şifre)."""
        self._check_block(block)
        state = self._add_round_key(list(block), self._round_keys[self.ROUNDS])
        state = self._inv_shift_rows(state)
        state = self._inv_sub_bytes(state)

        for round_number in range(self.ROUNDS - 1, 0, -1):             # 9..1. turlar
            state = self._add_round_key(state, self._round_keys[round_number])
            state = self._inv_mix_columns(state)
            state = self._inv_shift_rows(state)
            state = self._inv_sub_bytes(state)

        state = self._add_round_key(state, self._round_keys[0])
        return bytes(state)


# =============================================================================
# 4) PKCS#7 DOLGU
# =============================================================================
class PKCS7Padding(PaddingScheme):
    """
    PKCS#7 dolgusu (RFC 5652, Bölüm 6.3).

    Eksik bayt sayısı N ise, verinin sonuna değeri N olan N adet bayt eklenir.
        "MERHABA" (7 bayt) -> 9 bayt eksik -> 09 09 09 09 09 09 09 09 09 eklenir
    Veri zaten blok katıysa, belirsizlik olmaması için 16 adet 0x10 baytlık
    TAM BİR BLOK eklenir. Böylece çözerken son bayt her zaman dolgu uzunluğunu
    gösterir.
    """

    def __init__(self, block_size: int = 16):
        if not 1 <= block_size <= 255:
            raise ValueError("PKCS#7 blok uzunluğu 1-255 arasında olmalıdır.")
        self.block_size = block_size

    def pad(self, data: bytes) -> bytes:
        padding_length = self.block_size - (len(data) % self.block_size)
        return bytes(data) + bytes([padding_length]) * padding_length

    def unpad(self, data: bytes) -> bytes:
        """
        Son baytı okuyup o kadar bayt siler. Önce dolgunun geçerli olduğu
        doğrulanır; geçersizse (yanlış anahtar, bozulmuş veri) genel bir
        DecryptionError fırlatılır.
        """
        if not data or len(data) % self.block_size != 0:
            raise DecryptionError()
        padding_length = data[-1]
        if not 1 <= padding_length <= self.block_size:
            raise DecryptionError()
        if data[-padding_length:] != bytes([padding_length]) * padding_length:
            raise DecryptionError()
        return bytes(data[:-padding_length])


# =============================================================================
# 5) CBC (CIPHER BLOCK CHAINING) MODU
# =============================================================================
class CBCMode:
    """
    CBC modu: Her düz metin bloğu şifrelenmeden önce bir önceki ŞİFRELİ blokla
    XOR'lanır. İlk blok için önceki blok yerine IV kullanılır.

        Şifreleme:  C_0 = E_K(P_0 ⊕ IV)
                    C_i = E_K(P_i ⊕ C_(i-1))

        Çözme:      P_0 = D_K(C_0) ⊕ IV
                    P_i = D_K(C_i) ⊕ C_(i-1)

    Neden ECB yerine CBC? ECB'de aynı düz metin bloğu her zaman aynı şifreli
    bloğu üretir ve metindeki desenler görünür kalır. CBC'de zincirleme
    sayesinde aynı bloklar farklı şifreli bloklara dönüşür.

    Bu sınıf somut AES128'e değil, BlockCipher arayüzüne bağımlıdır
    (Bağımlılıkların Tersine Çevrilmesi ilkesi).
    """

    def __init__(self, cipher: BlockCipher, padding: PaddingScheme | None = None):
        self._cipher = cipher
        self._block_size = cipher.block_size
        self._padding = padding or PKCS7Padding(cipher.block_size)

    @staticmethod
    def _xor_bytes(a: bytes, b: bytes) -> bytes:
        return bytes(x ^ y for x, y in zip(a, b))

    def _check_iv(self, iv: bytes) -> None:
        if len(iv) != self._block_size:
            raise ValueError(f"IV tam olarak {self._block_size} bayt olmalıdır.")

    def encrypt(self, plaintext: bytes, iv: bytes) -> bytes:
        self._check_iv(iv)
        padded = self._padding.pad(plaintext)
        previous = iv
        output = bytearray()

        for offset in range(0, len(padded), self._block_size):
            block = padded[offset: offset + self._block_size]
            mixed = self._xor_bytes(block, previous)        # P_i ⊕ C_(i-1)
            encrypted = self._cipher.encrypt_block(mixed)   # E_K(...)
            output += encrypted
            previous = encrypted                            # Zincirleme
        return bytes(output)

    def decrypt(self, ciphertext: bytes, iv: bytes) -> bytes:
        self._check_iv(iv)
        if not ciphertext or len(ciphertext) % self._block_size != 0:
            raise DecryptionError()

        previous = iv
        output = bytearray()
        for offset in range(0, len(ciphertext), self._block_size):
            block = ciphertext[offset: offset + self._block_size]
            decrypted = self._cipher.decrypt_block(block)   # D_K(C_i)
            output += self._xor_bytes(decrypted, previous)  # ... ⊕ C_(i-1)
            previous = block
        return self._padding.unpad(bytes(output))


# =============================================================================
# 6) AES-128-CBC KOLAYLIK SINIFI (RASTGELE IV İLE)
# =============================================================================
class AES128CBC:
    """
    Uygulama katmanının kullanacağı yüksek seviyeli AES-128-CBC arayüzü.

    Her encrypt() çağrısında `secrets` ile YENİ ve RASTGELE bir IV üretilir.
    Neden önemli? Aynı anahtar ve aynı IV ile aynı mesaj iki kez şifrelenirse
    aynı şifreli metin oluşur; saldırgan "aynı mesaj tekrar gönderildi"
    bilgisini edinir. Rastgele IV ile aynı mesaj her seferinde farklı görünür.
    IV gizli değildir; şifreli metinle birlikte (veritabanında) saklanır.
    """

    KEY_SIZE = AES128.KEY_SIZE
    IV_SIZE = AES128.block_size

    def __init__(self, key: bytes):
        self._mode = CBCMode(AES128(key), PKCS7Padding(AES128.block_size))

    @classmethod
    def generate_key(cls) -> bytes:
        """Kriptografik olarak güvenli rastgele 16 baytlık AES oturum anahtarı."""
        return secrets.token_bytes(cls.KEY_SIZE)

    @classmethod
    def generate_iv(cls) -> bytes:
        """Kriptografik olarak güvenli rastgele 16 baytlık IV."""
        return secrets.token_bytes(cls.IV_SIZE)

    def encrypt(self, plaintext: bytes) -> tuple[bytes, bytes]:
        """Düz metni şifreler; (iv, ciphertext) ikilisini döndürür."""
        iv = self.generate_iv()
        return iv, self._mode.encrypt(plaintext, iv)

    def decrypt(self, iv: bytes, ciphertext: bytes) -> bytes:
        """IV ve şifreli metinden düz metni geri elde eder."""
        return self._mode.decrypt(ciphertext, iv)
