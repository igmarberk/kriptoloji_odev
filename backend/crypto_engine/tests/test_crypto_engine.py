"""
crypto_engine testleri
======================

Çalıştırma (backend klasöründen):
    python -m unittest discover -s crypto_engine/tests -t . -v

Testler üç gruba ayrılır:
    1. RSA       : Sayılar teorisi, Miller-Rabin, ders kitabı örneği, anahtar üretimi
    2. AES-128   : Resmî standart test vektörleri (FIPS-197, NIST SP 800-38A),
                   PKCS#7 ve CBC davranışı
    3. Hibrit    : A, B, C kullanıcı izolasyonu senaryosu

Resmî test vektörleri, kodun "çalışıyor gibi görünmesi" yerine standartla
BİREBİR aynı sonucu ürettiğini kanıtlar.
"""

import unittest

from crypto_engine.aes import (
    AES128,
    AES128CBC,
    CBCMode,
    GaloisField256,
    INV_SBOX,
    PKCS7Padding,
    RCON,
    SBOX,
)
from crypto_engine.exceptions import DecryptionError, InvalidKeyError
from crypto_engine.hybrid import EncryptedMessage, HybridCryptoService
from crypto_engine.rsa import RSA, NumberTheory, PrimeGenerator, RSAPrivateKey, RSAPublicKey

# Testlerin hızlı çalışması için 1024 bit kullanılır; uygulamanın varsayılanı 2048 bittir.
TEST_KEY_SIZE = 1024


# =============================================================================
# 1) RSA TESTLERİ
# =============================================================================
class NumberTheoryTests(unittest.TestCase):
    def test_gcd(self):
        self.assertEqual(NumberTheory.gcd(48, 18), 6)
        self.assertEqual(NumberTheory.gcd(17, 3120), 1)

    def test_extended_gcd_identity(self):
        # a*x + b*y = EBOB(a, b) eşitliği sağlanmalı
        for a, b in [(240, 46), (65537, 3120), (17, 3120), (99, 78)]:
            g, x, y = NumberTheory.extended_gcd(a, b)
            self.assertEqual(a * x + b * y, g)
            self.assertEqual(g, NumberTheory.gcd(a, b))

    def test_mod_inverse(self):
        # Ders kitabı örneği: e = 17, φ(n) = 3120 -> d = 2753
        self.assertEqual(NumberTheory.mod_inverse(17, 3120), 2753)
        with self.assertRaises(ValueError):
            NumberTheory.mod_inverse(6, 9)  # EBOB = 3, ters yok

    def test_mod_pow_matches_definition(self):
        self.assertEqual(NumberTheory.mod_pow(3, 13, 7), 3)
        # Kendi gerçeklememiz, Python'un yerleşik pow() sonucuyla (yalnızca
        # doğrulama amaçlı) karşılaştırılır.
        cases = [(2, 10, 1000), (123456789, 987654321, 1_000_000_007), (5, 0, 13)]
        for base, exponent, modulus in cases:
            self.assertEqual(NumberTheory.mod_pow(base, exponent, modulus), pow(base, exponent, modulus))


class MillerRabinTests(unittest.TestCase):
    def setUp(self):
        self.generator = PrimeGenerator()

    def test_known_primes(self):
        for p in [2, 3, 5, 7919, 104729, 2**61 - 1, 2**127 - 1]:
            self.assertTrue(self.generator.is_probable_prime(p), p)

    def test_known_composites(self):
        # 561, 41041, 825265: Carmichael sayıları (Fermat testini kandırırlar,
        # Miller-Rabin'i kandıramazlar). 2^67 - 1 = 193707721 * 761838257287.
        for n in [0, 1, 4, 561, 41041, 825265, 2**67 - 1, (2**61 - 1) * (2**31 - 1)]:
            self.assertFalse(self.generator.is_probable_prime(n), n)

    def test_generated_prime_has_exact_bit_length(self):
        prime = self.generator.generate_prime(256)
        self.assertEqual(prime.bit_length(), 256)
        self.assertTrue(self.generator.is_probable_prime(prime))


class RSATextbookExampleTests(unittest.TestCase):
    """Küçük sayılarla elle doğrulanabilen klasik örnek: p = 61, q = 53."""

    def test_textbook_example(self):
        p, q, e = 61, 53, 17
        n = p * q                       # 3233
        phi = (p - 1) * (q - 1)         # 3120
        d = NumberTheory.mod_inverse(e, phi)
        self.assertEqual(d, 2753)

        public_key = RSAPublicKey(n=n, e=e)
        private_key = RSAPrivateKey(
            n=n, d=d, p=p, q=q,
            d_p=d % (p - 1), d_q=d % (q - 1), q_inv=NumberTheory.mod_inverse(q, p),
        )
        c = RSA.raw_encrypt(65, public_key)
        self.assertEqual(c, 2790)                                  # 65^17 mod 3233
        self.assertEqual(RSA.raw_decrypt(c, private_key), 65)      # 2790^2753 mod 3233 (CRT)


class RSAKeyPairTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rsa = RSA(key_size=TEST_KEY_SIZE)
        cls.key_pair = cls.rsa.generate_key_pair()
        cls.other_key_pair = cls.rsa.generate_key_pair()

    def test_key_mathematics(self):
        pub, priv = self.key_pair.public_key, self.key_pair.private_key
        self.assertEqual(pub.n.bit_length(), TEST_KEY_SIZE)
        self.assertEqual(priv.p * priv.q, pub.n)
        self.assertNotEqual(priv.p, priv.q)
        phi = (priv.p - 1) * (priv.q - 1)
        self.assertEqual((pub.e * priv.d) % phi, 1)               # e·d ≡ 1 (mod φ(n))
        self.assertEqual((priv.q * priv.q_inv) % priv.p, 1)

    def test_crt_decryption_equals_plain_decryption(self):
        pub, priv = self.key_pair.public_key, self.key_pair.private_key
        m = 123456789012345678901234567890
        c = RSA.raw_encrypt(m, pub)
        self.assertEqual(RSA.raw_decrypt(c, priv), NumberTheory.mod_pow(c, priv.d, priv.n))

    def test_encrypt_decrypt_roundtrip(self):
        for message in [b"", b"\x00", b"16 baytlik anah.", "Türkçe ğüşiöç".encode("utf-8")]:
            ciphertext = self.rsa.encrypt(message, self.key_pair.public_key)
            self.assertEqual(len(ciphertext), self.key_pair.public_key.size_in_bytes)
            self.assertEqual(self.rsa.decrypt(ciphertext, self.key_pair.private_key), message)

    def test_padding_makes_encryption_randomized(self):
        message = b"ayni mesaj"
        c1 = self.rsa.encrypt(message, self.key_pair.public_key)
        c2 = self.rsa.encrypt(message, self.key_pair.public_key)
        self.assertNotEqual(c1, c2)

    def test_wrong_private_key_fails(self):
        ciphertext = self.rsa.encrypt(b"gizli oturum key", self.key_pair.public_key)
        with self.assertRaises(DecryptionError):
            self.rsa.decrypt(ciphertext, self.other_key_pair.private_key)

    def test_message_too_long(self):
        max_length = self.key_pair.public_key.size_in_bytes - 11
        self.rsa.encrypt(b"x" * max_length, self.key_pair.public_key)  # sınırda çalışmalı
        with self.assertRaises(ValueError):
            self.rsa.encrypt(b"x" * (max_length + 1), self.key_pair.public_key)

    def test_key_serialization(self):
        pub, priv = self.key_pair.public_key, self.key_pair.private_key
        self.assertEqual(RSAPublicKey.from_dict(pub.to_dict()), pub)
        self.assertEqual(RSAPrivateKey.from_dict(priv.to_dict()), priv)
        self.assertNotIn(format(priv.d, "x"), repr(priv))  # Gizli değer repr'de görünmemeli

    def test_invalid_parameters(self):
        with self.assertRaises(InvalidKeyError):
            RSA(key_size=256)
        with self.assertRaises(InvalidKeyError):
            RSA(public_exponent=4)


# =============================================================================
# 2) AES-128 TESTLERİ
# =============================================================================
class GaloisFieldTests(unittest.TestCase):
    def test_fips197_examples(self):
        # FIPS-197 Bölüm 4.2: {57} • {83} = {c1}, xtime({57}) = {ae}
        self.assertEqual(GaloisField256.multiply(0x57, 0x83), 0xC1)
        self.assertEqual(GaloisField256.xtime(0x57), 0xAE)
        self.assertEqual(GaloisField256.multiply(0x57, 0x13), 0xFE)

    def test_inverse(self):
        for a in range(1, 256):
            self.assertEqual(GaloisField256.multiply(a, GaloisField256.inverse(a)), 1)


class AESTablesTests(unittest.TestCase):
    def test_sbox_known_values(self):
        # FIPS-197 Şekil 7'deki değerler
        self.assertEqual(
            bytes(SBOX[:16]).hex(), "637c777bf26b6fc53001672bfed7ab76"
        )
        self.assertEqual(SBOX[0x53], 0xED)
        self.assertEqual(SBOX[0xFF], 0x16)
        self.assertEqual(len(set(SBOX)), 256)  # S-Box bir permütasyondur

    def test_inverse_sbox(self):
        for x in range(256):
            self.assertEqual(INV_SBOX[SBOX[x]], x)

    def test_rcon(self):
        self.assertEqual(bytes(RCON).hex(), "01020408102040801b36")


class AES128BlockTests(unittest.TestCase):
    def test_fips197_appendix_c1(self):
        """FIPS-197 Ek C.1 - AES-128 resmî test vektörü."""
        key = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
        plaintext = bytes.fromhex("00112233445566778899aabbccddeeff")
        expected = bytes.fromhex("69c4e0d86a7b0430d8cdb78070b4c55a")
        cipher = AES128(key)
        self.assertEqual(cipher.encrypt_block(plaintext), expected)
        self.assertEqual(cipher.decrypt_block(expected), plaintext)

    def test_fips197_appendix_b(self):
        """FIPS-197 Ek B - şifreleme örneği."""
        key = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")
        plaintext = bytes.fromhex("3243f6a8885a308d313198a2e0370734")
        expected = bytes.fromhex("3925841d02dc09fbdc118597196a0b32")
        self.assertEqual(AES128(key).encrypt_block(plaintext), expected)

    def test_key_expansion_last_round_key(self):
        """FIPS-197 Ek A.1 - anahtar genişletmenin son tur anahtarı (w[40..43])."""
        key = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")
        round_keys = AES128(key)._round_keys
        self.assertEqual(len(round_keys), 11)
        self.assertEqual(bytes(round_keys[0]).hex(), key.hex())
        self.assertEqual(bytes(round_keys[10]).hex(), "d014f9a8c9ee2589e13f0cc8b6630ca6")

    def test_invalid_key_size(self):
        for bad_key in [b"", b"kisa", b"x" * 15, b"x" * 17, b"x" * 32]:
            with self.assertRaises(InvalidKeyError):
                AES128(bad_key)


class PKCS7Tests(unittest.TestCase):
    def setUp(self):
        self.padding = PKCS7Padding(16)

    def test_pad_lengths(self):
        self.assertEqual(self.padding.pad(b"MERHABA"), b"MERHABA" + bytes([9]) * 9)
        self.assertEqual(self.padding.pad(b""), bytes([16]) * 16)
        # Tam blok uzunluğundaki veriye bir tam blok dolgu eklenir
        self.assertEqual(self.padding.pad(b"A" * 16), b"A" * 16 + bytes([16]) * 16)

    def test_roundtrip(self):
        for length in range(0, 40):
            data = bytes(range(length))
            self.assertEqual(self.padding.unpad(self.padding.pad(data)), data)

    def test_invalid_padding(self):
        for bad in [b"", b"A" * 15, b"A" * 15 + b"\x00", b"A" * 15 + b"\x11", b"A" * 14 + b"\x01\x02"]:
            with self.assertRaises(DecryptionError):
                self.padding.unpad(bad)


class CBCTests(unittest.TestCase):
    def test_nist_sp800_38a_f21(self):
        """NIST SP 800-38A, F.2.1 CBC-AES128.Encrypt resmî test vektörü."""
        key = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")
        iv = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
        plaintext = bytes.fromhex(
            "6bc1bee22e409f96e93d7e117393172a"
            "ae2d8a571e03ac9c9eb76fac45af8e51"
            "30c81c46a35ce411e5fbc1191a0a52ef"
            "f69f2445df4f9b17ad2b417be66c3710"
        )
        expected = bytes.fromhex(
            "7649abac8119b246cee98e9b12e9197d"
            "5086cb9b507219ee95db113a917678b2"
            "73bed6b8e3c1743b7116e69e22229516"
            "3ff1caa1681fac09120eca307586e1a7"
        )
        mode = CBCMode(AES128(key))
        ciphertext = mode.encrypt(plaintext, iv)
        # 64 bayt tam blok olduğu için PKCS#7 ek bir dolgu bloğu ekler (toplam 80 bayt).
        # İlk 64 bayt NIST vektörüyle birebir aynı olmalıdır.
        self.assertEqual(len(ciphertext), 80)
        self.assertEqual(ciphertext[:64], expected)
        self.assertEqual(mode.decrypt(ciphertext, iv), plaintext)

    def test_identical_blocks_produce_different_ciphertext(self):
        """CBC'de (ECB'nin aksine) aynı düz metin blokları farklı şifreli bloklar üretir."""
        mode = CBCMode(AES128(b"k" * 16))
        ciphertext = mode.encrypt(b"AYNI BLOK 16 BYT" * 2, b"\x00" * 16)
        self.assertNotEqual(ciphertext[:16], ciphertext[16:32])


class AES128CBCTests(unittest.TestCase):
    def setUp(self):
        self.key = AES128CBC.generate_key()
        self.cipher = AES128CBC(self.key)

    def test_roundtrip_various_lengths(self):
        for length in [0, 1, 15, 16, 17, 31, 32, 33, 1000]:
            data = bytes(i % 256 for i in range(length))
            iv, ciphertext = self.cipher.encrypt(data)
            self.assertEqual(len(iv), 16)
            self.assertEqual(len(ciphertext) % 16, 0)
            self.assertEqual(self.cipher.decrypt(iv, ciphertext), data)

    def test_random_iv_each_message(self):
        iv1, c1 = self.cipher.encrypt(b"ayni mesaj")
        iv2, c2 = self.cipher.encrypt(b"ayni mesaj")
        self.assertNotEqual(iv1, iv2)
        self.assertNotEqual(c1, c2)

    def test_wrong_key_does_not_reveal_plaintext(self):
        plaintext = b"Bu mesaj gizlidir ve baskasi okuyamaz."
        iv, ciphertext = self.cipher.encrypt(plaintext)
        wrong = AES128CBC(AES128CBC.generate_key())
        try:
            self.assertNotEqual(wrong.decrypt(iv, ciphertext), plaintext)
        except DecryptionError:
            pass  # Beklenen durum: dolgu doğrulaması başarısız olur


# =============================================================================
# 3) HİBRİT YAPI VE 3 KULLANICI İZOLASYONU
# =============================================================================
class HybridIsolationTests(unittest.TestCase):
    """
    A, B, C kullanıcıları ve A-B, A-C, B-C ikilileri için izolasyon senaryosu.
    """

    PAIRS = (("A", "B"), ("A", "C"), ("B", "C"))

    @classmethod
    def setUpClass(cls):
        cls.service = HybridCryptoService(RSA(key_size=TEST_KEY_SIZE))
        cls.keys = {user: cls.service.generate_user_key_pair() for user in "ABC"}

        cls.session_keys = {}
        cls.wrapped = {}
        for pair in cls.PAIRS:
            session_key = cls.service.generate_session_key()
            cls.session_keys[pair] = session_key
            for member in pair:
                cls.wrapped[(pair, member)] = cls.service.wrap_session_key(
                    session_key, cls.keys[member].public_key
                )

    def _unwrap(self, pair, user):
        return self.service.unwrap_session_key(self.wrapped[(pair, user)], self.keys[user].private_key)

    def test_each_pair_has_independent_session_key(self):
        keys = list(self.session_keys.values())
        self.assertEqual(len(set(keys)), 3)
        for key in keys:
            self.assertEqual(len(key), 16)

    def test_both_members_recover_same_session_key(self):
        for pair in self.PAIRS:
            a, b = pair
            self.assertEqual(self._unwrap(pair, a), self.session_keys[pair])
            self.assertEqual(self._unwrap(pair, b), self.session_keys[pair])

    def test_wrapped_copies_exist_only_for_pair_members(self):
        for pair in self.PAIRS:
            outsider = next(u for u in "ABC" if u not in pair)
            self.assertNotIn((pair, outsider), self.wrapped)

    def test_outsider_cannot_unwrap_pair_key(self):
        for pair in self.PAIRS:
            outsider = next(u for u in "ABC" if u not in pair)
            for member in pair:
                with self.assertRaises(DecryptionError):
                    self.service.unwrap_session_key(
                        self.wrapped[(pair, member)], self.keys[outsider].private_key
                    )

    def test_a_to_b_message_flow_and_c_isolation(self):
        ab = ("A", "B")
        plaintext = "Merhaba B, bu mesajı C okuyamaz! ğüşıöç"

        encrypted = self.service.encrypt_message(plaintext, self._unwrap(ab, "A"))

        # Şifreli metin düz metni içermemeli (veritabanı / log güvenliği)
        self.assertNotIn(plaintext.encode("utf-8"), encrypted.ciphertext)
        self.assertNotIn("Merhaba", encrypted.ciphertext_hex)

        # B çözebilmeli
        self.assertEqual(self.service.decrypt_message(encrypted, self._unwrap(ab, "B")), plaintext)

        # C, kendi elindeki (A-C ve B-C) anahtarlarla çözememeli
        for c_pair in (("A", "C"), ("B", "C")):
            c_key = self._unwrap(c_pair, "C")
            try:
                self.assertNotEqual(self.service.decrypt_message(encrypted, c_key), plaintext)
            except DecryptionError:
                pass

    def test_encrypted_message_serialization(self):
        encrypted = self.service.encrypt_message("test", self.session_keys[("A", "B")])
        restored = EncryptedMessage.from_dict(encrypted.to_dict())
        self.assertEqual(restored, encrypted)
        with self.assertRaises(DecryptionError):
            EncryptedMessage.from_dict({"iv": "zz", "ciphertext": "00"})


if __name__ == "__main__":
    unittest.main(verbosity=2)
