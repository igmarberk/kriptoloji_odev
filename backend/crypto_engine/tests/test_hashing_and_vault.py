"""
SHA-256, HMAC-SHA256, PBKDF2, parola özeti, gizli anahtar kasası ve
yalnızca (n, d) ile RSA çözme testleri.

Resmî test vektörleri:
    - SHA-256 : FIPS 180-4 örnekleri ("abc", boş metin, 448 bitlik mesaj)
    - HMAC    : RFC 4231 Test Durumu 2
    - PBKDF2  : RFC 7914 Bölüm 11 (PBKDF2-HMAC-SHA256)
"""

import unittest

from crypto_engine.exceptions import DecryptionError, InvalidKeyError
from crypto_engine.key_vault import PrivateKeyVault
from crypto_engine.password_hasher import PasswordHasher
from crypto_engine.rsa import RSA, RSAPrivateKey
from crypto_engine.sha256 import (
    HMACSHA256,
    INITIAL_HASH,
    ROUND_CONSTANTS,
    SHA256,
    constant_time_equals,
    pbkdf2_hmac_sha256,
)


class SHA256Tests(unittest.TestCase):
    def test_constants(self):
        self.assertEqual(INITIAL_HASH[0], 0x6A09E667)
        self.assertEqual(INITIAL_HASH[7], 0x5BE0CD19)
        self.assertEqual(ROUND_CONSTANTS[0], 0x428A2F98)
        self.assertEqual(ROUND_CONSTANTS[63], 0xC67178F2)

    def test_fips_180_4_vectors(self):
        self.assertEqual(
            SHA256(b"abc").hexdigest(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        )
        self.assertEqual(
            SHA256(b"").hexdigest(),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        )
        self.assertEqual(
            SHA256(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq").hexdigest(),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
        )

    def test_incremental_update_equals_single_call(self):
        data = bytes(range(256)) * 3
        h = SHA256()
        for i in range(0, len(data), 7):
            h.update(data[i: i + 7])
        self.assertEqual(h.digest(), SHA256(data).digest())

    def test_avalanche_effect(self):
        a = int.from_bytes(SHA256(b"Merhaba").digest(), "big")
        b = int.from_bytes(SHA256(b"merhaba").digest(), "big")
        changed_bits = bin(a ^ b).count("1")
        self.assertGreater(changed_bits, 80)  # 256 bitin yaklaşık yarısı değişmeli


class HMACAndPBKDF2Tests(unittest.TestCase):
    def test_rfc4231_case2(self):
        self.assertEqual(
            HMACSHA256.compute(b"Jefe", b"what do ya want for nothing?").hex(),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843",
        )

    def test_rfc7914_pbkdf2_vector(self):
        self.assertEqual(
            pbkdf2_hmac_sha256(b"passwd", b"salt", 1, 64).hex(),
            "55ac046e56e3089fec1691c22544b605f94185216dde0465e68b9d57c20dacbc"
            "49ca9cccf179b645991664b39d77ef317c71b845b1e30bd509112041d3a19783",
        )

    def test_constant_time_equals(self):
        self.assertTrue(constant_time_equals(b"abc", b"abc"))
        self.assertFalse(constant_time_equals(b"abc", b"abd"))
        self.assertFalse(constant_time_equals(b"abc", b"abcd"))


class PasswordHasherTests(unittest.TestCase):
    def setUp(self):
        self.hasher = PasswordHasher(iterations=50)

    def test_hash_and_verify(self):
        encoded = self.hasher.hash("Gizli!Parola123")
        self.assertTrue(encoded.startswith("pbkdf2_sha256$50$"))
        self.assertNotIn("Gizli!Parola123", encoded)
        self.assertTrue(self.hasher.verify("Gizli!Parola123", encoded))
        self.assertFalse(self.hasher.verify("gizli!parola123", encoded))

    def test_same_password_different_salt(self):
        self.assertNotEqual(self.hasher.hash("ayni"), self.hasher.hash("ayni"))

    def test_malformed_hash(self):
        self.assertFalse(self.hasher.verify("x", "bozuk"))
        self.assertFalse(self.hasher.verify("x", "md5$1$00$00"))


class PrivateKeyVaultTests(unittest.TestCase):
    def setUp(self):
        self.vault = PrivateKeyVault("test-ana-sir-en-az-16-karakter")

    def test_roundtrip(self):
        for value in [0, 1, 65537, 2**1023 + 12345]:
            token = self.vault.encrypt_int(value)
            self.assertNotIn(format(value, "x"), token.split(":")[1] if value > 255 else "")
            self.assertEqual(self.vault.decrypt_int(token), value)

    def test_tampering_detected(self):
        token = self.vault.encrypt_int(2**512 + 7)
        iv, ciphertext, tag = token.split(":")
        flipped = ("0" if ciphertext[0] != "0" else "1") + ciphertext[1:]
        with self.assertRaises(DecryptionError):
            self.vault.decrypt_int(f"{iv}:{flipped}:{tag}")

    def test_other_secret_cannot_decrypt(self):
        token = self.vault.encrypt_int(123456789)
        with self.assertRaises(DecryptionError):
            PrivateKeyVault("baska-bir-ana-sir-1234567").decrypt_int(token)

    def test_short_secret_rejected(self):
        with self.assertRaises(InvalidKeyError):
            PrivateKeyVault("kisa")


class RSAPrivateExponentOnlyTests(unittest.TestCase):
    """README2 şeması yalnızca (n, d) saklar; CRT olmadan çözme de çalışmalı."""

    def test_decrypt_with_n_and_d_only(self):
        rsa = RSA(key_size=1024)
        pair = rsa.generate_key_pair()
        minimal = RSAPrivateKey(n=pair.private_key.n, d=pair.private_key.d)
        self.assertFalse(minimal.has_crt_parameters)
        ciphertext = rsa.encrypt(b"16 bayt aes key!", pair.public_key)
        self.assertEqual(rsa.decrypt(ciphertext, minimal), b"16 bayt aes key!")
        self.assertEqual(RSAPrivateKey.from_dict(minimal.to_dict()), minimal)


if __name__ == "__main__":
    unittest.main(verbosity=2)
