"""
REST API ve 3 kullanıcı izolasyonu uçtan uca testleri (README2 - Adım 3).

Çalıştırma (backend klasöründen):
    python manage.py test

Test 1: A -> B mesajı; B düz metni görür.
Test 2: C, A-B mesajını yalnızca şifreli görür; açma denemesi başarısız olur.
Test 3: Veritabanı tablolarında ve loglarda düz metin yoktur.
"""

from __future__ import annotations

from django.conf import settings
from django.db import connection
from django.test import TestCase, override_settings
from rest_framework.test import APIClient

from crypto_engine.key_vault import PrivateKeyVault
from crypto_engine.rsa import RSA, RSAPrivateKey, RSAPublicKey
from messaging.models import Message, PairSession, User

# Testlerin hızlı çalışması için parola özeti tekrar sayısı düşürülür.
TEST_CRYPTOBOOK = {**settings.CRYPTOBOOK, "PASSWORD_HASH_ITERATIONS": 10}

PASSWORDS = {"user_a": "ParolaA-123", "user_b": "ParolaB-123", "user_c": "ParolaC-123"}


@override_settings(CRYPTOBOOK=TEST_CRYPTOBOOK)
class CryptoBookApiTests(TestCase):
    def setUp(self):
        self.tokens: dict[str, str] = {}
        self.users: dict[str, dict] = {}
        for username, password in PASSWORDS.items():
            response = APIClient().post(
                "/api/auth/register/", {"username": username, "password": password}, format="json"
            )
            self.assertEqual(response.status_code, 201, response.content)
            self.tokens[username] = response.data["token"]
            self.users[username] = response.data["user"]

    def client_for(self, username: str) -> APIClient:
        client = APIClient()
        client.credentials(HTTP_AUTHORIZATION=f"Bearer {self.tokens[username]}")
        return client

    def send(self, sender: str, recipient: str, text: str):
        return self.client_for(sender).post(
            f"/api/conversations/{self.users[recipient]['id']}/", {"text": text}, format="json"
        )

    # ------------------------------------------------------------------
    # Kayıt / Giriş
    # ------------------------------------------------------------------
    def test_register_stores_hashed_password_and_encrypted_private_key(self):
        user = User.objects.get(username="user_a")
        self.assertTrue(user.password_hash.startswith("pbkdf2_sha256$"))
        self.assertNotIn(PASSWORDS["user_a"], user.password_hash)
        self.assertEqual(int(user.rsa_public_n, 16).bit_length(), settings.CRYPTOBOOK["RSA_KEY_SIZE"])

        # rsa_private_d düz değil; kasa ile çözülen d gerçekten açık anahtarla eşleşmeli.
        vault = PrivateKeyVault(settings.CRYPTOBOOK["PRIVATE_KEY_VAULT_SECRET"])
        d = vault.decrypt_int(user.rsa_private_d)
        self.assertNotIn(format(d, "x"), user.rsa_private_d)
        public_key = RSAPublicKey(n=int(user.rsa_public_n, 16), e=int(user.rsa_public_e, 16))
        rsa = RSA(key_size=public_key.n.bit_length())
        ciphertext = rsa.encrypt(b"dogrulama", public_key)
        self.assertEqual(rsa.decrypt(ciphertext, RSAPrivateKey(n=public_key.n, d=d)), b"dogrulama")

    def test_register_validation_and_duplicates(self):
        client = APIClient()
        self.assertEqual(
            client.post("/api/auth/register/", {"username": "user_a", "password": "baskaParola1"}, format="json").status_code,
            409,
        )
        self.assertEqual(
            client.post("/api/auth/register/", {"username": "x", "password": "123"}, format="json").status_code,
            400,
        )

    def test_login(self):
        client = APIClient()
        ok = client.post("/api/auth/login/", {"username": "user_b", "password": PASSWORDS["user_b"]}, format="json")
        self.assertEqual(ok.status_code, 200)
        self.assertEqual(ok.data["user"]["username"], "user_b")
        self.assertNotIn("password_hash", ok.data["user"])
        self.assertNotIn("rsa_private_d", ok.data["user"])

        wrong = client.post("/api/auth/login/", {"username": "user_b", "password": "yanlis"}, format="json")
        self.assertEqual(wrong.status_code, 401)
        missing = client.post("/api/auth/login/", {"username": "yok", "password": "yanlis"}, format="json")
        self.assertEqual(missing.status_code, 401)

    def test_token_required_and_tamper_proof(self):
        self.assertEqual(APIClient().get("/api/users/").status_code, 401)

        token = self.tokens["user_c"]
        payload, signature = token.split(".")
        tampered = APIClient()
        tampered.credentials(HTTP_AUTHORIZATION=f"Bearer {payload}.{signature[:-2]}AA")
        self.assertEqual(tampered.get("/api/auth/me/").status_code, 401)

    def test_user_list_excludes_self(self):
        response = self.client_for("user_a").get("/api/users/")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(sorted(u["username"] for u in response.data), ["user_b", "user_c"])
        self.assertTrue(all(len(u["public_key_fingerprint"]) == 24 for u in response.data))

    # ------------------------------------------------------------------
    # Test 1: İkili iletişim
    # ------------------------------------------------------------------
    def test_pair_communication(self):
        text = "Merhaba B! Bu mesajı yalnızca sen okuyabilirsin. ğüşıöç"
        sent = self.send("user_a", "user_b", text)
        self.assertEqual(sent.status_code, 201, sent.content)
        self.assertEqual(sent.data["text"], text)

        conversation = self.client_for("user_b").get(f"/api/conversations/{self.users['user_a']['id']}/")
        self.assertEqual(conversation.status_code, 200)
        self.assertEqual(len(conversation.data["messages"]), 1)
        received = conversation.data["messages"][0]
        self.assertEqual(received["text"], text)
        self.assertFalse(received["is_mine"])
        self.assertNotIn(text.encode("utf-8").hex(), received["ciphertext"])

        reply = self.send("user_b", "user_a", "Aldım, teşekkürler A.")
        self.assertEqual(reply.status_code, 201)
        texts = [m["text"] for m in self.client_for("user_a").get(
            f"/api/conversations/{self.users['user_b']['id']}/"
        ).data["messages"]]
        self.assertEqual(texts, [text, "Aldım, teşekkürler A."])

    def test_one_independent_session_per_pair(self):
        self.send("user_a", "user_b", "1")
        self.send("user_b", "user_a", "2")
        self.send("user_a", "user_c", "3")
        self.send("user_c", "user_b", "4")

        self.assertEqual(PairSession.objects.count(), 3)
        wrapped_keys = set()
        for session in PairSession.objects.all():
            self.assertNotEqual(session.enc_aes_key_user1, session.enc_aes_key_user2)
            wrapped_keys.update({session.enc_aes_key_user1, session.enc_aes_key_user2})
        self.assertEqual(len(wrapped_keys), 6)

    def test_invalid_recipients(self):
        self.assertEqual(self.send("user_a", "user_a", "kendime").status_code, 400)
        missing = self.client_for("user_a").post(
            "/api/conversations/00000000-0000-0000-0000-000000000000/", {"text": "x"}, format="json"
        )
        self.assertEqual(missing.status_code, 404)
        too_long = self.send("user_a", "user_b", "x" * (settings.CRYPTOBOOK["MAX_MESSAGE_LENGTH"] + 1))
        self.assertEqual(too_long.status_code, 400)

    # ------------------------------------------------------------------
    # Test 2: 3. kişi izolasyonu (tüm ikililer için)
    # ------------------------------------------------------------------
    def test_third_party_sees_only_ciphertext_for_every_pair(self):
        scenarios = [("user_a", "user_b", "user_c"), ("user_a", "user_c", "user_b"), ("user_b", "user_c", "user_a")]
        for sender, recipient, outsider in scenarios:
            text = f"{sender} -> {recipient}: gizli içerik {outsider} göremez"
            self.assertEqual(self.send(sender, recipient, text).status_code, 201)

            # Dışarıdaki kişinin kendi sohbetlerinde bu mesaj yer almaz.
            for member in (sender, recipient):
                own = self.client_for(outsider).get(f"/api/conversations/{self.users[member]['id']}/")
                self.assertNotIn(text, [m["text"] for m in own.data["messages"]])

            feed = self.client_for(outsider).get("/api/network-feed/")
            self.assertEqual(feed.status_code, 200)
            items = [
                item for item in feed.data["items"]
                if {u["username"] for u in item["pair"]} == {sender, recipient}
            ]
            self.assertTrue(items, f"{outsider} akışında {sender}-{recipient} mesajı yok")
            for item in items:
                self.assertNotIn("text", item)
                self.assertFalse(item["decryption_attempt"]["succeeded"])
                self.assertEqual(len(item["iv"]), 32)
                self.assertNotIn(text, str(item))

        # Üyesi olunan ikililer ağ akışında görünmez.
        own_feed = self.client_for("user_a").get("/api/network-feed/").data["items"]
        self.assertTrue(all("user_a" not in {u["username"] for u in i["pair"]} for i in own_feed))

    # ------------------------------------------------------------------
    # Test 3: Veritabanı ve log kontrolü
    # ------------------------------------------------------------------
    def test_database_and_logs_contain_no_plaintext(self):
        text = "COK-GIZLI-DUZ-METIN-12345"
        with self.assertLogs("cryptobook", level="INFO") as captured:
            self.send("user_a", "user_b", text)
            self.client_for("user_b").get(f"/api/conversations/{self.users['user_a']['id']}/")

        log_output = "\n".join(captured.output)
        self.assertNotIn(text, log_output)
        self.assertIn("ciphertext=", log_output)
        message = Message.objects.get()
        self.assertIn(message.ciphertext, log_output)
        self.assertIn(message.iv, log_output)

        # Ham SQL ile tüm tablolardaki tüm sütunlar taranır.
        with connection.cursor() as cursor:
            for table in ("users", "pair_sessions", "messages"):
                cursor.execute(f"SELECT * FROM {table}")
                for row in cursor.fetchall():
                    row_text = " ".join(str(value) for value in row)
                    self.assertNotIn(text, row_text)
                    for password in PASSWORDS.values():
                        self.assertNotIn(password, row_text)

    def test_identical_messages_have_different_ciphertext(self):
        self.send("user_a", "user_b", "ayni mesaj")
        self.send("user_a", "user_b", "ayni mesaj")
        first, second = Message.objects.all()
        self.assertNotEqual(first.iv, second.iv)
        self.assertNotEqual(first.ciphertext, second.ciphertext)
