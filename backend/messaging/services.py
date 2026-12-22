"""
messaging/services.py
=====================

İş mantığı katmanı. Görünümler (views) HTTP ile, bu katman uygulama kuralları
ile, crypto_engine ise yalnızca matematik ile ilgilenir:

    Angular  ->  views.py (HTTP/JSON)  ->  services.py (iş kuralları)  ->  crypto_engine (RSA/AES/SHA-256)
                                              |
                                              v
                                       models.py (PostgreSQL)

Kriptografik akış (README2):
    Kayıt     : parola -> PBKDF2-SHA256 + tuz ; RSA anahtar çifti üret ; d'yi kasada şifrele
    İlk mesaj : ikiliye özel rastgele AES-128 anahtarı ; iki kullanıcının RSA açık
                anahtarlarıyla ayrı ayrı şifrele (pair_sessions)
    Mesaj     : gönderenin kopyasını kendi RSA gizli anahtarıyla aç ; AES-128-CBC +
                rastgele IV ile şifrele ; yalnızca iv + ciphertext kaydet ve logla
    Okuma     : yalnızca ikilinin üyesi kendi kopyasını açıp düz metni görebilir
    Ağ akışı  : üye olunmayan ikililerin mesajları yalnızca şifreli gösterilir;
                gözlemcinin kendi gizli anahtarıyla açma denemesi başarısız olur
"""

from __future__ import annotations

import base64
import logging
from dataclasses import dataclass

from django.conf import settings
from django.db import IntegrityError, transaction
from django.db.models import Q

from crypto_engine.exceptions import DecryptionError
from crypto_engine.hybrid import EncryptedMessage, HybridCryptoService
from crypto_engine.key_vault import PrivateKeyVault
from crypto_engine.password_hasher import PasswordHasher
from crypto_engine.rsa import RSA, RSAPrivateKey, RSAPublicKey
from crypto_engine.sha256 import SHA256

from .models import Message, PairSession, User

audit_log = logging.getLogger("cryptobook.audit")


# =============================================================================
# Hata sınıfları (HTTP'den bağımsız; views.py bunları HTTP yanıtlarına çevirir)
# =============================================================================
class ServiceError(Exception):
    """İş kuralı ihlallerinin ortak atası."""


class UsernameTakenError(ServiceError):
    pass


class UserNotFoundError(ServiceError):
    pass


class InvalidRecipientError(ServiceError):
    pass


class NotAPairMemberError(ServiceError):
    pass


# =============================================================================
# Kriptografi bileşenlerinin ayarlardan oluşturulması
# =============================================================================
def _config(name: str):
    return settings.CRYPTOBOOK[name]


def _hybrid() -> HybridCryptoService:
    return HybridCryptoService(RSA(key_size=_config("RSA_KEY_SIZE")))


def _vault() -> PrivateKeyVault:
    return PrivateKeyVault(_config("PRIVATE_KEY_VAULT_SECRET"))


def _password_hasher() -> PasswordHasher:
    return PasswordHasher(iterations=_config("PASSWORD_HASH_ITERATIONS"))


# =============================================================================
# Anahtar işlemleri
# =============================================================================
class KeyService:
    @staticmethod
    def public_key_of(user: User) -> RSAPublicKey:
        return RSAPublicKey(n=int(user.rsa_public_n, 16), e=int(user.rsa_public_e, 16))

    @staticmethod
    def private_key_of(user: User) -> RSAPrivateKey:
        """d, veritabanında şifreli durur; yalnızca bu istek süresince bellekte çözülür."""
        d = _vault().decrypt_int(user.rsa_private_d)
        return RSAPrivateKey(n=int(user.rsa_public_n, 16), d=d)

    @staticmethod
    def fingerprint(user: User) -> str:
        """
        Açık anahtarın SHA-256 parmak izi (arayüzün üst barında gösterilir).
        Örn. "3fa1:9c0e:77b2:d415:0a6e"
        """
        digest = SHA256(f"{user.rsa_public_n}:{user.rsa_public_e}".encode("ascii")).hexdigest()
        return ":".join(digest[i: i + 4] for i in range(0, 20, 4))


# =============================================================================
# Hesap işlemleri (Register / Login)
# =============================================================================
class AccountService:
    @staticmethod
    def register(username: str, password: str) -> User:
        if User.objects.filter(username__iexact=username).exists():
            raise UsernameTakenError()

        # 1) Parola özeti (SHA-256 + tuz)
        password_hash = _password_hasher().hash(password)

        # 2) Kullanıcıya özel RSA anahtar çifti (sıfırdan yazılmış RSA sınıfı)
        key_pair = _hybrid().generate_user_key_pair()

        # 3) Gizli üs d, sunucu ana sırrıyla şifrelenerek saklanır
        encrypted_d = _vault().encrypt_int(key_pair.private_key.d)

        try:
            with transaction.atomic():
                user = User.objects.create(
                    username=username,
                    password_hash=password_hash,
                    rsa_public_e=format(key_pair.public_key.e, "x"),
                    rsa_public_n=format(key_pair.public_key.n, "x"),
                    rsa_private_d=encrypted_d,
                )
        except IntegrityError as exc:  # Eşzamanlı aynı kullanıcı adı kaydı
            raise UsernameTakenError() from exc

        audit_log.info(
            "Kullanıcı kaydı: kullanici=%s rsa_bit=%d acik_anahtar_parmak_izi=%s",
            user.username,
            key_pair.public_key.n.bit_length(),
            KeyService.fingerprint(user),
        )
        return user

    # Kullanıcı bulunamadığında da aynı sürede yanıt vermek için kullanılan sahte özet.
    _DUMMY_HASH: str | None = None

    @classmethod
    def authenticate(cls, username: str, password: str) -> User | None:
        hasher = _password_hasher()
        user = User.objects.filter(username__iexact=username).first()
        if user is None:
            # Zamanlama farkıyla "bu kullanıcı adı var mı?" bilgisinin sızmasını önler.
            if cls._DUMMY_HASH is None:
                cls._DUMMY_HASH = hasher.hash("sahte-parola")
            hasher.verify(password, cls._DUMMY_HASH)
            audit_log.info("Başarısız giriş denemesi: kullanici=%s", username)
            return None

        if not hasher.verify(password, user.password_hash):
            audit_log.info("Başarısız giriş denemesi: kullanici=%s", username)
            return None

        audit_log.info("Giriş: kullanici=%s", user.username)
        return user


# =============================================================================
# İkili oturumlar (A-B, A-C, B-C)
# =============================================================================
class PairSessionService:
    @staticmethod
    def _ordered(a: User, b: User) -> tuple[User, User]:
        return (a, b) if str(a.id) < str(b.id) else (b, a)

    @classmethod
    def find(cls, a: User, b: User) -> PairSession | None:
        user1, user2 = cls._ordered(a, b)
        return PairSession.objects.filter(user1=user1, user2=user2).first()

    @classmethod
    def get_or_create(cls, a: User, b: User) -> PairSession:
        existing = cls.find(a, b)
        if existing:
            return existing

        user1, user2 = cls._ordered(a, b)
        hybrid = _hybrid()

        # İkiliye özel 128 bitlik rastgele AES anahtarı. Veritabanına düz yazılmaz;
        # yalnızca iki üyenin RSA açık anahtarlarıyla şifrelenmiş kopyaları saklanır.
        session_key = hybrid.generate_session_key()
        enc_user1 = hybrid.wrap_session_key(session_key, KeyService.public_key_of(user1)).hex()
        enc_user2 = hybrid.wrap_session_key(session_key, KeyService.public_key_of(user2)).hex()
        del session_key

        try:
            with transaction.atomic():
                session = PairSession.objects.create(
                    user1=user1, user2=user2, enc_aes_key_user1=enc_user1, enc_aes_key_user2=enc_user2
                )
        except IntegrityError:
            # Aynı anda iki istek oturum açmaya çalıştıysa diğerinin kaydı kullanılır.
            return cls.find(a, b)

        audit_log.info(
            "Yeni ikili oturum: oturum=%s ikili=%s-%s (AES-128 anahtarı yalnızca iki üyenin RSA açık anahtarıyla şifrelendi)",
            session.id,
            user1.username,
            user2.username,
        )
        return session

    @staticmethod
    def session_key_for(session: PairSession, user: User, private_key: RSAPrivateKey | None = None) -> bytes:
        """Üyenin kendi şifreli kopyasını kendi RSA gizli anahtarıyla açar."""
        if user.id == session.user1_id:
            wrapped = session.enc_aes_key_user1
        elif user.id == session.user2_id:
            wrapped = session.enc_aes_key_user2
        else:
            raise NotAPairMemberError()

        private_key = private_key or KeyService.private_key_of(user)
        return _hybrid().unwrap_session_key(bytes.fromhex(wrapped), private_key)

    @staticmethod
    def outsider_can_unwrap(session: PairSession, outsider_private_key: RSAPrivateKey) -> bool:
        """
        3. kişi senaryosu: Gözlemci, ikilinin iki şifreli AES kopyasını da KENDİ
        gizli anahtarıyla açmayı dener. Kopyalar başka açık anahtarlarla
        şifrelendiği için RSA dolgu doğrulaması başarısız olur.
        """
        hybrid = _hybrid()
        for wrapped in (session.enc_aes_key_user1, session.enc_aes_key_user2):
            try:
                hybrid.unwrap_session_key(bytes.fromhex(wrapped), outsider_private_key)
                return True
            except DecryptionError:
                continue
        return False


# =============================================================================
# Mesajlar
# =============================================================================
@dataclass(frozen=True)
class ConversationMessage:
    message: Message
    text: str | None          # Yalnızca ikili üyesine döner; çözülemezse None


class MessageService:
    @staticmethod
    def _get_partner(user: User, partner_id) -> User:
        try:
            partner = User.objects.get(id=partner_id)
        except User.DoesNotExist as exc:
            raise UserNotFoundError() from exc
        if partner.id == user.id:
            raise InvalidRecipientError()
        return partner

    @classmethod
    def send(cls, sender: User, recipient_id, text: str) -> ConversationMessage:
        recipient = cls._get_partner(sender, recipient_id)
        session = PairSessionService.get_or_create(sender, recipient)
        session_key = PairSessionService.session_key_for(session, sender)

        encrypted = _hybrid().encrypt_message(text, session_key)   # AES-128-CBC + rastgele IV
        message = Message.objects.create(
            session=session,
            sender=sender,
            ciphertext=encrypted.ciphertext_hex,
            iv=encrypted.iv_hex,
        )

        # Log satırında düz metin YOK: yalnızca IV ve şifreli içerik.
        audit_log.info(
            "Mesaj kaydedildi: mesaj=%s oturum=%s gonderen=%s iv=%s ciphertext=%s",
            message.id,
            session.id,
            sender.username,
            encrypted.iv_hex,
            encrypted.ciphertext_hex,
        )
        return ConversationMessage(message=message, text=text)

    @classmethod
    def conversation(cls, user: User, partner_id) -> tuple[User, PairSession | None, list[ConversationMessage]]:
        partner = cls._get_partner(user, partner_id)
        session = PairSessionService.find(user, partner)
        if session is None:
            return partner, None, []

        session_key = PairSessionService.session_key_for(session, user)
        hybrid = _hybrid()
        items = []
        for message in session.messages.select_related("sender"):
            try:
                text = hybrid.decrypt_message(
                    EncryptedMessage(iv=bytes.fromhex(message.iv), ciphertext=bytes.fromhex(message.ciphertext)),
                    session_key,
                )
            except (DecryptionError, ValueError):
                audit_log.warning("Mesaj çözülemedi: mesaj=%s oturum=%s", message.id, session.id)
                text = None
            items.append(ConversationMessage(message=message, text=text))
        return partner, session, items

    @staticmethod
    def network_feed(viewer: User) -> list[dict]:
        """
        Gözlemcinin ÜYE OLMADIĞI ikililerin mesaj trafiği (README2 sağ sütun).
        Düz metin hiçbir koşulda hesaplanmaz ve döndürülmez.
        """
        sessions = PairSession.objects.exclude(Q(user1=viewer) | Q(user2=viewer))
        messages = (
            Message.objects.filter(session__in=sessions)
            .select_related("session__user1", "session__user2", "sender")
            .order_by("-created_at")[: _config("NETWORK_FEED_LIMIT")]
        )

        viewer_private_key = KeyService.private_key_of(viewer)
        attempt_cache: dict = {}
        feed = []
        for message in messages:
            session = message.session
            if session.id not in attempt_cache:
                attempt_cache[session.id] = PairSessionService.outsider_can_unwrap(session, viewer_private_key)

            feed.append(
                {
                    "message": message,
                    "session": session,
                    "ciphertext_base64": base64.b64encode(bytes.fromhex(message.ciphertext)).decode("ascii"),
                    "decryption_succeeded": attempt_cache[session.id],
                }
            )
        return feed
