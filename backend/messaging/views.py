"""
messaging/views.py
==================

REST API uçları (yalnızca HTTP katmanı; iş mantığı services.py içindedir).

    POST /api/auth/register/                   Kayıt -> token + kullanıcı
    POST /api/auth/login/                      Giriş -> token + kullanıcı
    GET  /api/auth/me/                         Giriş yapmış kullanıcı
    GET  /api/users/                           Diğer kullanıcılar (sol sütun)
    GET  /api/conversations/<kullanıcı_id>/    İkili sohbet, çözülmüş (orta sütun)
    POST /api/conversations/<kullanıcı_id>/    Mesaj gönder
    GET  /api/network-feed/                    Diğer ikililerin şifreli trafiği (sağ sütun)
    GET  /api/health/                          Sağlık kontrolü
"""

from __future__ import annotations

from rest_framework import status
from rest_framework.permissions import AllowAny
from rest_framework.response import Response
from rest_framework.views import APIView

from .models import User
from .serializers import (
    LoginSerializer,
    RegisterSerializer,
    SendMessageSerializer,
    UserSerializer,
    serialize_conversation_message,
    serialize_feed_item,
    serialize_user_brief,
)
from .services import (
    AccountService,
    InvalidRecipientError,
    MessageService,
    UsernameTakenError,
    UserNotFoundError,
)
from .tokens import TokenService


def _auth_response(user: User, status_code: int) -> Response:
    token = TokenService.from_settings().issue(str(user.id))
    return Response({"token": token, "user": UserSerializer(user).data}, status=status_code)


class ApiIndexView(APIView):
    """Kök adreste kullanılabilir API uçlarını listeler (404 yerine)."""

    authentication_classes = []
    permission_classes = [AllowAny]

    def get(self, request):
        return Response(
            {
                "uygulama": "CryptoBook API (RSA + AES-128 hibrit şifreli mesajlaşma)",
                "not": "Bu sunucu yalnızca JSON API sunar. Arayüz 3. Aşamada Angular ile http://localhost:4200 adresinde açılacaktır.",
                "uclar": {
                    "GET  /api/health/": "Sağlık kontrolü",
                    "POST /api/auth/register/": "Kayıt (username, password)",
                    "POST /api/auth/login/": "Giriş (username, password)",
                    "GET  /api/auth/me/": "Giriş yapmış kullanıcı [token]",
                    "GET  /api/users/": "Diğer kullanıcılar [token]",
                    "GET  /api/conversations/<kullanici_id>/": "İkili sohbet, çözülmüş [token]",
                    "POST /api/conversations/<kullanici_id>/": "Mesaj gönder (text) [token]",
                    "GET  /api/network-feed/": "Diğer ikililerin şifreli trafiği [token]",
                },
            }
        )


class HealthView(APIView):
    authentication_classes = []
    permission_classes = [AllowAny]

    def get(self, request):
        return Response({"status": "ok"})


class RegisterView(APIView):
    authentication_classes = []
    permission_classes = [AllowAny]

    def post(self, request):
        serializer = RegisterSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        try:
            user = AccountService.register(**serializer.validated_data)
        except UsernameTakenError:
            return Response({"detail": "Bu kullanıcı adı zaten alınmış."}, status=status.HTTP_409_CONFLICT)
        return _auth_response(user, status.HTTP_201_CREATED)


class LoginView(APIView):
    authentication_classes = []
    permission_classes = [AllowAny]

    def post(self, request):
        serializer = LoginSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        user = AccountService.authenticate(**serializer.validated_data)
        if user is None:
            return Response({"detail": "Kullanıcı adı veya parola hatalı."}, status=status.HTTP_401_UNAUTHORIZED)
        return _auth_response(user, status.HTTP_200_OK)


class MeView(APIView):
    def get(self, request):
        return Response(UserSerializer(request.user).data)


class UserListView(APIView):
    def get(self, request):
        others = User.objects.exclude(id=request.user.id)
        return Response(UserSerializer(others, many=True).data)


class ConversationView(APIView):
    def get(self, request, user_id):
        try:
            partner, session, items = MessageService.conversation(request.user, user_id)
        except UserNotFoundError:
            return Response({"detail": "Kullanıcı bulunamadı."}, status=status.HTTP_404_NOT_FOUND)
        except InvalidRecipientError:
            return Response({"detail": "Kendinizle sohbet açamazsınız."}, status=status.HTTP_400_BAD_REQUEST)

        return Response(
            {
                "partner": serialize_user_brief(partner),
                "session_id": str(session.id) if session else None,
                "messages": [serialize_conversation_message(item, request.user) for item in items],
            }
        )

    def post(self, request, user_id):
        serializer = SendMessageSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        try:
            item = MessageService.send(request.user, user_id, serializer.validated_data["text"])
        except UserNotFoundError:
            return Response({"detail": "Kullanıcı bulunamadı."}, status=status.HTTP_404_NOT_FOUND)
        except InvalidRecipientError:
            return Response({"detail": "Kendinize mesaj gönderemezsiniz."}, status=status.HTTP_400_BAD_REQUEST)

        return Response(serialize_conversation_message(item, request.user), status=status.HTTP_201_CREATED)


class NetworkFeedView(APIView):
    def get(self, request):
        feed = MessageService.network_feed(request.user)
        return Response({"items": [serialize_feed_item(item) for item in feed]})
