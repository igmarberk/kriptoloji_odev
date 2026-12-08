from django.urls import path

from . import views

urlpatterns = [
    path("", views.ApiIndexView.as_view(), name="api-index"),
    path("health/", views.HealthView.as_view(), name="health"),
    path("auth/register/", views.RegisterView.as_view(), name="register"),
    path("auth/login/", views.LoginView.as_view(), name="login"),
    path("auth/me/", views.MeView.as_view(), name="me"),
    path("users/", views.UserListView.as_view(), name="users"),
    path("conversations/<uuid:user_id>/", views.ConversationView.as_view(), name="conversation"),
    path("network-feed/", views.NetworkFeedView.as_view(), name="network-feed"),
]
