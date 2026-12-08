from django.urls import include, path

from messaging.views import ApiIndexView

urlpatterns = [
    # Kök adres: Backend yalnızca JSON API sunar; arayüz Angular (localhost:4200) ile açılır.
    path("", ApiIndexView.as_view(), name="index"),
    path("api/", include("messaging.urls")),
]
