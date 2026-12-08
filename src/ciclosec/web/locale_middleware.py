"""Use account language preferences only for dashboard requests."""

from collections.abc import Callable

from django.http import HttpRequest, HttpResponse
from django.utils import translation

from ciclosec.web.models import WebPreferences


class DashboardLocaleMiddleware:
    def __init__(self, get_response: Callable[[HttpRequest], HttpResponse]) -> None:
        self.get_response = get_response

    def __call__(self, request: HttpRequest) -> HttpResponse:
        if request.path_info.startswith(("/api/", "/events/", "/admin/", "/static/")):
            return self.get_response(request)

        language: str = WebPreferences.Language.SPANISH
        theme: str = WebPreferences.Theme.GREEN
        if not request.user.is_authenticated and request.path_info == "/accounts/login/":
            if request.headers.get("Accept-Language"):
                requested_language = translation.get_language_from_request(request).split("-")[0]
                if requested_language in WebPreferences.Language.values:
                    language = requested_language
        if request.user.is_authenticated and request.user.is_active:
            saved = (
                WebPreferences.objects.filter(user_id=request.user.pk)
                .values_list("language", "theme")
                .first()
            )
            if saved:
                language, theme = saved
        request.LANGUAGE_CODE = language
        request.web_theme = theme  # type: ignore[attr-defined]
        with translation.override(language):
            return self.get_response(request)
