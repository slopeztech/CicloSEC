"""Personal dashboard preferences."""

from django import forms
from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.core.exceptions import PermissionDenied
from django.http import HttpRequest, HttpResponse
from django.shortcuts import redirect
from django.urls import reverse
from django.utils import translation
from django.utils.translation import gettext, gettext_lazy
from django.views.decorators.cache import never_cache
from django.views.decorators.http import require_http_methods

from ciclosec.web.models import WebPreferences


class InterfacePreferenceForm(forms.Form):
    language = forms.ChoiceField(
        label=gettext_lazy("Language"),
        choices=(("es", "Español"), ("en", "English")),
    )
    theme = forms.ChoiceField(
        label=gettext_lazy("Color theme"),
        choices=(
            (WebPreferences.Theme.GREEN, "Green CicloSEC"),
            (WebPreferences.Theme.LIGHT, gettext_lazy("Light")),
            (WebPreferences.Theme.DARK, gettext_lazy("Dark")),
            (WebPreferences.Theme.NIGHT, gettext_lazy("Night")),
            (WebPreferences.Theme.NEON, "Neon"),
            (WebPreferences.Theme.HACKER, "Hacker"),
            (WebPreferences.Theme.KAWAII, "Kawaii"),
            (WebPreferences.Theme.UNIVERSE, "Universe"),
            (WebPreferences.Theme.HIGH_CONTRAST, gettext_lazy("High contrast")),
        ),
    )


def preference_initial(request: HttpRequest) -> dict[str, str]:
    user_id = request.user.pk
    if user_id is None:
        raise PermissionDenied
    saved = WebPreferences.objects.filter(user_id=user_id).first()
    return {
        "language": saved.language if saved else WebPreferences.Language.SPANISH,
        "theme": saved.theme if saved else WebPreferences.Theme.GREEN,
    }


@never_cache
@login_required
@require_http_methods(["GET", "POST"])
def interface_preferences(request: HttpRequest) -> HttpResponse:
    if not request.user.is_active:
        raise PermissionDenied
    settings_url = f"{reverse('settings')}?section=interface"
    if request.method == "GET":
        return redirect(settings_url)

    form = InterfacePreferenceForm(
        request.POST, initial=preference_initial(request)
    )
    if form.is_valid():
        language = form.cleaned_data["language"]
        WebPreferences.objects.update_or_create(
            user=request.user,
            defaults={"language": language, "theme": form.cleaned_data["theme"]},
        )
        with translation.override(language):
            messages.success(request, gettext("Preferences saved."))
        return redirect(settings_url)

    from ciclosec.web.pages import render_configuration

    return render_configuration(request, preference_form=form, status=400)
