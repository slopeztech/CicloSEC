"""Preferences belonging to an individual dashboard user."""

from django.conf import settings
from django.db import models


class WebPreferences(models.Model):
    class Language(models.TextChoices):
        SPANISH = "es", "Spanish"
        ENGLISH = "en", "English"

    class Theme(models.TextChoices):
        GREEN = "green", "Green CicloSEC"
        LIGHT = "light", "Light"
        DARK = "dark", "Dark"
        NIGHT = "night", "Night"
        NEON = "neon", "Neon"
        HACKER = "hacker", "Hacker"
        KAWAII = "kawaii", "Kawaii"
        UNIVERSE = "universe", "Universe"
        HIGH_CONTRAST = "high-contrast", "High contrast"

    user = models.OneToOneField(
        settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="web_preferences"
    )
    language = models.CharField(max_length=2, choices=Language.choices, default=Language.SPANISH)
    theme = models.CharField(max_length=16, choices=Theme.choices, default=Theme.GREEN)

    class Meta:
        constraints = [
            models.CheckConstraint(
                condition=models.Q(language__in=("es", "en")),
                name="web_preferences_language_valid",
            ),
            models.CheckConstraint(
                condition=models.Q(
                    theme__in=(
                        "green",
                        "light",
                        "dark",
                        "night",
                        "neon",
                        "hacker",
                        "kawaii",
                        "universe",
                        "high-contrast",
                    )
                ),
                name="web_preferences_theme_valid",
            ),
        ]
