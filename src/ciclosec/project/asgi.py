"""ASGI entry point for CicloSec."""

import os

from django.conf import settings
from django.contrib.staticfiles.handlers import ASGIStaticFilesHandler
from django.core.asgi import get_asgi_application

from ciclosec.project.asgi_upload_limit import SBOMUploadLimit

os.environ.setdefault("DJANGO_SETTINGS_MODULE", "ciclosec.project.settings")

django_application = get_asgi_application()
if settings.DEBUG:
    django_application = ASGIStaticFilesHandler(django_application)

application = SBOMUploadLimit(django_application)
