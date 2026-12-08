import json
import re
from datetime import timedelta
from types import SimpleNamespace

import pytest
from django.conf import settings
from django.contrib.auth import get_user_model
from django.core.files.uploadedfile import SimpleUploadedFile
from django.db import IntegrityError, transaction
from django.template.loader import render_to_string
from django.test import Client
from django.utils import timezone, translation

from ciclosec.assets.models import (
    Asset,
    IPAuthorizationEvent,
    IPTarget,
    Project,
    ProjectTag,
    ProjectVersion,
    Repository,
    WebTarget,
    WebVerificationEvent,
)
from ciclosec.findings.models import Finding, FindingDecision, RiskAssessment
from ciclosec.intelligence.models import (
    AdvisoryRecord,
    IntelligenceSource,
    SyncRun,
    Vulnerability,
    VulnerabilityAlias,
)
from ciclosec.scans.models import PortObservation, ScanRun
from ciclosec.scans.services import scan_diagnostic_messages
from ciclosec.web.forms import IPTargetForm, WebTargetForm
from ciclosec.web.models import WebPreferences


@pytest.mark.django_db
def test_preferences_are_independent_and_removed_with_their_user() -> None:
    users = get_user_model()
    first = users.objects.create_user(username="preferences-first")
    second = users.objects.create_user(username="preferences-second")
    WebPreferences.objects.create(user=first, language="en", theme="universe")
    WebPreferences.objects.create(user=second)

    assert WebPreferences.objects.get(user=first).language == "en"
    assert WebPreferences.objects.get(user=second).language == "es"
    assert WebPreferences.objects.get(user=second).theme == "green"

    first.delete()
    assert WebPreferences.objects.count() == 1
    assert WebPreferences.objects.get().user == second


@pytest.mark.django_db
@pytest.mark.parametrize(
    ("language", "theme"),
    [("fr", "green"), ("es", "unknown")],
)
def test_database_rejects_unsupported_preferences(language: str, theme: str) -> None:
    user = get_user_model().objects.create_user(username="preferences-invalid")
    with pytest.raises(IntegrityError), transaction.atomic():
        WebPreferences.objects.create(user=user, language=language, theme=theme)


@pytest.mark.django_db
@pytest.mark.parametrize(
    ("header", "language", "text"),
    [
        ("en-US,en;q=0.9", "en", "Sign in to view the local dashboard."),
        ("es-ES,es;q=0.9", "es", "Inicia sesión para consultar el panel local."),
        ("fr", "es", "Inicia sesión para consultar el panel local."),
        ("", "es", "Inicia sesión para consultar el panel local."),
    ],
)
def test_login_uses_supported_browser_language(
    client: Client, header: str, language: str, text: str
) -> None:
    response = client.get("/accounts/login/", HTTP_ACCEPT_LANGUAGE=header)
    assert f'<html lang="{language}">' in response.content.decode()
    assert text in response.content.decode()
    assert (">Sign in</button>" if language == "en" else ">Iniciar sesión</button>") in (
        response.content.decode()
    )


@pytest.mark.django_db
def test_dashboard_language_is_per_user_and_does_not_localize_api(client: Client) -> None:
    users = get_user_model()
    spanish = users.objects.create_user(username="preferences-spanish")
    english = users.objects.create_user(username="preferences-english")
    WebPreferences.objects.create(user=english, language="en")

    client.force_login(spanish)
    response = client.get("/")
    assert response.status_code == 200
    assert b'<html lang="es" data-theme="green">' in response.content
    assert "Buscar hallazgos..." in response.content.decode()
    assert "Sin activos habilitados" in response.content.decode()
    assert "0 escaneos · 0 sincronizaciones" in response.content.decode()
    assert 'data-tab-title="Historial"' in response.content.decode()
    spanish_api = client.delete("/api/dashboard/", HTTP_ACCEPT_LANGUAGE="es")

    client.force_login(english)
    response = client.get("/")
    assert response.status_code == 200
    assert b'<html lang="en" data-theme="green">' in response.content
    assert b"Search findings..." in response.content
    assert b"Priorities and exposure" in response.content
    assert b"No enabled assets" in response.content
    assert b"0 scans" in response.content and b"0 syncs" in response.content
    live = client.get("/", HTTP_X_CICLOSEC_LIVE="dashboard")
    assert b"Priorities and exposure" in live.content
    english_api = client.delete("/api/dashboard/", HTTP_ACCEPT_LANGUAGE="es")

    assert spanish_api.status_code == english_api.status_code == 405
    assert spanish_api.json() == english_api.json()
    assert "not allowed" in english_api.json()["detail"]


@pytest.mark.django_db
@pytest.mark.usefixtures("configuration_state")
def test_dashboard_pages_render_in_both_account_languages(client: Client) -> None:
    user = get_user_model().objects.create_superuser(username="all-pages-language")
    preference = WebPreferences.objects.create(user=user, language="en")
    client.force_login(user)
    pages = (
        ("/", "Priorities and exposure", "Prioridades y exposición"),
        ("/assets/", "<title>Assets", "<title>Activos"),
        ("/assets/new/", "Register asset", "Registrar activo"),
        ("/findings/", "Findings", "Hallazgos"),
        ("/policies/", "Policies and CI gates", "Políticas y gates CI"),
        ("/sbom/", "View inventory", "Consultar inventario"),
        ("/sbom/imports/", "SBOM imports", "Importaciones SBOM"),
        ("/vex/", "Import signed evidence", "Importar evidencia firmada"),
        ("/history/", "Global scan capacity", "Capacidad global de escaneos"),
        ("/reports/", "Generate report", "Generar informe"),
        ("/intelligence/", "Update providers", "Actualizar proveedores"),
        ("/intelligence/osv/", "Update history", "Historial de actualizaciones"),
        ("/private-advisories/", "Private advisories", "Avisos privados"),
        ("/integrations/", "MCP server", "Servidor MCP"),
        ("/settings/", "Interface preferences", "Preferencias de la interfaz"),
        ("/portfolio/", "Create project", "Crear proyecto"),
        ("/workflows/", "Recent executions", "Ejecuciones recientes"),
        ("/workflows/new/", "Workflow editor", "Editor de flujos"),
        ("/trends/", "Project trends", "Tendencias por proyecto"),
    )
    for language, index in (("en", 0), ("es", 1)):
        preference.language = language
        preference.save(update_fields=["language"])
        for path, *labels in pages:
            response = client.get(path)
            assert response.status_code == 200, path
            content = response.content.decode()
            assert f'<html lang="{language}"' in content, path
            assert labels[index] in content, path
            table_summary = (
                "{filtered} of {total} row · page {page} of {pages}"
                if language == "en" else "{filtered} de {total} fila · página {page} de {pages}"
            )
            assert f'data-table-summary-one="{table_summary}"' in content, path


@pytest.mark.django_db
@pytest.mark.usefixtures("configuration_state")
@pytest.mark.parametrize("role", ("reader", "staff", "admin"))
@pytest.mark.parametrize("language", ("en", "es"))
def test_populated_pages_respect_role_and_language(
    client: Client, role: str, language: str
) -> None:
    user = get_user_model().objects.create_user(
        username=f"matrix-{role}-{language}",
        is_staff=role != "reader",
        is_superuser=role == "admin",
    )
    WebPreferences.objects.create(user=user, language=language)
    asset = Asset.objects.create(name="user-supplied-name", kind=Asset.Kind.REPOSITORY)
    scan = ScanRun.objects.create(asset=asset, scanner_name="test", status=ScanRun.Status.RUNNING)
    Finding.objects.create(
        asset=asset,
        scan_run=scan,
        source=Finding.Source.TRIVY,
        kind=Finding.Kind.VULNERABILITY,
        fingerprint="d" * 64,
        external_id="CVE-user-value",
        severity="critical",
        affected_status=Finding.AffectedStatus.CONFIRMED,
    )
    client.force_login(user)

    assets = client.get("/assets/")
    findings = client.get("/findings/")
    history = client.get("/history/")
    settings_page = client.get("/settings/")
    for response in (assets, findings, history, settings_page):
        assert response.status_code == 200
        assert f'<html lang="{language}"' in response.content.decode()

    asset_html = assets.content.decode()
    finding_html = findings.content.decode()
    history_html = history.content.decode()
    assert "user-supplied-name" in asset_html
    assert "CVE-user-value" in finding_html
    assert ("1 asset found." if language == "en" else "1 activo encontrado.") in asset_html
    assert ("1 finding found." if language == "en" else "1 hallazgo encontrado.") in finding_html
    assert ("1 scan recorded." if language == "en" else "1 escaneo registrado.") in history_html
    create_label = "+ Register asset" if language == "en" else "+ Registrar activo"
    assert (create_label in asset_html) == (role != "reader")
    assert (b'intelligence.providers.nvd.enabled' in settings_page.content) == (role == "admin")
    for path in ("/portfolio/", "/workflows/", "/workflows/new/"):
        assert client.get(path).status_code == (200 if role == "admin" else 403)


@pytest.mark.django_db
@pytest.mark.parametrize(
    ("language", "one", "many"),
    [
        ("en", ("registered asset", "historical finding", "running scan", "visible report"),
         ("registered assets", "historical findings", "running scans", "visible reports")),
        (
            "es",
            ("activo registrado", "hallazgo histórico", "escaneo en ejecución", "informe visible"),
            ("activos registrados", "hallazgos históricos", "escaneos en ejecución",
             "informes visibles"),
        ),
    ],
)
def test_navigation_count_labels_handle_singular_and_plural(
    language: str, one: tuple[str, ...], many: tuple[str, ...]
) -> None:
    for count, descriptions in ((1, one), (0, many), (2, many)):
        context = {
            "navigation_counts": dict.fromkeys(
                ("assets", "findings", "running_scans", "reports"), count
            ),
            "user": SimpleNamespace(is_superuser=False),
        }
        with translation.override(language):
            output = render_to_string("web/partials/sidebar.html", context)
        for description in descriptions:
            assert f'title="{count} {description}"' in output


@pytest.mark.django_db
@pytest.mark.usefixtures("configuration_state")
def test_ip_asset_details_translate_authorization_guidance(client: Client) -> None:
    user = get_user_model().objects.create_superuser(username="ip-language", password="unused")
    preference = WebPreferences.objects.create(user=user, language="en")
    asset = Asset.objects.create(name="IP asset", kind=Asset.Kind.IP_ADDRESS)
    IPTarget.objects.create(asset=asset, address="8.8.8.8", ports=[80, 443])
    IPAuthorizationEvent.objects.create(
        asset=asset, asset_id_snapshot=asset.pk, address="8.8.8.8",
        source_revision=0, outcome="scope_changed",
    )
    client.force_login(user)

    english = client.get(f"/assets/{asset.pk}/").content.decode()
    assert "Administrative IP authorization" in english
    assert "The declaration does not prove ownership." in english
    assert "no scripts or exploits are run." in english
    assert "I confirm permission for this IP and all selected ports." in english
    assert "s between scans" in english and "s between ports" in english
    assert "IP address" in english
    assert "Scope changed" in english
    assert "Scan scheduling" in english
    assert 'name="operation" value="authorize"' in english

    preference.language = "es"
    preference.save(update_fields=["language"])
    spanish = client.get(f"/assets/{asset.pk}/").content.decode()
    assert "Autorización administrativa IP" in spanish
    assert "La declaración no prueba la propiedad." in spanish
    assert "no se ejecutan scripts ni explotaciones." in spanish
    assert "Confirmo el permiso para esta IP y todos los puertos seleccionados." in spanish
    assert "s entre escaneos" in spanish and "s entre puertos" in spanish
    assert "Dirección IP" in spanish
    assert "Alcance modificado" in spanish
    assert "Programación de escaneos" in spanish
    assert 'name="operation" value="authorize"' in spanish


@pytest.mark.django_db
@pytest.mark.usefixtures("configuration_state")
def test_web_asset_verification_and_diagnostics_are_localized(client: Client) -> None:
    user = get_user_model().objects.create_superuser(username="web-language", password="unused")
    preference = WebPreferences.objects.create(user=user, language="en")
    asset = Asset.objects.create(name="Web asset", kind=Asset.Kind.WEB_SERVICE)
    target = WebTarget.objects.create(
        asset=asset, host="example.com", scheme="https", port=443, path_scope="/",
        challenge="example-token", challenge_method="dns", challenge_expires_at=timezone.now(),
        verified_at=timezone.now(), verified_until=timezone.now() + timedelta(days=1),
    )
    WebVerificationEvent.objects.create(
        asset=asset, asset_id_snapshot=asset.pk, host=target.host, source_revision=0,
        method=WebTarget.Method.HTTPS, outcome=WebVerificationEvent.Outcome.MISMATCH,
    )
    scan = ScanRun.objects.create(
        asset=asset, scanner_name="web-posture", status=ScanRun.Status.FAILED,
        metadata={
            "diagnostic_codes": [ScanRun.Diagnostic.WEB_PROBE_UNAVAILABLE],
            "web_checks": {
                "dns_a": {"status": "available", "value": {"count": 1}},
                "security_headers": {
                    "status": "available",
                    "value": {"strict-transport-security": True, "x-frame-options": False},
                },
                "cookies": {"status": "available", "value": {"total": 0}},
                "redirect": {"status": "available", "value": "out_of_scope"},
            },
        },
    )
    client.force_login(user)

    english = client.get(f"/assets/{asset.pk}/").content.decode()
    assert "Verification lasts 30 days" in english
    assert "Publish a TXT record at" in english
    assert "_ciclosec-verification.example.com" in english
    assert "Challenge did not match" in english and "HTTPS file" in english
    assert "DNS resolvers may cache an earlier TXT value" in english
    assert "external references are not allowed" in english
    assert "I authorize this source and an immediate first scan." in english
    english_scan = " ".join(client.get(f"/history/{scan.pk}/").content.decode().split())
    assert "One or more web checks could not be completed." in english_scan
    assert "DNS A: available · Count: 1" in english_scan
    assert "strict-transport-security: Yes" in english_scan
    assert "x-frame-options: No" in english_scan
    assert "Cookies: available · Total: 0" in english_scan
    assert "Redirect: available · Outside scope" in english_scan

    preference.language = "es"
    preference.save(update_fields=["language"])
    spanish = client.get(f"/assets/{asset.pk}/").content.decode()
    assert "La verificación dura 30 días" in spanish
    assert "Publica un registro TXT en" in spanish
    assert "_ciclosec-verification.example.com" in spanish
    assert "El desafío no coincidió" in spanish and "Archivo HTTPS" in spanish
    assert "Los resolvedores DNS pueden conservar en caché" in spanish
    assert "no se admiten referencias externas" in spanish
    assert "Autorizo esta fuente y un primer escaneo inmediato." in spanish
    spanish_scan = " ".join(client.get(f"/history/{scan.pk}/").content.decode().split())
    assert "Una o más comprobaciones web no pudieron completarse." in spanish_scan
    assert "DNS A: disponible · Cantidad: 1" in spanish_scan
    assert "strict-transport-security: Sí" in spanish_scan
    assert "x-frame-options: No" in spanish_scan
    assert "Cookies: disponible · Total: 0" in spanish_scan
    assert "Redirección: disponible · Fuera del alcance" in spanish_scan
    with translation.override("es"):
        assert scan_diagnostic_messages(scan) == ["One or more web checks could not be completed."]


@pytest.mark.django_db
@pytest.mark.usefixtures("configuration_state")
def test_ip_port_observations_follow_dashboard_language(client: Client) -> None:
    user = get_user_model().objects.create_superuser(username="port-language")
    preference = WebPreferences.objects.create(user=user, language="en")
    asset = Asset.objects.create(name="IP asset", kind=Asset.Kind.IP_ADDRESS)
    scan = ScanRun.objects.create(asset=asset, scanner_name="tcp-inventory")
    PortObservation.objects.create(scan_run=scan, port=443, state="open", detection="probed")
    client.force_login(user)

    english = client.get(f"/history/{scan.pk}/").content.decode()
    assert "Open port" in english and "Actively probed" in english
    preference.language = "es"
    preference.save(update_fields=["language"])
    spanish = client.get(f"/history/{scan.pk}/").content.decode()
    assert "Abierto" in spanish and "Sondeado activamente" in spanish


def test_all_safe_scan_diagnostics_have_spanish_translations() -> None:
    scan = ScanRun(status=ScanRun.Status.FAILED)
    with translation.override("es"):
        for code in [*ScanRun.Diagnostic.values, "unrecognized-code"]:
            scan.metadata = {"diagnostic_codes": [code]}
            message = scan_diagnostic_messages(scan)[0]
            assert translation.gettext(message) != message, code


@pytest.mark.django_db
@pytest.mark.parametrize(
    ("form_class", "data", "kwargs", "english", "spanish"),
    [
        (
            IPTargetForm,
            {"address": "127.0.0.1", "ports": "80", "max_ports": "32",
             "timeout_seconds": "300", "interval_seconds": "3600", "port_delay_seconds": "1"},
            {},
            "Special and non-public addresses are not permitted.",
            "No se permiten direcciones especiales ni no públicas.",
        ),
        (
            WebTargetForm,
            {"host": "not a domain", "scheme": "https", "port": "443", "path_scope": "/"},
            {"kind": Asset.Kind.WEB_SERVICE},
            "Invalid host",
            "Dominio no válido",
        ),
    ],
)
def test_asset_source_validation_is_localized(
    form_class: type, data: dict, kwargs: dict, english: str, spanish: str
) -> None:
    for language, expected in (("en", english), ("es", spanish)):
        with translation.override(language):
            form = form_class(data, **kwargs)
            assert not form.is_valid()
            assert expected in str(form.errors)


@pytest.mark.django_db
@pytest.mark.usefixtures("configuration_state")
def test_integrations_security_guidance_is_translated_per_account(client: Client) -> None:
    user = get_user_model().objects.create_user(username="integrations-language")
    client.force_login(user)
    preference = WebPreferences.objects.create(user=user, language="en")

    english = client.get("/integrations/").content.decode()
    assert "Local API" in english and "MCP server" in english
    assert "Session writes require CSRF" in english
    assert "Never publish their values." in english
    assert "<code>GET /api/assets/{id}/sbom/</code>" in english

    preference.language = "es"
    preference.save(update_fields=["language"])
    spanish = client.get("/integrations/").content.decode()
    assert "API local" in spanish and "Servidor MCP" in spanish
    assert "Las escrituras con sesión requieren CSRF" in spanish
    assert "Nunca publiques sus valores." in spanish
    assert "<code>GET /api/assets/{id}/sbom/</code>" in spanish


@pytest.mark.django_db
@pytest.mark.usefixtures("configuration_state")
def test_intelligence_page_translates_provider_and_sync_status(client: Client) -> None:
    user = get_user_model().objects.create_user(username="intelligence-language", is_staff=True)
    preference = WebPreferences.objects.create(user=user, language="en")
    client.force_login(user)
    SyncRun.objects.create(provider="debian_osv", status=SyncRun.Status.PARTIAL)

    english = client.get("/intelligence/").content.decode()
    assert "Update providers" in english
    assert "I confirm querying the selected external providers." in english
    assert "EPSS coverage remains unverified." in english
    assert "Debian (via OSV)" in english
    assert "No coverage recorded" in english
    assert re.search(r">\s*Partial\s*</span>", english)
    detail = client.get("/intelligence/debian_osv/").content.decode()
    assert "Debian (via OSV)" in detail
    assert "1 recorded run; the 50 most recent are shown." in detail
    assert "global coverage and the status of all records are unverified" in detail

    preference.language = "es"
    preference.save(update_fields=["language"])
    spanish = client.get("/intelligence/").content.decode()
    assert "Actualizar proveedores" in spanish
    assert "Confirmo la consulta a los proveedores externos seleccionados." in spanish
    assert "EPSS conserva cobertura no verificada." in spanish
    assert "Debian (vía OSV)" in spanish
    assert "Sin cobertura registrada" in spanish
    assert re.search(r">\s*Parcial\s*</span>", spanish)
    detail = client.get("/intelligence/debian_osv/").content.decode()
    assert "Debian (vía OSV)" in detail
    assert "1 ejecución registrada; se muestran las 50 más recientes." in detail
    assert "la cobertura global y el estado de todos los registros no están verificados" in detail


@pytest.mark.django_db
@pytest.mark.usefixtures("configuration_state")
def test_intelligence_provider_translates_known_warnings_only(client: Client) -> None:
    user = get_user_model().objects.create_user(username="provider-warning-language")
    preference = WebPreferences.objects.create(user=user, language="en")
    client.force_login(user)
    failure = "Provider synchronization failed; check the provider and retry."
    prefix = "Stored OSV records without merging ambiguous aliases; manual review required: "
    source = IntelligenceSource.objects.create(provider="osv", last_error=failure)
    run = SyncRun.objects.create(provider="osv", error_summary=prefix + "PYSEC-2026-123")
    SyncRun.objects.create(provider="osv", error_summary="external diagnostic")

    english = client.get("/intelligence/osv/").content.decode()
    assert failure in english and prefix + "PYSEC-2026-123" in english
    preference.language = "es"
    preference.save(update_fields=["language"])
    spanish = client.get("/intelligence/osv/").content.decode()
    assert "La sincronización del proveedor falló" in spanish
    assert "se requiere revisión manual: PYSEC-2026-123" in spanish
    assert "external diagnostic" in spanish
    source.refresh_from_db()
    run.refresh_from_db()
    assert source.last_error == failure and run.error_summary == prefix + "PYSEC-2026-123"


@pytest.mark.django_db
def test_sbom_import_failure_codes_are_localized_without_changing_unknown_values() -> None:
    context = {
        "page": [
            {"status": "failed", "error_code": code}
            for code in ("invalid_sbom", "authorization_revoked", "scope_changed", "other_code")
        ],
    }
    with translation.override("en"):
        english = render_to_string("web/sbom_imports.html", context)
    with translation.override("es"):
        spanish = render_to_string("web/sbom_imports.html", context)
    assert all(text in english for text in (
        "Invalid SBOM", "Authorization revoked", "Project scope changed", "other_code"
    ))
    assert all(text in spanish for text in (
        "SBOM inválido", "Autorización revocada", "Cambió el alcance del proyecto", "other_code"
    ))


@pytest.mark.django_db
def test_sbom_import_page_and_errors_follow_account_language(client: Client) -> None:
    user = get_user_model().objects.create_superuser(username="sbom-import-language")
    preference = WebPreferences.objects.create(user=user, language="en")
    client.force_login(user)

    english = client.get("/sbom/imports/").content.decode()
    assert "New import" in english and "I confirm the import" in english
    assert "Originals may contain sensitive information." in english
    assert "No imports." in english and "Page 1 of 1" in english
    assert client.post("/sbom/imports/1/cancel/").content.decode() == "Confirmation is required."

    preference.language = "es"
    preference.save(update_fields=["language"])
    spanish = client.get("/sbom/imports/").content.decode()
    assert "Nueva importación" in spanish and "Confirmo la importación" in spanish
    assert "Los originales pueden contener información sensible." in spanish
    assert "No hay importaciones." in spanish and "Página 1 de 1" in spanish
    assert client.post("/sbom/imports/1/cancel/").content.decode() == "Se requiere confirmación."


@pytest.mark.django_db
@pytest.mark.usefixtures("configuration_state")
def test_settings_operational_warnings_follow_account_language(client: Client) -> None:
    user = get_user_model().objects.create_superuser(username="settings-warnings-language")
    preference = WebPreferences.objects.create(user=user, language="en")
    client.force_login(user)

    english = client.get("/settings/").content.decode()
    assert "Desired revision: 0." in english
    assert "Workers:" in english
    assert "Do not start Beat without reviewing its scheduled tasks." in english
    assert "Disabling a schedule does not block manual synchronization" in english
    assert "Schedule Debian (via OSV)" in english
    assert "Analyze code security with Semgrep" in english
    assert "Only changes the schedule at the next Beat startup" in english
    assert "I confirm this change" in english
    assert client.post("/settings/", {"option": "invalid"}).content.decode() == (
        "Configuration option unavailable."
    )

    preference.language = "es"
    preference.save(update_fields=["language"])
    spanish = client.get("/settings/").content.decode()
    assert "Trabajadores:" in spanish
    assert "Revisión deseada: 0." in spanish
    assert "No inicies Beat sin revisar sus tareas programadas." in spanish
    assert "Deshabilitar una programación no bloquea la sincronización manual" in spanish
    assert "Programar Debian (vía OSV)" in spanish
    assert "Analizar seguridad de código con Semgrep" in spanish
    assert "Solo modifica la programación al próximo arranque de Beat" in spanish
    assert "Confirmo este cambio" in spanish
    assert client.post("/settings/", {"option": "invalid"}).content.decode() == (
        "Opción de configuración no disponible."
    )


@pytest.mark.django_db
@pytest.mark.usefixtures("configuration_state")
def test_trends_page_and_validation_follow_account_language(client: Client) -> None:
    user = get_user_model().objects.create_superuser(username="trends-language")
    preference = WebPreferences.objects.create(user=user, language="en")
    project = Project.objects.create(name="Trends test")
    client.force_login(user)

    english = client.get("/trends/", {"project_id": project.pk}).content.decode()
    assert "Project trends" in english
    assert "I confirm creating a new historical snapshot." in english
    assert "History of Trends test (0)" in english
    assert "There are no snapshots in this scope." in english
    assert client.get("/trends/", {"offset": "-1"}).content.decode() == "Select a valid offset."

    preference.language = "es"
    preference.save(update_fields=["language"])
    spanish = client.get("/trends/", {"project_id": project.pk}).content.decode()
    assert "Tendencias por proyecto" in spanish
    assert "Confirmo crear una nueva instantánea" in spanish
    assert "Historial de Trends test (0)" in spanish
    assert "No hay instantáneas en este alcance." in spanish
    assert client.get("/trends/", {"offset": "-1"}).content.decode() == (
        "Selecciona un desplazamiento válido."
    )


@pytest.mark.django_db
@pytest.mark.usefixtures("configuration_state")
def test_asset_editor_localizes_labels_choices_and_validation(client: Client) -> None:
    user = get_user_model().objects.create_superuser(username="asset-editor-language")
    preference = WebPreferences.objects.create(user=user, language="en")
    client.force_login(user)

    english = client.get("/assets/new/", {"kind": "repository"}).content.decode()
    assert "Register asset" in english and "Owner or organization" in english
    assert "never the token value" in english
    assert ">Production</option>" in english and ">Internet facing</option>" in english
    english_ip = client.get("/assets/new/", {"kind": "ip_address"}).content.decode()
    assert "TCP ports" in english_ip and "Single public IP" in english_ip

    preference.language = "es"
    preference.save(update_fields=["language"])
    spanish = client.get("/assets/new/", {"kind": "repository"}).content.decode()
    assert "Registrar activo" in spanish and "Propietario u organización" in spanish
    assert "nunca el valor del token" in spanish
    assert ">Producción</option>" in spanish and ">Expuesto a Internet</option>" in spanish
    spanish_ip = client.get("/assets/new/", {"kind": "ip_address"}).content.decode()
    assert "Puertos TCP" in spanish_ip and "IP pública individual" in spanish_ip


@pytest.mark.django_db
@pytest.mark.usefixtures("configuration_state")
def test_reports_page_translates_sensitive_data_guidance_and_fields(client: Client) -> None:
    user = get_user_model().objects.create_superuser(username="reports-language")
    preference = WebPreferences.objects.create(user=user, language="en")
    client.force_login(user)

    english = client.get("/reports/").content.decode()
    assert "Generate report" in english and "Include license evidence" in english
    assert "An open port is not a vulnerability." in english
    assert "There are no reports in the history yet." in english

    preference.language = "es"
    preference.save(update_fields=["language"])
    spanish = client.get("/reports/").content.decode()
    assert "Generar informe" in spanish and "Incluir evidencia de licencias" in spanish
    assert "Un puerto abierto no es una vulnerabilidad." in spanish
    assert "Todavía no hay informes en el historial." in spanish


@pytest.mark.django_db
@pytest.mark.usefixtures("configuration_state")
def test_sbom_inventory_localizes_filters_and_sensitive_empty_states(client: Client) -> None:
    user = get_user_model().objects.create_superuser(username="sbom-language")
    preference = WebPreferences.objects.create(user=user, language="en")
    client.force_login(user)

    english = client.get("/sbom/").content.decode()
    assert "View inventory" in english and "Recognized SPDX expression" in english
    assert "Select an asset to view its inventory." in english
    preference.language = "es"
    preference.save(update_fields=["language"])
    spanish = client.get("/sbom/").content.decode()
    assert "Consultar inventario" in spanish and "Expresión SPDX reconocida" in spanish
    assert "Selecciona un activo para consultar su inventario." in spanish

    context = {
        "request": SimpleNamespace(user=SimpleNamespace(is_superuser=False)),
        "result": {
            "sbom_format": "cyclonedx", "scan_run_id": 1, "total": 0,
            "items": [
                {"name": "component-a", "relationship": "direct", "scope": "required"},
                {"name": "component-b", "relationship": "transitive", "scope": "optional"},
                {"name": "component-c", "relationship": "unknown", "scope": "excluded"},
                {"name": "component-d", "relationship": "custom", "scope": "custom-scope"},
            ],
        },
        "service_inventory": {
            "total": 3,
            "items": [
                {
                    "name": "service",
                    "authenticated": False,
                    "x_trust_boundary": None,
                    "endpoints_redacted": True,
                    "endpoint_count": 1,
                    "data_flows": [
                        {"classification": "custom-classification", "flow": "inbound"},
                        {"flow": "outbound"}, {"flow": "bi-directional"},
                        {"flow": "unknown"}, {"flow": "custom-flow"},
                    ],
                },
                {
                    "name": "other service",
                    "authenticated": True,
                    "x_trust_boundary": False,
                    "endpoints_redacted": True,
                    "endpoint_count": 2,
                    "data_flows": [],
                },
                {"name": "unknown", "authenticated": None, "x_trust_boundary": True},
            ],
        },
        "pagination": {"page": 1, "total_pages": 1},
    }
    for language, component_text, service_text in (
        ("en", "0 components", "3 services"),
        ("es", "0 componentes", "3 servicios"),
    ):
        with translation.override(language):
            output = render_to_string("web/sbom.html", context)
        assert component_text in output and service_text in output
        assert "service" in output
        assert ("1 hidden" if language == "en" else "1 oculto") in output
        assert ("2 hidden" if language == "en" else "2 ocultos") in output
        assert ("<td>Yes</td>" if language == "en" else "<td>Sí</td>") in output
        assert "<td>No</td>" in output
        assert ("<td>Unknown status</td>" if language == "en" else "<td>Desconocido</td>") in output
        expected = (
            ("Direct dependency", "Transitive dependency", "Unknown relationship",
             "Required scope", "Optional scope", "Excluded scope",
             "Inbound", "Outbound", "Bidirectional", "Unknown flow direction")
            if language == "en" else
            ("Dependencia directa", "Dependencia transitiva", "Relación desconocida",
             "Necesario", "Opcional", "Excluido",
             "Entrante", "Saliente", "Bidireccional", "Dirección desconocida")
        )
        assert all(label in output for label in expected)
        assert all(value in output for value in ("custom", "custom-scope", "custom-flow",
                                                 "custom-classification"))


@pytest.mark.django_db
@pytest.mark.usefixtures("configuration_state")
def test_scan_detail_translates_warnings_sources_and_cancellation(client: Client) -> None:
    user = get_user_model().objects.create_user(username="scan-language", is_staff=True)
    preference = WebPreferences.objects.create(user=user, language="en")
    client.force_login(user)
    asset = Asset.objects.create(name="scan-language-asset", kind=Asset.Kind.REPOSITORY)
    scan = ScanRun.objects.create(
        asset=asset,
        scanner_name="test",
        status=ScanRun.Status.QUEUED,
        metadata={"dispatch_uncertain": True},
    )
    english = client.get(f"/history/{scan.pk}/").content.decode()
    assert "Queue delivery could not be confirmed." in english
    assert "Cancel queued scan" in english
    preference.language = "es"
    preference.save(update_fields=["language"])
    spanish = client.get(f"/history/{scan.pk}/").content.decode()
    assert "No se pudo confirmar el envío a la cola." in spanish
    assert "Cancelar escaneo en cola" in spanish

    scan.status = ScanRun.Status.PARTIAL
    scan.metadata = {
        "source_results": {
            "osv_scanner": {"status": "available", "finding_count": 1},
            "trivy": {"status": "unavailable"},
        },
        "scanner_database_freshness": "unverified",
    }
    scan.save(update_fields=["status", "metadata"])
    spanish = client.get(f"/history/{scan.pk}/").content.decode()
    assert "1 hallazgo" in spanish and "base local, fecha sin verificar" in spanish
    assert "La ejecución no tiene cobertura completa." in spanish
    preference.language = "en"
    preference.save(update_fields=["language"])
    english = client.get(f"/history/{scan.pk}/").content.decode()
    assert "1 finding" in english and "local database, date unverified" in english
    assert "The execution does not have complete coverage." in english


@pytest.mark.django_db
@pytest.mark.usefixtures("configuration_state")
def test_vex_translates_security_guidance_forms_and_review_errors(client: Client) -> None:
    user = get_user_model().objects.create_superuser(username="vex-language")
    preference = WebPreferences.objects.create(user=user, language="en")
    client.force_login(user)

    english = client.get("/vex/").content.decode()
    assert "Import requires a valid JSF signature" in english
    assert "Imported statements do not change local triage." in english
    assert "Only accepted, conflict-free statements" in english
    assert "CycloneDX JSON document" in english and "PEM public key" in english
    assert (
        'data-card-help="Review the provenance and signature of imported VEX or VDR documents."'
        in english
    )
    assert "Review requires a valid status and justification." in client.post(
        "/vex/statements/1/review/", {}
    ).content.decode()

    preference.language = "es"
    preference.save(update_fields=["language"])
    spanish = client.get("/vex/").content.decode()
    assert "La importación exige una firma JSF válida" in spanish
    assert "Las afirmaciones importadas no cambian el triaje local." in spanish
    assert "Solo se exportan afirmaciones aceptadas" in spanish
    assert "Documento CycloneDX JSON" in spanish and "Clave pública PEM" in spanish
    assert (
        'data-card-help="Consulta la procedencia y la firma de los documentos '
        'VEX o VDR importados."'
        in spanish
    )
    assert "La revisión requiere estado y justificación válidos." in client.post(
        "/vex/statements/1/review/", {}
    ).content.decode()

    context = {
        "statements": [{"statement": {
            "pk": 1,
            "review_status": "accepted",
            "conflict": True,
            "vulnerability_id": "CVE-2025-0001",
        }}],
    }
    with translation.override("es"):
        output = render_to_string("web/vex.html", context)
    assert "Aceptada como evidencia" in output and "<td>Sí</td>" in output
    assert 'value="accepted"' in output and 'value="rejected"' in output


@pytest.mark.django_db
@pytest.mark.usefixtures("configuration_state")
def test_history_translates_counts_and_scan_status_per_account(client: Client) -> None:
    user = get_user_model().objects.create_user(username="history-language")
    client.force_login(user)
    preference = WebPreferences.objects.create(user=user, language="en")

    empty = client.get("/history/").content.decode()
    assert "0 scans recorded." in empty
    assert "No scans yet." in empty
    assert "Asset ID" in empty
    assert "Page 1 of 1" in empty

    asset = Asset.objects.create(name="history-language-asset", kind=Asset.Kind.REPOSITORY)
    ScanRun.objects.create(asset=asset, scanner_name="test", status=ScanRun.Status.QUEUED)
    single = client.get("/history/").content.decode()
    assert "1 scan recorded." in single
    assert "0 warnings" in single
    assert re.search(r'class="status status--queued">\s*Queued\s*</span>', single)

    ScanRun.objects.create(asset=asset, scanner_name="test", status=ScanRun.Status.RUNNING)
    preference.language = "es"
    preference.save(update_fields=["language"])
    spanish = client.get("/history/").content.decode()
    assert "2 escaneos registrados." in spanish
    assert "0 alertas" in spanish
    assert re.search(r'class="status status--queued">\s*En cola\s*</span>', spanish)
    assert re.search(r'class="status status--running">\s*En curso\s*</span>', spanish)
    assert "Página 1 de 1" in spanish


@pytest.mark.django_db
@pytest.mark.usefixtures("configuration_state")
def test_dashboard_risk_and_activity_are_localized_in_live_fragments(client: Client) -> None:
    user = get_user_model().objects.create_user(username="dashboard-translations")
    client.force_login(user)
    preference = WebPreferences.objects.create(user=user, language="en")
    asset = Asset.objects.create(name="translated-asset", kind=Asset.Kind.REPOSITORY)
    scan = ScanRun.objects.create(asset=asset, scanner_name="test", status=ScanRun.Status.RUNNING)
    vulnerability = Vulnerability.objects.create(
        canonical_id="CVE-2026-7777", published_at=timezone.now()
    )
    VulnerabilityAlias.objects.create(
        vulnerability=vulnerability,
        namespace=VulnerabilityAlias.Namespace.CVE,
        identifier="CVE-2026-7777",
    )
    finding = Finding.objects.create(
        asset=asset,
        scan_run=scan,
        vulnerability=vulnerability,
        source=Finding.Source.TRIVY,
        kind=Finding.Kind.VULNERABILITY,
        fingerprint="a" * 64,
        severity="critical",
        affected_status=Finding.AffectedStatus.CONFIRMED,
    )
    RiskAssessment.objects.create(
        finding=finding, score=90, level=RiskAssessment.Level.CRITICAL, policy_version="test"
    )
    IntelligenceSource.objects.create(
        provider=AdvisoryRecord.Provider.NVD, status=IntelligenceSource.Status.UNAVAILABLE
    )

    english = client.get("/", HTTP_X_CICLOSEC_LIVE="dashboard").content.decode()
    assert "Urgent tasks" in english and "Critical risk (90/100)" in english
    assert "Affected status: Confirmed" in english
    assert "1 historical vulnerability;" in english
    assert "1 finding, 100 percent" in english
    assert "Synchronizations (0)" in english
    assert "Source freshness" in english
    assert "Unavailable" in english
    assert "In progress" in english
    assert "Recently published CVEs" in english
    assert "Associated record: unidentified · Source unknown" in english
    assert "Programmatic access" in english
    assert "Showing 1 of 1 assets." in english
    assert ">Repository</td>" in english
    assert re.search(r">\s*Critical\s*</span>", english)
    assert re.search(r"Critical\s*· 90", english)
    assert "According to its documentation, it does not send source code." in english
    assert "Debian (via OSV)" in english
    english_api = client.get("/api/dashboard/").json()

    preference.language = "es"
    preference.save(update_fields=["language"])
    spanish = client.get("/", HTTP_X_CICLOSEC_LIVE="dashboard").content.decode()
    assert "Tareas urgentes" in spanish and "Riesgo crítico (90/100)" in spanish
    assert "Afectación: Confirmada" in spanish
    assert "1 vulnerabilidad histórica;" in spanish
    assert "1 hallazgo, 100 por ciento" in spanish
    assert "Sincronizaciones (0)" in spanish
    assert "Frescura de fuentes" in spanish
    assert "No disponible" in spanish
    assert "En curso" in spanish
    assert "CVE publicados recientemente" in spanish
    assert "Registro asociado: no identificado · Fuente desconocida" in spanish
    assert "Acceso programático" in spanish
    assert "Mostrando 1 de 1 activos." in spanish
    assert ">Repositorio</td>" in spanish
    assert re.search(r">\s*Crítica\s*</span>", spanish)
    assert re.search(r"Crítico\s*· 90", spanish)
    assert "Según su documentación, no envía código fuente." in spanish
    assert "Debian (vía OSV)" in spanish
    assert client.get("/api/dashboard/").json() == english_api


@pytest.mark.django_db
@pytest.mark.usefixtures("configuration_state")
def test_asset_and_finding_lists_localize_filters_and_values(client: Client) -> None:
    user = get_user_model().objects.create_user(username="list-language", is_staff=True)
    client.force_login(user)
    preference = WebPreferences.objects.create(user=user, language="en")
    asset = Asset.objects.create(
        name="visible-asset",
        kind=Asset.Kind.DOMAIN,
        environment=Asset.Environment.PRODUCTION,
        exposure=Asset.Exposure.INTERNAL,
    )
    scan = ScanRun.objects.create(asset=asset, scanner_name="test")
    finding = Finding.objects.create(
        asset=asset,
        scan_run=scan,
        source=Finding.Source.TRIVY,
        kind=Finding.Kind.VULNERABILITY,
        fingerprint="c" * 64,
        external_id="CVE-test",
        severity="critical",
        affected_status=Finding.AffectedStatus.CONFIRMED,
    )
    RiskAssessment.objects.create(
        finding=finding, score=80, level=RiskAssessment.Level.HIGH, policy_version="test"
    )

    for language in ("en", "es"):
        preference.language = language
        preference.save(update_fields=["language"])
        assets = client.get("/assets/", {"kind": "domain"}).content.decode()
        findings = client.get("/findings/", {"status": "confirmed"}).content.decode()
        if language == "en":
            assert "1 asset found." in assets and ">Domain</td>" in assets
            assert ">Production</td>" in assets and ">Internal</td>" in assets
            assert "Search by name" in assets and "+ Register asset" in assets
            assert "1 finding found." in findings and "How to interpret affected status" in findings
            assert re.search(r"High\s*· 80", findings)
            assert re.search(r">\s*Critical\s*</span>", findings)
        else:
            assert "1 activo encontrado." in assets and ">Dominio</td>" in assets
            assert ">Producción</td>" in assets and ">Interno</td>" in assets
            assert "Buscar por nombre" in assets and "+ Registrar activo" in assets
            assert (
                "1 hallazgo encontrado." in findings
                and "Cómo interpretar la afectación" in findings
            )
            assert re.search(r"Alto\s*· 80", findings)
            assert re.search(r">\s*Crítica\s*</span>", findings)
        assert "CVE-test" in findings
        assert (
            "CVE-test" not in client.get("/findings/", {"status": "not_affected"}).content.decode()
        )
        assert (
            "visible-asset" not in client.get("/assets/", {"kind": "repository"}).content.decode()
        )


@pytest.mark.django_db
@pytest.mark.usefixtures("configuration_state")
def test_finding_and_policy_reviews_translate_without_changing_decision_values(
    client: Client,
) -> None:
    user = get_user_model().objects.create_user(username="review-language", is_staff=True)
    preference = WebPreferences.objects.create(user=user, language="en")
    client.force_login(user)
    asset = Asset.objects.create(name="review-asset", kind=Asset.Kind.REPOSITORY)
    scan = ScanRun.objects.create(asset=asset, scanner_name="test")
    finding = Finding.objects.create(
        scan_run=scan, asset=asset, source=Finding.Source.TRIVY,
        kind=Finding.Kind.CODE_SECURITY, fingerprint="f" * 64,
    )
    FindingDecision.objects.create(
        finding=finding, decided_by=user, status=FindingDecision.Status.ACCEPTED_RISK,
        justification_type=FindingDecision.JustificationType.MITIGATED,
        reason="operator-provided reason",
    )

    english = client.get(f"/findings/{finding.pk}/").content.decode()
    assert "Human decision" in english and "Accepted risk" in english
    assert "Code security" in english and "operator-provided reason" in english
    assert "Review the data and evidence for the selected finding." in english
    assert 'value="accepted_risk"' in english
    response = client.post(
        f"/findings/{finding.pk}/review/",
        {"status": "assigned", "reason": "Needs review"},
        follow=True,
    )
    assert "An assignee is required" in response.content.decode()
    policies = client.get("/policies/").content.decode()
    assert "Unknown data and partial scans are not converted into approvals." in policies
    assert "The human review is associated with the rule result" in policies

    preference.language = "es"
    preference.save(update_fields=["language"])
    spanish = client.get(f"/findings/{finding.pk}/").content.decode()
    assert "Decisión humana" in spanish and "Riesgo aceptado" in spanish
    assert "Seguridad del código" in spanish and "operator-provided reason" in spanish
    assert "Revisa los datos y la evidencia del hallazgo seleccionado." in spanish
    assert 'value="accepted_risk"' in spanish
    response = client.post(
        f"/findings/{finding.pk}/review/",
        {"status": "assigned", "reason": "Needs review"},
        follow=True,
    )
    assert "Es obligatorio indicar un responsable" in response.content.decode()
    policies = client.get("/policies/").content.decode()
    assert (
        "Los datos desconocidos y escaneos parciales no se convierten en aprobaciones." in policies
    )
    assert "La revisión humana queda asociada al resultado de regla" in policies


@pytest.mark.django_db
@pytest.mark.usefixtures("configuration_state")
def test_private_advisories_translate_forms_and_preserve_project_content(client: Client) -> None:
    user = get_user_model().objects.create_superuser(username="private-language")
    preference = WebPreferences.objects.create(user=user, language="en")
    Project.objects.create(name="private-test")
    client.force_login(user)

    english = client.get("/private-advisories/").content.decode()
    assert (
        "Advisories and their revisions are visible only within the authorized project." in english
    )
    assert "Affected versions (one per line)" in english
    assert 'value="draft"' in english

    preference.language = "es"
    preference.save(update_fields=["language"])
    spanish = client.get("/private-advisories/").content.decode()
    assert (
        "Los avisos y sus revisiones solo son visibles dentro del proyecto autorizado." in spanish
    )
    assert "Versiones afectadas (una por línea)" in spanish
    assert 'value="draft"' in spanish

    context = {
        "selected_project": {"pk": 1, "name": "private-test"},
        "advisory_total": 1,
        "advisory_rows": [{
            "id": 1,
            "advisory_id": "ORG-123",
            "current_revision": {
                "title": "Original third-party title",
                "severity": "high",
                "status": "published",
                "affected_scope_complete": False,
            },
            "revisions": [{"version": 1, "action": "created"}],
            "total_revisions": 1,
        }],
    }
    with translation.override("es"):
        output = render_to_string("web/private_advisories.html", context)
    assert "Original third-party title" in output and "Alta" in output
    assert "El alcance de versiones es incompleto o desconocido." in output
    assert "Publicado" in output and "Creado" in output


@pytest.mark.django_db
@pytest.mark.usefixtures("configuration_state")
def test_vex_and_private_advisory_errors_follow_account_language(client: Client) -> None:
    user = get_user_model().objects.create_superuser(username="validation-language")
    preference = WebPreferences.objects.create(user=user, language="en")
    project = Project.objects.create(name="Validation project")
    version = ProjectVersion.objects.create(project=project, name="1.0")
    asset = Asset.objects.create(
        name="Validation asset", kind=Asset.Kind.REPOSITORY, project=project
    )
    client.force_login(user)

    advisory = {
        "project_id": project.pk, "advisory_id": "ORG-TEST", "title": "Issue",
        "severity": "medium", "ecosystem": "npm", "package_name": "example",
        "status": "draft", "change_reason": "Initial review", "confirm": "on",
        "affected_scope_complete": "on",
    }

    def submit_vex() -> str:
        return client.post(
            "/vex/import/",
            {
                "asset": asset.pk, "version": version.pk, "profile": "vex", "confirm": "on",
                "file": SimpleUploadedFile("bad.json", b"not-json"),
            },
        ).content.decode()

    english = client.post("/private-advisories/", advisory).content.decode()
    assert "A complete version scope must list at least one affected version." in english
    assert "VEX/VDR document is not valid UTF-8 JSON." in submit_vex()

    preference.language = "es"
    preference.save(update_fields=["language"])
    spanish = client.post("/private-advisories/", advisory).content.decode()
    assert "Un alcance de versiones completo debe incluir al menos una versión afectada." in spanish
    assert "El documento VEX/VDR no es JSON UTF-8 válido." in submit_vex()


@pytest.mark.django_db
@pytest.mark.usefixtures("configuration_state")
def test_portfolio_localizes_forms_help_and_validation_without_changing_actions(
    client: Client,
) -> None:
    user = get_user_model().objects.create_superuser(username="portfolio-language")
    preference = WebPreferences.objects.create(user=user, language="en")
    first = Project.objects.create(name="First")
    second = Project.objects.create(name="Second")
    ProjectTag.objects.create(name="important").projects.add(first)
    asset = Asset.objects.create(name="historical", kind=Asset.Kind.REPOSITORY, project=first)
    ScanRun.objects.create(asset=asset, scanner_name="test")
    client.force_login(user)

    for language, warning, confirmation, error in (
        (
            "en", "An asset with scan history cannot be moved to another project.",
            "I confirm removal of this tag", "An asset with scan history cannot be moved.",
        ),
        (
            "es", "Un activo con historial de escaneos no se puede mover de proyecto.",
            "Confirmo retirar esta etiqueta",
            "Un activo con historial de escaneos no se puede mover.",
        ),
    ):
        preference.language = language
        preference.save(update_fields=["language"])
        page = client.get("/portfolio/").content.decode()
        assert warning in page and confirmation in page
        assert 'name="action" value="assign_asset"' in page
        assert "First" in page and "Second" in page
        response = client.post(
            "/portfolio/",
            {"action": "assign_asset", "asset": asset.pk, "project": second.pk, "confirm": "on"},
            follow=True,
        )
        assert error in response.content.decode()
        asset.refresh_from_db()
        assert asset.project_id == first.pk


@pytest.mark.django_db
@pytest.mark.usefixtures("configuration_state")
def test_workflow_editor_localizes_browser_messages_and_preserves_step_values(
    client: Client,
) -> None:
    user = get_user_model().objects.create_superuser(username="workflow-language")
    preference = WebPreferences.objects.create(user=user, language="en")
    project = Project.objects.create(name="workflow-project")
    client.force_login(user)

    for language, action, condition, provider_error in (
        (
            "en", "Scan asset", "If {step} finishes with status {status}",
            "Select an available intelligence provider.",
        ),
        (
            "es", "Escanear activo", "Si {step} termina {status}",
            "Selecciona un proveedor de inteligencia disponible.",
        ),
    ):
        preference.language = language
        preference.save(update_fields=["language"])
        editor = client.get("/workflows/new/").content.decode()
        assert action in editor
        assert condition in editor
        assert 'value="scan"' in editor and 'value="manage_secret"' in editor
        response = client.post(
            "/workflows/new/",
            {
                "name": "Workflow",
                "alias": "test-flow",
                "project": project.pk,
                "definition": json.dumps({
                    "steps": [{"id": "sync", "action": "sync_intelligence", "provider": "invalid"}]
                }),
            },
        )
        assert provider_error in response.content.decode()


@pytest.mark.django_db
@pytest.mark.usefixtures("configuration_state")
def test_live_scan_feedback_uses_account_language(
    client: Client, monkeypatch: pytest.MonkeyPatch
) -> None:
    from ciclosec.scans.api import views as scan_views

    user = get_user_model().objects.create_user(username="feedback-language", is_staff=True)
    client.force_login(user)
    preference = WebPreferences.objects.create(user=user, language="en")
    asset = Asset.objects.create(name="feedback-asset", kind=Asset.Kind.REPOSITORY)
    Repository.objects.create(asset=asset, owner="example", repository_name="feedback")
    queued: list[int] = []
    monkeypatch.setattr(scan_views.scan_repository_task, "delay", queued.append)
    monkeypatch.setattr(scan_views.transaction, "on_commit", lambda callback: callback())
    monkeypatch.setattr(settings.CICLOSEC_CONFIG.scanning.execution, "allow_on_demand", True)
    monkeypatch.setattr(
        settings.CICLOSEC_CONFIG.scanning.execution,
        "allow_repository_scanners_with_network",
        True,
    )
    headers = {"HTTP_X_CICLOSEC_LIVE": "dashboard"}
    response = client.post(f"/assets/{asset.pk}/scan/", {"asset": str(asset.pk)}, **headers)
    assert response.status_code == 202
    assert response.json()["detail"] == f"Scan #{response.json()['scan_id']} requested."
    assert queued == [response.json()["scan_id"]]

    duplicate = client.post(f"/assets/{asset.pk}/scan/", {"asset": str(asset.pk)}, **headers)
    assert duplicate.status_code == 409
    assert duplicate.json()["detail"] == (
        "There is already an active scan for this asset. Check its history."
    )
    preference.language = "es"
    preference.save(update_fields=["language"])
    duplicate = client.post(f"/assets/{asset.pk}/scan/", {"asset": str(asset.pk)}, **headers)
    assert duplicate.status_code == 409
    assert duplicate.json()["detail"] == (
        "Ya hay un escaneo activo para este activo. Consulta su historial."
    )


@pytest.mark.parametrize(
    ("language", "expected"),
    [
        ("en", "This is not an isolated mode or a firewall."),
        ("es", "Esto no es un modo aislado ni un cortafuegos."),
    ],
)
def test_local_database_warning_is_localized(language: str, expected: str) -> None:
    with translation.override(language):
        output = render_to_string(
            "web/partials/repository_network_notice.html",
            {"repository_scanner_use_local_databases": True},
        )
    assert expected in output


@pytest.mark.parametrize(
    ("active_nav", "route", "english", "spanish"),
    [
        (
            "dashboard",
            "dashboard",
            "Review coverage, historical priorities",
            "Revisa cobertura, prioridades históricas",
        ),
        (
            "history",
            "history",
            "Review scans and their status",
            "Consulta los escaneos y su estado",
        ),
        (
            "assets",
            "asset-edit",
            "Configure the asset and its authorized source",
            "Configura el activo y su fuente autorizada",
        ),
        (
            "workflows",
            "workflow-edit",
            "Do not write secrets in the definition",
            "No escribas secretos en la definición",
        ),
        (
            "settings",
            "settings",
            "Choose your personal interface language and color theme",
            "Elige el idioma y el tema de color personales de la interfaz",
        ),
    ],
)
def test_context_help_respects_language_and_detail_routes(
    active_nav: str, route: str, english: str, spanish: str
) -> None:
    request = SimpleNamespace(resolver_match=SimpleNamespace(url_name=route))
    for language, expected in (("en", english), ("es", spanish)):
        with translation.override(language):
            output = render_to_string(
                "web/partials/context_help.html", {"active_nav": active_nav, "request": request}
            )
        assert expected in output


@pytest.mark.django_db
def test_non_admin_can_change_only_their_own_language(client: Client) -> None:
    users = get_user_model()
    user = users.objects.create_user(username="preferences-owner")
    other = users.objects.create_user(username="preferences-other")
    WebPreferences.objects.create(user=user, theme="night")
    WebPreferences.objects.create(user=other, language="es")
    client.force_login(user)

    legacy = client.get("/settings/interface/")
    assert legacy.status_code == 302
    assert legacy.url == "/settings/?section=interface"
    settings_page = client.get("/settings/")
    assert settings_page.status_code == 200
    assert b'name="theme"' in settings_page.content
    assert b'intelligence.providers.nvd.enabled' not in settings_page.content
    assert b'href="/settings/interface/"' not in settings_page.content
    assert b'href="/settings/"' in settings_page.content
    response = client.post(
        "/settings/interface/", {"language": "en", "theme": "night", "user": other.pk}
    )
    assert response.status_code == 302
    assert WebPreferences.objects.get(user=user).language == "en"
    assert WebPreferences.objects.get(user=user).theme == "night"
    assert WebPreferences.objects.get(user=other).language == "es"
    page = client.get(response.url)
    assert b"Interface preferences" in page.content
    assert b"Preferences saved." in page.content
    assert b"Translation is in progress" in page.content

    invalid = client.post("/settings/interface/", {"language": "fr", "theme": "night"})
    assert invalid.status_code == 400
    assert b'data-initial-tab="interface"' in invalid.content
    assert b'role="alert"' in invalid.content
    assert WebPreferences.objects.get(user=user).language == "en"


@pytest.mark.django_db
def test_preferences_require_authentication_and_csrf() -> None:
    client = Client(enforce_csrf_checks=True)
    assert client.get("/settings/interface/").status_code == 302
    user = get_user_model().objects.create_user(username="preferences-csrf")
    client.force_login(user)
    assert (
        client.post("/settings/interface/", {"language": "en", "theme": "green"}).status_code == 403
    )
    assert not WebPreferences.objects.filter(user=user).exists()


@pytest.mark.django_db
@pytest.mark.usefixtures("configuration_state")
def test_admin_settings_contains_personal_interface_preferences(client: Client) -> None:
    admin = get_user_model().objects.create_superuser(username="preferences-admin")
    client.force_login(admin)
    response = client.get("/settings/")
    assert response.status_code == 200
    assert b'data-tab-title="Interfaz"' in response.content
    assert b'action="/settings/interface/"' in response.content
    assert b'href="/settings/interface/"' not in response.content
    assert b'intelligence.providers.nvd.enabled' in response.content
    invalid = client.post("/settings/interface/", {"language": "fr", "theme": "green"})
    assert invalid.status_code == 400
    assert b'data-initial-tab="interface"' in invalid.content
    assert b'intelligence.providers.nvd.enabled' in invalid.content


@pytest.mark.django_db
@pytest.mark.parametrize("theme", [choice.value for choice in WebPreferences.Theme])
def test_theme_is_persisted_and_applied_for_the_account(client: Client, theme: str) -> None:
    user = get_user_model().objects.create_user(username="theme-owner")
    client.force_login(user)
    response = client.post("/settings/interface/", {"language": "es", "theme": theme})
    assert response.status_code == 302
    assert WebPreferences.objects.get(user=user).theme == theme
    dashboard = client.get("/")
    assert f'data-theme="{theme}"' in dashboard.content.decode()


@pytest.mark.django_db
def test_unknown_theme_is_rejected_without_changing_preferences(client: Client) -> None:
    user = get_user_model().objects.create_user(username="theme-invalid")
    WebPreferences.objects.create(user=user, theme="dark")
    client.force_login(user)
    response = client.post("/settings/interface/", {"language": "en", "theme": "invalid"})
    assert response.status_code == 400
    assert WebPreferences.objects.get(user=user).theme == "dark"
