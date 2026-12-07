"""Forms for managing assets and filtering the local interface."""

from typing import Any

from django import forms
from django.conf import settings
from django.contrib.auth import get_user_model
from django.core.exceptions import ValidationError
from django.http import QueryDict

from ciclosec.assets.access import visible_assets
from ciclosec.assets.ip_targets import validate_ip_scope
from ciclosec.assets.models import (
    Asset,
    ContainerImage,
    IPTarget,
    Project,
    ProjectGroupGrant,
    ProjectTag,
    ProjectVersion,
    Repository,
    WebTarget,
)
from ciclosec.assets.web_targets import validate_web_target
from ciclosec.common.config import GitHubCredentialNotAuthorized
from ciclosec.findings.models import Finding, FindingDecision
from ciclosec.scanners.adapters import validate_local_image_reference
from ciclosec.scanners.github import _validate_repository
from ciclosec.scanners.process import ScannerExecutionError

PROVIDER_LABELS = {
    "cisa_kev": "CISA KEV",
    "osv": "OSV",
    "github_advisories": "GitHub Advisories",
    "nvd": "NVD",
    "epss": "EPSS",
    "debian_osv": "Debian (vía OSV)",
    "ubuntu_osv": "Ubuntu (vía OSV)",
    "redhat_osv": "Red Hat (vía OSV)",
    "alpine_osv": "Alpine (vía OSV)",
}

SETTINGS_OPTIONS = {
    "access.project_isolation_enabled": ("Aislamiento por proyecto", "bool"),
    "scanning.execution.allow_on_demand": ("Escaneos manuales", "bool"),
    "scanning.execution.enable_ruff": ("Analizar calidad Python con Ruff", "bool"),
    "scanning.execution.enable_semgrep": ("Analizar seguridad de código con Semgrep", "bool"),
    "scanning.execution.enable_gitleaks": ("Buscar secretos genéricos con Gitleaks", "bool"),
    "scanning.execution.enable_hadolint": ("Analizar Dockerfiles con Hadolint", "bool"),
    "scanning.execution.enable_checkov": ("Analizar infraestructura con Checkov", "bool"),
    "scanning.execution.allow_repository_scanners_with_network": (
        "Autorizar escáneres de repositorios con acceso a red",
        "bool",
    ),
    "scanning.execution.repository_scanner_use_local_databases": (
        "Usar bases locales para escáneres de repositorios",
        "bool",
    ),
    "scanning.execution.timeout_seconds": ("Tiempo máximo de escaneo en segundos", "int"),
    "scanning.execution.max_concurrent_scans": ("Máximo de escaneos simultáneos", "int"),
    "scanning.execution.max_queued_scans": ("Máximo de escaneos en cola", "int"),
    "scanning.schedules.repositories": ("Intervalo de repositorios", "duration"),
    "scanning.schedules.container_images": ("Intervalo de imágenes", "duration"),
    "docker.enabled": ("Habilitar escaneo de imágenes locales", "bool"),
    "docker.allow_local_daemon": ("Autorizar acceso al daemon Docker local", "bool"),
    "intelligence.stale_after": ("Límite de antigüedad de inteligencia", "duration"),
    "notifications.enabled": ("Habilitar notificaciones configuradas", "bool"),
    "mcp.enabled": ("Habilitar servidor MCP al arrancar", "bool"),
    "mcp.allow_report_generation": ("Autorizar informes desde MCP", "bool"),
    "mcp.allow_intelligence_sync": ("Autorizar sincronización de inteligencia desde MCP", "bool"),
    "mcp.allow_finding_decisions": ("Autorizar decisiones de hallazgos desde MCP", "bool"),
    "mcp.allow_configuration": ("Autorizar configuración desde MCP", "bool"),
    "mcp.allow_account_management": ("Autorizar gestión de cuentas desde MCP", "bool"),
    "mcp.allow_portfolio_management": ("Autorizar gestión del portafolio desde MCP", "bool"),
    "mcp.allow_workflow_execution": ("Autorizar ejecución de flujos desde MCP", "bool"),
    "mcp.allow_policy_evaluation": ("Autorizar evaluación de políticas en flujos MCP", "bool"),
    "mcp.allow_scan_cancellation": ("Autorizar cancelación de escaneos desde MCP", "bool"),
    "mcp.allow_asset_management": ("Autorizar gestión de activos desde MCP", "bool"),
    "mcp.allow_target_authorization": ("Autorizar verificación y autorización desde MCP", "bool"),
    "mcp.allow_scan_scheduling": ("Autorizar programación de escaneos desde MCP", "bool"),
    "mcp.allow_openapi_management": ("Autorizar documentos OpenAPI desde MCP", "bool"),
    "mcp.allow_sbom_import": ("Autorizar importaciones SBOM desde MCP", "bool"),
    "mcp.allow_sbom_export": ("Autorizar descarga de SBOM originales desde MCP", "bool"),
}

PROVIDER_SCHEDULE_OPTIONS = {
    key: option
    for provider, label in PROVIDER_LABELS.items()
    for key, option in (
        (f"intelligence.providers.{provider}.enabled", (f"Programar {label}", "bool")),
        (
            f"intelligence.providers.{provider}.refresh_interval",
            (f"Intervalo programado de {label}", "duration"),
        ),
    )
}
SETTINGS_OPTIONS.update(PROVIDER_SCHEDULE_OPTIONS)

SETTINGS_HELP = {
    "access.project_isolation_enabled": (
        "El control permanece desactivado hasta verificar la cobertura completa de UI, API y MCP. "
        "Los elementos históricos sin proyecto quedan reservados a superadministradores."
    ),
    "scanning.execution.allow_on_demand": "Web y API lo comprueban al solicitar un escaneo.",
    "scanning.execution.enable_ruff": (
        "El worker lo consulta al preparar un escaneo. Ruff no modifica los archivos."
    ),
    "scanning.execution.enable_semgrep": (
        "El worker usa reglas locales sin aplicar cambios. No detiene una ejecución iniciada."
    ),
    "scanning.execution.enable_gitleaks": (
        "Busca posibles secretos genéricos; pueden ser falsos positivos y requieren revisión."
    ),
    "scanning.execution.enable_hadolint": (
        "El worker analiza Dockerfiles sin construir imágenes ni modificar archivos."
    ),
    "scanning.execution.enable_checkov": (
        "Analiza IaC en un contenedor aislado; los módulos externos quedan fuera del alcance."
    ),
    "scanning.execution.allow_repository_scanners_with_network": (
        "Web, API y workers comprueban esta autorización antes de nuevas operaciones; "
        "no detiene operaciones ya iniciadas."
    ),
    "scanning.execution.repository_scanner_use_local_databases": (
        "El worker lo consulta al preparar un escaneo; no elimina toda comunicación de red."
    ),
    "scanning.execution.timeout_seconds": "El worker lo consulta al preparar un escaneo.",
    "scanning.execution.max_concurrent_scans": "Los workers lo consultan al reclamar un escaneo.",
    "scanning.execution.max_queued_scans": (
        "Web, API y programaciones lo consultan al reservar un escaneo."
    ),
    "scanning.schedules.repositories": (
        "El worker lo consulta al programar repositorios; también afecta a la cobertura."
    ),
    "scanning.schedules.container_images": (
        "El worker lo consulta al programar imágenes; también afecta a la cobertura."
    ),
    "docker.enabled": "Web, API y workers lo comprueban para escaneos de imágenes locales.",
    "docker.allow_local_daemon": (
        "Web, API y workers comprueban la autorización; no detiene operaciones ya iniciadas."
    ),
    "intelligence.stale_after": "Se consulta al calcular la antigüedad de inteligencia.",
    "notifications.enabled": "El worker lo consulta al finalizar; requiere un canal configurado.",
    "mcp.enabled": (
        "Se comprueba al arrancar MCP; deshabilitarlo no detiene un proceso ya iniciado."
    ),
    "mcp.allow_intelligence_sync": (
        "MCP lo comprueba al autenticar y al reservar; no cancela trabajos aceptados."
    ),
    "mcp.allow_report_generation": ("MCP lo comprueba al autenticar y al registrar cada informe."),
    "mcp.allow_finding_decisions": "MCP lo comprueba al autenticar y al guardar una decisión.",
    "mcp.allow_configuration": (
        "Permite consultar y modificar opciones mediante MCP con credenciales "
        "de superadministrador."
    ),
    "mcp.allow_account_management": (
        "Permite administrar usuarios y grupos mediante MCP con credenciales "
        "de superadministrador."
    ),
    "mcp.allow_portfolio_management": (
        "Permite gestionar proyectos, versiones, etiquetas, asignaciones y permisos "
        "del portafolio mediante MCP con credenciales de superadministrador."
    ),
    "mcp.allow_workflow_execution": (
        "Permite ejecutar flujos desde MCP; cada acción necesita además su permiso MCP."
    ),
    "mcp.allow_policy_evaluation": (
        "Permite evaluar políticas desde pasos de flujos MCP autorizados."
    ),
    "mcp.allow_scan_cancellation": (
        "Permite solicitar cancelaciones auditadas desde MCP con credenciales de operador."
    ),
    "mcp.allow_asset_management": (
        "Permite crear, modificar y borrar activos y fuentes desde MCP con confirmación."
    ),
    "mcp.allow_target_authorization": (
        "Permite verificar propiedad web y administrar autorizaciones IP desde MCP."
    ),
    "mcp.allow_scan_scheduling": (
        "Permite gestionar programaciones confirmadas desde MCP; habilitarlas inicia un escaneo."
    ),
    "mcp.allow_openapi_management": (
        "Permite cargar o borrar documentos OpenAPI desde un archivo configurado en el host MCP."
    ),
    "mcp.allow_sbom_import": (
        "Permite importar y cancelar SBOM desde el archivo configurado en el host MCP."
    ),
    "mcp.allow_sbom_export": (
        "Permite devolver SBOM originales sensibles al cliente MCP con confirmación."
    ),
}


class ConfigurationOptionForm(forms.Form):
    revision = forms.IntegerField(min_value=0, widget=forms.HiddenInput)
    confirm = forms.BooleanField(label="Confirmo este cambio", required=True)

    def __init__(
        self, data: QueryDict | None = None, *, key: str, revision: int, value: object, prefix: str
    ) -> None:
        super().__init__(data=data, prefix=prefix)
        label, kind = SETTINGS_OPTIONS[key]
        field: forms.Field
        if kind == "bool":
            field = forms.TypedChoiceField(
                label=label,
                choices=[("false", "Deshabilitado"), ("true", "Habilitado")],
                coerce=lambda item: item == "true",
            )
            value = "true" if value is True else "false"
        elif kind == "int":
            field = forms.IntegerField(label=label, min_value=1)
        else:
            field = forms.RegexField(
                label=label,
                regex=r"^[1-9][0-9]*(s|m|h|d)$",
                max_length=20,
                help_text="Duración positiva, por ejemplo 6h o 7d.",
            )
        if key in PROVIDER_SCHEDULE_OPTIONS:
            help_text = (
                "Solo modifica la programación al próximo arranque de Beat; "
                "no bloquea la sincronización manual ni cancela trabajos."
            )
        else:
            help_text = SETTINGS_HELP[key]
        field.help_text = f"{field.help_text} {help_text}".strip()
        self.fields["value"] = field
        self.fields["revision"].initial = revision
        self.fields["value"].initial = value
        self.order_fields(["value", "revision", "confirm"])


class AssetForm(forms.ModelForm):  # type: ignore[type-arg]
    class Meta:
        model = Asset
        fields = ["name", "environment", "exposure", "enabled"]
        labels = {
            "name": "Nombre",
            "environment": "Entorno",
            "exposure": "Exposición",
            "enabled": "Activo habilitado",
        }


class ProjectForm(forms.ModelForm):  # type: ignore[type-arg]
    confirm = forms.BooleanField(label="Confirmo este cambio", required=True)

    class Meta:
        model = Project
        fields = ["name", "parent", "archived"]
        labels = {
            "name": "Nombre del proyecto",
            "parent": "Proyecto padre",
            "archived": "Proyecto archivado",
        }

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        parents = Project.objects.filter(archived=False)
        if self.instance.pk:
            parents = parents.exclude(pk=self.instance.pk)
        self.fields["parent"] = forms.ModelChoiceField(
            label="Proyecto padre", queryset=parents, required=False
        )


class ProjectVersionCreateForm(forms.Form):
    confirm = forms.BooleanField(label="Confirmo este cambio", required=True)
    project = forms.ModelChoiceField(
        label="Proyecto",
        queryset=Project.objects.filter(archived=False),
    )
    name = forms.CharField(label="Versión", max_length=255)


class ProjectVersionUpdateForm(forms.ModelForm):  # type: ignore[type-arg]
    confirm = forms.BooleanField(label="Confirmo este cambio", required=True)

    class Meta:
        model = ProjectVersion
        fields = ["name", "archived"]
        labels = {"name": "Versión", "archived": "Versión archivada"}


class ProjectTagForm(forms.ModelForm):  # type: ignore[type-arg]
    confirm = forms.BooleanField(label="Confirmo este cambio", required=True)

    class Meta:
        model = ProjectTag
        fields = ["name"]
        labels = {"name": "Etiqueta"}


class ProjectTagAssignmentForm(forms.Form):
    confirm = forms.BooleanField(label="Confirmo este cambio", required=True)
    project = forms.ModelChoiceField(label="Proyecto", queryset=Project.objects.all())
    tag = forms.ModelChoiceField(label="Etiqueta", queryset=ProjectTag.objects.all())
    present = forms.BooleanField(label="Asignar etiqueta", required=False)


class ProjectGrantForm(forms.ModelForm):  # type: ignore[type-arg]
    confirm = forms.BooleanField(label="Confirmo este cambio", required=True)

    class Meta:
        model = ProjectGroupGrant
        fields = [
            "project", "group", "can_read", "can_operate", "can_export_sbom", "can_export_vex"
        ]
        labels = {
            "project": "Proyecto",
            "group": "Grupo",
            "can_read": "Lectura",
            "can_operate": "Operación",
            "can_export_sbom": "Exportar SBOM",
            "can_export_vex": "Exportar VEX/VDR",
        }


class AssetProjectAssignmentForm(forms.Form):
    confirm = forms.BooleanField(label="Confirmo este cambio", required=True)
    asset = forms.ModelChoiceField(label="Activo", queryset=Asset.objects.all())
    project = forms.ModelChoiceField(
        label="Proyecto", queryset=Project.objects.filter(archived=False)
    )


class ScanVersionAssignmentForm(forms.Form):
    confirm = forms.BooleanField(label="Confirmo este cambio", required=True)
    scan_id = forms.IntegerField(widget=forms.HiddenInput, min_value=1)
    version = forms.ModelChoiceField(
        label="Versión",
        queryset=ProjectVersion.objects.filter(archived=False, project__archived=False),
    )

    def __init__(self, *args: Any, scan: Any | None = None, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        if scan is not None:
            self.fields["scan_id"].initial = scan.pk
            self.fields["version"] = forms.ModelChoiceField(
                label="Versión",
                queryset=ProjectVersion.objects.filter(
                    project_id=scan.asset.project_id, archived=False, project__archived=False
                ),
            )


class RepositoryForm(forms.ModelForm):  # type: ignore[type-arg]
    class Meta:
        model = Repository
        fields = ["owner", "repository_name", "ref", "credential_env"]
        labels = {
            "owner": "Propietario u organización",
            "repository_name": "Repositorio",
            "ref": "Rama o referencia",
            "credential_env": "Nombre de la variable del token",
        }
        help_texts = {
            "credential_env": (
                "Solo el nombre de la variable de entorno, nunca el valor del token. "
                "Déjalo vacío para usar la configuración predeterminada."
            ),
        }

    def clean_credential_env(self) -> str:
        value: str = self.cleaned_data["credential_env"]
        try:
            settings.CICLOSEC_CONFIG.github.credential_name(value)
        except GitHubCredentialNotAuthorized:
            raise ValidationError(
                "La variable de credencial no está autorizada en la configuración local."
            ) from None
        return value

    def clean(self) -> dict[str, object]:
        super().clean()
        cleaned = self.cleaned_data
        owner = cleaned.get("owner")
        name = cleaned.get("repository_name")
        ref = cleaned.get("ref")
        if isinstance(owner, str) and isinstance(name, str) and isinstance(ref, str):
            try:
                _validate_repository(owner, name, ref)
            except ScannerExecutionError as error:
                raise ValidationError(
                    "Comprueba el propietario, el repositorio y la referencia."
                ) from error
            duplicates = Repository.objects.filter(
                provider=Repository.Provider.GITHUB, owner=owner, repository_name=name, ref=ref
            )
            if self.instance.pk:
                duplicates = duplicates.exclude(pk=self.instance.pk)
            if duplicates.exists():
                raise ValidationError("Esta referencia de repositorio ya está registrada.")
        return cleaned


class ContainerImageForm(forms.ModelForm):  # type: ignore[type-arg]
    class Meta:
        model = ContainerImage
        fields = ["image_reference"]
        labels = {"image_reference": "Referencia de la imagen"}
        help_texts = {
            "image_reference": (
                "El escaneo requiere habilitar Docker local y autorizar esta referencia "
                "en la configuración."
            ),
        }

    def clean_image_reference(self) -> str:
        value: str = self.cleaned_data["image_reference"]
        try:
            validate_local_image_reference(value)
        except ScannerExecutionError:
            raise ValidationError("La referencia de imagen local no es válida.") from None
        return value


class IPTargetForm(forms.ModelForm):  # type: ignore[type-arg]
    ports = forms.CharField(
        label="Puertos TCP",
        max_length=400000,
        help_text="Lista explícita, por ejemplo 22,80,443 o 1-1024.",
    )

    class Meta:
        model = IPTarget
        fields = [
            "address",
            "ports",
            "max_ports",
            "timeout_seconds",
            "interval_seconds",
            "port_delay_seconds",
        ]
        labels = {
            "address": "IP pública individual",
            "max_ports": "Máximo de puertos",
            "timeout_seconds": "Duración máxima (segundos)",
            "interval_seconds": "Intervalo mínimo entre escaneos (segundos)",
            "port_delay_seconds": "Pausa entre puertos (segundos)",
        }

    def __init__(self, data: QueryDict | None = None, *, instance: IPTarget | None = None) -> None:
        super().__init__(data=data, instance=instance)
        if self.instance.pk:
            self.initial["ports"] = ",".join(str(port) for port in self.instance.ports)

    def clean_ports(self) -> list[int]:
        value = self.cleaned_data["ports"]
        ports: list[int] = []
        for token in value.split(","):
            pieces = token.strip().split("-")
            if not 1 <= len(pieces) <= 2 or any(
                not item.isascii() or not item.isdigit() or len(item) > 5 for item in pieces
            ):
                raise ValidationError("Introduce puertos o rangos TCP válidos.")
            start = int(pieces[0])
            end = int(pieces[-1])
            if not 1 <= start <= end <= 65535 or len(ports) + end - start + 1 > 65535:
                raise ValidationError("Los puertos deben estar entre 1 y 65535.")
            ports.extend(range(start, end + 1))
        return ports

    def clean(self) -> dict[str, object]:
        super().clean()
        if self.errors:
            return self.cleaned_data
        try:
            self.cleaned_data.update(
                validate_ip_scope(
                    **{
                        key: self.cleaned_data[key]
                        for key in (
                            "address",
                            "ports",
                            "max_ports",
                            "timeout_seconds",
                            "interval_seconds",
                            "port_delay_seconds",
                        )
                    }
                )
            )
        except ValueError as error:
            raise ValidationError(str(error)) from None
        return self.cleaned_data


class WebTargetForm(forms.ModelForm):  # type: ignore[type-arg]
    scheme = forms.ChoiceField(
        choices=[("https", "HTTPS"), ("http", "HTTP")], label="Esquema", required=False
    )

    class Meta:
        model = WebTarget
        fields = ["host", "scheme", "port", "path_scope"]
        labels = {"host": "Dominio", "port": "Puerto", "path_scope": "Alcance de rutas"}
        help_texts = {
            "host": "Nombre de dominio público, sin esquema ni puerto.",
            "path_scope": ("Ruta y subrutas autorizadas; no se analizarán durante esta fase."),
        }

    def __init__(
        self, data: QueryDict | None = None, *, kind: str, instance: WebTarget | None = None
    ) -> None:
        self.kind = kind
        super().__init__(data=data, instance=instance)
        if kind == Asset.Kind.DOMAIN:
            for name in ("scheme", "port", "path_scope"):
                del self.fields[name]
        else:
            self.fields["scheme"].required = True
            self.fields["port"].required = True
            self.fields["path_scope"].required = True
            self.fields["scheme"].initial = "https"
            self.fields["port"].initial = 443
            self.fields["path_scope"].initial = "/"

    def clean(self) -> dict[str, object]:
        super().clean()
        if self.errors:
            return self.cleaned_data
        try:
            self.cleaned_data.update(
                validate_web_target(
                    kind=self.kind,
                    host=self.cleaned_data["host"],
                    scheme=self.cleaned_data.get("scheme", ""),
                    port=self.cleaned_data.get("port"),
                    path_scope=self.cleaned_data.get("path_scope", ""),
                )
            )
        except ValueError as error:
            raise ValidationError(str(error)) from None
        return self.cleaned_data


class AssetSearchForm(forms.Form):
    q = forms.CharField(label="Buscar por nombre", required=False, max_length=200)
    kind = forms.ChoiceField(
        label="Tipo", required=False, choices=[("", "Todos"), *Asset.Kind.choices]
    )


class FindingFilterForm(forms.Form):
    q = forms.CharField(label="Buscar", required=False, max_length=200)
    status = forms.ChoiceField(
        label="Afectación",
        required=False,
        choices=[
            ("", "Todas"),
            (Finding.AffectedStatus.CONFIRMED, "Confirmada"),
            (Finding.AffectedStatus.POTENTIAL, "Potencial"),
            (Finding.AffectedStatus.NOT_AFFECTED, "No afectada"),
            (Finding.AffectedStatus.NOT_APPLICABLE, "No aplicable"),
            (Finding.AffectedStatus.PENDING_VERIFICATION, "Pendiente de verificar"),
        ],
    )
    asset_id = forms.IntegerField(label="ID del activo", required=False, min_value=1)
    scan_id = forms.IntegerField(label="ID del escaneo", required=False, min_value=1)
    sort = forms.ChoiceField(
        label="Orden",
        required=False,
        choices=[("risk", "Mayor prioridad"), ("recent", "Más recientes")],
        initial="risk",
    )


class FindingDecisionForm(forms.Form):
    status = forms.ChoiceField(
        label="Decisión humana",
        choices=FindingDecision.Status.choices,
    )
    justification_type = forms.ChoiceField(
        label="Tipo de justificación",
        choices=FindingDecision.JustificationType.choices,
        initial=FindingDecision.JustificationType.OTHER,
        required=False,
    )
    assignee = forms.ModelChoiceField(
        label="Responsable",
        queryset=get_user_model().objects.filter(is_active=True).order_by("username"),
        required=False,
    )
    reason = forms.CharField(
        label="Motivo",
        widget=forms.Textarea(attrs={"rows": 4}),
        max_length=4000,
    )
    comment = forms.CharField(
        label="Comentario",
        widget=forms.Textarea(attrs={"rows": 3}),
        max_length=4000,
        required=False,
    )
    expires_at = forms.DateTimeField(
        label="Vence (opcional)",
        required=False,
        widget=forms.DateTimeInput(attrs={"type": "datetime-local"}),
    )

    def clean_justification_type(self) -> str:
        return (
            self.cleaned_data.get("justification_type")
            or FindingDecision.JustificationType.OTHER
        )


class PolicyViolationReviewForm(forms.Form):
    status = forms.ChoiceField(
        label="Decisión humana",
        choices=FindingDecision.Status.choices,
    )
    justification_type = forms.ChoiceField(
        label="Tipo de justificación",
        choices=FindingDecision.JustificationType.choices,
        initial=FindingDecision.JustificationType.OTHER,
        required=False,
    )
    assignee = forms.ModelChoiceField(
        label="Responsable",
        queryset=get_user_model().objects.filter(is_active=True).order_by("username"),
        required=False,
    )
    reason = forms.CharField(
        label="Motivo",
        widget=forms.Textarea(attrs={"rows": 3}),
        max_length=4000,
    )
    comment = forms.CharField(
        label="Comentario",
        widget=forms.Textarea(attrs={"rows": 2}),
        max_length=4000,
        required=False,
    )
    expires_at = forms.DateTimeField(
        label="Vence (opcional)",
        required=False,
        widget=forms.DateTimeInput(attrs={"type": "datetime-local"}),
    )

    def clean_justification_type(self) -> str:
        return (
            self.cleaned_data.get("justification_type")
            or FindingDecision.JustificationType.OTHER
        )


class HistoryFilterForm(forms.Form):
    asset_id = forms.IntegerField(label="ID del activo", required=False, min_value=1)


class SBOMFilterForm(forms.Form):
    asset = forms.ModelChoiceField(label="Activo", queryset=Asset.objects.order_by("name"))
    scan_id = forms.IntegerField(label="ID del escaneo", required=False, min_value=1)
    license_status = forms.ChoiceField(
        label="Estado de licencia",
        required=False,
        choices=[
            ("", "Todos"),
            ("valid", "Expresión SPDX reconocida"),
            ("custom", "Licencia personalizada"),
            ("unknown", "Desconocida"),
            ("invalid", "Inválida"),
            ("no_assertion", "NOASSERTION"),
            ("none", "NONE"),
        ],
    )

    def __init__(
        self, data: QueryDict | None = None, *, actor_id: int | None = None
    ) -> None:
        super().__init__(data)
        asset_field = self.fields["asset"]
        if isinstance(asset_field, forms.ModelChoiceField):
            asset_field.queryset = visible_assets(actor_id).order_by("name")
