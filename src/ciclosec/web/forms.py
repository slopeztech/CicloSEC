"""Forms for managing assets and filtering the local interface."""

from typing import Any

from django import forms
from django.conf import settings
from django.contrib.auth import get_user_model
from django.core.exceptions import ValidationError
from django.http import QueryDict
from django.utils.translation import gettext, gettext_lazy, gettext_noop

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
from ciclosec.findings.models import FindingDecision
from ciclosec.scanners.adapters import validate_local_image_reference
from ciclosec.scanners.github import _validate_repository
from ciclosec.scanners.process import ScannerExecutionError
from ciclosec.web.labels import (
    AFFECTED_STATUS_CHOICES,
    ASSET_ENVIRONMENT_LABELS,
    ASSET_EXPOSURE_LABELS,
    ASSET_KIND_LABELS,
    ASSET_VALIDATION_MESSAGES,
    DECISION_JUSTIFICATION_CHOICES,
    DECISION_STATUS_CHOICES,
    PROVIDER_LABELS,
    display_label,
)

SETTINGS_OPTIONS = {
    "access.project_isolation_enabled": (gettext_noop("Project isolation"), "bool"),
    "scanning.execution.allow_on_demand": (gettext_noop("Manual scans"), "bool"),
    "scanning.execution.enable_ruff": (gettext_noop("Analyze Python quality with Ruff"), "bool"),
    "scanning.execution.enable_semgrep": (
        gettext_noop("Analyze code security with Semgrep"), "bool"
    ),
    "scanning.execution.enable_gitleaks": (
        gettext_noop("Find generic secrets with Gitleaks"), "bool"
    ),
    "scanning.execution.enable_hadolint": (
        gettext_noop("Analyze Dockerfiles with Hadolint"), "bool"
    ),
    "scanning.execution.enable_checkov": (
        gettext_noop("Analyze infrastructure with Checkov"), "bool"
    ),
    "scanning.execution.allow_repository_scanners_with_network": (
        gettext_noop("Allow repository scanners with network access"),
        "bool",
    ),
    "scanning.execution.repository_scanner_use_local_databases": (
        gettext_noop("Use local databases for repository scanners"),
        "bool",
    ),
    "scanning.execution.timeout_seconds": (gettext_noop("Scan timeout in seconds"), "int"),
    "scanning.execution.max_concurrent_scans": (gettext_noop("Maximum concurrent scans"), "int"),
    "scanning.execution.max_queued_scans": (gettext_noop("Maximum queued scans"), "int"),
    "scanning.schedules.repositories": (gettext_noop("Repository interval"), "duration"),
    "scanning.schedules.container_images": (gettext_noop("Image interval"), "duration"),
    "docker.enabled": (gettext_noop("Enable local image scans"), "bool"),
    "docker.allow_local_daemon": (gettext_noop("Allow local Docker daemon access"), "bool"),
    "intelligence.stale_after": (gettext_noop("Intelligence freshness limit"), "duration"),
    "notifications.enabled": (gettext_noop("Enable configured notifications"), "bool"),
    "mcp.enabled": (gettext_noop("Enable MCP server at startup"), "bool"),
    "mcp.allow_report_generation": (gettext_noop("Allow reports from MCP"), "bool"),
    "mcp.allow_intelligence_sync": (
        gettext_noop("Allow intelligence synchronization from MCP"), "bool"
    ),
    "mcp.allow_finding_decisions": (gettext_noop("Allow finding decisions from MCP"), "bool"),
    "mcp.allow_configuration": (gettext_noop("Allow configuration from MCP"), "bool"),
    "mcp.allow_account_management": (gettext_noop("Allow account management from MCP"), "bool"),
    "mcp.allow_portfolio_management": (gettext_noop("Allow portfolio management from MCP"), "bool"),
    "mcp.allow_workflow_execution": (gettext_noop("Allow workflow execution from MCP"), "bool"),
    "mcp.allow_policy_evaluation": (
        gettext_noop("Allow policy evaluation in MCP workflows"), "bool"
    ),
    "mcp.allow_scan_cancellation": (gettext_noop("Allow scan cancellation from MCP"), "bool"),
    "mcp.allow_asset_management": (gettext_noop("Allow asset management from MCP"), "bool"),
    "mcp.allow_target_authorization": (
        gettext_noop("Allow verification and authorization from MCP"), "bool"
    ),
    "mcp.allow_scan_scheduling": (gettext_noop("Allow scan scheduling from MCP"), "bool"),
    "mcp.allow_openapi_management": (gettext_noop("Allow OpenAPI documents from MCP"), "bool"),
    "mcp.allow_sbom_import": (gettext_noop("Allow SBOM imports from MCP"), "bool"),
    "mcp.allow_sbom_export": (gettext_noop("Allow original SBOM downloads from MCP"), "bool"),
}

PROVIDER_SCHEDULE_OPTIONS = {
    key: option
    for provider in (
        "cisa_kev",
        "osv",
        "github_advisories",
        "nvd",
        "epss",
        "debian_osv",
        "ubuntu_osv",
        "redhat_osv",
        "alpine_osv",
    )
    for key, option in (
        (
            f"intelligence.providers.{provider}.enabled",
            (gettext_noop("Schedule %(provider)s"), "bool"),
        ),
        (
            f"intelligence.providers.{provider}.refresh_interval",
            (gettext_noop("Scheduled interval for %(provider)s"), "duration"),
        ),
    )
}
SETTINGS_OPTIONS.update(PROVIDER_SCHEDULE_OPTIONS)

SETTINGS_HELP = {
    "access.project_isolation_enabled": gettext_noop(
        "The control remains disabled until full UI, API and MCP coverage is verified. "
        "Historical items without a project remain restricted to superusers."
    ),
    "scanning.execution.allow_on_demand": gettext_noop(
        "Web and API check this when requesting a scan."
    ),
    "scanning.execution.enable_ruff": gettext_noop(
        "The worker checks this when preparing a scan. Ruff does not modify files."
    ),
    "scanning.execution.enable_semgrep": gettext_noop(
        "The worker uses local rules without applying changes. It does not stop a started run."
    ),
    "scanning.execution.enable_gitleaks": gettext_noop(
        "Finds possible generic secrets; they may be false positives and require review."
    ),
    "scanning.execution.enable_hadolint": gettext_noop(
        "The worker analyzes Dockerfiles without building images or modifying files."
    ),
    "scanning.execution.enable_checkov": gettext_noop(
        "Analyzes IaC in an isolated container; external modules are out of scope."
    ),
    "scanning.execution.allow_repository_scanners_with_network": gettext_noop(
        "Web, API and workers check this authorization before new operations; "
        "it does not stop operations already started."
    ),
    "scanning.execution.repository_scanner_use_local_databases": gettext_noop(
        "The worker checks this when preparing a scan; "
        "it does not eliminate all network communication."
    ),
    "scanning.execution.timeout_seconds": gettext_noop(
        "The worker checks this when preparing a scan."
    ),
    "scanning.execution.max_concurrent_scans": gettext_noop(
        "Workers check this when claiming a scan."
    ),
    "scanning.execution.max_queued_scans": gettext_noop(
        "Web, API and schedules check this when reserving a scan."
    ),
    "scanning.schedules.repositories": gettext_noop(
        "The worker checks this when scheduling repositories; it also affects coverage."
    ),
    "scanning.schedules.container_images": gettext_noop(
        "The worker checks this when scheduling images; it also affects coverage."
    ),
    "docker.enabled": gettext_noop("Web, API and workers check this for local image scans."),
    "docker.allow_local_daemon": gettext_noop(
        "Web, API and workers check this authorization; "
        "it does not stop operations already started."
    ),
    "intelligence.stale_after": gettext_noop("Checked when calculating intelligence freshness."),
    "notifications.enabled": gettext_noop(
        "The worker checks this on completion; a configured channel is required."
    ),
    "mcp.enabled": gettext_noop(
        "Checked when MCP starts; disabling it does not stop a process already started."
    ),
    "mcp.allow_intelligence_sync": gettext_noop(
        "MCP checks this during authentication and reservation; it does not cancel accepted jobs."
    ),
    "mcp.allow_report_generation": gettext_noop(
        "MCP checks this during authentication and when recording each report."
    ),
    "mcp.allow_finding_decisions": gettext_noop(
        "MCP checks this during authentication and when saving a decision."
    ),
    "mcp.allow_configuration": gettext_noop(
        "Allows viewing and changing options through MCP with superuser credentials."
    ),
    "mcp.allow_account_management": gettext_noop(
        "Allows managing users and groups through MCP with superuser credentials."
    ),
    "mcp.allow_portfolio_management": gettext_noop(
        "Allows managing portfolio projects, versions, tags, assignments and permissions "
        "through MCP with superuser credentials."
    ),
    "mcp.allow_workflow_execution": gettext_noop(
        "Allows running workflows from MCP; each action also requires its MCP permission."
    ),
    "mcp.allow_policy_evaluation": gettext_noop(
        "Allows policy evaluation from authorized MCP workflow steps."
    ),
    "mcp.allow_scan_cancellation": gettext_noop(
        "Allows requesting audited cancellations from MCP with operator credentials."
    ),
    "mcp.allow_asset_management": gettext_noop(
        "Allows creating, changing and deleting assets and sources from MCP with confirmation."
    ),
    "mcp.allow_target_authorization": gettext_noop(
        "Allows verifying web ownership and managing IP authorizations from MCP."
    ),
    "mcp.allow_scan_scheduling": gettext_noop(
        "Allows managing confirmed schedules from MCP; enabling them starts a scan."
    ),
    "mcp.allow_openapi_management": gettext_noop(
        "Allows loading or deleting OpenAPI documents from a file configured on the MCP host."
    ),
    "mcp.allow_sbom_import": gettext_noop(
        "Allows importing and cancelling SBOMs from the file configured on the MCP host."
    ),
    "mcp.allow_sbom_export": gettext_noop(
        "Allows returning sensitive original SBOMs to the MCP client with confirmation."
    ),
}


class ConfigurationOptionForm(forms.Form):
    revision = forms.IntegerField(min_value=0, widget=forms.HiddenInput)
    confirm = forms.BooleanField(label=gettext_lazy("I confirm this change"), required=True)

    def __init__(
        self, data: QueryDict | None = None, *, key: str, revision: int, value: object, prefix: str
    ) -> None:
        super().__init__(data=data, prefix=prefix)
        label, kind = SETTINGS_OPTIONS[key]
        label = gettext(label)
        if key in PROVIDER_SCHEDULE_OPTIONS:
            provider = key.split(".")[2]
            label = label % {"provider": display_label(PROVIDER_LABELS, provider)}
        field: forms.Field
        if kind == "bool":
            field = forms.TypedChoiceField(
                label=label,
                choices=[("false", gettext("Disabled")), ("true", gettext("Enabled"))],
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
                help_text=gettext("Positive duration, for example 6h or 7d."),
            )
        if key in PROVIDER_SCHEDULE_OPTIONS:
            help_text = gettext(
                "Only changes the schedule at the next Beat startup; "
                "it does not block manual synchronization or cancel jobs."
            )
        else:
            help_text = gettext(SETTINGS_HELP[key])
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
            "name": gettext_lazy("Name"),
            "environment": gettext_lazy("Environment"),
            "exposure": gettext_lazy("Exposure"),
            "enabled": gettext_lazy("Asset enabled"),
        }

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        environment = self.fields["environment"]
        exposure = self.fields["exposure"]
        assert isinstance(environment, forms.ChoiceField)
        assert isinstance(exposure, forms.ChoiceField)
        environment.choices = [
            (value, gettext(label)) for value, label in ASSET_ENVIRONMENT_LABELS.items()
        ]
        exposure.choices = [
            (value, gettext(label)) for value, label in ASSET_EXPOSURE_LABELS.items()
        ]


class ProjectForm(forms.ModelForm):  # type: ignore[type-arg]
    confirm = forms.BooleanField(label=gettext_lazy("I confirm this change"), required=True)

    class Meta:
        model = Project
        fields = ["name", "parent", "archived"]
        labels = {
            "name": gettext_lazy("Project name"),
            "parent": gettext_lazy("Parent project"),
            "archived": gettext_lazy("Archived project"),
        }

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        parents = Project.objects.filter(archived=False)
        if self.instance.pk:
            parents = parents.exclude(pk=self.instance.pk)
        self.fields["parent"] = forms.ModelChoiceField(
            label=gettext_lazy("Parent project"), queryset=parents, required=False
        )


class ProjectVersionCreateForm(forms.Form):
    confirm = forms.BooleanField(label=gettext_lazy("I confirm this change"), required=True)
    project = forms.ModelChoiceField(
        label=gettext_lazy("Project"),
        queryset=Project.objects.filter(archived=False),
    )
    name = forms.CharField(label=gettext_lazy("Version"), max_length=255)


class ProjectVersionUpdateForm(forms.ModelForm):  # type: ignore[type-arg]
    confirm = forms.BooleanField(label=gettext_lazy("I confirm this change"), required=True)

    class Meta:
        model = ProjectVersion
        fields = ["name", "archived"]
        labels = {"name": gettext_lazy("Version"), "archived": gettext_lazy("Archived version")}


class ProjectTagForm(forms.ModelForm):  # type: ignore[type-arg]
    confirm = forms.BooleanField(label=gettext_lazy("I confirm this change"), required=True)

    class Meta:
        model = ProjectTag
        fields = ["name"]
        labels = {"name": gettext_lazy("Tag")}


class ProjectTagAssignmentForm(forms.Form):
    confirm = forms.BooleanField(label=gettext_lazy("I confirm this change"), required=True)
    project = forms.ModelChoiceField(label=gettext_lazy("Project"), queryset=Project.objects.all())
    tag = forms.ModelChoiceField(label=gettext_lazy("Tag"), queryset=ProjectTag.objects.all())
    present = forms.BooleanField(label=gettext_lazy("Assign tag"), required=False)


class ProjectGrantForm(forms.ModelForm):  # type: ignore[type-arg]
    confirm = forms.BooleanField(label=gettext_lazy("I confirm this change"), required=True)

    class Meta:
        model = ProjectGroupGrant
        fields = [
            "project",
            "group",
            "can_read",
            "can_operate",
            "can_export_sbom",
            "can_export_vex",
        ]
        labels = {
            "project": gettext_lazy("Project"),
            "group": gettext_lazy("Group"),
            "can_read": gettext_lazy("Read"),
            "can_operate": gettext_lazy("Operate"),
            "can_export_sbom": gettext_lazy("Export SBOM"),
            "can_export_vex": gettext_lazy("Export VEX/VDR"),
        }


class AssetProjectAssignmentForm(forms.Form):
    confirm = forms.BooleanField(label=gettext_lazy("I confirm this change"), required=True)
    asset = forms.ModelChoiceField(label=gettext_lazy("Asset"), queryset=Asset.objects.all())
    project = forms.ModelChoiceField(
        label=gettext_lazy("Project"), queryset=Project.objects.filter(archived=False)
    )


class ScanVersionAssignmentForm(forms.Form):
    confirm = forms.BooleanField(label=gettext_lazy("I confirm this change"), required=True)
    scan_id = forms.IntegerField(widget=forms.HiddenInput, min_value=1)
    version = forms.ModelChoiceField(
        label=gettext_lazy("Version"),
        queryset=ProjectVersion.objects.filter(archived=False, project__archived=False),
    )

    def __init__(self, *args: Any, scan: Any | None = None, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        if scan is not None:
            self.fields["scan_id"].initial = scan.pk
            self.fields["version"] = forms.ModelChoiceField(
                label=gettext_lazy("Version"),
                queryset=ProjectVersion.objects.filter(
                    project_id=scan.asset.project_id, archived=False, project__archived=False
                ),
            )


class RepositoryForm(forms.ModelForm):  # type: ignore[type-arg]
    class Meta:
        model = Repository
        fields = ["owner", "repository_name", "ref", "credential_env"]
        labels = {
            "owner": gettext_lazy("Owner or organization"),
            "repository_name": gettext_lazy("Repository"),
            "ref": gettext_lazy("Branch or reference"),
            "credential_env": gettext_lazy("Token environment variable name"),
        }
        help_texts = {
            "credential_env": gettext_lazy(
                "Only the environment variable name, never the token value. "
                "Leave it empty to use the default configuration."
            ),
        }

    def clean_credential_env(self) -> str:
        value: str = self.cleaned_data["credential_env"]
        try:
            settings.CICLOSEC_CONFIG.github.credential_name(value)
        except GitHubCredentialNotAuthorized:
            raise ValidationError(
                gettext("The credential variable is not authorized in local configuration.")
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
                    gettext("Check the owner, repository and reference.")
                ) from error
            duplicates = Repository.objects.filter(
                provider=Repository.Provider.GITHUB, owner=owner, repository_name=name, ref=ref
            )
            if self.instance.pk:
                duplicates = duplicates.exclude(pk=self.instance.pk)
            if duplicates.exists():
                raise ValidationError(gettext("This repository reference is already registered."))
        return cleaned


class ContainerImageForm(forms.ModelForm):  # type: ignore[type-arg]
    class Meta:
        model = ContainerImage
        fields = ["image_reference"]
        labels = {"image_reference": gettext_lazy("Image reference")}
        help_texts = {
            "image_reference": gettext_lazy(
                "Scanning requires enabling local Docker and authorizing this reference "
                "in the configuration."
            ),
        }

    def clean_image_reference(self) -> str:
        value: str = self.cleaned_data["image_reference"]
        try:
            validate_local_image_reference(value)
        except ScannerExecutionError:
            raise ValidationError(gettext("The local image reference is invalid.")) from None
        return value


class IPTargetForm(forms.ModelForm):  # type: ignore[type-arg]
    ports = forms.CharField(
        label=gettext_lazy("TCP ports"),
        max_length=400000,
        help_text=gettext_lazy("Explicit list, for example 22,80,443 or 1-1024."),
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
            "address": gettext_lazy("Single public IP"),
            "max_ports": gettext_lazy("Maximum ports"),
            "timeout_seconds": gettext_lazy("Maximum duration (seconds)"),
            "interval_seconds": gettext_lazy("Minimum interval between scans (seconds)"),
            "port_delay_seconds": gettext_lazy("Delay between ports (seconds)"),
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
                raise ValidationError(gettext("Enter valid TCP ports or ranges."))
            start = int(pieces[0])
            end = int(pieces[-1])
            if not 1 <= start <= end <= 65535 or len(ports) + end - start + 1 > 65535:
                raise ValidationError(gettext("Ports must be between 1 and 65535."))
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
            message = str(error)
            raise ValidationError(
                gettext(message) if message in ASSET_VALIDATION_MESSAGES else message
            ) from None
        return self.cleaned_data


class WebTargetForm(forms.ModelForm):  # type: ignore[type-arg]
    scheme = forms.ChoiceField(
        choices=[("https", "HTTPS"), ("http", "HTTP")],
        label=gettext_lazy("Scheme"),
        required=False,
    )

    class Meta:
        model = WebTarget
        fields = ["host", "scheme", "port", "path_scope"]
        labels = {
            "host": gettext_lazy("Domain"),
            "port": gettext_lazy("Port"),
            "path_scope": gettext_lazy("Path scope"),
        }
        help_texts = {
            "host": gettext_lazy("Public domain name, without scheme or port."),
            "path_scope": gettext_lazy(
                "Authorized path and subpaths; they will not be scanned during this phase."
            ),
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
            message = str(error)
            raise ValidationError(
                gettext(message) if message in ASSET_VALIDATION_MESSAGES else message
            ) from None
        return self.cleaned_data


class AssetSearchForm(forms.Form):
    q = forms.CharField(label=gettext_lazy("Search by name"), required=False, max_length=200)
    kind = forms.ChoiceField(
        label=gettext_lazy("Type"),
        required=False,
        choices=[
            ("", gettext_lazy("All asset types")),
            *((value, gettext_lazy(label)) for value, label in ASSET_KIND_LABELS.items()),
        ],
    )


class FindingFilterForm(forms.Form):
    q = forms.CharField(label=gettext_lazy("Search"), required=False, max_length=200)
    status = forms.ChoiceField(
        label=gettext_lazy("Affected status"),
        required=False,
        choices=[
            ("", gettext_lazy("All affected statuses")),
            *AFFECTED_STATUS_CHOICES,
        ],
    )
    asset_id = forms.IntegerField(label=gettext_lazy("Asset ID"), required=False, min_value=1)
    scan_id = forms.IntegerField(label=gettext_lazy("Scan ID"), required=False, min_value=1)
    sort = forms.ChoiceField(
        label=gettext_lazy("Sort order"),
        required=False,
        choices=[
            ("risk", gettext_lazy("Highest priority")),
            ("recent", gettext_lazy("Most recent")),
        ],
        initial="risk",
    )


class FindingDecisionForm(forms.Form):
    status = forms.ChoiceField(
        label=gettext_lazy("Human decision"),
        choices=DECISION_STATUS_CHOICES,
    )
    justification_type = forms.ChoiceField(
        label=gettext_lazy("Justification type"),
        choices=DECISION_JUSTIFICATION_CHOICES,
        initial=FindingDecision.JustificationType.OTHER,
        required=False,
    )
    assignee = forms.ModelChoiceField(
        label=gettext_lazy("Assignee"),
        queryset=get_user_model().objects.filter(is_active=True).order_by("username"),
        required=False,
    )
    reason = forms.CharField(
        label=gettext_lazy("Reason"),
        widget=forms.Textarea(attrs={"rows": 4}),
        max_length=4000,
    )
    comment = forms.CharField(
        label=gettext_lazy("Comment"),
        widget=forms.Textarea(attrs={"rows": 3}),
        max_length=4000,
        required=False,
    )
    expires_at = forms.DateTimeField(
        label=gettext_lazy("Expires (optional)"),
        required=False,
        widget=forms.DateTimeInput(attrs={"type": "datetime-local"}),
    )

    def clean_justification_type(self) -> str:
        return (
            self.cleaned_data.get("justification_type") or FindingDecision.JustificationType.OTHER
        )


class PolicyViolationReviewForm(forms.Form):
    status = forms.ChoiceField(
        label=gettext_lazy("Human decision"),
        choices=DECISION_STATUS_CHOICES,
    )
    justification_type = forms.ChoiceField(
        label=gettext_lazy("Justification type"),
        choices=DECISION_JUSTIFICATION_CHOICES,
        initial=FindingDecision.JustificationType.OTHER,
        required=False,
    )
    assignee = forms.ModelChoiceField(
        label=gettext_lazy("Assignee"),
        queryset=get_user_model().objects.filter(is_active=True).order_by("username"),
        required=False,
    )
    reason = forms.CharField(
        label=gettext_lazy("Reason"),
        widget=forms.Textarea(attrs={"rows": 3}),
        max_length=4000,
    )
    comment = forms.CharField(
        label=gettext_lazy("Comment"),
        widget=forms.Textarea(attrs={"rows": 2}),
        max_length=4000,
        required=False,
    )
    expires_at = forms.DateTimeField(
        label=gettext_lazy("Expires (optional)"),
        required=False,
        widget=forms.DateTimeInput(attrs={"type": "datetime-local"}),
    )

    def clean_justification_type(self) -> str:
        return (
            self.cleaned_data.get("justification_type") or FindingDecision.JustificationType.OTHER
        )


class HistoryFilterForm(forms.Form):
    asset_id = forms.IntegerField(label=gettext_lazy("Asset ID"), required=False, min_value=1)


class SBOMFilterForm(forms.Form):
    asset = forms.ModelChoiceField(
        label=gettext_lazy("Asset"), queryset=Asset.objects.order_by("name")
    )
    scan_id = forms.IntegerField(label=gettext_lazy("Scan ID"), required=False, min_value=1)
    license_status = forms.ChoiceField(
        label=gettext_lazy("License status"),
        required=False,
        choices=[
            ("", gettext_lazy("All")),
            ("valid", gettext_lazy("Recognized SPDX expression")),
            ("custom", gettext_lazy("Custom license")),
            ("unknown", gettext_lazy("Unknown")),
            ("invalid", gettext_lazy("Invalid")),
            ("no_assertion", "NOASSERTION"),
            ("none", "NONE"),
        ],
    )

    def __init__(self, data: QueryDict | None = None, *, actor_id: int | None = None) -> None:
        super().__init__(data)
        asset_field = self.fields["asset"]
        if isinstance(asset_field, forms.ModelChoiceField):
            asset_field.queryset = visible_assets(actor_id).order_by("name")
