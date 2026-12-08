"""Administrator interface for managing and observing workflow runs."""

import json
from collections.abc import Mapping
from uuid import UUID

from django import forms
from django.conf import settings
from django.contrib import messages
from django.contrib.auth import get_user_model
from django.contrib.auth.decorators import login_required
from django.core.exceptions import ObjectDoesNotExist, PermissionDenied, ValidationError
from django.db.models import Q
from django.http import HttpRequest, HttpResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.utils import timezone
from django.utils.translation import gettext, gettext_lazy
from django.views.decorators.cache import never_cache
from django.views.decorators.http import require_http_methods, require_POST

from ciclosec.assets.models import Asset, Project
from ciclosec.scans.models import ScanRun
from ciclosec.workflows.definitions import (
    CreateUserStep,
    SecretStep,
    SetUserActiveStep,
    WorkflowDefinition,
)
from ciclosec.workflows.execution import create_run, mark_step_uncertain
from ciclosec.workflows.intelligence_actions import SUPPORTED_PROVIDERS
from ciclosec.workflows.models import Workflow, WorkflowReportArtifact, WorkflowRun, WorkflowVersion
from ciclosec.workflows.report_actions import get_workflow_report
from ciclosec.workflows.secret_actions import WorkflowSecretError
from ciclosec.workflows.services import (
    approve_ci_workflow,
    configure_workflow_schedule,
    save_workflow,
)


class WorkflowForm(forms.Form):
    name = forms.CharField(label=gettext_lazy("Name"), max_length=255)
    alias = forms.CharField(label="Alias", max_length=64)
    project = forms.ModelChoiceField(label=gettext_lazy("Project"), queryset=Project.objects.none())
    definition = forms.JSONField(widget=forms.HiddenInput())
    revision = forms.IntegerField(required=False, min_value=1, widget=forms.HiddenInput())

    def __init__(
        self, data: Mapping[str, object] | None = None, *, initial: dict[str, object] | None = None
    ) -> None:
        super().__init__(data=data, initial=initial)
        project = self.fields["project"]
        assert isinstance(project, forms.ModelChoiceField)
        project.queryset = Project.objects.filter(archived=False).order_by("name")

    def clean_definition(self) -> dict[str, object]:
        definition = self.cleaned_data["definition"]
        if not isinstance(definition, dict):
            raise forms.ValidationError(gettext("The workflow definition is invalid."))
        steps = definition.get("steps")
        if isinstance(steps, list):
            for step in steps:
                if (
                    isinstance(step, dict)
                    and step.get("action") == "sync_intelligence"
                    and step.get("provider") is not None
                    and step.get("provider") not in SUPPORTED_PROVIDERS
                ):
                    raise forms.ValidationError(
                        gettext("Select an available intelligence provider.")
                    )
        return definition


def _admin(request: HttpRequest) -> int:
    if not request.user.is_active or not request.user.is_superuser or request.user.pk is None:
        raise PermissionDenied
    return request.user.pk


@never_cache
@login_required
@require_http_methods(["GET"])
def workflows_page(request: HttpRequest) -> HttpResponse:
    _admin(request)
    workflows = list(
        Workflow.objects.select_related("project")
        .prefetch_related("project__ci_identities")
        .order_by("name", "pk")
    )
    versions = {
        (version.workflow_id, version.number): version
        for version in WorkflowVersion.objects.filter(
            workflow_id__in=[workflow.pk for workflow in workflows],
            number__in={workflow.revision for workflow in workflows},
        )
    }
    workflow_cards = []
    for workflow in workflows:
        version = versions[(workflow.pk, workflow.revision)]
        definition = WorkflowDefinition.model_validate(version.definition)
        workflow_cards.append(
            {
                "workflow": workflow,
                "account_steps": [
                    step for step in definition.steps if isinstance(step, CreateUserStep)
                ],
                "account_state_steps": [
                    step for step in definition.steps if isinstance(step, SetUserActiveStep)
                ],
                "secret_steps": [step for step in definition.steps if isinstance(step, SecretStep)],
                "secret_inputs": [
                    step
                    for step in definition.steps
                    if isinstance(step, SecretStep)
                    and step.operation == "set"
                    and step.input_key is not None
                ],
            }
        )
    runs = (
        WorkflowRun.objects.select_related("version__workflow", "requested_by", "ci_identity")
        .prefetch_related("steps__policy_result", "steps__secret_result")
        .order_by("-created_at", "-pk")[:100]
    )
    available_reports = set(
        WorkflowReportArtifact.objects.filter(
            step__run__in=runs, expires_at__gt=timezone.now()
        ).values_list("step_id", flat=True)
    )
    return render(
        request,
        "web/workflows.html",
        {
            "active_nav": "workflows",
            "workflow_cards": workflow_cards,
            "runs": runs,
            "available_reports": available_reports,
        },
    )


@never_cache
@login_required
@require_http_methods(["GET", "POST"])
def workflow_edit(request: HttpRequest, pk: int | None = None) -> HttpResponse:
    actor_id = _admin(request)
    workflow = get_object_or_404(Workflow, pk=pk) if pk is not None else None
    version = (
        WorkflowVersion.objects.get(workflow=workflow, number=workflow.revision)
        if workflow is not None
        else None
    )
    initial = (
        {
            "name": workflow.name,
            "alias": workflow.alias,
            "project": workflow.project_id,
            "definition": version.definition,
            "revision": workflow.revision,
        }
        if workflow is not None and version is not None
        else {"definition": {"steps": []}}
    )
    form = WorkflowForm(request.POST or None, initial=initial)
    if request.method == "POST" and form.is_valid():
        if workflow is not None and form.cleaned_data["revision"] is None:
            form.add_error(None, gettext("The workflow version is missing. Reload the page."))
        else:
            try:
                save_workflow(
                    actor_id=actor_id,
                    project_id=form.cleaned_data["project"].pk,
                    alias=form.cleaned_data["alias"],
                    name=form.cleaned_data["name"],
                    definition=form.cleaned_data["definition"],
                    workflow_id=workflow.pk if workflow else None,
                    expected_revision=form.cleaned_data["revision"],
                )
            except (PermissionDenied, ValidationError, Workflow.DoesNotExist):
                form.add_error(
                    None, gettext("Check the details, project, steps and version.")
                )
            else:
                messages.success(
                    request, gettext("Workflow saved. The new version requires CI approval.")
                )
                return redirect("workflows")
    raw_definition = form["definition"].value()
    if isinstance(raw_definition, str):
        try:
            initial_definition = json.loads(raw_definition)
        except json.JSONDecodeError:
            initial_definition = {"steps": []}
    else:
        initial_definition = raw_definition
    referenced_scans = []
    if isinstance(initial_definition, dict) and isinstance(initial_definition.get("steps"), list):
        referenced_scans = [
            step["scan_id"]
            for step in initial_definition["steps"]
            if isinstance(step, dict) and type(step.get("scan_id")) is int
        ]
    recent_scan_ids = (
        ScanRun.objects.filter(asset__project__archived=False)
        .order_by("-created_at", "-pk")
        .values_list("pk", flat=True)[:500]
    )
    return render(
        request,
        "web/workflow_edit.html",
        {
            "active_nav": "workflows",
            "workflow": workflow,
            "form": form,
            "initial_definition": initial_definition,
            "secret_providers": settings.CICLOSEC_CONFIG.workflow_secrets.providers,
            "secret_environment_names":
                settings.CICLOSEC_CONFIG.workflow_secrets.allowed_environment_names,
            "accounts": get_user_model().objects.order_by("username", "pk").only("id", "username"),
            "assets": Asset.objects.filter(project__archived=False).order_by("name", "pk"),
            "scans": ScanRun.objects.filter(
                Q(pk__in=recent_scan_ids) | Q(pk__in=referenced_scans),
                asset__project__archived=False,
            )
            .select_related("asset")
            .order_by("-created_at", "-pk"),
        },
    )


@never_cache
@login_required
@require_POST
def workflow_run(request: HttpRequest, pk: int) -> HttpResponse:
    actor_id = _admin(request)
    workflow = get_object_or_404(Workflow, pk=pk)
    try:
        revision = int(request.POST.get("revision", ""))
        if request.POST.get("confirm") != "on":
            raise ValueError
        version = workflow.versions.get(number=revision)
        definition = WorkflowDefinition.model_validate(version.definition)
        required_inputs = [
            step.input_key
            for step in definition.steps
            if isinstance(step, SecretStep)
            and step.operation == "set"
            and step.input_key is not None
        ]
        secret_values = {key: request.POST.get(f"secret_{key}", "") for key in required_inputs}
        create_run(
            actor_id=actor_id,
            workflow_id=workflow.pk,
            expected_revision=revision,
            secret_values=secret_values,
        )
    except (ValueError, ValidationError, PermissionDenied, ObjectDoesNotExist, WorkflowSecretError):
        messages.error(
            request, gettext("Could not start: check the confirmation, version and scope.")
        )
    else:
        messages.success(
            request, gettext("Run created. The worker will process it with Beat active.")
        )
    return redirect("workflows")


@never_cache
@login_required
@require_POST
def workflow_schedule(request: HttpRequest, pk: int) -> HttpResponse:
    actor_id = _admin(request)
    if request.POST.get("confirm") != "on":
        messages.error(request, gettext("Confirm the scheduling change."))
        return redirect("workflows")
    if "disable_schedule" in request.POST:
        interval_minutes = None
    else:
        raw_interval = request.POST.get("interval_minutes", "").strip()
        try:
            interval_minutes = int(raw_interval)
        except ValueError:
            interval_minutes = 0
    try:
        configure_workflow_schedule(
            actor_id=actor_id,
            workflow_id=pk,
            interval_minutes=interval_minutes,
        )
    except (PermissionDenied, ValidationError, Workflow.DoesNotExist):
        messages.error(
            request,
            gettext(
                "Could not schedule: use 5-10080 minutes and check the project "
                "and secrets status."
            ),
        )
    else:
        if interval_minutes is None:
            messages.success(request, gettext("Recurring execution disabled."))
        else:
            messages.success(
                request,
                gettext(
                    "Recurring execution saved for the current version. Missed periods are skipped."
                ),
            )
    return redirect("workflows")


@never_cache
@login_required
@require_POST
def workflow_approve_ci(request: HttpRequest, pk: int) -> HttpResponse:
    actor_id = _admin(request)
    workflow = get_object_or_404(Workflow, pk=pk)
    try:
        identity_id = UUID(request.POST.get("identity", ""))
        revision = int(request.POST.get("revision", ""))
        if request.POST.get("confirm") != "on":
            raise ValueError
        version = workflow.versions.get(number=revision)
        approve_ci_workflow(actor_id=actor_id, version_id=version.pk, identity_id=identity_id)
    except (ValueError, ValidationError, PermissionDenied, WorkflowVersion.DoesNotExist):
        messages.error(
            request, gettext("Could not approve: check the identity and current version.")
        )
    except ObjectDoesNotExist:
        messages.error(request, gettext("The CI identity does not exist."))
    else:
        messages.success(request, gettext("CI approval recorded for this version and credential."))
    return redirect("workflows")


@never_cache
@login_required
@require_POST
def workflow_mark_uncertain(request: HttpRequest, run_id: int, step_id: str) -> HttpResponse:
    actor_id = _admin(request)
    get_object_or_404(WorkflowRun, pk=run_id)
    if request.POST.get("confirm") != "on":
        messages.error(
            request, gettext("Confirm that you want to stop the step without retrying it.")
        )
    else:
        try:
            mark_step_uncertain(actor_id=actor_id, run_id=run_id, step_id=step_id)
        except (ValidationError, ObjectDoesNotExist):
            messages.error(request, gettext("The step is no longer running."))
        else:
            messages.success(
                request, gettext("Step marked as uncertain; it will not be retried automatically.")
            )
    return redirect("workflows")


@never_cache
@login_required
@require_http_methods(["GET"])
def workflow_report(request: HttpRequest, run_id: int, step_id: str) -> HttpResponse:
    actor_id = _admin(request)
    get_object_or_404(WorkflowRun, pk=run_id)
    try:
        report = get_workflow_report(actor_id=actor_id, run_id=run_id, step_id=step_id)
    except (WorkflowReportArtifact.DoesNotExist, ValidationError):
        return HttpResponse(gettext("The report is unavailable or has expired."), status=404)
    response = HttpResponse(report.content, content_type=report.content_type)
    response["Content-Disposition"] = f'attachment; filename="flujo-{run_id}.{report.extension}"'
    response["X-Content-Type-Options"] = "nosniff"
    return response
