from datetime import timedelta

import pytest
from django.contrib.auth import get_user_model
from django.core.exceptions import PermissionDenied, ValidationError
from django.utils import timezone

from ciclosec.assets.models import Asset, CIIdentity, Project
from ciclosec.scans.models import ScanRun
from ciclosec.workflows.models import Workflow, WorkflowApproval
from ciclosec.workflows.services import approve_ci_workflow, save_workflow


@pytest.mark.django_db
@pytest.mark.usefixtures("configuration_state")
def test_workflow_versions_preserve_history_and_ci_approval_scope() -> None:
    admin = get_user_model().objects.create_superuser(username="workflow-admin")
    project = Project.objects.create(name="Workflow project")
    asset = Asset.objects.create(name="Workflow asset", kind=Asset.Kind.REPOSITORY, project=project)
    identity = CIIdentity.objects.create(
        project=project,
        created_by=admin,
        name="pipeline",
        secret_sha256="a" * 64,
        expires_at=timezone.now() + timedelta(days=1),
        can_evaluate_policy=True,
        can_execute_workflows=True,
    )
    graph = {"steps": [{"id": "scan", "action": "scan", "asset_id": asset.pk}]}
    workflow = save_workflow(
        actor_id=admin.pk,
        project_id=project.pk,
        alias="security-scan",
        name="Security scan",
        definition=graph,
    )
    first = workflow.versions.get(number=1)
    approval = approve_ci_workflow(actor_id=admin.pk, version_id=first.pk, identity_id=identity.pk)
    assert approval.approved_by == admin
    identity.credential_revision += 1
    identity.save(update_fields=["credential_revision"])
    assert not WorkflowApproval.objects.filter(
        version=first, identity=identity, identity_revision=identity.credential_revision
    ).exists()
    renewed = approve_ci_workflow(actor_id=admin.pk, version_id=first.pk, identity_id=identity.pk)
    assert renewed.pk != approval.pk
    replacement_admin = get_user_model().objects.create_superuser(username="replacement-admin")
    admin.is_active = False
    admin.save(update_fields=["is_active"])
    replacement = approve_ci_workflow(
        actor_id=replacement_admin.pk, version_id=first.pk, identity_id=identity.pk
    )
    assert replacement.approved_by == replacement_admin
    admin.is_active = True
    admin.save(update_fields=["is_active"])

    updated = save_workflow(
        actor_id=admin.pk,
        project_id=project.pk,
        workflow_id=workflow.pk,
        alias="security-scan",
        name="Security scan",
        definition={
            "steps": [
                {"id": "sync", "action": "sync_intelligence", "provider": "nvd"},
            ]
        },
    )
    assert updated.revision == 2
    assert updated.versions.get(number=1).definition == first.definition
    assert WorkflowApproval.objects.filter(version=first, identity=identity).exists()
    assert not WorkflowApproval.objects.filter(
        version__workflow=updated, version__number=updated.revision, identity=identity
    ).exists()
    with pytest.raises(ValidationError):
        approve_ci_workflow(actor_id=admin.pk, version_id=first.pk, identity_id=identity.pk)


@pytest.mark.django_db
@pytest.mark.usefixtures("configuration_state")
def test_workflow_drafts_and_delegations_reject_unauthorized_scope() -> None:
    admin = get_user_model().objects.create_superuser(username="workflow-admin-2")
    regular = get_user_model().objects.create_user(username="workflow-reader")
    project = Project.objects.create(name="Workflow project A")
    other = Project.objects.create(name="Workflow project B")
    asset = Asset.objects.create(name="Other asset", kind=Asset.Kind.REPOSITORY, project=other)
    graph = {"steps": [{"id": "scan", "action": "scan", "asset_id": asset.pk}]}
    with pytest.raises(PermissionDenied):
        save_workflow(
            actor_id=regular.pk,
            project_id=project.pk,
            alias="forbidden",
            name="Forbidden",
            definition=graph,
        )
    with pytest.raises(ValidationError):
        save_workflow(
            actor_id=admin.pk,
            project_id=project.pk,
            alias="cross-project",
            name="Bad scope",
            definition=graph,
        )
    workflow = save_workflow(
        actor_id=admin.pk,
        project_id=project.pk,
        alias="sync",
        name="Sync",
        definition={"steps": [{"id": "sync", "action": "sync_intelligence", "provider": "nvd"}]},
    )
    identity = CIIdentity.objects.create(
        project=other,
        created_by=admin,
        name="other pipeline",
        secret_sha256="a" * 64,
        expires_at=timezone.now() + timedelta(days=1),
        can_evaluate_policy=True,
    )
    with pytest.raises(PermissionDenied):
        approve_ci_workflow(
            actor_id=regular.pk, version_id=workflow.versions.get().pk, identity_id=identity.pk
        )
    with pytest.raises(PermissionDenied):
        approve_ci_workflow(
            actor_id=admin.pk, version_id=workflow.versions.get().pk, identity_id=identity.pk
        )


@pytest.mark.django_db
@pytest.mark.usefixtures("configuration_state")
def test_workflow_rejects_sensitive_parameters_and_foreign_scans() -> None:
    admin = get_user_model().objects.create_superuser(username="workflow-scope-admin")
    project = Project.objects.create(name="Workflow scope")
    other = Project.objects.create(name="Other workflow scope")
    asset = Asset.objects.create(name="Foreign", kind=Asset.Kind.REPOSITORY, project=other)
    scan = ScanRun.objects.create(asset=asset, scanner_name="test")
    for step in (
        {"id": "report", "action": "report", "scan_id": scan.pk},
        {"id": "sync", "action": "sync_intelligence", "password": "do-not-store"},
    ):
        with pytest.raises(ValidationError) as error:
            save_workflow(
                actor_id=admin.pk,
                project_id=project.pk,
                alias="scope",
                name="Scope",
                definition={"steps": [step]},
            )
        assert "do-not-store" not in str(error.value)
    assert not Workflow.objects.filter(alias="scope").exists()


@pytest.mark.django_db
@pytest.mark.usefixtures("configuration_state")
@pytest.mark.parametrize("ineligible", ["expired", "revoked", "archived"])
def test_workflow_approval_rejects_ineligible_identity(ineligible: str) -> None:
    admin = get_user_model().objects.create_superuser(username="approval-admin")
    project = Project.objects.create(name="Approval project")
    identity = CIIdentity.objects.create(
        project=project,
        created_by=admin,
        name="pipeline",
        secret_sha256="b" * 64,
        expires_at=timezone.now() + timedelta(days=1),
        can_execute_workflows=True,
    )
    workflow = save_workflow(
        actor_id=admin.pk,
        project_id=project.pk,
        alias="approval",
        name="Approval",
        definition={"steps": [{"id": "sync", "action": "sync_intelligence"}]},
    )
    if ineligible == "expired":
        identity.expires_at = timezone.now() - timedelta(seconds=1)
        identity.save(update_fields=["expires_at"])
    elif ineligible == "revoked":
        identity.revoked_at = timezone.now()
        identity.save(update_fields=["revoked_at"])
    else:
        project.archived = True
        project.save(update_fields=["archived"])
    with pytest.raises(PermissionDenied):
        approve_ci_workflow(
            actor_id=admin.pk, version_id=workflow.versions.get().pk, identity_id=identity.pk
        )
    assert not WorkflowApproval.objects.exists()


@pytest.mark.django_db
@pytest.mark.usefixtures("configuration_state")
def test_workflow_version_immutability_and_alias_collision() -> None:
    admin = get_user_model().objects.create_superuser(username="workflow-immutable-admin")
    project = Project.objects.create(name="Immutable project")
    args = {
        "actor_id": admin.pk,
        "project_id": project.pk,
        "alias": "unique",
        "name": "Unique",
        "definition": {"steps": [{"id": "sync", "action": "sync_intelligence"}]},
    }
    workflow = save_workflow(**args)
    with pytest.raises(ValidationError):
        save_workflow(**args)
    version = workflow.versions.get()
    version.definition = {"steps": []}
    with pytest.raises(ValueError):
        version.save()
    with pytest.raises(ValueError):
        version.delete()
    with pytest.raises(ValueError):
        workflow.versions.filter(pk=version.pk).update(definition={"steps": []})
    with pytest.raises(ValueError):
        workflow.versions.filter(pk=version.pk).delete()
