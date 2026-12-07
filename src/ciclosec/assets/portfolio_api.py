"""Superuser-only portfolio administration."""

from typing import Any, NoReturn

from django.contrib.auth.models import Group
from django.core.exceptions import ObjectDoesNotExist
from django.core.exceptions import ValidationError as DjangoValidationError
from django.utils.decorators import method_decorator
from django.views.decorators.cache import never_cache
from drf_spectacular.utils import extend_schema
from rest_framework import serializers
from rest_framework.exceptions import NotFound, ValidationError
from rest_framework.request import Request
from rest_framework.response import Response
from rest_framework.views import APIView

from ciclosec.assets import portfolio
from ciclosec.assets.models import Asset, Project, ProjectGroupGrant, ProjectTag, ProjectVersion
from ciclosec.common.api import ActiveSuperuser
from ciclosec.project.account_api import Confirmation, PageQuery, _actor_id
from ciclosec.scans.models import ScanRun


class ProjectInput(Confirmation):
    name = serializers.CharField(max_length=255)
    parent_id = serializers.IntegerField(min_value=1, allow_null=True, default=None)
    archived = serializers.BooleanField(default=False)


class VersionInput(Confirmation):
    project_id = serializers.IntegerField(min_value=1)
    name = serializers.CharField(max_length=255)


class VersionUpdate(Confirmation):
    name = serializers.CharField(max_length=255)
    archived = serializers.BooleanField()


class TagInput(Confirmation):
    name = serializers.CharField(max_length=100)


class ProjectAssignment(Confirmation):
    project_id = serializers.IntegerField(min_value=1)


class VersionAssignment(Confirmation):
    version_id = serializers.IntegerField(min_value=1)


class GroupGrantInput(Confirmation):
    can_read = serializers.BooleanField()
    can_operate = serializers.BooleanField()
    can_export_sbom = serializers.BooleanField()
    can_export_vex = serializers.BooleanField(required=False, default=False)


class ProjectResult(serializers.Serializer[dict[str, Any]]):
    id = serializers.IntegerField()
    name = serializers.CharField()
    parent_id = serializers.IntegerField(allow_null=True)
    archived = serializers.BooleanField()


class VersionResult(serializers.Serializer[dict[str, Any]]):
    id = serializers.IntegerField()
    project_id = serializers.IntegerField()
    name = serializers.CharField()
    archived = serializers.BooleanField()


class ProjectPage(serializers.Serializer[dict[str, Any]]):
    total = serializers.IntegerField()
    limit = serializers.IntegerField()
    offset = serializers.IntegerField()
    items = ProjectResult(many=True)


class VersionPage(serializers.Serializer[dict[str, Any]]):
    total = serializers.IntegerField()
    limit = serializers.IntegerField()
    offset = serializers.IntegerField()
    items = VersionResult(many=True)


class GroupGrantResult(serializers.Serializer[dict[str, Any]]):
    id = serializers.IntegerField()
    project_id = serializers.IntegerField()
    group_id = serializers.IntegerField()
    can_read = serializers.BooleanField()
    can_operate = serializers.BooleanField()
    can_export_sbom = serializers.BooleanField()
    can_export_vex = serializers.BooleanField()


class GroupGrantPage(serializers.Serializer[dict[str, Any]]):
    total = serializers.IntegerField()
    limit = serializers.IntegerField()
    offset = serializers.IntegerField()
    items = GroupGrantResult(many=True)


class TagResult(serializers.Serializer[dict[str, Any]]):
    id = serializers.IntegerField()
    name = serializers.CharField()


class TagPage(serializers.Serializer[dict[str, Any]]):
    total = serializers.IntegerField()
    limit = serializers.IntegerField()
    offset = serializers.IntegerField()
    items = TagResult(many=True)


class AssetAssignmentResult(serializers.Serializer[dict[str, Any]]):
    id = serializers.IntegerField()
    project_id = serializers.IntegerField(allow_null=True)


class ScanAssignmentResult(serializers.Serializer[dict[str, Any]]):
    id = serializers.IntegerField()
    project_version_id = serializers.IntegerField(allow_null=True)


def _validated(serializer: serializers.Serializer[Any]) -> dict[str, Any]:
    if (
        not isinstance(serializer.initial_data, dict)
        or serializer.initial_data.get("confirm") is not True
    ):
        raise ValidationError({"confirm": "Explicit confirmation is required."})
    serializer.is_valid(raise_exception=True)
    data = dict(serializer.validated_data)
    data.pop("confirm")
    return data


def _page(request: Request) -> dict[str, int]:
    serializer = PageQuery(data=request.query_params)
    serializer.is_valid(raise_exception=True)
    return dict(serializer.validated_data)


def _project_result(project: Project) -> dict[str, Any]:
    return {
        "id": project.pk, "name": project.name,
        "parent_id": project.parent_id, "archived": project.archived,
    }


def _version_result(version: ProjectVersion) -> dict[str, Any]:
    return {
        "id": version.pk, "project_id": version.project_id,
        "name": version.name, "archived": version.archived,
    }


def _grant_result(grant: ProjectGroupGrant) -> dict[str, Any]:
    return {
        "id": grant.pk, "project_id": grant.project_id, "group_id": grant.group_id,
        "can_read": grant.can_read, "can_operate": grant.can_operate,
        "can_export_sbom": grant.can_export_sbom,
        "can_export_vex": grant.can_export_vex,
    }


def _tag_result(tag: ProjectTag) -> dict[str, Any]:
    return {"id": tag.pk, "name": tag.name}


def _error(error: Exception) -> NoReturn:
    if isinstance(error, ObjectDoesNotExist):
        raise NotFound("Portfolio resource not found.") from None
    if isinstance(error, DjangoValidationError):
        details = error.message_dict if hasattr(error, "message_dict") else error.messages
        raise ValidationError(details) from None
    raise error


@method_decorator(never_cache, name="dispatch")
class ProjectsView(APIView):
    permission_classes = [ActiveSuperuser]

    @extend_schema(
        operation_id="admin_projects_list", parameters=[PageQuery], responses=ProjectPage
    )
    def get(self, request: Request) -> Response:
        page = _page(request)
        projects = Project.objects.all()
        return Response({
            "total": projects.count(), **page,
            "items": [
                _project_result(project)
                for project in projects[page["offset"]:page["offset"] + page["limit"]]
            ],
        })

    @extend_schema(request=ProjectInput, responses={201: ProjectResult})
    def post(self, request: Request) -> Response:
        data = _validated(ProjectInput(data=request.data))
        try:
            project = portfolio.save_project(actor_id=_actor_id(request), **data)
        except (DjangoValidationError, Project.DoesNotExist) as error:
            _error(error)
        return Response(_project_result(project), status=201)


@method_decorator(never_cache, name="dispatch")
class ProjectView(APIView):
    permission_classes = [ActiveSuperuser]

    @extend_schema(responses=ProjectResult)
    def get(self, request: Request, pk: int) -> Response:
        try:
            return Response(_project_result(Project.objects.get(pk=pk)))
        except Project.DoesNotExist:
            raise NotFound("Portfolio resource not found.") from None

    @extend_schema(request=ProjectInput, responses=ProjectResult)
    def put(self, request: Request, pk: int) -> Response:
        data = _validated(ProjectInput(data=request.data))
        try:
            project = portfolio.save_project(actor_id=_actor_id(request), project_id=pk, **data)
        except (DjangoValidationError, Project.DoesNotExist) as error:
            _error(error)
        return Response(_project_result(project))


@method_decorator(never_cache, name="dispatch")
class ProjectVersionsView(APIView):
    permission_classes = [ActiveSuperuser]

    @extend_schema(parameters=[PageQuery], responses=VersionPage)
    def get(self, request: Request, pk: int) -> Response:
        if not Project.objects.filter(pk=pk).exists():
            raise NotFound("Portfolio resource not found.")
        page = _page(request)
        versions = ProjectVersion.objects.filter(project_id=pk)
        return Response({
            "total": versions.count(), **page,
            "items": [
                _version_result(version)
                for version in versions[page["offset"]:page["offset"] + page["limit"]]
            ],
        })

    @extend_schema(request=VersionInput, responses={201: VersionResult})
    def post(self, request: Request, pk: int) -> Response:
        data = _validated(VersionInput(data=request.data))
        if data["project_id"] != pk:
            raise ValidationError({"project_id": "Must match the project in the URL."})
        try:
            version = portfolio.create_project_version(actor_id=_actor_id(request), **data)
        except (DjangoValidationError, Project.DoesNotExist) as error:
            _error(error)
        return Response(_version_result(version), status=201)


@method_decorator(never_cache, name="dispatch")
class ProjectVersionView(APIView):
    permission_classes = [ActiveSuperuser]

    @extend_schema(operation_id="admin_project_version_retrieve", responses=VersionResult)
    def get(self, request: Request, pk: int, version_id: int) -> Response:
        try:
            version = ProjectVersion.objects.get(pk=version_id, project_id=pk)
        except ProjectVersion.DoesNotExist as error:
            _error(error)
        return Response(_version_result(version))

    @extend_schema(request=VersionUpdate, responses=VersionResult)
    def put(self, request: Request, pk: int, version_id: int) -> Response:
        data = _validated(VersionUpdate(data=request.data))
        try:
            version = portfolio.update_project_version(
                actor_id=_actor_id(request), project_id=pk, version_id=version_id, **data
            )
        except (DjangoValidationError, ProjectVersion.DoesNotExist) as error:
            _error(error)
        return Response(_version_result(version))


@method_decorator(never_cache, name="dispatch")
class ProjectTagsView(APIView):
    permission_classes = [ActiveSuperuser]

    @extend_schema(parameters=[PageQuery], responses=TagPage)
    def get(self, request: Request) -> Response:
        page = _page(request)
        tags = ProjectTag.objects.all()
        return Response({
            "total": tags.count(), **page,
            "items": [
                _tag_result(tag) for tag in tags[page["offset"]:page["offset"] + page["limit"]]
            ],
        })

    @extend_schema(request=TagInput, responses={201: TagResult})
    def post(self, request: Request) -> Response:
        data = _validated(TagInput(data=request.data))
        try:
            tag = portfolio.save_tag(actor_id=_actor_id(request), **data)
        except DjangoValidationError as error:
            _error(error)
        return Response(_tag_result(tag), status=201)


@method_decorator(never_cache, name="dispatch")
class ProjectTagView(APIView):
    permission_classes = [ActiveSuperuser]

    @extend_schema(request=TagInput, responses=TagResult)
    def put(self, request: Request, pk: int) -> Response:
        data = _validated(TagInput(data=request.data))
        try:
            tag = portfolio.save_tag(actor_id=_actor_id(request), tag_id=pk, **data)
        except (DjangoValidationError, ProjectTag.DoesNotExist) as error:
            _error(error)
        return Response(_tag_result(tag))

    @extend_schema(request=Confirmation, responses={204: None})
    def delete(self, request: Request, pk: int) -> Response:
        _validated(Confirmation(data=request.data))
        try:
            portfolio.delete_tag(actor_id=_actor_id(request), tag_id=pk)
        except (DjangoValidationError, ProjectTag.DoesNotExist) as error:
            _error(error)
        return Response(status=204)


@method_decorator(never_cache, name="dispatch")
class ProjectTagAssignmentsView(APIView):
    permission_classes = [ActiveSuperuser]

    @extend_schema(parameters=[PageQuery], responses=TagPage)
    def get(self, request: Request, pk: int) -> Response:
        if not Project.objects.filter(pk=pk).exists():
            raise NotFound("Portfolio resource not found.")
        page = _page(request)
        tags = ProjectTag.objects.filter(projects__pk=pk)
        return Response({
            "total": tags.count(), **page,
            "items": [
                _tag_result(tag) for tag in tags[page["offset"]:page["offset"] + page["limit"]]
            ],
        })


@method_decorator(never_cache, name="dispatch")
class ProjectTagAssignmentView(APIView):
    permission_classes = [ActiveSuperuser]

    @extend_schema(request=Confirmation, responses=TagResult)
    def put(self, request: Request, pk: int, tag_id: int) -> Response:
        _validated(Confirmation(data=request.data))
        try:
            tag = portfolio.set_project_tag(
                actor_id=_actor_id(request), project_id=pk, tag_id=tag_id, present=True
            )
        except (Project.DoesNotExist, ProjectTag.DoesNotExist) as error:
            _error(error)
        return Response(_tag_result(tag))

    @extend_schema(request=Confirmation, responses={204: None})
    def delete(self, request: Request, pk: int, tag_id: int) -> Response:
        _validated(Confirmation(data=request.data))
        try:
            portfolio.set_project_tag(
                actor_id=_actor_id(request), project_id=pk, tag_id=tag_id, present=False
            )
        except (Project.DoesNotExist, ProjectTag.DoesNotExist) as error:
            _error(error)
        return Response(status=204)


@method_decorator(never_cache, name="dispatch")
class ProjectGroupGrantsView(APIView):
    permission_classes = [ActiveSuperuser]

    @extend_schema(parameters=[PageQuery], responses=GroupGrantPage)
    def get(self, request: Request, pk: int) -> Response:
        if not Project.objects.filter(pk=pk).exists():
            raise NotFound("Portfolio resource not found.")
        page = _page(request)
        grants = ProjectGroupGrant.objects.filter(project_id=pk)
        return Response({
            "total": grants.count(), **page,
            "items": [
                _grant_result(grant)
                for grant in grants[page["offset"]:page["offset"] + page["limit"]]
            ],
        })


@method_decorator(never_cache, name="dispatch")
class ProjectGroupGrantView(APIView):
    permission_classes = [ActiveSuperuser]

    @extend_schema(request=GroupGrantInput, responses=GroupGrantResult)
    def put(self, request: Request, pk: int, group_id: int) -> Response:
        data = _validated(GroupGrantInput(data=request.data))
        try:
            grant = portfolio.set_group_grant(
                actor_id=_actor_id(request), project_id=pk, group_id=group_id, **data
            )
        except (Project.DoesNotExist, Group.DoesNotExist) as error:
            _error(error)
        return Response(_grant_result(grant))

    @extend_schema(request=Confirmation, responses={204: None})
    def delete(self, request: Request, pk: int, group_id: int) -> Response:
        _validated(Confirmation(data=request.data))
        try:
            portfolio.remove_group_grant(
                actor_id=_actor_id(request), project_id=pk, group_id=group_id
            )
        except ProjectGroupGrant.DoesNotExist as error:
            _error(error)
        return Response(status=204)


@method_decorator(never_cache, name="dispatch")
class AssetProjectView(APIView):
    permission_classes = [ActiveSuperuser]

    @extend_schema(responses=AssetAssignmentResult)
    def get(self, request: Request, pk: int) -> Response:
        try:
            asset = Asset.objects.get(pk=pk)
        except Asset.DoesNotExist as error:
            _error(error)
        return Response({"id": asset.pk, "project_id": asset.project_id})

    @extend_schema(request=ProjectAssignment, responses=AssetAssignmentResult)
    def post(self, request: Request, pk: int) -> Response:
        data = _validated(ProjectAssignment(data=request.data))
        try:
            asset = portfolio.assign_asset_project(actor_id=_actor_id(request), asset_id=pk, **data)
        except (DjangoValidationError, Asset.DoesNotExist, Project.DoesNotExist) as error:
            _error(error)
        return Response({"id": asset.pk, "project_id": asset.project_id})


@method_decorator(never_cache, name="dispatch")
class ScanVersionView(APIView):
    permission_classes = [ActiveSuperuser]

    @extend_schema(responses=ScanAssignmentResult)
    def get(self, request: Request, pk: int) -> Response:
        try:
            scan = ScanRun.objects.get(pk=pk)
        except ScanRun.DoesNotExist as error:
            _error(error)
        return Response({"id": scan.pk, "project_version_id": scan.project_version_id})

    @extend_schema(request=VersionAssignment, responses=ScanAssignmentResult)
    def post(self, request: Request, pk: int) -> Response:
        data = _validated(VersionAssignment(data=request.data))
        try:
            scan = portfolio.assign_scan_version(actor_id=_actor_id(request), scan_id=pk, **data)
        except (
            DjangoValidationError, ScanRun.DoesNotExist, Asset.DoesNotExist,
            ProjectVersion.DoesNotExist,
        ) as error:
            _error(error)
        return Response({"id": scan.pk, "project_version_id": scan.project_version_id})
