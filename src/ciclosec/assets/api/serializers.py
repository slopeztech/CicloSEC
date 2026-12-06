"""DRF serializers for assets and their initial source types."""

from typing import Any

from django.conf import settings
from rest_framework import serializers

from ciclosec.assets.ip_targets import update_ip_target, validate_ip_scope
from ciclosec.assets.models import Asset, ContainerImage, IPTarget, Repository, WebTarget
from ciclosec.assets.services import update_container_image_source, update_repository_source
from ciclosec.assets.web_targets import update_web_target, validate_web_target
from ciclosec.common.config import GitHubCredentialNotAuthorized
from ciclosec.scanners.adapters import validate_local_image_reference
from ciclosec.scanners.github import _validate_repository
from ciclosec.scanners.process import ScannerExecutionError


class AssetSerializer(serializers.ModelSerializer[Asset]):
    """Serialize a registered asset without exposing credential values."""

    class Meta:
        model = Asset
        fields = [
            "id",
            "name",
            "kind",
            "environment",
            "exposure",
            "enabled",
            "created_at",
            "updated_at",
        ]
        read_only_fields = ["id", "created_at", "updated_at"]

    def validate_kind(self, value: str) -> str:
        if self.instance is not None and value != self.instance.kind:
            raise serializers.ValidationError("The kind of a registered asset cannot be changed.")
        return value


class RepositorySerializer(serializers.ModelSerializer[Repository]):
    """Serialize a GitHub repository configuration."""

    class Meta:
        model = Repository
        fields = [
            "id",
            "asset",
            "provider",
            "owner",
            "repository_name",
            "ref",
            "credential_env",
        ]
        read_only_fields = ["id"]

    def validate_credential_env(self, value: str) -> str:
        try:
            settings.CICLOSEC_CONFIG.github.credential_name(value)
        except GitHubCredentialNotAuthorized:
            raise serializers.ValidationError(
                "This GitHub credential variable is not authorized by local configuration."
            ) from None
        return value

    def validate(self, attrs: dict[str, Any]) -> dict[str, Any]:
        asset = attrs.get("asset")
        if asset is None and self.instance is not None:
            asset = self.instance.asset
        if asset is not None and asset.kind != Asset.Kind.REPOSITORY:
            raise serializers.ValidationError(
                {"asset": "Repository details require a repository asset."}
            )
        owner = attrs.get("owner", self.instance.owner if self.instance else None)
        name = attrs.get(
            "repository_name", self.instance.repository_name if self.instance else None
        )
        ref = attrs.get("ref", self.instance.ref if self.instance else Repository().ref)
        if isinstance(owner, str) and isinstance(name, str) and isinstance(ref, str):
            try:
                _validate_repository(owner, name, ref)
            except ScannerExecutionError:
                raise serializers.ValidationError(
                    "Check the repository owner, name, and reference."
                ) from None
        return attrs

    def update(self, instance: Repository, validated_data: dict[str, Any]) -> Repository:
        return update_repository_source(instance, **validated_data)


class ContainerImageSerializer(serializers.ModelSerializer[ContainerImage]):
    """Serialize a container image reference and its resolved digest."""

    class Meta:
        model = ContainerImage
        fields = ["id", "asset", "image_reference", "resolved_digest", "digest_resolved_at"]
        read_only_fields = ["id", "resolved_digest", "digest_resolved_at"]

    def validate_image_reference(self, value: str) -> str:
        try:
            validate_local_image_reference(value)
        except ScannerExecutionError:
            raise serializers.ValidationError("The local image reference is invalid.") from None
        return value

    def validate(self, attrs: dict[str, Any]) -> dict[str, Any]:
        asset = attrs.get("asset")
        if asset is None and self.instance is not None:
            asset = self.instance.asset
        if asset is not None and asset.kind != Asset.Kind.CONTAINER_IMAGE:
            raise serializers.ValidationError(
                {"asset": "Image details require a container image asset."}
            )
        return attrs

    def update(self, instance: ContainerImage, validated_data: dict[str, Any]) -> ContainerImage:
        return update_container_image_source(instance, **validated_data)


class WebTargetSerializer(serializers.ModelSerializer[WebTarget]):
    verified = serializers.BooleanField(source="is_verified", read_only=True)

    class Meta:
        model = WebTarget
        fields = [
            "id",
            "asset",
            "host",
            "scheme",
            "port",
            "path_scope",
            "source_revision",
            "verified",
            "verified_at",
            "verified_until",
            "verified_method",
            "challenge",
            "challenge_method",
            "challenge_expires_at",
        ]
        read_only_fields = [
            "id",
            "source_revision",
            "verified",
            "verified_at",
            "verified_until",
            "verified_method",
            "challenge",
            "challenge_method",
            "challenge_expires_at",
        ]

    def validate(self, attrs: dict[str, Any]) -> dict[str, Any]:
        asset = attrs.get("asset", self.instance.asset if self.instance else None)
        if asset is None:
            raise serializers.ValidationError({"asset": "A registered asset is required."})
        if self.instance is not None and asset.pk != self.instance.asset_id:
            raise serializers.ValidationError({"asset": "The asset cannot be changed."})
        values: dict[str, Any] = {
            key: attrs.get(key, getattr(self.instance, key) if self.instance else default)
            for key, default in (("host", ""), ("scheme", ""), ("port", None), ("path_scope", ""))
        }
        try:
            attrs.update(validate_web_target(kind=asset.kind, **values))
        except ValueError as error:
            raise serializers.ValidationError(str(error)) from None
        return attrs

    def update(self, instance: WebTarget, validated_data: dict[str, Any]) -> WebTarget:
        validated_data.pop("asset", None)
        return update_web_target(
            instance, actor_id=self.context["request"].user.pk, values=validated_data
        )


class IPTargetSerializer(serializers.ModelSerializer[IPTarget]):
    authorized = serializers.BooleanField(source="is_authorized", read_only=True)

    class Meta:
        model = IPTarget
        fields = [
            "id", "asset", "address", "ports", "max_ports", "timeout_seconds",
            "interval_seconds", "port_delay_seconds", "source_revision", "authorized",
            "authorized_at", "authorized_until", "authorization_reference",
        ]
        read_only_fields = [
            "id", "source_revision", "authorized", "authorized_at", "authorized_until",
            "authorization_reference",
        ]

    def validate(self, attrs: dict[str, Any]) -> dict[str, Any]:
        asset = attrs.get("asset", self.instance.asset if self.instance else None)
        if asset is None or asset.kind != Asset.Kind.IP_ADDRESS:
            raise serializers.ValidationError({"asset": "An IP address asset is required."})
        if self.instance is not None and asset.pk != self.instance.asset_id:
            raise serializers.ValidationError({"asset": "The asset cannot be changed."})
        values = {
            key: attrs.get(key, getattr(self.instance, key) if self.instance else default)
            for key, default in (
                ("address", ""), ("ports", []), ("max_ports", 32), ("timeout_seconds", 300),
                ("interval_seconds", 3600), ("port_delay_seconds", 1),
            )
        }
        try:
            attrs.update(validate_ip_scope(**values))
        except ValueError as error:
            raise serializers.ValidationError(str(error)) from None
        duplicates = IPTarget.objects.filter(address=attrs["address"])
        if self.instance is not None:
            duplicates = duplicates.exclude(pk=self.instance.pk)
        if duplicates.exists():
            raise serializers.ValidationError({"address": "This address is already registered."})
        return attrs

    def update(self, instance: IPTarget, validated_data: dict[str, Any]) -> IPTarget:
        validated_data.pop("asset", None)
        try:
            return update_ip_target(
                instance, values=validated_data, actor_id=self.context["request"].user.pk,
                expected_revision=instance.source_revision,
            )
        except ValueError as error:
            raise serializers.ValidationError(str(error)) from None


class SBOMComponentsQuerySerializer(serializers.Serializer[dict[str, Any]]):
    """Validate bounded SBOM component query parameters."""

    scan_run_id = serializers.IntegerField(required=False, min_value=1)
    limit = serializers.IntegerField(default=100, min_value=1, max_value=100)
    offset = serializers.IntegerField(default=0, min_value=0)
