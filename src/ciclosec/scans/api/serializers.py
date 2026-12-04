"""Serializers for requesting and reading repository scans."""

from typing import Any

from rest_framework import serializers

from ciclosec.assets.models import Asset
from ciclosec.scans.models import ScanRun
from ciclosec.scans.services import ScanAssetInvalid, validate_scan_asset


class ScanRunSerializer(serializers.ModelSerializer[ScanRun]):
    """Expose scan status while keeping execution metadata server-controlled."""

    class Meta:
        model = ScanRun
        fields = [
            "id",
            "asset",
            "scanner_name",
            "scanner_version",
            "status",
            "started_at",
            "finished_at",
            "error_summary",
            "warnings",
            "metadata",
            "created_at",
        ]
        read_only_fields = [
            "id",
            "scanner_name",
            "scanner_version",
            "status",
            "started_at",
            "finished_at",
            "error_summary",
            "warnings",
            "metadata",
            "created_at",
        ]

    def validate_asset(self, asset: Asset) -> Asset:
        try:
            return validate_scan_asset(asset)
        except ScanAssetInvalid as error:
            raise serializers.ValidationError(str(error)) from None

    def create(self, validated_data: dict[str, Any]) -> ScanRun:
        asset = validated_data["asset"]
        return ScanRun.objects.create(
            asset=asset,
            scanner_name=(
                "container-image-security"
                if asset.kind == Asset.Kind.CONTAINER_IMAGE
                else "repository-security"
            ),
        )
