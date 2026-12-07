"""Tests for standards-validated SBOM parsing and normalization."""

import json
from pathlib import Path

import pytest

from ciclosec.inventory import sbom as sbom_module
from ciclosec.inventory.models import SBOMDocument
from ciclosec.inventory.sbom import (
    SBOMValidationError,
    parse_sbom,
)

FIXTURES = Path(__file__).parents[1] / "fixtures" / "sbom"


def test_oversized_raw_bytes_are_rejected_before_utf8_decoding(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(sbom_module, "MAX_SBOM_SIZE_BYTES", 4)
    with pytest.raises(SBOMValidationError, match="maximum permitted size"):
        parse_sbom(SBOMDocument.Format.CYCLONEDX, b"\xff" * 5)


def test_excessive_json_nesting_is_rejected_without_a_runtime_error() -> None:
    depth = 10_000
    payload = '{"nested":' + "[" * depth + "0" + "]" * depth + "}"
    with pytest.raises(SBOMValidationError, match="nesting"):
        parse_sbom(SBOMDocument.Format.CYCLONEDX, payload)


@pytest.mark.parametrize(
    ("sbom_format", "fixture"),
    [
        (SBOMDocument.Format.CYCLONEDX, "cyclonedx-1.7.json"),
        (SBOMDocument.Format.SPDX, "spdx-2.3.json"),
    ],
)
def test_valid_documents_are_normalized_with_dependency_relationships(
    sbom_format: str,
    fixture: str,
) -> None:
    payload = (FIXTURES / fixture).read_text(encoding="utf-8")

    result = parse_sbom(sbom_format, payload)

    assert result.format == sbom_format
    assert len(result.components) == 2
    assert result.components[0].relationship == "direct"
    assert result.components[1].relationship == "transitive"
    assert result.dependencies == (
        (("pkg-flask", "pkg-werkzeug"),)
        if sbom_format == SBOMDocument.Format.CYCLONEDX
        else (("SPDXRef-Flask", "SPDXRef-Werkzeug"),)
    )


def test_cyclonedx_validation_rejects_malformed_schema_without_echoing_input() -> None:
    secret_marker = "sensitive-component-name"
    payload = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.7",
        "version": 1,
        "components": [{"name": secret_marker}],
    }

    with pytest.raises(SBOMValidationError) as error:
        parse_sbom(SBOMDocument.Format.CYCLONEDX, payload)

    assert "schema" in str(error.value)
    assert secret_marker not in str(error.value)


def test_invalid_purl_is_rejected() -> None:
    payload = json.loads((FIXTURES / "cyclonedx-1.7.json").read_text(encoding="utf-8"))
    payload["components"][0]["purl"] = "not-a-package-url"

    with pytest.raises(SBOMValidationError, match="package URL"):
        parse_sbom(SBOMDocument.Format.CYCLONEDX, payload)


def test_component_fields_must_fit_persistence_limits() -> None:
    payload = json.loads((FIXTURES / "cyclonedx-1.7.json").read_text(encoding="utf-8"))
    payload["components"][0]["name"] = "x" * 513
    with pytest.raises(SBOMValidationError, match="storage limit"):
        parse_sbom(SBOMDocument.Format.CYCLONEDX, payload)


def test_self_referential_component_dependency_is_rejected() -> None:
    payload = json.loads((FIXTURES / "cyclonedx-1.7.json").read_text(encoding="utf-8"))
    for dependency in payload["dependencies"]:
        if dependency["ref"] == "pkg-werkzeug":
            dependency["dependsOn"] = ["pkg-werkzeug"]
    with pytest.raises(SBOMValidationError, match="cannot reference itself"):
        parse_sbom(SBOMDocument.Format.CYCLONEDX, payload)


def test_duplicate_dependency_references_are_rejected() -> None:
    payload = json.loads((FIXTURES / "cyclonedx-1.7.json").read_text(encoding="utf-8"))
    payload["dependencies"].append({"ref": "pkg-werkzeug", "dependsOn": ["pkg-flask"]})
    with pytest.raises(SBOMValidationError, match="duplicate dependency references"):
        parse_sbom(SBOMDocument.Format.CYCLONEDX, payload)


@pytest.mark.parametrize(
    ("purl", "ecosystem"),
    [
        ("pkg:npm/%40scope/example@1.2.3", "npm"),
        ("pkg:pypi/example@1.2.3", "pypi"),
        ("pkg:maven/org.example/example@1.2.3", "maven"),
        ("pkg:nuget/Example@1.2.3", "nuget"),
        ("pkg:golang/github.com/example/example@1.2.3", "golang"),
        ("pkg:composer/example/example@1.2.3", "composer"),
        ("pkg:gem/example@1.2.3", "gem"),
        ("pkg:cargo/example@1.2.3", "cargo"),
        ("pkg:deb/debian/example@1.2.3?arch=amd64&distro=debian-12", "deb"),
    ],
)
def test_cyclonedx_normalizes_supported_package_ecosystem_urls(
    purl: str,
    ecosystem: str,
) -> None:
    payload = json.loads((FIXTURES / "cyclonedx-1.7.json").read_text(encoding="utf-8"))
    payload["components"] = [
        {
            "type": "library",
            "bom-ref": "package",
            "name": "example",
            "version": "1.2.3",
            "purl": purl,
        }
    ]
    payload["dependencies"] = [
        {"ref": "root-app", "dependsOn": ["package"]},
        {"ref": "package", "dependsOn": []},
    ]

    parsed = parse_sbom(SBOMDocument.Format.CYCLONEDX, payload)

    assert len(parsed.components) == 1
    assert parsed.components[0].ecosystem == ecosystem
    assert parsed.components[0].relationship == "direct"
    assert parsed.components[0].version == "1.2.3"


@pytest.mark.parametrize(
    "purl",
    [
        "pkg:npm/example@1.2.3",
        "pkg:pypi/example@1.2.3",
        "pkg:maven/org.example/example@1.2.3",
        "pkg:nuget/Example@1.2.3",
        "pkg:golang/github.com/example/example@1.2.3",
        "pkg:composer/example/example@1.2.3",
        "pkg:gem/example@1.2.3",
        "pkg:cargo/example@1.2.3",
        "pkg:deb/debian/example@1.2.3?arch=amd64&distro=debian-12",
    ],
)
def test_purl_version_is_used_when_component_version_is_absent(purl: str) -> None:
    payload = json.loads((FIXTURES / "cyclonedx-1.7.json").read_text(encoding="utf-8"))
    payload["components"] = [
        {"type": "library", "bom-ref": "package", "name": "example", "purl": purl}
    ]
    payload["dependencies"] = [
        {"ref": "root-app", "dependsOn": ["package"]},
        {"ref": "package", "dependsOn": []},
    ]

    parsed = parse_sbom(SBOMDocument.Format.CYCLONEDX, payload)

    assert parsed.components[0].version == "1.2.3"


def test_conflicting_component_and_purl_versions_are_rejected() -> None:
    payload = json.loads((FIXTURES / "cyclonedx-1.7.json").read_text(encoding="utf-8"))
    payload["components"][0]["version"] = "9.9.9"

    with pytest.raises(SBOMValidationError, match="conflicts"):
        parse_sbom(SBOMDocument.Format.CYCLONEDX, payload)


def test_cyclonedx_preserves_unknown_version_scope_and_relationship() -> None:
    payload = json.loads((FIXTURES / "cyclonedx-1.7.json").read_text(encoding="utf-8"))
    payload["components"] = [
        {
            "type": "library",
            "bom-ref": "runtime",
            "name": "runtime",
            "purl": "pkg:pypi/runtime",
            "scope": "required",
        },
        {
            "type": "library",
            "bom-ref": "nested",
            "name": "nested",
            "purl": "pkg:npm/nested",
            "scope": "optional",
        },
        {
            "type": "library",
            "bom-ref": "unlinked",
            "name": "unlinked",
            "purl": "pkg:maven/org.example/unlinked",
            "scope": "excluded",
        },
    ]
    payload["dependencies"] = [
        {"ref": "root-app", "dependsOn": ["runtime"]},
        {"ref": "runtime", "dependsOn": ["nested"]},
        {"ref": "nested", "dependsOn": []},
        {"ref": "unlinked", "dependsOn": []},
    ]

    parsed = parse_sbom(SBOMDocument.Format.CYCLONEDX, payload)
    components = {component.bom_ref: component for component in parsed.components}

    assert components["runtime"].version == ""
    assert components["runtime"].relationship == "direct"
    assert components["runtime"].scope == "required"
    assert components["nested"].version == ""
    assert components["nested"].relationship == "transitive"
    assert components["nested"].scope == "optional"
    assert components["unlinked"].relationship == "unknown"
    assert components["unlinked"].scope == "excluded"


def test_spdx_22_and_23_json_are_accepted() -> None:
    payload = json.loads((FIXTURES / "spdx-2.3.json").read_text(encoding="utf-8"))

    for version in ("SPDX-2.2", "SPDX-2.3"):
        versioned_payload = {**payload, "spdxVersion": version}
        if version == "SPDX-2.2":
            versioned_payload["packages"] = [
                {
                    **package,
                    "licenseConcluded": "NOASSERTION",
                    "licenseDeclared": "NOASSERTION",
                    "copyrightText": "NOASSERTION",
                }
                for package in payload["packages"]
            ]
        parsed = parse_sbom(SBOMDocument.Format.SPDX, versioned_payload)
        assert parsed.format_version == version
        assert len(parsed.components) == 2


@pytest.mark.parametrize("version", ["1.2", "1.3", "1.4", "1.5", "1.6", "1.7"])
def test_supported_cyclonedx_json_versions_are_validated(version: str) -> None:
    payload = {"bomFormat": "CycloneDX", "specVersion": version, "version": 1}

    parsed = parse_sbom(SBOMDocument.Format.CYCLONEDX, payload)

    assert parsed.format_version == version
    assert parsed.components == ()


@pytest.mark.parametrize("version", ["1.0", "1.1"])
def test_unavailable_cyclonedx_json_schemas_are_rejected(version: str) -> None:
    payload = {"bomFormat": "CycloneDX", "specVersion": version, "version": 1}

    with pytest.raises(SBOMValidationError, match="version is not supported"):
        parse_sbom(SBOMDocument.Format.CYCLONEDX, payload)


def test_component_limit_is_enforced(monkeypatch: pytest.MonkeyPatch) -> None:
    payload = json.loads((FIXTURES / "cyclonedx-1.7.json").read_text(encoding="utf-8"))
    monkeypatch.setattr("ciclosec.inventory.sbom.MAX_SBOM_COMPONENTS", 1)

    with pytest.raises(SBOMValidationError, match="component count"):
        parse_sbom(SBOMDocument.Format.CYCLONEDX, payload)


def test_sbom_size_limit_is_enforced(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("ciclosec.inventory.sbom.MAX_SBOM_SIZE_BYTES", 10)

    with pytest.raises(SBOMValidationError, match="maximum permitted size"):
        parse_sbom(SBOMDocument.Format.CYCLONEDX, b'{"large":"payload"}')


def test_duplicate_json_keys_are_rejected() -> None:
    payload = '{"bomFormat":"CycloneDX","bomFormat":"SPDX"}'

    with pytest.raises(SBOMValidationError, match="duplicate"):
        parse_sbom(SBOMDocument.Format.CYCLONEDX, payload)


def test_unsupported_format_is_rejected() -> None:
    with pytest.raises(SBOMValidationError, match="CycloneDX or SPDX"):
        parse_sbom("unknown", {})
