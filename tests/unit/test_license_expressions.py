"""SPDX expression syntax and catalog classification tests."""

import pytest

from ciclosec.inventory.licenses import assess_license_expression
from ciclosec.inventory.models import ComponentLicenseDeclaration, LicenseCatalogSnapshot


@pytest.fixture
def license_catalog() -> LicenseCatalogSnapshot:
    return LicenseCatalogSnapshot(
        spdx_version="3.27",
        provider_version="test",
        checksum_sha256="a" * 64,
        source_url="https://example.invalid/catalog",
        attribution="SPDX test catalog",
        identifiers=[
            {"id": "Apache-2.0", "aliases": [], "is_exception": False},
            {"id": "Classpath-exception-2.0", "aliases": [], "is_exception": True},
            {"id": "MIT", "aliases": [], "is_exception": False},
        ],
    )


def test_spdx_dual_and_exception_expression_is_parsed_not_legally_decided(
    license_catalog: LicenseCatalogSnapshot,
) -> None:
    result = assess_license_expression(
        "MIT OR Apache-2.0 WITH Classpath-exception-2.0",
        license_catalog,
    )

    assert result["status"] == ComponentLicenseDeclaration.Status.VALID
    assert result["normalized_expression"] == (
        "MIT OR Apache-2.0 WITH Classpath-exception-2.0"
    )
    assert result["license_identifiers"] == [
        "Apache-2.0",
        "Classpath-exception-2.0",
        "MIT",
    ]


@pytest.mark.parametrize(
    ("expression", "status", "unresolved"),
    [
        (None, ComponentLicenseDeclaration.Status.UNKNOWN, []),
        ("LicenseRef-Company", ComponentLicenseDeclaration.Status.CUSTOM, []),
        (
            "MIT AND Unlisted-License",
            ComponentLicenseDeclaration.Status.UNKNOWN,
            ["Unlisted-License"],
        ),
        ("NOASSERTION", ComponentLicenseDeclaration.Status.NO_ASSERTION, []),
        ("NONE", ComponentLicenseDeclaration.Status.NONE, []),
        ("(", ComponentLicenseDeclaration.Status.INVALID, []),
    ],
)
def test_unknown_custom_and_invalid_license_values_remain_distinct(
    license_catalog: LicenseCatalogSnapshot,
    expression: str | None,
    status: str,
    unresolved: list[str],
) -> None:
    result = assess_license_expression(expression, license_catalog)

    assert result["status"] == status
    assert result["unresolved_identifiers"] == unresolved
