import pytest

from ciclosec.intelligence.versioning import compare_distribution_versions


@pytest.mark.parametrize(
    ("left", "right", "expected"),
    [
        ("1:1.0-1", "2.0-1", 1),
        ("1.0~rc1-1", "1.0-1", -1),
        ("1.0-1", "1.0-2", -1),
        ("1.0-1+deb12u1", "1.0-1+deb12u2", -1),
        ("1.0-1ubuntu1", "1.0-1ubuntu1", 0),
    ],
)
def test_debian_versions_compare_epochs_tildes_and_backports(
    left: str,
    right: str,
    expected: int,
) -> None:
    assert compare_distribution_versions("Debian:12", left, right) == expected


@pytest.mark.parametrize(
    ("left", "right", "expected"),
    [
        ("1:1.0-1.el9", "2.0-1.el9", 1),
        ("1.0~rc1-1.el9", "1.0-1.el9", -1),
        ("1.0-1.el9_1", "1.0-1.el9_2", -1),
        ("1.0-1.el9", "1.0-1.el9", 0),
    ],
)
def test_rpm_versions_compare_epochs_prereleases_and_releases(
    left: str,
    right: str,
    expected: int,
) -> None:
    assert compare_distribution_versions("Red Hat:9", left, right) == expected


def test_unsupported_or_malformed_distribution_versions_are_indeterminate() -> None:
    assert compare_distribution_versions("Alpine:v3.20", "1.0-r0", "1.0-r1") is None
    assert compare_distribution_versions("Debian:12", "1.0", "not a version") is None
