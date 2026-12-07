"""Conservative version comparisons for Linux distribution package versions."""

import re

_DEBIAN_PART = re.compile(r"^[A-Za-z0-9.+:~\-]+$")
_RPM_PART = re.compile(r"^[A-Za-z0-9.+_~^:-]+$")


def _debian_order(character: str) -> int:
    if character == "~":
        return -1
    if not character:
        return 0
    if character.isalpha():
        return ord(character)
    if character.isdigit():
        return 0
    return ord(character) + 256


def _debian_revision_compare(left: str, right: str) -> int:
    left_index = 0
    right_index = 0
    while left_index < len(left) or right_index < len(right):
        while (
            (left_index < len(left) and not left[left_index].isdigit())
            or (right_index < len(right) and not right[right_index].isdigit())
        ):
            left_order = _debian_order(left[left_index] if left_index < len(left) else "")
            right_order = _debian_order(
                right[right_index] if right_index < len(right) else ""
            )
            if left_order != right_order:
                return (left_order > right_order) - (left_order < right_order)
            if left_index < len(left):
                left_index += 1
            if right_index < len(right):
                right_index += 1

        while left_index < len(left) and left[left_index] == "0":
            left_index += 1
        while right_index < len(right) and right[right_index] == "0":
            right_index += 1
        left_start = left_index
        right_start = right_index
        while left_index < len(left) and left[left_index].isdigit():
            left_index += 1
        while right_index < len(right) and right[right_index].isdigit():
            right_index += 1
        left_digits = left[left_start:left_index]
        right_digits = right[right_start:right_index]
        if len(left_digits) != len(right_digits):
            return (len(left_digits) > len(right_digits)) - (
                len(left_digits) < len(right_digits)
            )
        if left_digits != right_digits:
            return (left_digits > right_digits) - (left_digits < right_digits)
    return 0


def _debian_parts(value: str) -> tuple[int, str, str] | None:
    if not value or value != value.strip() or any(ord(char) < 33 for char in value):
        return None
    epoch = 0
    rest = value
    if ":" in value:
        epoch_text, rest = value.split(":", 1)
        if not epoch_text.isdigit():
            return None
        epoch = int(epoch_text)
    if "-" in rest:
        upstream, revision = rest.rsplit("-", 1)
    else:
        upstream, revision = rest, "0"
    if (
        not upstream
        or not revision
        or _DEBIAN_PART.fullmatch(upstream) is None
        or _DEBIAN_PART.fullmatch(revision) is None
    ):
        return None
    return epoch, upstream, revision


def _compare_debian(left: str, right: str) -> int | None:
    left_parts = _debian_parts(left)
    right_parts = _debian_parts(right)
    if left_parts is None or right_parts is None:
        return None
    left_epoch, left_upstream, left_revision = left_parts
    right_epoch, right_upstream, right_revision = right_parts
    if left_epoch != right_epoch:
        return (left_epoch > right_epoch) - (left_epoch < right_epoch)
    upstream_result = _debian_revision_compare(left_upstream, right_upstream)
    if upstream_result:
        return upstream_result
    return _debian_revision_compare(left_revision, right_revision)


def _rpm_revision_compare(left: str, right: str) -> int:
    left_index = 0
    right_index = 0
    while True:
        while left_index < len(left) and not left[left_index].isalnum() and left[
            left_index
        ] not in "~^":
            left_index += 1
        while right_index < len(right) and not right[right_index].isalnum() and right[
            right_index
        ] not in "~^":
            right_index += 1

        left_character = left[left_index] if left_index < len(left) else ""
        right_character = right[right_index] if right_index < len(right) else ""
        if left_character == "~" or right_character == "~":
            if left_character != "~":
                return 1
            if right_character != "~":
                return -1
            left_index += 1
            right_index += 1
            continue
        if left_character == "^" or right_character == "^":
            if not left_character:
                return -1
            if not right_character:
                return 1
            if left_character != "^":
                return 1
            if right_character != "^":
                return -1
            left_index += 1
            right_index += 1
            continue
        if not left_character or not right_character:
            break

        numeric = left_character.isdigit()
        if numeric != right_character.isdigit():
            return 1 if numeric else -1
        if numeric:
            left_start = left_index
            right_start = right_index
            while left_index < len(left) and left[left_index].isdigit():
                left_index += 1
            while right_index < len(right) and right[right_index].isdigit():
                right_index += 1
            left_segment = left[left_start:left_index].lstrip("0") or "0"
            right_segment = right[right_start:right_index].lstrip("0") or "0"
            if len(left_segment) != len(right_segment):
                return (len(left_segment) > len(right_segment)) - (
                    len(left_segment) < len(right_segment)
                )
        else:
            left_start = left_index
            right_start = right_index
            while left_index < len(left) and left[left_index].isalpha():
                left_index += 1
            while right_index < len(right) and right[right_index].isalpha():
                right_index += 1
            left_segment = left[left_start:left_index]
            right_segment = right[right_start:right_index]
        if left_segment != right_segment:
            return (left_segment > right_segment) - (left_segment < right_segment)

    left_remaining = left[left_index:].lstrip("._+-")
    right_remaining = right[right_index:].lstrip("._+-")
    return (left_remaining > right_remaining) - (left_remaining < right_remaining)


def _rpm_parts(value: str) -> tuple[int, str, str] | None:
    if not value or value != value.strip() or any(ord(char) < 33 for char in value):
        return None
    epoch = 0
    rest = value
    if ":" in value:
        epoch_text, rest = value.split(":", 1)
        if not epoch_text.isdigit():
            return None
        epoch = int(epoch_text)
    if "-" in rest:
        version, release = rest.rsplit("-", 1)
    else:
        version, release = rest, ""
    if (
        not version
        or _RPM_PART.fullmatch(version) is None
        or (release and _RPM_PART.fullmatch(release) is None)
    ):
        return None
    return epoch, version, release


def _compare_rpm(left: str, right: str) -> int | None:
    left_parts = _rpm_parts(left)
    right_parts = _rpm_parts(right)
    if left_parts is None or right_parts is None:
        return None
    left_epoch, left_version, left_release = left_parts
    right_epoch, right_version, right_release = right_parts
    if left_epoch != right_epoch:
        return (left_epoch > right_epoch) - (left_epoch < right_epoch)
    version_result = _rpm_revision_compare(left_version, right_version)
    if version_result:
        return version_result
    return _rpm_revision_compare(left_release, right_release)


def compare_distribution_versions(ecosystem: str, left: str, right: str) -> int | None:
    """Compare versions only for supported distribution ecosystems."""
    family = ecosystem.partition(":")[0].strip().casefold()
    if family in {"deb", "debian", "ubuntu"}:
        return _compare_debian(left, right)
    if family in {"rpm", "red hat", "redhat", "rhel", "fedora"}:
        return _compare_rpm(left, right)
    return None
