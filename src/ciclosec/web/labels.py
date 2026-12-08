"""Localized labels for dashboard values, without changing internal model choices."""

from django.utils.translation import gettext, gettext_lazy, gettext_noop

from ciclosec.assets.models import Asset
from ciclosec.findings.models import Finding, FindingDecision
from ciclosec.intelligence.models import AdvisoryRecord

PROVIDER_LABELS = dict(AdvisoryRecord.Provider.choices)
PROVIDER_LABELS.update(
    {
        AdvisoryRecord.Provider.DEBIAN_OSV: gettext_noop("Debian (via OSV)"),
        AdvisoryRecord.Provider.UBUNTU_OSV: gettext_noop("Ubuntu (via OSV)"),
        AdvisoryRecord.Provider.REDHAT_OSV: gettext_noop("Red Hat (via OSV)"),
        AdvisoryRecord.Provider.ALPINE_OSV: gettext_noop("Alpine (via OSV)"),
    }
)

ASSET_KIND_LABELS: dict[str, str] = {
    Asset.Kind.REPOSITORY: gettext_noop("Repository"),
    Asset.Kind.CONTAINER_IMAGE: gettext_noop("Container image"),
    Asset.Kind.DOMAIN: gettext_noop("Domain"),
    Asset.Kind.WEB_SERVICE: gettext_noop("Web service"),
    Asset.Kind.IP_ADDRESS: gettext_noop("IP address"),
}
ASSET_ENVIRONMENT_LABELS: dict[str, str] = {
    Asset.Environment.PRODUCTION: gettext_noop("Production"),
    Asset.Environment.STAGING: gettext_noop("Staging"),
    Asset.Environment.DEVELOPMENT: gettext_noop("Development"),
    Asset.Environment.TEST: gettext_noop("Test"),
    Asset.Environment.LOCAL: gettext_noop("Local"),
    Asset.Environment.UNKNOWN: gettext_noop("Unknown environment"),
}
ASSET_EXPOSURE_LABELS: dict[str, str] = {
    Asset.Exposure.INTERNET_FACING: gettext_noop("Internet facing"),
    Asset.Exposure.INTERNAL: gettext_noop("Internal"),
    Asset.Exposure.UNKNOWN: gettext_noop("Unknown exposure"),
}
VEX_STATE_LABELS: dict[str, str] = {
    "exploitable": gettext_noop("Exploitable"),
    "in_triage": gettext_noop("In triage"),
    "not_affected": gettext_noop("Not affected"),
    "resolved": gettext_noop("Resolved"),
    "resolved_with_pedigree": gettext_noop("Resolved with pedigree"),
    "false_positive": gettext_noop("False positive"),
}
VEX_JUSTIFICATION_LABELS: dict[str, str] = {
    "code_not_present": gettext_noop("Code not present"),
    "code_not_reachable": gettext_noop("Code not reachable"),
    "requires_configuration": gettext_noop("Requires configuration"),
    "requires_dependency": gettext_noop("Requires dependency"),
    "requires_environment": gettext_noop("Requires environment"),
    "protected_by_compiler": gettext_noop("Protected by compiler"),
    "protected_at_runtime": gettext_noop("Protected at runtime"),
    "protected_at_perimeter": gettext_noop("Protected at perimeter"),
    "protected_by_mitigating_control": gettext_noop("Protected by mitigating control"),
}
_PROVIDER_FAILURE = gettext_noop(
    "Provider synchronization failed; check the provider and retry."
)
_OSV_REVIEW_PREFIX = gettext_noop(
    "Stored OSV records without merging ambiguous aliases; manual review required: "
)
ASSET_VALIDATION_MESSAGES = frozenset(
    (
        gettext_noop("A single public IP address is required."),
        gettext_noop("Special and non-public addresses are not permitted."),
        gettext_noop("max_ports must be between 1 and 65535."),
        gettext_noop("timeout_seconds must be between 1 and 86400."),
        gettext_noop("interval_seconds must be between 1 and 604800."),
        gettext_noop("port_delay_seconds must be between 1 and 3600."),
        gettext_noop("Select distinct TCP ports within the configured maximum."),
        gettext_noop("Invalid host"),
        gettext_noop("Invalid path scope"),
        gettext_noop("A domain must not have a scheme, port or path."),
        gettext_noop("Web target details require a domain or web service asset."),
        gettext_noop("The scheme must be http or https."),
        gettext_noop("The port must be between 1 and 65535."),
    )
)
AFFECTED_STATUS_CHOICES = (
    (Finding.AffectedStatus.CONFIRMED, gettext_lazy("Confirmed")),
    (Finding.AffectedStatus.POTENTIAL, gettext_lazy("Potential")),
    (Finding.AffectedStatus.NOT_AFFECTED, gettext_lazy("Not affected")),
    (Finding.AffectedStatus.NOT_APPLICABLE, gettext_lazy("Not applicable")),
    (Finding.AffectedStatus.PENDING_VERIFICATION, gettext_lazy("Pending verification")),
)
DECISION_STATUS_CHOICES = (
    (FindingDecision.Status.OPEN, gettext_lazy("Open")),
    (FindingDecision.Status.ASSIGNED, gettext_lazy("Assigned")),
    (FindingDecision.Status.ACCEPTED_RISK, gettext_lazy("Accepted risk")),
    (FindingDecision.Status.FALSE_POSITIVE, gettext_lazy("False positive")),
    (FindingDecision.Status.CLOSED, gettext_lazy("Closed")),
)
DECISION_JUSTIFICATION_CHOICES = (
    (FindingDecision.JustificationType.ACCEPTED_RISK, gettext_lazy("Accepted risk")),
    (FindingDecision.JustificationType.FALSE_POSITIVE, gettext_lazy("False positive")),
    (FindingDecision.JustificationType.MITIGATED, gettext_lazy("Mitigated")),
    (FindingDecision.JustificationType.NOT_APPLICABLE, gettext_lazy("Not applicable")),
    (FindingDecision.JustificationType.DUPLICATE, gettext_lazy("Duplicate")),
    (FindingDecision.JustificationType.OTHER, gettext_lazy("Other")),
)
REVIEW_ERROR_MESSAGES = frozenset(
    (
        gettext_noop("Unsupported human review status"),
        gettext_noop("A reason is required"),
        gettext_noop("An assignee is required"),
        gettext_noop("Unsupported human review justification"),
        gettext_noop("Human review comment is too long"),
        gettext_noop("Review expiration must be within five years"),
        gettext_noop("Finding not found"),
        gettext_noop("Unsupported policy review status"),
        gettext_noop("Unsupported policy review justification"),
        gettext_noop("Policy review comment is too long"),
        gettext_noop("Policy violation not found"),
    )
)


def display_label(labels: dict[str, str], value: str) -> str:
    return gettext(labels[value]) if value in labels else value


def provider_warning(message: str) -> str:
    if message == _PROVIDER_FAILURE:
        return gettext(_PROVIDER_FAILURE)
    if message.startswith(_OSV_REVIEW_PREFIX):
        return gettext(_OSV_REVIEW_PREFIX) + message[len(_OSV_REVIEW_PREFIX):]
    return message


def review_error_message(message: str) -> str:
    return gettext(message) if message in REVIEW_ERROR_MESSAGES else message
