"""Validated, bounded workflow definitions for the initial action catalog."""

from typing import Annotated, Literal, Self

from pydantic import BaseModel, ConfigDict, Field, model_validator

from ciclosec.common.config import EnvironmentName
from ciclosec.scans.report_renderers import ReportFormat

StepId = Annotated[str, Field(min_length=1, max_length=64, pattern=r"^[a-z][a-z0-9_-]*$")]
PositiveId = Annotated[int, Field(strict=True, gt=0, le=2**63 - 1)]
Provider = Literal[
    "nvd",
    "osv",
    "github_advisories",
    "cisa_kev",
    "epss",
    "debian_osv",
    "ubuntu_osv",
    "redhat_osv",
    "alpine_osv",
]
SecretStore = Literal[
    "hashicorp_vault",
    "aws_secrets_manager",
    "azure_key_vault",
    "google_secret_manager",
    "environment",
]


class _DefinitionModel(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class StepCondition(_DefinitionModel):
    step: StepId
    status: Literal["succeeded", "failed"]


class _Step(_DefinitionModel):
    id: StepId
    depends_on: list[StepId] = Field(default_factory=list, max_length=20)
    condition: StepCondition | None = None
    retries: int = Field(default=0, ge=0, le=3)
    continue_on_error: bool = False


class ScanStep(_Step):
    action: Literal["scan"]
    asset_id: PositiveId
    credential_secret_provider: SecretStore | None = None
    credential_secret_name: Annotated[
        str, Field(min_length=1, max_length=256, pattern=r"^[A-Za-z0-9][A-Za-z0-9._/-]*$")
    ] | None = None

    @model_validator(mode="after")
    def validate_credential_reference(self) -> Self:
        if (self.credential_secret_provider is None) != (self.credential_secret_name is None):
            raise ValueError("Repository credentials require both a provider and a secret name.")
        return self


class IntelligenceStep(_Step):
    action: Literal["sync_intelligence"]
    provider: Provider | None = None


class CreateUserStep(_Step):
    action: Literal["create_user"]
    username: Annotated[str, Field(min_length=1, max_length=150, pattern=r"^[\w.@+-]+$")]
    role: Literal["standard", "staff", "superuser"]


class SetUserActiveStep(_Step):
    action: Literal["set_user_active"]
    user_id: PositiveId
    active: bool


class SecretStep(_Step):
    action: Literal["manage_secret"]
    operation: Literal["set", "copy", "delete"]
    provider: SecretStore
    name: Annotated[
        str, Field(min_length=1, max_length=256, pattern=r"^[A-Za-z0-9][A-Za-z0-9._/-]*$")
    ]
    source_provider: SecretStore | None = None
    source_name: (
        Annotated[
            str, Field(min_length=1, max_length=256, pattern=r"^[A-Za-z0-9][A-Za-z0-9._/-]*$")
        ]
        | None
    ) = None
    input_key: StepId | None = None
    environment_variable: EnvironmentName | None = None
    confirm_name: str | None = None

    @model_validator(mode="after")
    def validate_operation(self) -> Self:
        if self.provider == "environment":
            raise ValueError("Environment variables are read-only secret sources.")
        if self.operation == "set":
            if (
                self.source_provider is not None
                or self.source_name is not None
                or self.confirm_name is not None
                or (self.input_key is None) == (self.environment_variable is None)
            ):
                raise ValueError("Set operations require exactly one authorized value source.")
        elif self.operation == "copy":
            if (
                self.source_provider is None
                or self.source_name is None
                or self.source_provider == self.provider
                or self.input_key is not None
                or self.environment_variable is not None
                or self.confirm_name is not None
            ):
                raise ValueError("Copy operations require a distinct source and destination.")
        elif (
            self.confirm_name != self.name
            or self.source_provider is not None
            or self.source_name is not None
            or self.input_key is not None
            or self.environment_variable is not None
        ):
            raise ValueError("Delete operations require an exact secret-name confirmation.")
        return self


class PolicyStep(_Step):
    action: Literal["evaluate_policy"]
    scan_id: PositiveId | None = None
    scan_step: StepId | None = None
    fail_on: list[Literal["pass", "warn", "fail", "unknown"]] = Field(
        default_factory=list, max_length=4
    )

    @model_validator(mode="after")
    def validate_scope(self) -> Self:
        if (self.scan_id is None) == (self.scan_step is None):
            raise ValueError("A policy evaluation requires exactly one scan or scan step.")
        if len(set(self.fail_on)) != len(self.fail_on):
            raise ValueError("Policy outcomes must be unique.")
        return self


class ReportStep(_Step):
    action: Literal["report"]
    asset_id: PositiveId | None = None
    scan_id: PositiveId | None = None
    scan_step: StepId | None = None
    format: ReportFormat = "html"
    include_packages: bool = False
    include_evidence: bool = False
    include_licenses: bool = False
    include_project_metrics: bool = False

    @model_validator(mode="after")
    def validate_scope(self) -> Self:
        if sum(value is not None for value in (self.asset_id, self.scan_id, self.scan_step)) != 1:
            raise ValueError("A report requires exactly one asset, scan, or scan step.")
        if self.include_packages and self.format not in {"html", "pdf", "markdown", "xlsx"}:
            raise ValueError("Package details require HTML, PDF, Markdown, or XLSX.")
        return self


WorkflowStep = Annotated[
    ScanStep
    | IntelligenceStep
    | ReportStep
    | CreateUserStep
    | SetUserActiveStep
    | SecretStep
    | PolicyStep,
    Field(discriminator="action"),
]


class WorkflowDefinition(_DefinitionModel):
    """A directed acyclic graph of steps; no credentials or arbitrary code are accepted."""

    steps: list[WorkflowStep] = Field(min_length=1, max_length=50)

    @model_validator(mode="after")
    def validate_graph(self) -> Self:
        by_id = {step.id: step for step in self.steps}
        if len(by_id) != len(self.steps):
            raise ValueError("Step IDs must be unique.")
        secret_input_keys = [
            step.input_key
            for step in self.steps
            if isinstance(step, SecretStep) and step.input_key is not None
        ]
        if len(secret_input_keys) > 5 or len(set(secret_input_keys)) != len(secret_input_keys):
            raise ValueError("Secret input keys must be unique and limited to five per workflow.")
        for step in self.steps:
            if len(set(step.depends_on)) != len(step.depends_on):
                raise ValueError(f"Step {step.id} has duplicate dependencies.")
            if any(dependency not in by_id for dependency in step.depends_on):
                raise ValueError(f"Step {step.id} has an unknown dependency.")

        ancestors: dict[str, set[str]] = {}
        visiting: set[str] = set()

        def find_ancestors(step_id: str) -> set[str]:
            if step_id in visiting:
                raise ValueError("Workflow dependencies must not contain cycles.")
            if step_id in ancestors:
                return ancestors[step_id]
            visiting.add(step_id)
            result: set[str] = set()
            for dependency in by_id[step_id].depends_on:
                result.add(dependency)
                result.update(find_ancestors(dependency))
            visiting.remove(step_id)
            ancestors[step_id] = result
            return result

        for step in self.steps:
            previous = find_ancestors(step.id)
            if step.condition is not None and step.condition.step not in previous:
                raise ValueError(f"Step {step.id} must depend on its condition step.")
            if isinstance(step, (ReportStep, PolicyStep)) and step.scan_step is not None:
                if step.scan_step not in previous or not isinstance(
                    by_id[step.scan_step], ScanStep
                ):
                    raise ValueError(f"Step {step.id} must depend on its referenced scan step.")
        return self
