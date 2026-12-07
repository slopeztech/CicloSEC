import base64
from types import SimpleNamespace
from typing import Any

import pytest
from django.conf import settings
from django.core.exceptions import PermissionDenied, ValidationError

from ciclosec.common.config import WorkflowSecretsConfig
from ciclosec.workflows import secret_actions
from ciclosec.workflows.definitions import WorkflowDefinition


class _MemoryRedis:
    def __init__(self) -> None:
        self.values: dict[str, bytes] = {}
        self.ttls: dict[str, int] = {}
        self.closed = False

    def set(self, key: str, value: bytes, *, ex: int, nx: bool) -> bool:
        if nx and key in self.values:
            return False
        self.values[key] = value
        self.ttls[key] = ex
        return True

    def getdel(self, key: str) -> bytes | None:
        return self.values.pop(key, None)

    def delete(self, *keys: str) -> int:
        deleted = 0
        for key in keys:
            if self.values.pop(key, None) is not None:
                deleted += 1
            self.ttls.pop(key, None)
        return deleted

    def close(self) -> None:
        self.closed = True


def _configure_transport(monkeypatch: pytest.MonkeyPatch) -> _MemoryRedis:
    monkeypatch.setenv(
        "CICLOSEC_WORKFLOW_SECRETS_KEY",
        base64.urlsafe_b64encode(b"k" * 32).decode("ascii"),
    )
    client = _MemoryRedis()
    monkeypatch.setattr(secret_actions, "_redis", lambda: client)
    return client


def test_secret_inputs_are_encrypted_ttl_limited_and_consumed_once(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    client = _configure_transport(monkeypatch)
    value = "synthetic-secret-value"

    secret_actions.store_secret_inputs(run_id=42, values={"credential": value})

    redis_key = "ciclosec:workflow-secret-input:v1:42:credential"
    assert value.encode() not in client.values[redis_key]
    assert client.ttls[redis_key] == 900
    assert secret_actions._consume_secret_input(run_id=42, input_key="credential") == value
    with pytest.raises(secret_actions.WorkflowSecretError, match="secret_input_missing_or_expired"):
        secret_actions._consume_secret_input(run_id=42, input_key="credential")
    assert client.closed


def test_secret_input_collision_removes_values_written_by_this_attempt(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    client = _configure_transport(monkeypatch)
    client.values["ciclosec:workflow-secret-input:v1:42:second"] = b"existing-ciphertext"

    with pytest.raises(secret_actions.WorkflowSecretError, match="secret_input_collision"):
        secret_actions.store_secret_inputs(
            run_id=42,
            values={"first": "first-synthetic-value", "second": "second-synthetic-value"},
        )

    assert "ciclosec:workflow-secret-input:v1:42:first" not in client.values
    assert client.values["ciclosec:workflow-secret-input:v1:42:second"] == b"existing-ciphertext"


def test_secret_transport_rejects_bad_key_before_writing(monkeypatch: pytest.MonkeyPatch) -> None:
    client = _MemoryRedis()
    monkeypatch.setenv(
        "CICLOSEC_WORKFLOW_SECRETS_KEY",
        base64.urlsafe_b64encode(b"short").decode("ascii"),
    )
    monkeypatch.setattr(secret_actions, "_redis", lambda: client)

    with pytest.raises(
        secret_actions.WorkflowSecretError, match="secret_input_encryption_key_invalid"
    ):
        secret_actions.store_secret_inputs(run_id=42, values={"credential": "synthetic-value"})

    assert client.values == {}


def test_secret_input_validation_requires_exact_keys_and_rejects_extra_values() -> None:
    definition = WorkflowDefinition.model_validate(
        {
            "steps": [
                {
                    "id": "set",
                    "action": "manage_secret",
                    "operation": "set",
                    "provider": "aws_secrets_manager",
                    "name": "workflow-test",
                    "input_key": "credential",
                }
            ]
        }
    )

    assert secret_actions.validate_secret_inputs(definition, {"credential": "value"}) == {
        "credential": "value"
    }
    for values in (None, {}, {"credential": "value", "unexpected": "value"}, {"credential": ""}):
        with pytest.raises(ValidationError):
            secret_actions.validate_secret_inputs(definition, values)


@pytest.mark.parametrize(
    "provider",
    ["hashicorp_vault", "aws_secrets_manager", "azure_key_vault", "google_secret_manager"],
)
def test_disabled_secret_provider_is_rejected(
    monkeypatch: pytest.MonkeyPatch, provider: str
) -> None:
    monkeypatch.setattr(
        settings,
        "CICLOSEC_CONFIG",
        SimpleNamespace(workflow_secrets=WorkflowSecretsConfig()),
    )

    with pytest.raises(PermissionDenied):
        secret_actions._validate_store(provider, "workflow-test")


@pytest.mark.parametrize(
    ("provider", "expected_method"),
    [
        ("hashicorp_vault", "create_or_update_secret"),
        ("aws_secrets_manager", "put_secret_value"),
        ("azure_key_vault", "set_secret"),
        ("google_secret_manager", "add_secret_version"),
    ],
)
def test_set_secret_sends_value_only_to_selected_provider(
    monkeypatch: pytest.MonkeyPatch, provider: str, expected_method: str
) -> None:
    config = WorkflowSecretsConfig.model_validate({"providers": [provider]})
    monkeypatch.setattr(settings, "CICLOSEC_CONFIG", SimpleNamespace(workflow_secrets=config))
    monkeypatch.setenv("AWS_REGION", "us-east-1")
    monkeypatch.setenv("GOOGLE_CLOUD_PROJECT", "synthetic-project")
    value = "synthetic-secret-value"
    observed: list[tuple[str, tuple[Any, ...], dict[str, Any]]] = []

    class _Provider:
        def __getattr__(self, name: str) -> Any:
            def record(*args: Any, **kwargs: Any) -> Any:
                observed.append((name, args, kwargs))
                if name == "get_secret":
                    return object()
                return None

            return record

    class _Vault:
        def __init__(self) -> None:
            self.secrets = _Provider()
            self.secrets.kv = _Provider()
            self.secrets.kv.v2 = _Provider()

    provider_client = _Provider()
    if provider == "hashicorp_vault":
        provider_client = _Vault()
        monkeypatch.setattr(secret_actions, "_vault_client", lambda: provider_client)
    elif provider == "aws_secrets_manager":
        monkeypatch.setattr(secret_actions, "_aws_client", lambda: provider_client)
    elif provider == "azure_key_vault":
        monkeypatch.setattr(secret_actions, "_azure_client", lambda: provider_client)
    else:
        monkeypatch.setattr(
            secret_actions, "_google_client", lambda: (provider_client, "synthetic-project")
        )

    secret_actions._set_secret(provider, "workflow-test", value)

    assert any(
        method == expected_method and value in repr((args, kwargs))
        for method, args, kwargs in observed
    )


def test_provider_errors_are_redacted(monkeypatch: pytest.MonkeyPatch) -> None:
    from botocore.exceptions import ClientError

    config = WorkflowSecretsConfig(providers=["aws_secrets_manager"])
    monkeypatch.setattr(settings, "CICLOSEC_CONFIG", SimpleNamespace(workflow_secrets=config))
    monkeypatch.setattr(
        secret_actions,
        "_aws_client",
        lambda: type(
            "Client",
            (),
            {
                "put_secret_value": lambda _self, **_kwargs: (_ for _ in ()).throw(
                    ClientError(
                        {
                            "Error": {
                                "Code": "AccessDeniedException",
                                "Message": "do-not-leak-this-secret",
                            }
                        },
                        "PutSecretValue",
                    )
                )
            },
        )(),
    )

    with pytest.raises(secret_actions.WorkflowSecretError) as error:
        secret_actions._set_secret(
            "aws_secrets_manager", "workflow-test", "do-not-leak-this-secret"
        )

    assert "do-not-leak-this-secret" not in str(error.value)


def test_aws_secret_creation_race_retries_the_version_write(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from botocore.exceptions import ClientError

    config = WorkflowSecretsConfig(providers=["aws_secrets_manager"])
    monkeypatch.setattr(settings, "CICLOSEC_CONFIG", SimpleNamespace(workflow_secrets=config))
    calls: list[str] = []

    class _AwsClient:
        def put_secret_value(self, **_kwargs: Any) -> None:
            calls.append("put")
            if calls == ["put"]:
                raise ClientError(
                    {"Error": {"Code": "ResourceNotFoundException"}},
                    "PutSecretValue",
                )

        def create_secret(self, **_kwargs: Any) -> None:
            calls.append("create")
            raise ClientError(
                {"Error": {"Code": "ResourceExistsException"}},
                "CreateSecret",
            )

    monkeypatch.setattr(secret_actions, "_aws_client", _AwsClient)

    secret_actions._set_secret("aws_secrets_manager", "workflow-test", "synthetic-secret-value")

    assert calls == ["put", "create", "put"]


def test_google_secret_creation_race_adds_a_version_to_existing_secret(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from google.api_core.exceptions import AlreadyExists, NotFound

    config = WorkflowSecretsConfig(providers=["google_secret_manager"])
    monkeypatch.setattr(settings, "CICLOSEC_CONFIG", SimpleNamespace(workflow_secrets=config))
    monkeypatch.setenv("GOOGLE_CLOUD_PROJECT", "synthetic-project")
    calls: list[str] = []

    class _GoogleClient:
        def get_secret(self, **_kwargs: Any) -> None:
            raise NotFound("synthetic not found")

        def create_secret(self, **_kwargs: Any) -> None:
            calls.append("create")
            raise AlreadyExists("synthetic concurrent create")

        def add_secret_version(self, **_kwargs: Any) -> None:
            calls.append("add_version")

    monkeypatch.setattr(
        secret_actions, "_google_client", lambda: (_GoogleClient(), "synthetic-project")
    )

    secret_actions._set_secret("google_secret_manager", "workflow-test", "synthetic-secret-value")

    assert calls == ["create", "add_version"]
