"""Secret-store operations; values never enter workflow definitions or database rows."""

import base64
import binascii
import hashlib
import logging
import re
import secrets
from typing import Any
from uuid import UUID

import boto3
import hvac
import redis
from azure.core.exceptions import AzureError
from azure.identity import DefaultAzureCredential
from azure.keyvault.secrets import SecretClient
from botocore.config import Config as BotoConfig
from botocore.exceptions import BotoCoreError, ClientError
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from django.conf import settings
from django.contrib.admin.models import ADDITION
from django.core.exceptions import PermissionDenied, ValidationError
from django.db import transaction
from google.api_core.exceptions import AlreadyExists, GoogleAPICallError, NotFound
from google.cloud import secretmanager
from hvac.exceptions import VaultError

from ciclosec.assets.models import Project
from ciclosec.assets.portfolio import _lock_administrator
from ciclosec.common.config import ConfigurationError, resolve_environment_value
from ciclosec.workflows.authorization import workflow_action_allowed
from ciclosec.workflows.definitions import SecretStep, WorkflowDefinition
from ciclosec.workflows.execution import _get_claim, _settle_step
from ciclosec.workflows.models import WorkflowRun, WorkflowSecretResult
from ciclosec.workflows.services import _audit

_INPUT_TTL_SECONDS = 900
_MAX_SECRET_VALUE_BYTES = 16 * 1024
logger = logging.getLogger(__name__)


class WorkflowSecretError(Exception):
    """A secret operation failed; the message never includes a secret value."""

    def __init__(self, code: str) -> None:
        self.code = code
        super().__init__(code)


def _cipher() -> AESGCM:
    config = settings.CICLOSEC_CONFIG.workflow_secrets
    try:
        encoded = resolve_environment_value(config.encryption_key_env)
        key = base64.b64decode(encoded.encode("ascii"), altchars=b"-_", validate=True)
    except (ConfigurationError, UnicodeError, binascii.Error):
        raise WorkflowSecretError("secret_input_encryption_key_unavailable") from None
    if len(key) != 32:
        raise WorkflowSecretError("secret_input_encryption_key_invalid")
    return AESGCM(key)


def _redis() -> redis.Redis:
    try:
        return redis.Redis.from_url(
            settings.CELERY_BROKER_URL,
            socket_connect_timeout=3,
            socket_timeout=5,
            decode_responses=False,
        )
    except (ValueError, redis.RedisError):
        raise WorkflowSecretError("secret_input_store_unavailable") from None


def store_secret_inputs(*, run_id: int, values: dict[str, str]) -> None:
    """Encrypt short-lived inputs before placing them in the task broker."""
    if not values:
        return
    for input_key, value in values.items():
        if (
            not isinstance(input_key, str)
            or re.fullmatch(r"[a-z][a-z0-9_-]{0,63}", input_key) is None
        ):
            raise ValidationError("A secret input key is invalid.")
        if (
            not isinstance(value, str)
            or not value
            or len(value.encode("utf-8")) > _MAX_SECRET_VALUE_BYTES
            or "\x00" in value
        ):
            raise ValidationError("Secret inputs must be non-empty bounded text.")
    cipher = _cipher()
    client = _redis()
    created: list[str] = []
    try:
        for input_key, value in values.items():
            redis_key = f"ciclosec:workflow-secret-input:v1:{run_id}:{input_key}"
            nonce = secrets.token_bytes(12)
            aad = f"ciclosec-workflow-secret-input:v1:{run_id}:{input_key}".encode()
            ciphertext = nonce + cipher.encrypt(nonce, value.encode("utf-8"), aad)
            if not client.set(redis_key, ciphertext, ex=_INPUT_TTL_SECONDS, nx=True):
                raise WorkflowSecretError("secret_input_collision")
            created.append(redis_key)
    except WorkflowSecretError:
        _cleanup_secret_inputs(client, created)
        raise
    except (redis.RedisError, OSError):
        _cleanup_secret_inputs(client, created)
        raise WorkflowSecretError("secret_input_store_unavailable") from None
    finally:
        client.close()


def _cleanup_secret_inputs(client: redis.Redis, keys: list[str]) -> None:
    if not keys:
        return
    try:
        client.delete(*keys)
    except (redis.RedisError, OSError):
        raise WorkflowSecretError("secret_input_cleanup_failed") from None


def _consume_secret_input(*, run_id: int, input_key: str) -> str:
    redis_key = f"ciclosec:workflow-secret-input:v1:{run_id}:{input_key}"
    client = _redis()
    try:
        encrypted = client.getdel(redis_key)
    except (redis.RedisError, OSError):
        raise WorkflowSecretError("secret_input_store_unavailable") from None
    finally:
        client.close()
    if not isinstance(encrypted, bytes) or len(encrypted) < 29:
        raise WorkflowSecretError("secret_input_missing_or_expired")
    nonce, ciphertext = encrypted[:12], encrypted[12:]
    aad = f"ciclosec-workflow-secret-input:v1:{run_id}:{input_key}".encode()
    try:
        value = _cipher().decrypt(nonce, ciphertext, aad).decode("utf-8")
    except (InvalidTag, UnicodeError):
        raise WorkflowSecretError("secret_input_invalid") from None
    return value


def _validate_store(provider: str, name: str) -> None:
    config = settings.CICLOSEC_CONFIG.workflow_secrets
    if provider == "environment":
        if name not in config.allowed_environment_names:
            raise PermissionDenied("The environment secret source is not allowed.")
        return
    if provider not in config.providers:
        raise PermissionDenied("The workflow secret provider is disabled.")
    if provider == "azure_key_vault" and re.fullmatch(r"[A-Za-z0-9-]{1,127}", name) is None:
        raise ValidationError("The Azure Key Vault secret name is invalid.")
    if provider == "google_secret_manager" and re.fullmatch(r"[A-Za-z0-9_-]{1,255}", name) is None:
        raise ValidationError("The Google Secret Manager secret name is invalid.")
    if provider == "hashicorp_vault" and (
        len(name) > 512
        or any(part in {"", ".", ".."} for part in name.split("/"))
        or re.fullmatch(r"[A-Za-z0-9._/-]+", name) is None
    ):
        raise ValidationError("The Vault secret path is invalid.")
    if provider == "aws_secrets_manager" and (
        len(name) > 512 or any(ord(char) < 32 or ord(char) == 127 for char in name)
    ):
        raise ValidationError("The AWS secret name is invalid.")


def _vault_client() -> hvac.Client:
    config = settings.CICLOSEC_CONFIG.workflow_secrets
    try:
        address = resolve_environment_value(config.vault_url_env)
        token = resolve_environment_value(config.vault_token_env)
    except ConfigurationError:
        raise WorkflowSecretError("secret_provider_configuration_missing") from None
    if not address.startswith("https://"):
        raise WorkflowSecretError("secret_provider_tls_required")
    client = hvac.Client(url=address, token=token, timeout=8)
    if not client.is_authenticated():
        raise WorkflowSecretError("secret_provider_authentication_failed")
    return client


def _aws_client() -> Any:
    config = settings.CICLOSEC_CONFIG.workflow_secrets
    try:
        region = resolve_environment_value(config.aws_region_env)
    except ConfigurationError:
        raise WorkflowSecretError("secret_provider_configuration_missing") from None
    return boto3.client(
        "secretsmanager",
        region_name=region,
        config=BotoConfig(connect_timeout=5, read_timeout=8, retries={"max_attempts": 2}),
    )


def _azure_client() -> SecretClient:
    config = settings.CICLOSEC_CONFIG.workflow_secrets
    try:
        vault_url = resolve_environment_value(config.azure_vault_url_env)
    except ConfigurationError:
        raise WorkflowSecretError("secret_provider_configuration_missing") from None
    if not vault_url.startswith("https://"):
        raise WorkflowSecretError("secret_provider_tls_required")
    return SecretClient(vault_url=vault_url, credential=DefaultAzureCredential())


def _google_client() -> tuple[secretmanager.SecretManagerServiceClient, str]:
    config = settings.CICLOSEC_CONFIG.workflow_secrets
    try:
        project = resolve_environment_value(config.google_project_env)
    except ConfigurationError:
        raise WorkflowSecretError("secret_provider_configuration_missing") from None
    return secretmanager.SecretManagerServiceClient(), project


def _get_secret(provider: str, name: str) -> str:
    _validate_store(provider, name)
    try:
        if provider == "environment":
            return resolve_environment_value(name)
        if provider == "hashicorp_vault":
            client = _vault_client()
            result = client.secrets.kv.v2.read_secret_version(
                path=name,
                mount_point=settings.CICLOSEC_CONFIG.workflow_secrets.vault_mount,
            )
            value = result["data"]["data"]["value"]
            if isinstance(value, str):
                return value
        elif provider == "aws_secrets_manager":
            result = _aws_client().get_secret_value(SecretId=name)
            value = result.get("SecretString")
            if isinstance(value, str):
                return value
        elif provider == "azure_key_vault":
            value = _azure_client().get_secret(name).value
            if isinstance(value, str):
                return value
        elif provider == "google_secret_manager":
            client, project = _google_client()
            version = client.access_secret_version(
                request={"name": f"projects/{project}/secrets/{name}/versions/latest"}
            )
            return bytes(version.payload.data).decode("utf-8")
    except VaultError:
        raise WorkflowSecretError("secret_provider_request_failed") from None
    except ClientError as error:
        code = error.response.get("Error", {}).get("Code")
        if code == "ResourceNotFoundException":
            raise WorkflowSecretError("secret_not_found") from None
        raise WorkflowSecretError("secret_provider_request_failed") from None
    except BotoCoreError:
        raise WorkflowSecretError("secret_provider_request_failed") from None
    except GoogleAPICallError:
        raise WorkflowSecretError("secret_provider_request_failed") from None
    except (AzureError, ConfigurationError, KeyError, TypeError, UnicodeError):
        raise WorkflowSecretError("secret_provider_response_invalid") from None
    raise WorkflowSecretError("secret_provider_response_invalid")


def validate_secret_reference(provider: str, name: str) -> None:
    """Validate an enabled read-only source without retrieving its value."""
    _validate_store(provider, name)


def resolve_secret_value(provider: str, name: str) -> str:
    """Resolve a configured secret reference for an authorized integration."""
    return _get_secret(provider, name)


def _set_secret(provider: str, name: str, value: str) -> None:
    _validate_store(provider, name)
    if len(value.encode("utf-8")) > _MAX_SECRET_VALUE_BYTES or "\x00" in value:
        raise ValidationError("Secret value exceeds the configured size limit.")
    try:
        if provider == "hashicorp_vault":
            client = _vault_client()
            client.secrets.kv.v2.create_or_update_secret(
                path=name,
                secret={"value": value},
                mount_point=settings.CICLOSEC_CONFIG.workflow_secrets.vault_mount,
            )
        elif provider == "aws_secrets_manager":
            client = _aws_client()
            try:
                client.put_secret_value(SecretId=name, SecretString=value)
            except ClientError as error:
                if error.response.get("Error", {}).get("Code") != "ResourceNotFoundException":
                    raise
                try:
                    client.create_secret(Name=name, SecretString=value)
                except ClientError as create_error:
                    if (
                        create_error.response.get("Error", {}).get("Code")
                        != "ResourceExistsException"
                    ):
                        raise
                    client.put_secret_value(SecretId=name, SecretString=value)
        elif provider == "azure_key_vault":
            _azure_client().set_secret(name, value)
        elif provider == "google_secret_manager":
            client, project = _google_client()
            parent = f"projects/{project}"
            secret_path = f"{parent}/secrets/{name}"
            try:
                client.get_secret(request={"name": secret_path})
            except NotFound:
                try:
                    client.create_secret(
                        request={
                            "parent": parent,
                            "secret_id": name,
                            "secret": {"replication": {"automatic": {}}},
                        }
                    )
                except AlreadyExists:
                    pass
            client.add_secret_version(
                request={"parent": secret_path, "payload": {"data": value.encode("utf-8")}}
            )
        else:
            raise ValidationError("Environment variables are read-only.")
    except VaultError:
        raise WorkflowSecretError("secret_provider_request_failed") from None
    except (ClientError, BotoCoreError):
        raise WorkflowSecretError("secret_provider_request_failed") from None
    except GoogleAPICallError:
        raise WorkflowSecretError("secret_provider_request_failed") from None
    except (ConfigurationError, NotFound):
        raise WorkflowSecretError("secret_provider_request_failed") from None
    except AzureError:
        raise WorkflowSecretError("secret_provider_request_failed") from None


def _delete_secret(provider: str, name: str) -> None:
    _validate_store(provider, name)
    try:
        if provider == "hashicorp_vault":
            _vault_client().secrets.kv.v2.delete_latest_version_of_secret(
                path=name,
                mount_point=settings.CICLOSEC_CONFIG.workflow_secrets.vault_mount,
            )
        elif provider == "aws_secrets_manager":
            _aws_client().delete_secret(SecretId=name, RecoveryWindowInDays=7)
        elif provider == "azure_key_vault":
            _azure_client().begin_delete_secret(name)
        elif provider == "google_secret_manager":
            client, project = _google_client()
            client.delete_secret(request={"name": f"projects/{project}/secrets/{name}"})
        else:
            raise ValidationError("Environment variables are read-only.")
    except VaultError:
        raise WorkflowSecretError("secret_provider_request_failed") from None
    except (ClientError, BotoCoreError):
        raise WorkflowSecretError("secret_provider_request_failed") from None
    except GoogleAPICallError:
        raise WorkflowSecretError("secret_provider_request_failed") from None
    except ConfigurationError:
        raise WorkflowSecretError("secret_provider_configuration_missing") from None
    except AzureError:
        raise WorkflowSecretError("secret_provider_request_failed") from None


def manage_secret_step(*, run_id: int, step_id: str, token: UUID) -> None:
    actor_id = WorkflowRun.objects.values_list("requested_by_id", flat=True).get(pk=run_id)
    with transaction.atomic(durable=True):
        _lock_administrator(actor_id)
        run = (
            WorkflowRun.objects.select_for_update()
            .select_related("version__workflow")
            .get(pk=run_id)
        )
        state = _get_claim(run, step_id, token)
        definition = WorkflowDefinition.model_validate(run.version.definition)
        spec = next(step for step in definition.steps if step.id == step_id)
        if not isinstance(spec, SecretStep):
            raise ValidationError("The workflow step is not a secret operation.")
        if not workflow_action_allowed(run, "manage_secret"):
            raise PermissionDenied("Workflow secret authorization was revoked.")
        project = Project.objects.select_for_update().get(pk=run.version.workflow.project_id)
        if project.archived:
            raise PermissionDenied("The workflow project is archived.")

        result = WorkflowSecretResult.objects.filter(step=state).first()
        if result is not None:
            if result.delivery_status == WorkflowSecretResult.DeliveryStatus.STARTED:
                result.delivery_status = WorkflowSecretResult.DeliveryStatus.UNCERTAIN
                result.save(update_fields=["delivery_status"])
                _settle_step(run, state, definition, "uncertain")
                logger.warning(
                    "Workflow %s secret step %s has an unobserved provider result",
                    run.pk,
                    step_id,
                )
                return
            raise ValidationError("The workflow secret step already has a recorded result.")

        value: str | None = None
        if spec.operation == "set":
            if spec.input_key is not None:
                value = _consume_secret_input(run_id=run.pk, input_key=spec.input_key)
            elif spec.environment_variable is not None:
                if spec.environment_variable not in (
                    settings.CICLOSEC_CONFIG.workflow_secrets.allowed_environment_names
                ):
                    raise PermissionDenied("The workflow environment source was revoked.")
                try:
                    value = resolve_environment_value(spec.environment_variable)
                except ConfigurationError:
                    raise WorkflowSecretError("secret_environment_source_unavailable") from None
            else:
                raise ValidationError("The workflow secret value is missing.")

        result = WorkflowSecretResult.objects.create(
            step=state,
            operation=spec.operation,
            provider=spec.provider,
            secret_name_sha256=hashlib.sha256(spec.name.encode("utf-8")).hexdigest(),
        )
        _audit(actor_id, result, ADDITION)

    try:
        if spec.operation == "set":
            if value is None:
                raise ValidationError("The workflow secret value is missing.")
            _set_secret(spec.provider, spec.name, value)
        elif spec.operation == "copy":
            if spec.source_provider is None or spec.source_name is None:
                raise ValidationError("The workflow secret source is missing.")
            copied_value = _get_secret(spec.source_provider, spec.source_name)
            _set_secret(spec.provider, spec.name, copied_value)
        else:
            _delete_secret(spec.provider, spec.name)
    except WorkflowSecretError as error:
        failure_code = error.code
    except (PermissionDenied, ValidationError, ConfigurationError):
        failure_code = "secret_operation_rejected"
    else:
        with transaction.atomic():
            run = WorkflowRun.objects.select_for_update().select_related("version").get(pk=run_id)
            state = _get_claim(run, step_id, token)
            definition = WorkflowDefinition.model_validate(run.version.definition)
            result = WorkflowSecretResult.objects.select_for_update().get(step=state)
            result.delivery_status = WorkflowSecretResult.DeliveryStatus.SUCCEEDED
            result.save(update_fields=["delivery_status"])
            _settle_step(run, state, definition, "succeeded")
        return

    with transaction.atomic():
        run = WorkflowRun.objects.select_for_update().select_related("version").get(pk=run_id)
        state = _get_claim(run, step_id, token)
        definition = WorkflowDefinition.model_validate(run.version.definition)
        result = WorkflowSecretResult.objects.select_for_update().get(step=state)
        result.delivery_status = WorkflowSecretResult.DeliveryStatus.UNCERTAIN
        result.save(update_fields=["delivery_status"])
        _settle_step(run, state, definition, "uncertain")
    logger.warning(
        "Workflow %s secret step %s has an uncertain provider result (%s)",
        run_id,
        step_id,
        failure_code,
    )


def validate_secret_inputs(definition: WorkflowDefinition, values: object) -> dict[str, str]:
    required = {
        step.input_key
        for step in definition.steps
        if isinstance(step, SecretStep) and step.operation == "set" and step.input_key is not None
    }
    if values is None:
        cleaned: dict[str, str] = {}
    elif isinstance(values, dict) and all(
        isinstance(key, str) and isinstance(value, str) for key, value in values.items()
    ):
        cleaned = values
    else:
        raise ValidationError("Secret inputs must be a mapping of input names to text values.")
    if set(cleaned) != required:
        raise ValidationError("Secret input names must exactly match this workflow version.")
    for value in cleaned.values():
        if (
            not isinstance(value, str)
            or not value
            or len(value.encode("utf-8")) > _MAX_SECRET_VALUE_BYTES
            or "\x00" in value
        ):
            raise ValidationError("Secret inputs must be non-empty bounded text.")
    return cleaned
