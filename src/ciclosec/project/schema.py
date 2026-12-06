"""Describe custom API actions that do not use their viewset's model serializer."""

from typing import Any


def _object(properties: dict[str, Any], required: tuple[str, ...] = ()) -> dict[str, Any]:
    result: dict[str, Any] = {"type": "object", "properties": properties}
    if required:
        result["required"] = list(required)
    return result


def _body(schema: dict[str, Any], *, content_type: str = "application/json") -> dict[str, Any]:
    return {"required": True, "content": {content_type: {"schema": schema}}}


def _response(schema: dict[str, Any], description: str = "Successful response") -> dict[str, Any]:
    return {"description": description, "content": {"application/json": {"schema": schema}}}


_ID = {"type": "integer", "minimum": 1}
_CONFIRM = {"type": "boolean", "enum": [True]}
_TEXT = {"type": "string"}
_NULLABLE_TEXT = {"type": "string", "nullable": True}
_DATE_TIME = {"type": "string", "format": "date-time"}
_NULLABLE_DATE_TIME = {**_DATE_TIME, "nullable": True}
_DETAIL = _object({"detail": _TEXT}, ("detail",))
_PAGINATION = [
    {"name": "limit", "in": "query", "schema": {"type": "integer", "minimum": 1, "maximum": 100}},
    {"name": "offset", "in": "query", "schema": {"type": "integer", "minimum": 0}},
]


def _page(item: dict[str, Any]) -> dict[str, Any]:
    return _object(
        {
            "total": {"type": "integer", "minimum": 0},
            "limit": {"type": "integer", "minimum": 1, "maximum": 100},
            "offset": {"type": "integer", "minimum": 0},
            "items": {"type": "array", "items": item},
        },
        ("total", "limit", "offset", "items"),
    )


def _replace(
    paths: dict[str, Any],
    path: str,
    method: str,
    *,
    request: dict[str, Any] | None = None,
    responses: dict[str, Any],
    description: str,
    pagination: bool = False,
) -> None:
    operation = paths[path][method]
    operation["description"] = description
    operation["responses"] = responses
    if request is None:
        operation.pop("requestBody", None)
    else:
        operation["requestBody"] = _body(request)
    if pagination:
        operation.setdefault("parameters", []).extend(_PAGINATION)


def complete_custom_actions(
    result: dict[str, Any], generator: Any, request: Any, public: bool
) -> dict[str, Any]:
    """Replace misleading inferred model schemas with the actual action contracts."""
    paths = result["paths"]
    errors = {
        "400": _response(_DETAIL, "Invalid request"),
        "403": _response(_DETAIL, "Insufficient permission"),
        "404": _response(_DETAIL, "Resource not found"),
        "409": _response(_DETAIL, "Conflicting state"),
        "429": _response(_DETAIL, "Queue or address rate limit"),
        "503": _response(_DETAIL, "Operation unavailable or delivery uncertain"),
    }
    confirmation = _object({"confirm": _CONFIRM}, ("confirm",))
    for path in (
        "/api/assets/{id}/",
        "/api/repositories/{id}/",
        "/api/container-images/{id}/",
        "/api/web-targets/{id}/",
        "/api/ip-targets/{id}/",
    ):
        paths[path]["delete"]["requestBody"] = _body(confirmation)

    schedule = _object(
        {
            "source": {"type": "object", "nullable": True, "additionalProperties": True},
            "source_fingerprint": _NULLABLE_TEXT,
            "status": {"type": "string", "enum": ["disabled", "enabled", "paused"]},
            "reason": _NULLABLE_TEXT,
            "last_scan_id": {"type": "integer", "nullable": True},
        },
        ("source", "source_fingerprint", "status", "last_scan_id"),
    )
    schedule_path = "/api/assets/{id}/scan-schedule/"
    _replace(
        paths, schedule_path, "get", responses={"200": _response(schedule), **errors},
        description="Review the current source and its fingerprint before authorization.",
    )
    _replace(
        paths, schedule_path, "post",
        request=_object(
            {"enabled": {"type": "boolean"}, "confirm": _CONFIRM, "source_fingerprint": _TEXT},
            ("enabled",),
        ),
        responses={
            "200": _response(_object({"status": _TEXT}, ("status",))),
            "202": _response(_object({"status": _TEXT, "scan_id": _ID}, ("status", "scan_id"))),
            **errors,
        },
        description=(
            "Enabling requires explicit confirmation and the reviewed source fingerprint. "
            "IP schedules require a superuser and immediately request the first scan."
        ),
    )
    _replace(
        paths, "/api/ip-targets/{id}/authorization/", "post",
        request=_object(
            {
                "operation": {"type": "string", "enum": ["authorize", "revoke"]},
                "confirm": _CONFIRM,
                "source_revision": {"type": "integer", "minimum": 0},
                "reference": _TEXT,
            },
            ("operation", "confirm", "source_revision"),
        ),
        responses={"200": _response({"$ref": "#/components/schemas/IPTarget"}), **errors},
        description="Explicitly authorize or revoke an exact IP scope as a superuser.",
    )
    for path in (
        "/api/scans/{id}/cancel-queued/", "/api/scans/{id}/cancel-ip/",
        "/api/scans/{id}/cancel-web/",
    ):
        cancellation_responses = {
            "200": _response(_object({"id": _ID, "status": _TEXT}, ("id", "status"))),
            **errors,
        }
        if not path.endswith("/cancel-queued/"):
            cancellation_responses["202"] = _response(
                _object({"id": _ID, "status": _TEXT}, ("id", "status")),
                "Cancellation requested; the worker may still be running",
            )
        _replace(
            paths, path, "post", request=confirmation,
            responses=cancellation_responses,
            description=(
                "Request confirmed cancellation; running web/IP cancellation is cooperative."
            ),
        )
    _replace(
        paths, "/api/web-targets/{id}/challenge/", "post",
        request=_object(
            {"confirm": _CONFIRM, "method": {"type": "string", "enum": ["dns", "https"]}},
            ("confirm", "method"),
        ),
        responses={"200": _response({"$ref": "#/components/schemas/WebTarget"}), **errors},
        description="Create an ownership challenge for the registered target.",
    )
    _replace(
        paths, "/api/web-targets/{id}/verify/", "post", request=confirmation,
        responses={
            "200": _response(_object({"result": _TEXT}, ("result",))),
            "422": _response(_object({"result": _TEXT}, ("result",)), "Challenge did not match"),
            **errors,
        },
        description="Perform the bounded ownership verification for the registered scope.",
    )
    _replace(
        paths, "/api/findings/{id}/decision/", "post",
        request=_object(
            {
                "status": {"type": "string", "enum": [
                    "open", "assigned", "accepted_risk", "false_positive", "closed",
                ]},
                "reason": {"type": "string", "minLength": 1, "maxLength": 4000},
                "assignee": {"type": "integer", "nullable": True},
            },
            ("status", "reason"),
        ),
        responses={"200": _response({"$ref": "#/components/schemas/Finding"}), **errors},
        description="Record an audited human review decision.",
    )
    web_event = {
        "id": _ID, "actor_id": {"type": "integer", "nullable": True}, "host": _TEXT,
        "source_revision": {"type": "integer"}, "method": _TEXT, "outcome": _TEXT,
        "created_at": _DATE_TIME, "verified_until": _NULLABLE_DATE_TIME,
    }
    ip_event = {
        "id": _ID, "actor_id": {"type": "integer", "nullable": True}, "address": _TEXT,
        "source_revision": {"type": "integer"}, "outcome": _TEXT, "reference": _TEXT,
        "scope_sha256": _TEXT, "created_at": _DATE_TIME,
        "authorized_until": _NULLABLE_DATE_TIME,
    }
    port = {
        "port": {"type": "integer"}, "state": _TEXT, "service": _TEXT,
        "product": _TEXT, "version": _TEXT, "detection": _TEXT,
    }
    for path, fields in (
        ("/api/web-targets/{id}/history/", web_event),
        ("/api/ip-targets/{id}/history/", ip_event),
        ("/api/scans/{id}/ports/", port),
    ):
        _replace(
            paths, path, "get",
            responses={"200": _response(_page(_object(fields, tuple(fields)))), **errors},
            description="Return a bounded page of recorded observations.", pagination=True,
        )
    ip_event_detail = {**ip_event, "scope": {"type": "object", "additionalProperties": True}}
    _replace(
        paths, "/api/ip-targets/{id}/history/{event_id}/", "get",
        responses={"200": _response(_object(ip_event_detail, tuple(ip_event_detail))), **errors},
        description="Read the exact scope recorded for an authorization event.",
    )
    component = {
        "component_id": _ID, "name": _TEXT, "ecosystem": _TEXT,
        "component_type": _TEXT, "version": _TEXT, "relationship": _TEXT, "scope": _TEXT,
    }
    component_page = _page(_object(component, tuple(component)))
    component_page["properties"].update({
        "asset_id": _ID, "scan_run_id": {"type": "integer", "nullable": True},
        "sbom_format": _NULLABLE_TEXT, "sbom_checksum_sha256": _NULLABLE_TEXT,
        "sbom_generated_at": _NULLABLE_DATE_TIME, "source_status": _NULLABLE_TEXT,
    })
    component_page["required"].extend([
        "asset_id", "scan_run_id", "sbom_format", "sbom_checksum_sha256",
        "sbom_generated_at", "source_status",
    ])
    _replace(
        paths, "/api/assets/{id}/sbom/", "get",
        responses={"200": _response(component_page), **errors},
        description="Read normalized components without exporting the raw SBOM.", pagination=True,
    )
    coverage_source = _object({
        "source": _TEXT, "status": _TEXT,
        "finding_count": {"type": "integer", "nullable": True},
        "duration_ms": {"type": "integer", "nullable": True},
        "version": _NULLABLE_TEXT, "diagnostic": _NULLABLE_TEXT, "scope": _NULLABLE_TEXT,
    }, ("source", "status", "finding_count", "duration_ms", "version", "diagnostic", "scope"))
    _replace(
        paths, "/api/scans/{id}/coverage/", "get",
        responses={
            "200": _response(_object({
                "scan_id": _ID, "sources": {"type": "array", "items": coverage_source},
            }, ("scan_id", "sources"))),
            "500": _response(_DETAIL, "Invalid stored coverage metadata"),
            **errors,
        },
        description="Read sanitized scanner coverage without arbitrary execution metadata.",
    )
    queue = {
        "queued_count": {"type": "integer"}, "queued_limit": {"type": "integer"},
        "running_count": {"type": "integer"}, "running_limit": {"type": "integer"},
        "delivery_uncertain_count": {"type": "integer"}, "queue_full": {"type": "boolean"},
    }
    _replace(
        paths, "/api/scans/queue-status/", "get",
        responses={"200": _response(_object(queue, tuple(queue))), **errors},
        description="Read recorded queue capacity and delivery uncertainty.",
    )
    _replace(
        paths, "/api/web-targets/{id}/export/", "get",
        responses={"200": _response({"type": "object"}), **errors},
        description="Download a redacted target and a page of its verification history.",
        pagination=True,
    )
    openapi_path = "/api/web-targets/{id}/openapi/"
    document_metadata = {
        "present": {"type": "boolean"}, "sha256": _NULLABLE_TEXT,
        "uploaded_at": _NULLABLE_DATE_TIME,
        "current_scope": {"type": "boolean", "nullable": True},
        "source_revision": {"type": "integer"},
    }
    _replace(
        paths, openapi_path, "get",
        responses={
            "200": _response(_object(document_metadata, tuple(document_metadata))), **errors,
        },
        description="Read document metadata without returning its content.",
    )
    _replace(
        paths, openapi_path, "post",
        request=_object(
            {
                "operation": {"type": "string", "enum": ["upload", "delete"]},
                "confirm": _CONFIRM,
                "source_revision": {"type": "integer", "minimum": 0},
                "file": {"type": "string", "format": "binary"},
            },
            ("confirm", "source_revision"),
        ),
        responses={"200": _response(_object({"present": {"type": "boolean"}}, ("present",))),
                   **errors},
        description="Upload or delete a document for the reviewed scope.",
    )
    paths[openapi_path]["post"]["requestBody"]["content"] = {
        "multipart/form-data": paths[openapi_path]["post"]["requestBody"]["content"][
            "application/json"
        ],
        "application/json": {
            "schema": _object(
                {
                    "operation": {"type": "string", "enum": ["delete"]},
                    "confirm": _CONFIRM,
                    "source_revision": {"type": "integer", "minimum": 0},
                },
                ("operation", "confirm", "source_revision"),
            )
        },
    }
    for path in (
        "/api/assets/", "/api/repositories/", "/api/container-images/",
        "/api/web-targets/", "/api/ip-targets/", "/api/scans/", "/api/findings/",
    ):
        operation = paths[path]["get"]
        operation.setdefault("parameters", []).extend(_PAGINATION)
        schema = operation["responses"]["200"]["content"]["application/json"]["schema"]
        operation["responses"]["200"]["content"]["application/json"]["schema"] = {
            "oneOf": [schema, _page(schema["items"])],
        }
        operation["description"] = (
            "Without pagination parameters returns a list; with limit or offset returns a page."
        )
    paths["/api/assets/"]["get"]["parameters"].extend([
        {"name": "kind", "in": "query", "schema": {"type": "string", "enum": [
            "repository", "container_image", "domain", "web_service", "ip_address",
        ]}},
        {"name": "enabled", "in": "query", "schema": {
            "type": "string", "enum": ["true", "false"],
        }},
        {"name": "search", "in": "query", "schema": {"type": "string", "maxLength": 200}},
    ])
    for path in ("/api/repositories/", "/api/container-images/", "/api/web-targets/"):
        paths[path]["get"]["parameters"].append(
            {"name": "search", "in": "query", "schema": {"type": "string", "maxLength": 200}}
        )
    paths["/api/scans/"]["get"]["parameters"].extend([
        {"name": "asset", "in": "query", "schema": _ID},
        {"name": "status", "in": "query", "schema": _TEXT},
    ])
    paths["/api/findings/"]["get"]["parameters"].extend([
        {"name": "asset", "in": "query", "schema": _ID},
        {"name": "scan", "in": "query", "schema": _ID},
        {"name": "sort", "in": "query", "schema": {
            "type": "string", "enum": ["recent", "risk"],
        }},
        *[
            {"name": name, "in": "query", "schema": _TEXT}
            for name in ("affected_status", "source", "search")
        ],
    ])
    scan_create = paths["/api/scans/"]["post"]
    scan_create["responses"]["202"] = scan_create["responses"].pop("201")
    scan_create["responses"].update(errors)
    paths["/api/assets/{id}/sbom/"]["get"]["parameters"].append(
        {"name": "scan_run_id", "in": "query", "schema": _ID}
    )
    report_response = paths["/api/reports/"]["get"]["responses"]["200"]
    report_response["content"] = {
        media_type: {"schema": {"type": "string", "format": "binary"}}
        for media_type in (
            "text/html", "application/pdf", "application/json", "text/csv",
            "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            "text/markdown", "application/sarif+json",
        )
    }
    paths["/api/navigation-counts/"] = {
        "get": {
            "operationId": "navigation_counts_retrieve",
            "description": "Read the current user's navigation counts.",
            "security": [{"cookieAuth": []}],
            "responses": {
                "200": _response(_object({key: {"type": "integer"} for key in (
                    "assets", "findings", "running_scans", "reports"
                )}, ("assets", "findings", "running_scans", "reports"))),
                "403": _response(_DETAIL, "Active authentication required"),
            },
        }
    }
    return result
