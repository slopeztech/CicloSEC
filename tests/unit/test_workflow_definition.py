import pytest
from pydantic import ValidationError

from ciclosec.workflows.definitions import WorkflowDefinition


def _scan(step_id: str, **fields: object) -> dict[str, object]:
    return {"id": step_id, "action": "scan", "asset_id": 1, **fields}


def test_workflow_accepts_parallel_steps_and_report_depending_on_scan() -> None:
    definition = WorkflowDefinition.model_validate(
        {
            "steps": [
                _scan("scan"),
                {"id": "sync", "action": "sync_intelligence", "provider": "nvd"},
                {
                    "id": "report",
                    "action": "report",
                    "depends_on": ["scan", "sync"],
                    "scan_step": "scan",
                    "format": "json",
                    "condition": {"step": "sync", "status": "succeeded"},
                    "retries": 2,
                    "continue_on_error": True,
                },
            ]
        }
    )
    assert definition.steps[2].id == "report"


@pytest.mark.parametrize(
    "steps",
    [
        [],
        [_scan("same"), _scan("same")],
        [_scan("bad id")],
        [_scan("first", depends_on=["missing"])],
        [_scan("first", depends_on=["first"])],
        [_scan("a", depends_on=["b"]), _scan("b", depends_on=["a"])],
        [_scan("a"), _scan("b", depends_on=["a", "a"])],
        [_scan("a"), _scan("b", condition={"step": "a", "status": "failed"})],
        [
            {"id": "sync", "action": "sync_intelligence", "provider": "nvd"},
            {"id": "report", "action": "report", "scan_step": "sync", "depends_on": ["sync"]},
        ],
        [_scan("a", retries=4)],
        [_scan("a", password="do-not-store")],
        [{"id": "a", "action": "scan", "asset_id": True}],
    ],
)
def test_workflow_rejects_invalid_or_unsafe_graphs(steps: list[dict[str, object]]) -> None:
    with pytest.raises(ValidationError):
        WorkflowDefinition.model_validate({"steps": steps})


def test_report_must_reference_one_scope_and_a_preceding_scan() -> None:
    with pytest.raises(ValidationError):
        WorkflowDefinition.model_validate(
            {"steps": [_scan("scan"), {"id": "report", "action": "report", "scan_step": "scan"}]}
        )
    with pytest.raises(ValidationError):
        WorkflowDefinition.model_validate(
            {
                "steps": [
                    _scan("scan"),
                    {
                        "id": "report",
                        "action": "report",
                        "depends_on": ["scan"],
                        "scan_step": "scan",
                        "asset_id": 2,
                    },
                ]
            }
        )
