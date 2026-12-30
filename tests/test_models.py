"""Tests for the shared models."""

import json
from typing import Any

import pytest
from pydantic import ValidationError

from toolseal.models import CanonicalTool, DetectionResult, Manifest, Verdict

TOOL: dict[str, Any] = {
    "name": "get_weather",
    "description": "Get the weather.",
    "inputSchema": {"type": "object", "properties": {"city": {"default": None}}},
    "annotations": {"readOnlyHint": True},
}
MANIFEST: dict[str, Any] = {
    "format": "toolseal-manifest-v1",
    "server": "clean_weather",
    "version": 3,
    "tools": [TOOL],
    "merkle_root": "ab" * 32,
    "key_id": "cd" * 32,
    "signature": "c2ln",
}
RESULT: dict[str, Any] = {
    "verdict": "block",
    "score": 0.9,
    "reasons": ["asks for a private key"],
    "field": "description",
    "matched_text": "~/.ssh/id_fake",
}


@pytest.mark.parametrize(
    ("model", "data"), [(CanonicalTool, TOOL), (Manifest, MANIFEST), (DetectionResult, RESULT)]
)
def test_json_round_trip(model: Any, data: dict[str, Any]) -> None:
    loaded = model.model_validate_json(json.dumps(data))
    assert json.loads(loaded.model_dump_json(by_alias=True)) == data
    assert model.model_validate(data) == loaded


@pytest.mark.parametrize(
    "change",
    [
        {"extra": 1},
        {"format": "toolseal-manifest-v2"},
        {"version": 0},
        {"version": "3"},
        {"merkle_root": "AB" * 32},
        {"key_id": "cd"},
        {"tools": [TOOL | {"title": "extra"}]},
    ],
)
def test_bad_manifest_is_rejected(change: dict[str, Any]) -> None:
    with pytest.raises(ValidationError):
        Manifest.model_validate(MANIFEST | change)


@pytest.mark.parametrize("change", [{"verdict": "ok"}, {"score": 1.5}, {"score": float("nan")}])
def test_bad_result_is_rejected(change: dict[str, Any]) -> None:
    with pytest.raises(ValidationError):
        DetectionResult.model_validate(RESULT | change)


def test_verdict_values() -> None:
    assert [v.value for v in Verdict] == ["allow", "review", "block"]
