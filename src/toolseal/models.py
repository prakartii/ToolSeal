"""Data models shared by all workstreams.

Models reject unknown fields and do not convert types, so a malformed manifest
or verdict fails to load instead of being guessed at.
"""

from enum import StrEnum
from typing import Annotated, Any, Literal

from pydantic import BaseModel, ConfigDict, Field

Sha256Hex = Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")]


class _Model(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)


class CanonicalTool(_Model):
    """The four tool fields that are hashed, signed, scanned and sent to the agent.

    Build it with `toolseal.manifest.reduce_tool`. The model checks the shape,
    not the text.
    """

    name: Annotated[str, Field(min_length=1)]
    description: str
    input_schema: Annotated[dict[str, Any], Field(alias="inputSchema")]
    annotations: dict[str, str | bool]


class Manifest(_Model):
    """The sidecar file that a publisher signs. `signature` is None before signing."""

    format: Literal["toolseal-manifest-v1"] = "toolseal-manifest-v1"
    server: Annotated[str, Field(min_length=1)]
    version: Annotated[int, Field(ge=1)]
    tools: list[CanonicalTool]
    merkle_root: Sha256Hex
    key_id: Sha256Hex
    signature: str | None = None


class Verdict(StrEnum):
    """What a detector says about a tool."""

    ALLOW = "allow"
    REVIEW = "review"
    BLOCK = "block"


class DetectionResult(_Model):
    """The result that every detector returns."""

    # JSON has no enum type, so accept the string value here.
    verdict: Annotated[Verdict, Field(strict=False)]
    score: Annotated[float, Field(ge=0, le=1)]
    reasons: list[str] = []
    field: str | None = None
    matched_text: str | None = None
