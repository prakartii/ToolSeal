"""Reduce MCP tools to their canonical form and hash them.

The gateway sends the agent the reduced tool, never the upstream original.
Text outside the hash therefore cannot reach the agent.
"""

import json
from collections import Counter
from collections.abc import Collection, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

from cryptography.hazmat.primitives import constant_time

from toolseal.canonical import (
    CanonicalError,
    canonical_bytes,
    canonicalize_schema,
    normalize_prose,
    require_normalized,
)
from toolseal.merkle import leaf_hash, root_hash
from toolseal.models import CanonicalTool, Manifest

_TOOL_FIELDS = frozenset({"name", "description", "inputSchema", "annotations"})
_HINTS = frozenset({"readOnlyHint", "destructiveHint", "idempotentHint", "openWorldHint"})


@dataclass(frozen=True)
class ReducedTool:
    """A canonical tool, and the names of the fields that were removed from it."""

    tool: CanonicalTool
    dropped: tuple[str, ...] = ()


@dataclass(frozen=True)
class BlockedTool:
    """A tool with no safe canonical form. `name` is untrusted upstream text."""

    name: str
    field: str
    reason: str


@dataclass(frozen=True)
class ReducedToolSet:
    """The result of reducing one upstream's `tools/list`. `tools` is sorted by name."""

    tools: list[ReducedTool] = field(default_factory=list)
    blocked: list[BlockedTool] = field(default_factory=list)


def _reduce_name(name: Any, allowed: Collection[str]) -> str:
    if not isinstance(name, str) or not name:
        raise CanonicalError("name", "missing or not a string")
    return require_normalized(name, "name", allowed)


def _reduce_description(description: Any, allowed: Collection[str]) -> str:
    if description is None:
        return ""
    if not isinstance(description, str):
        raise CanonicalError("description", "not a string")
    return normalize_prose(description, "description", allowed)


def _reduce_input_schema(schema: Any, allowed: Collection[str]) -> dict[str, Any]:
    if not isinstance(schema, dict) or schema.get("type") != "object":
        raise CanonicalError("inputSchema", 'missing, or its type is not "object"')
    reduced: dict[str, Any] = canonicalize_schema(schema, "inputSchema", allowed)
    return reduced


def _reduce_annotations(
    annotations: Any, allowed: Collection[str]
) -> tuple[dict[str, str | bool], list[str]]:
    """Keep the annotations that MCP defines. Return them and the dropped names."""
    if annotations is None:
        return {}, []
    if not isinstance(annotations, dict):
        raise CanonicalError("annotations", "not an object")
    kept: dict[str, str | bool] = {}
    dropped = []
    for key, value in annotations.items():
        path = f"annotations.{key}"
        if value is None:
            continue
        if key == "title" and isinstance(value, str):
            kept[key] = normalize_prose(value, path, allowed)
        elif key in _HINTS and isinstance(value, bool):
            kept[key] = value
        elif key == "title" or key in _HINTS:
            raise CanonicalError(path, "wrong type")
        else:
            dropped.append(path)
    return kept, dropped


def _reject_task_only(execution: Any) -> None:
    """Block tools that only run as tasks. The agent never sees `execution`."""
    support = execution.get("taskSupport") if isinstance(execution, dict) else execution
    if support not in (None, "forbidden", "optional"):
        raise CanonicalError("execution.taskSupport", "task-only or unknown value")


def reduce_tool(raw: Mapping[str, Any], allowed_hidden: Collection[str] = ()) -> ReducedTool:
    """Reduce one tool, as it appears in `tools/list` JSON, to its canonical form.

    A field that is None counts as absent. An absent description becomes "" and
    absent annotations become {}. `allowed_hidden` lists hidden characters that
    the config permits. Raises CanonicalError if the tool must be blocked.
    """
    _reject_task_only(raw.get("execution"))
    annotations, dropped = _reduce_annotations(raw.get("annotations"), allowed_hidden)
    reduced = {
        "name": _reduce_name(raw.get("name"), allowed_hidden),
        "description": _reduce_description(raw.get("description"), allowed_hidden),
        "inputSchema": _reduce_input_schema(raw.get("inputSchema"), allowed_hidden),
        "annotations": annotations,
    }
    dropped += [str(k) for k, v in raw.items() if k not in _TOOL_FIELDS and v is not None]
    # Parse the canonical bytes back, so the agent gets the hashed values (1, not 1.0).
    tool = CanonicalTool.model_validate(json.loads(canonical_bytes(reduced)))
    return ReducedTool(tool, tuple(sorted(dropped)))


def reduce_tools(
    raw_tools: Sequence[Mapping[str, Any]], allowed_hidden: Collection[str] = ()
) -> ReducedToolSet:
    """Reduce a whole `tools/list` result.

    One bad tool does not hide the others. It is listed in `blocked`. Tools that
    share a name are all blocked, because a call could not say which one it means.
    """
    result = ReducedToolSet()
    # str() keeps this safe for names of any type. reduce_tool rejects non-strings.
    counts = Counter(str(raw.get("name")) for raw in raw_tools)
    for raw in raw_tools:
        name = str(raw.get("name"))
        try:
            if counts[name] > 1:
                raise CanonicalError("name", "used by more than one tool")
            result.tools.append(reduce_tool(raw, allowed_hidden))
        except CanonicalError as error:
            result.blocked.append(BlockedTool(name, error.field, error.reason))
    result.tools.sort(key=lambda reduced: reduced.tool.name)
    return result


def canonical_tool_bytes(tool: CanonicalTool) -> bytes:
    """Serialize a canonical tool. This is the input to its hash."""
    return canonical_bytes(tool.model_dump(by_alias=True))


def tool_leaf_hash(tool: CanonicalTool) -> bytes:
    """Return the Merkle leaf hash of a tool: SHA256(0x00 || canonical bytes)."""
    return leaf_hash(canonical_tool_bytes(tool))


def tools_root(tools: Sequence[CanonicalTool]) -> str:
    """Return the hex Merkle root of a list of tools, in the given order."""
    return root_hash([tool_leaf_hash(tool) for tool in tools]).hex()


def canonical_manifest_bytes(manifest: Manifest, allowed_hidden: Collection[str] = ()) -> bytes:
    """Serialize a manifest without its signature. crypto.py signs the result.

    Raises CanonicalError if the tools are not canonical, unique and sorted by
    name, or if `merkle_root` is not the root of the tools. A sidecar file comes
    from outside, so its tools cannot be assumed clean.
    """
    require_normalized(manifest.server, "server", allowed_hidden)
    names = [tool.name for tool in manifest.tools]
    if names != sorted(set(names)):
        raise CanonicalError("tools", "names are not unique and sorted")
    for tool in manifest.tools:
        reduced = reduce_tool(tool.model_dump(by_alias=True), allowed_hidden)
        # Compare bytes, because Python treats True and 1 as equal.
        if reduced.dropped or canonical_tool_bytes(reduced.tool) != canonical_tool_bytes(tool):
            raise CanonicalError("tools", f"{tool.name!a} is not in canonical form")
    if not constant_time.bytes_eq(
        manifest.merkle_root.encode(), tools_root(manifest.tools).encode()
    ):
        raise CanonicalError("merkle_root", "does not match the tools")
    return canonical_bytes(manifest.model_dump(by_alias=True, exclude={"signature"}))
